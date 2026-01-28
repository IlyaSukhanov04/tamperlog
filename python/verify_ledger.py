#!/usr/bin/env python3
"""Verify a tamperlog JSONL ledger without Node.

Needs Python 3.9 or newer and nothing else. Hashes, links, order and the
Merkle checkpoint are checked with the standard library. Ed25519 signatures
are checked as well when the `cryptography` package is installed.

    python verify_ledger.py audit.jsonl --pubkey tamperlog.pub

Exit codes: 0 intact, 1 check failed, 2 wrong usage or unreadable input.
"""

import argparse
import base64
import binascii
import hashlib
import json
import math
import os
import re
import sys
from datetime import datetime

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.serialization import load_der_public_key
except ImportError:
    InvalidSignature = load_der_public_key = None

ZERO_HASH = "0" * 64
GENESIS_TYPE = "ledger.genesis"
ENTRY_DOMAIN = "tamperlog/entry/v1"
CHECKPOINT_DOMAIN = "tamperlog/checkpoint/v1"
CHECKPOINT_FORMAT = "tamperlog.checkpoint/v1"
BODY_FIELDS = ("v", "index", "timestamp", "type", "actor", "source", "payload", "prevHash", "keyId")
ENTRY_FIELDS = BODY_FIELDS + ("hash", "signature")
CHECKPOINT_FIELDS = ("format", "ledgerId", "size", "headHash", "merkleRoot", "timestamp", "keyId")
# DER header of every Ed25519 SubjectPublicKeyInfo; the 32 key bytes follow.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
MAX_SAFE_INTEGER = 2**53 - 1
MAX_LISTED_INDICES = 10_000

HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")


# --- canonical JSON -------------------------------------------------------


def format_number(value):
    """Write a number the way ECMAScript does, which is what the hashes cover."""
    if isinstance(value, int) and abs(value) <= MAX_SAFE_INTEGER:
        return str(value)
    value = float(value)
    if not math.isfinite(value):
        raise ValueError("number cannot be represented in JSON")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # repr() gives the shortest digits that round-trip, same as ECMAScript.
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    if fraction == "0":
        fraction = ""
    digits = (whole + fraction).lstrip("0")
    point = len(whole) + int(exponent or 0)
    point -= len(whole + fraction) - len(digits)
    digits = digits.rstrip("0")
    count = len(digits)
    if count <= point <= 21:
        return sign + digits + "0" * (point - count)
    if 0 < point <= 21:
        return sign + digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return sign + "0." + "0" * -point + digits
    power = point - 1
    text = digits[0] + ("." + digits[1:] if count > 1 else "")
    return "{}{}e{}{}".format(sign, text, "+" if power > 0 else "-", abs(power))


def format_string(value):
    value.encode("utf-8")  # raises on unpaired surrogates
    return json.dumps(value, ensure_ascii=False)


def canonicalize(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return format_number(value)
    if isinstance(value, str):
        return format_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(item) for item in value) + "]"
    # Keys are ordered by UTF-16 code unit, not by code point.
    keys = sorted(value, key=lambda key: key.encode("utf-16-be", "surrogatepass"))
    return "{" + ",".join(format_string(key) + ":" + canonicalize(value[key]) for key in keys) + "}"


def hash_object(domain, value):
    return hashlib.sha256((domain + "\n" + canonicalize(value)).encode("utf-8")).hexdigest()


# --- keys and signatures --------------------------------------------------


def parse_public_key(der):
    if len(der) != 44 or not der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("not an Ed25519 public key")
    return der


def load_public_key(path):
    with open(path, encoding="ascii") as handle:
        text = handle.read()
    match = re.search(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", text, re.DOTALL)
    if not match:
        raise ValueError("{}: not a PEM public key".format(path))
    return parse_public_key(base64.b64decode("".join(match.group(1).split()), validate=True))


def key_id(der):
    return hashlib.sha256(der).hexdigest()[:16]


def verify_digest(domain, digest, signature, der):
    """True or False, or None when the cryptography package is missing."""
    if load_der_public_key is None:
        return None
    try:
        raw = base64.b64decode(signature, validate=True)
        if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != signature:
            return False
        load_der_public_key(der).verify(raw, "{}:{}".format(domain, digest).encode("ascii"))
        return True
    except (InvalidSignature, binascii.Error, ValueError):
        return False


# --- Merkle tree ----------------------------------------------------------


def merkle_root(hashes):
    """Root as defined in RFC 6962: 0x00 prefixes leaves, 0x01 inner nodes."""
    if not hashes:
        return hashlib.sha256().hexdigest()
    level = [hashlib.sha256(b"\x00" + bytes.fromhex(item)).digest() for item in hashes]
    while len(level) > 1:
        paired = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            paired.append(level[-1])
        level = paired
    return level[0].hex()


# --- reading --------------------------------------------------------------


def is_digest(value):
    return isinstance(value, str) and HEX_DIGEST.fullmatch(value) is not None


def is_whole_number(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SAFE_INTEGER


def is_timestamp(value):
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
        return True
    except ValueError:
        return False


def entry_problem(value):
    if not isinstance(value, dict):
        return "not a JSON object"
    for field in ENTRY_FIELDS:
        if field not in value:
            return 'missing field "{}"'.format(field)
    for field in value:
        if field not in ENTRY_FIELDS:
            return 'unexpected field "{}"'.format(field)
    if value["v"] != 1 or isinstance(value["v"], bool):
        return "unsupported entry version"
    if not is_whole_number(value["index"]):
        return "index is not a whole number"
    if not is_timestamp(value["timestamp"]):
        return "timestamp is not in the expected format"
    if not isinstance(value["payload"], dict):
        return "payload is not an object"
    for field in ("hash", "prevHash"):
        if not is_digest(value[field]):
            return "{} is not a SHA-256 digest".format(field)
    for field in ("type", "actor", "source", "keyId", "signature"):
        if not isinstance(value[field], str):
            return "{} is not a string".format(field)
    return None


def _reject_constant(name):
    raise ValueError("{} is not valid JSON".format(name))


def read_line(line):
    """Return (entry, problem); exactly one of them is None."""
    try:
        value = json.loads(line, parse_constant=_reject_constant)
        problem = entry_problem(value)
        if problem:
            return None, problem
        # Catches duplicate keys and anything else that parsing would hide.
        if canonicalize(value) != line:
            return None, "line is not in canonical form"
        return value, None
    except (ValueError, OverflowError, RecursionError) as error:
        return None, "not valid JSON" if isinstance(error, json.JSONDecodeError) else str(error)


class Status:
    """One line of the file and what we found out about it."""

    def __init__(self, line, text):
        self.line = line
        self.index = None
        self.entry, self.problem = read_line(text)
        self.hash_ok = False
        self.signature_ok = None
        self.issues = []
        if self.entry:
            body = {field: self.entry[field] for field in BODY_FIELDS}
            self.hash_ok = hash_object(ENTRY_DOMAIN, body) == self.entry["hash"]


def split_lines(text):
    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    if lines[-1] == "":
        lines.pop()
    return lines


# --- order ----------------------------------------------------------------


def resolve_positions(statuses, is_trusted):
    """Find the ledger position of each line, even in a file that was cut up.

    Entries that verify are taken at their word. The others are placed by
    following hash links from those, and then by their neighbours.
    """
    taken = set()
    by_hash, by_prev_hash, queue = {}, {}, []

    def place(status, index):
        status.index = index
        taken.add(index)
        queue.append(status)

    for status in statuses:
        if status.entry is None:
            continue
        if is_trusted(status):
            place(status, status.entry["index"])
        else:
            by_hash.setdefault(status.entry["hash"], []).append(status)
            by_prev_hash.setdefault(status.entry["prevHash"], []).append(status)

    for status in queue:  # grows while we walk it
        for following in by_prev_hash.pop(status.entry["hash"], []):
            if following.index is None:
                place(following, status.index + 1)
        if status.index > 0:
            for before in by_hash.pop(status.entry["prevHash"], []):
                if before.index is None:
                    place(before, status.index - 1)

    for i, status in enumerate(statuses):
        if status.index is not None:
            continue
        before = -1 if i == 0 else statuses[i - 1].index
        after = statuses[i + 1].index if i + 1 < len(statuses) else None
        if before is not None and before + 1 not in taken:
            status.index = before + 1
        elif after and after - 1 not in taken:
            status.index = after - 1
        if status.index is not None:
            taken.add(status.index)


def longest_increasing(values):
    """Positions of one longest strictly increasing subsequence."""
    tails, parent = [], []
    for i, value in enumerate(values):
        low, high = 0, len(tails)
        while low < high:
            middle = (low + high) // 2
            if values[tails[middle]] < value:
                low = middle + 1
            else:
                high = middle
        parent.append(tails[low - 1] if low else -1)
        tails[low : low + 1] = [i]
    kept, i = set(), tails[-1] if tails else -1
    while i >= 0:
        kept.add(i)
        i = parent[i]
    return kept


# --- verification ---------------------------------------------------------


def genesis_key(statuses):
    entry = statuses[0].entry if statuses else None
    encoded = entry["payload"].get("publicKey") if entry and entry["type"] == GENESIS_TYPE else None
    if not isinstance(encoded, str):
        return None
    try:
        return parse_public_key(base64.b64decode(encoded, validate=True))
    except ValueError:
        return None


def checkpoint_problem(checkpoint, public_key, ledger_id):
    """Why a checkpoint cannot be used, or None."""
    valid_shape = (
        isinstance(checkpoint, dict)
        and checkpoint.get("format") == CHECKPOINT_FORMAT
        and is_whole_number(checkpoint.get("size"))
        and checkpoint["size"] > 0
        and is_digest(checkpoint.get("headHash"))
        and is_digest(checkpoint.get("merkleRoot"))
        and is_timestamp(checkpoint.get("timestamp"))
        and all(isinstance(checkpoint.get(field), str) for field in ("ledgerId", "keyId", "signature"))
    )
    if not valid_shape:
        return "the checkpoint file cannot be read"
    if public_key is not None:
        digest = hash_object(CHECKPOINT_DOMAIN, {field: checkpoint[field] for field in CHECKPOINT_FIELDS})
        signature_ok = verify_digest(CHECKPOINT_DOMAIN, digest, checkpoint["signature"], public_key)
        if checkpoint["keyId"] != key_id(public_key) or signature_ok is False:
            return "the checkpoint is not signed by the expected key or was edited"
    if ledger_id is not None and checkpoint["ledgerId"] != ledger_id:
        return "the checkpoint belongs to ledger {}".format(checkpoint["ledgerId"])
    return None


def verify_ledger(text, public_key=None, checkpoint=None, expected_hash=None):
    """Check ledger text and return a report as a plain dict.

    `public_key` is SPKI DER (see load_public_key), `checkpoint` the parsed
    checkpoint file. Issue codes match those of the tamperlog CLI.
    """
    issues = []

    def report(code, message, index=None, end=None, line=None, severity="error"):
        issue = {
            "code": code,
            "severity": severity,
            "index": index,
            "endIndex": index if end is None else end,
            "line": line,
            "message": message,
        }
        issues.append(issue)
        return issue

    def flag(status, code, message, severity="error"):
        status.issues.append(code)
        return report(code, message, status.index, line=status.line, severity=severity)

    statuses = [Status(i + 1, line) for i, line in enumerate(split_lines(text))]
    pinned = public_key is not None
    if not pinned:
        public_key = genesis_key(statuses)
    expected_key_id = key_id(public_key) if public_key else None
    if public_key:
        for status in statuses:
            if status.entry:
                status.signature_ok = verify_digest(
                    ENTRY_DOMAIN, status.entry["hash"], status.entry["signature"], public_key
                )

    any_signed = any(s.hash_ok and s.signature_ok for s in statuses)

    def is_trusted(status):
        return status.hash_ok and (status.signature_ok is True or not any_signed)

    # Which line is which entry.
    resolve_positions(statuses, is_trusted)
    by_index = {}
    for status in statuses:
        current = by_index.get(status.index)
        if status.index is not None and (current is None or (not is_trusted(current) and is_trusted(status))):
            by_index[status.index] = status
    placed = [s for s in statuses if s.index is not None]
    originals = [s for s in placed if by_index[s.index] is s]
    in_order = longest_increasing([s.index for s in originals])

    # Each entry on its own.
    for status in statuses:
        if status.entry is None:
            flag(status, "MALFORMED_LINE", status.problem)
            continue
        if not status.hash_ok:
            flag(status, "CONTENT_TAMPERED", "content does not match the recorded hash")
        if public_key and status.entry["keyId"] != expected_key_id:
            flag(status, "KEY_MISMATCH", "signed with key {}, expected {}".format(status.entry["keyId"], expected_key_id))
        elif status.signature_ok is False:
            flag(status, "SIGNATURE_INVALID", "Ed25519 signature does not match the recorded hash")

    # Order and gaps.
    for status in placed:
        if by_index[status.index] is not status:
            flag(status, "ENTRY_DUPLICATED", "line {} is a second entry for position #{}".format(status.line, status.index))
    for i, status in enumerate(originals):
        if i not in in_order:
            flag(status, "ENTRY_REORDERED", "entry #{} was moved to line {}".format(status.index, status.line))
    length = 0
    for index in sorted(by_index):
        if index > length:
            gone = "entry #{} is" if index - 1 == length else "entries #{} to #{} are"
            report("ENTRY_DELETED", gone.format(length, index - 1) + " missing", length, index - 1)
        length = index + 1

    # Links. A bad link next to a known culprit is only a symptom of it.
    symptoms = []
    for index, status in by_index.items():
        previous = by_index.get(index - 1)
        if not status.hash_ok or previous is None or previous.entry is None:
            continue
        if status.entry["prevHash"] != previous.entry["hash"]:
            explained = bool(previous.issues or status.issues)
            issue = flag(status, "BROKEN_LINK", "prevHash does not match entry #{}".format(index - 1))
            if explained:
                symptoms.append(issue)
        elif previous.hash_ok and status.entry["timestamp"] < previous.entry["timestamp"]:
            flag(status, "TIMESTAMP_REGRESSION", "recorded before entry #{}".format(index - 1), "warning")

    # The start.
    first = by_index.get(0)
    genesis = first.entry if first and first.entry and first.entry["type"] == GENESIS_TYPE else None
    if not statuses:
        report("GENESIS_INVALID", "the ledger is empty", 0)
    elif first and first.entry and not first.issues and (genesis is None or genesis["prevHash"] != ZERO_HASH):
        flag(first, "GENESIS_INVALID", "the ledger does not start with a genesis entry")
    if statuses and public_key is None:
        report("NO_PUBLIC_KEY", "no public key was given and the genesis entry does not hold a usable one")
    elif public_key and not pinned:
        report(
            "KEY_NOT_PINNED",
            "the key was taken from the ledger itself; pass --pubkey to rule out a full rewrite",
            severity="warning",
        )
    if load_der_public_key is None and statuses:
        report(
            "SIGNATURES_NOT_CHECKED",
            "install the cryptography package to check signatures; hashes alone can be recomputed by an attacker",
            severity="warning",
        )

    # The end, which only outside knowledge can vouch for.
    def genesis_text(field):
        value = genesis["payload"].get(field) if genesis else None
        return value if isinstance(value, str) else None

    if checkpoint is None:
        report(
            "NO_CHECKPOINT",
            "no checkpoint was given, so entries removed from the end would go unnoticed",
            severity="warning",
        )
    else:
        problem = checkpoint_problem(checkpoint, public_key, genesis_text("ledgerId"))
        if problem:
            report("CHECKPOINT_INVALID", problem)
        elif length < checkpoint["size"]:
            report(
                "LEDGER_TRUNCATED",
                "the checkpoint covers {} entries but the ledger ends after {}".format(checkpoint["size"], length),
                length,
                checkpoint["size"] - 1,
            )
        elif not any(issue["severity"] == "error" for issue in issues):
            prefix = [s.entry["hash"] for s in statuses[: checkpoint["size"]]]
            if prefix[-1] != checkpoint["headHash"] or merkle_root(prefix) != checkpoint["merkleRoot"]:
                report(
                    "CHECKPOINT_MISMATCH",
                    "the first {} entries differ from the ones that were checkpointed".format(checkpoint["size"]),
                )
    if expected_hash is not None and not any(s.hash_ok and s.entry["hash"] == expected_hash for s in statuses):
        report("ANCHOR_MISSING", "no entry has the expected hash {}".format(expected_hash))

    tampered = set()
    for issue in issues:
        if issue["severity"] != "error" or issue["index"] is None or any(issue is s for s in symptoms):
            continue
        last = min(issue["endIndex"], issue["index"] + MAX_LISTED_INDICES - 1)
        tampered.update(range(issue["index"], last + 1))

    hashes = [s.entry["hash"] for s in statuses if s.entry]
    issues.sort(key=lambda issue: math.inf if issue["index"] is None else issue["index"])
    return {
        "ok": not any(issue["severity"] == "error" for issue in issues),
        "entryCount": len(statuses),
        "ledgerId": genesis_text("ledgerId"),
        "site": genesis_text("site"),
        "keyId": expected_key_id,
        "keySource": "pinned" if pinned else "genesis" if public_key else "none",
        "signaturesChecked": public_key is not None and load_der_public_key is not None,
        "headHash": hashes[-1] if hashes else ZERO_HASH,
        "merkleRoot": merkle_root(hashes),
        "tamperedIndices": sorted(tampered)[:MAX_LISTED_INDICES],
        "issues": issues,
    }


# --- command line ---------------------------------------------------------


def printable(text):
    """Keep control characters from a hostile ledger away from the terminal."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda match: "\\x{:02x}".format(ord(match.group())), text)


def print_report(path, report):
    where = ", ".join("#{}".format(i) for i in report["tamperedIndices"][:12])
    if len(report["tamperedIndices"]) > 12:
        where += " and {} more".format(len(report["tamperedIndices"]) - 12)
    print("{}  {}  {} entries{}".format(
        "INTACT" if report["ok"] else "TAMPERED", path, report["entryCount"], "  at " + where if where else ""
    ))
    print("  site        {}".format(printable(report["site"] or "unknown")))
    source = {"pinned": "trusted", "genesis": "from the genesis entry", "none": "no key"}[report["keySource"]]
    print("  key         {} ({})".format(report["keyId"], source))
    print("  signatures  {}".format("checked" if report["signaturesChecked"] else "NOT CHECKED"))
    print("  merkle      {}".format(report["merkleRoot"]))
    for issue in report["issues"]:
        place = ""
        if issue["index"] is not None:
            place = "#{}".format(issue["index"])
            if issue["endIndex"] != issue["index"]:
                place += "-{}".format(issue["endIndex"])
        print("  {:<7}  {:<7}  {:<22}  {}".format(issue["severity"], place, issue["code"], printable(issue["message"])))


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")  # Windows consoles are rarely UTF-8
    parser = argparse.ArgumentParser(description="Verify a tamperlog JSONL ledger offline.")
    parser.add_argument("ledger", help="ledger file (.jsonl)")
    parser.add_argument("--pubkey", metavar="FILE", help="trusted Ed25519 public key (PEM)")
    parser.add_argument("--checkpoint", metavar="FILE", help="signed checkpoint (default: <ledger>.head.json if present)")
    parser.add_argument("--expect-hash", metavar="HASH", help="entry hash that must still be in the ledger")
    parser.add_argument("--require-signatures", action="store_true", help="fail if signatures cannot be checked")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)

    if args.require_signatures and load_der_public_key is None:
        print("error: checking signatures needs the cryptography package", file=sys.stderr)
        return 2
    expected_hash = args.expect_hash.lower() if args.expect_hash else None
    if expected_hash is not None and not is_digest(expected_hash):
        print("error: --expect-hash must be a 64 character SHA-256 digest", file=sys.stderr)
        return 2
    try:
        public_key = load_public_key(args.pubkey) if args.pubkey else None
        checkpoint = None
        checkpoint_file = args.checkpoint or args.ledger + ".head.json"
        if args.checkpoint or os.path.exists(checkpoint_file):
            with open(checkpoint_file, "rb") as handle:
                try:
                    checkpoint = json.loads(handle.read().decode("utf-8"))
                except ValueError:
                    checkpoint = False  # reported as CHECKPOINT_INVALID
            if checkpoint is None:
                checkpoint = False
        # Last, so that a writer appending right now cannot make the end look cut off.
        with open(args.ledger, "rb") as handle:
            text = handle.read().decode("utf-8", "replace")
    except (OSError, ValueError) as error:
        print("error: {}".format(error), file=sys.stderr)
        return 2

    report = verify_ledger(text, public_key, checkpoint, expected_hash)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(args.ledger, report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
