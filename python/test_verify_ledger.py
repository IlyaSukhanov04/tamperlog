"""Run with: python -m unittest discover -s python"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import verify_ledger as vl

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "fixtures")
LEDGER = os.path.join(FIXTURES, "shift.jsonl")
PUBKEY = os.path.join(FIXTURES, "shift.pub")

with open(LEDGER, encoding="utf-8", newline="") as handle:
    LINES = handle.read().splitlines()
with open(LEDGER + ".head.json", encoding="utf-8") as handle:
    CHECKPOINT = json.load(handle)

without_cryptography = mock.patch.object(vl, "load_der_public_key", None)
needs_cryptography = unittest.skipIf(vl.load_der_public_key is None, "cryptography is not installed")


def check(lines, **options):
    options.setdefault("public_key", vl.load_public_key(PUBKEY))
    options.setdefault("checkpoint", CHECKPOINT)
    return vl.verify_ledger("".join(line + "\n" for line in lines), **options)


def errors(report):
    return [(i["code"], i["index"]) for i in report["issues"] if i["severity"] == "error"]


def edited(index, rehash=False, **changes):
    entry = json.loads(LINES[index])
    entry.update(changes)
    if rehash:
        entry["hash"] = vl.hash_object(vl.ENTRY_DOMAIN, {field: entry[field] for field in vl.BODY_FIELDS})
    return LINES[:index] + [vl.canonicalize(entry)] + LINES[index + 1 :]


class CanonicalJson(unittest.TestCase):
    def test_numbers_follow_ecmascript(self):
        cases = {
            0.0: "0", -0.0: "0", 1.0: "1", 72.5: "72.5", 1e21: "1e+21", 1e20: "100000000000000000000",
            1e-6: "0.000001", 1e-7: "1e-7", 1.25e-7: "1.25e-7", -2.5: "-2.5", 5e-324: "5e-324",
            2**53 + 1: "9007199254740992", 123456.789: "123456.789",
        }
        for value, text in cases.items():
            self.assertEqual(vl.format_number(value), text)

    def test_keys_are_sorted_by_utf16_code_unit(self):
        self.assertEqual(vl.canonicalize({"\ufb33": 1, "\U0001f600": 2}), '{"\U0001f600":2,"\ufb33":1}')

    def test_unpaired_surrogates_are_rejected(self):
        with self.assertRaises(ValueError):
            vl.canonicalize("\ud800")


class Ledger(unittest.TestCase):
    def test_intact(self):
        report = check(LINES)
        self.assertEqual(errors(report), [])
        self.assertTrue(report["ok"])
        self.assertEqual(report["site"], "Demo plant 4")
        self.assertEqual(report["merkleRoot"], CHECKPOINT["merkleRoot"])

    def test_edit_is_pinpointed_at_every_position(self):
        for index in range(len(LINES)):
            self.assertEqual(errors(check(edited(index, actor="someone.else"))), [("CONTENT_TAMPERED", index)])

    def test_deletion_is_pinpointed_at_every_position(self):
        for index in range(len(LINES) - 1):
            report = check(LINES[:index] + LINES[index + 1 :])
            self.assertEqual(errors(report), [("ENTRY_DELETED", index)])

    def test_move_replay_and_truncation(self):
        moved = LINES[:4] + LINES[5:9] + [LINES[4]] + LINES[9:]
        self.assertEqual(errors(check(moved)), [("ENTRY_REORDERED", 4)])
        self.assertEqual(errors(check(LINES + [LINES[6]])), [("ENTRY_DUPLICATED", 6)])
        self.assertEqual(errors(check(LINES[:10])), [("LEDGER_TRUNCATED", 10)])

    def test_unreadable_lines(self):
        for bad in ("{", "null", "NaN", '"\\ud800"', "[" * 100_000, LINES[5].replace('{"actor":', '{"actor":"x","actor":')):
            self.assertEqual(errors(check(LINES[:5] + [bad] + LINES[6:])), [("MALFORMED_LINE", 5)])

    def test_empty_file(self):
        self.assertEqual(errors(check([], checkpoint=None)), [("GENESIS_INVALID", 0)])

    def test_edited_checkpoint(self):
        with without_cryptography:
            report = check(LINES, checkpoint=dict(CHECKPOINT, merkleRoot="a" * 64))
            self.assertEqual(errors(report), [("CHECKPOINT_MISMATCH", None)])
        self.assertEqual(errors(check(LINES, checkpoint=False)), [("CHECKPOINT_INVALID", None)])

    def test_expected_hash(self):
        self.assertTrue(check(LINES, expected_hash=json.loads(LINES[7])["hash"])["ok"])
        self.assertEqual(errors(check(LINES, expected_hash="a" * 64)), [("ANCHOR_MISSING", None)])


class Signatures(unittest.TestCase):
    @needs_cryptography
    def test_recomputed_hash_does_not_help_an_attacker(self):
        report = check(edited(4, rehash=True, actor="someone.else"))
        self.assertEqual(errors(report), [("SIGNATURE_INVALID", 4), ("BROKEN_LINK", 5)])
        self.assertEqual(report["tamperedIndices"], [4])

    @needs_cryptography
    def test_edited_checkpoint_signature(self):
        report = check(LINES, checkpoint=dict(CHECKPOINT, size=5))
        self.assertEqual(errors(report), [("CHECKPOINT_INVALID", None)])

    def test_missing_library_is_reported(self):
        with without_cryptography:
            report = check(LINES)
            self.assertTrue(report["ok"])
            self.assertFalse(report["signaturesChecked"])
            self.assertEqual([i["code"] for i in report["issues"]], ["SIGNATURES_NOT_CHECKED"])
            # The chain alone still shows that something was rewritten.
            self.assertFalse(check(edited(4, rehash=True, actor="someone.else"))["ok"])


class CommandLine(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = vl.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_main(LEDGER, "--pubkey", PUBKEY)[0], 0)
        self.assertEqual(self.run_main("missing.jsonl")[0], 2)
        self.assertEqual(self.run_main(LEDGER, "--expect-hash", "abc")[0], 2)
        with without_cryptography:
            self.assertEqual(self.run_main(LEDGER, "--require-signatures")[0], 2)

    def test_tampered_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "bad.jsonl")
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write("\n".join(edited(3, actor="x")) + "\n")
            code, out, _ = self.run_main(path, "--pubkey", PUBKEY)
            self.assertEqual(code, 1)
            self.assertIn("at #3", out)
            code, out, _ = self.run_main(path, "--json")
            self.assertEqual(json.loads(out)["tamperedIndices"], [3])


if __name__ == "__main__":
    unittest.main()
