import type { KeyObject } from 'node:crypto';
import { canonicalize } from './canonical.js';
import { describeEntryProblem, GENESIS_TYPE, hashEntry, verifyEntrySignature, type LedgerEntry } from './entry.js';
import { ZERO_HASH } from './hash.js';
import { decodePublicKey, keyIdOf } from './keys.js';
import { splitLines } from './ledger.js';
import { merkleRoot } from './merkle.js';

export type IssueCode =
  | 'MALFORMED_LINE'
  | 'CONTENT_TAMPERED'
  | 'SIGNATURE_INVALID'
  | 'KEY_MISMATCH'
  | 'BROKEN_LINK'
  | 'GENESIS_INVALID'
  | 'TIMESTAMP_REGRESSION'
  | 'KEY_NOT_PINNED';

export interface Issue {
  code: IssueCode;
  severity: 'error' | 'warning';
  /** Ledger index the issue is about, when it can be pinned to one. */
  index: number | null;
  /** 1-based line in the file, when the entry is still there. */
  line: number | null;
  message: string;
}

export interface EntryStatus {
  line: number;
  /** Index the entry belongs to. Null when nothing in the file tells. */
  index: number | null;
  /** Null when the line could not be read as an entry. */
  entry: LedgerEntry | null;
  hashOk: boolean;
  /** Null when there was no public key to check against. */
  signatureOk: boolean | null;
  issues: IssueCode[];
}

export interface VerifyReport {
  ok: boolean;
  entryCount: number;
  ledgerId: string | null;
  site: string | null;
  keyId: string | null;
  /** `genesis` means the key was taken from the ledger itself and proves less. */
  keySource: 'pinned' | 'genesis' | 'none';
  headHash: string;
  merkleRoot: string;
  /** Indices of the entries that were changed, removed, moved or forged. */
  tamperedIndices: number[];
  issues: Issue[];
  entries: EntryStatus[];
}

export interface VerifyOptions {
  /** Public key obtained out of band. Without it the genesis key is used. */
  publicKey?: KeyObject;
}

function readLine(line: string): { entry: LedgerEntry } | { problem: string } {
  try {
    const value: unknown = JSON.parse(line);
    const problem = describeEntryProblem(value);
    if (problem) return { problem };
    // Catches duplicate keys and anything else that parsing would hide.
    if (canonicalize(value) !== line) return { problem: 'line is not in canonical form' };
    return { entry: value as LedgerEntry };
  } catch (error) {
    return { problem: error instanceof SyntaxError ? 'not valid JSON' : (error as Error).message };
  }
}

function genesisKey(first: EntryStatus | undefined): KeyObject | null {
  const encoded = first?.entry?.type === GENESIS_TYPE ? first.entry.payload['publicKey'] : undefined;
  if (typeof encoded !== 'string') return null;
  try {
    return decodePublicKey(encoded);
  } catch {
    return null;
  }
}

export function verifyLedger(text: string, options: VerifyOptions = {}): VerifyReport {
  const issues: Issue[] = [];
  const entries: EntryStatus[] = [];

  const report = (status: EntryStatus, code: IssueCode, message: string, severity: Issue['severity'] = 'error') => {
    status.issues.push(code);
    issues.push({ code, severity, index: status.index, line: status.line, message });
  };

  splitLines(text).forEach((line, i) => {
    const parsed = readLine(line);
    const status: EntryStatus = {
      line: i + 1,
      index: i,
      entry: 'entry' in parsed ? parsed.entry : null,
      hashOk: false,
      signatureOk: null,
      issues: [],
    };
    entries.push(status);
    if ('problem' in parsed) return report(status, 'MALFORMED_LINE', parsed.problem);
    status.hashOk = hashEntry(parsed.entry) === parsed.entry.hash;
  });

  const publicKey = options.publicKey ?? genesisKey(entries[0]);
  const keySource = options.publicKey ? 'pinned' : publicKey ? 'genesis' : 'none';
  const keyId = publicKey ? keyIdOf(publicKey) : null;
  if (keySource === 'genesis') {
    issues.push({
      code: 'KEY_NOT_PINNED',
      severity: 'warning',
      index: null,
      line: null,
      message: 'signatures were checked with the key inside the ledger; pass a trusted public key to rule out a full rewrite',
    });
  }

  let previous: EntryStatus | undefined;
  for (const status of entries) {
    const { entry } = status;
    if (entry) {
      if (!status.hashOk) report(status, 'CONTENT_TAMPERED', 'content does not match the recorded hash');
      if (publicKey) {
        status.signatureOk = verifyEntrySignature(entry, publicKey);
        if (entry.keyId !== keyId) {
          report(status, 'KEY_MISMATCH', `signed with key ${entry.keyId}, expected ${keyId}`);
        } else if (!status.signatureOk) {
          report(status, 'SIGNATURE_INVALID', 'Ed25519 signature does not match the recorded hash');
        }
      }
      if (previous?.entry) {
        if (entry.prevHash !== previous.entry.hash) {
          report(status, 'BROKEN_LINK', `prevHash does not match entry #${previous.index}`);
        }
        if (entry.timestamp < previous.entry.timestamp) {
          report(status, 'TIMESTAMP_REGRESSION', `recorded before entry #${previous.index}`, 'warning');
        }
      }
    }
    previous = status;
  }

  const first = entries[0];
  const genesis = first?.entry;
  if (!first) {
    issues.push({ code: 'GENESIS_INVALID', severity: 'error', index: 0, line: null, message: 'the ledger is empty' });
  } else if (genesis && (genesis.type !== GENESIS_TYPE || genesis.prevHash !== ZERO_HASH)) {
    report(first, 'GENESIS_INVALID', 'the ledger does not start with a genesis entry');
  }

  const hashes = entries.flatMap((status) => (status.entry ? [status.entry.hash] : []));
  const errors = issues.filter((issue) => issue.severity === 'error');
  const describe = (field: string) =>
    genesis?.type === GENESIS_TYPE && typeof genesis.payload[field] === 'string' ? (genesis.payload[field] as string) : null;

  return {
    ok: errors.length === 0,
    entryCount: entries.length,
    ledgerId: describe('ledgerId'),
    site: describe('site'),
    keyId,
    keySource,
    headHash: hashes.at(-1) ?? ZERO_HASH,
    merkleRoot: merkleRoot(hashes),
    tamperedIndices: [...new Set(errors.flatMap((issue) => (issue.index === null ? [] : [issue.index])))].sort((a, b) => a - b),
    issues,
    entries,
  };
}
