import type { KeyObject } from 'node:crypto';
import { canonicalize } from './canonical.js';
import { verifyCheckpoint, type Checkpoint } from './checkpoint.js';
import { describeEntryProblem, GENESIS_TYPE, hashEntry, verifyEntrySignature, type LedgerEntry } from './entry.js';
import { ZERO_HASH } from './hash.js';
import { decodePublicKey, keyIdOf } from './keys.js';
import { splitLines } from './ledger.js';
import { merkleRoot } from './merkle.js';
import { analyseSequence, resolvePositions } from './sequence.js';

export type IssueCode =
  | 'MALFORMED_LINE'
  | 'CONTENT_TAMPERED'
  | 'SIGNATURE_INVALID'
  | 'KEY_MISMATCH'
  | 'BROKEN_LINK'
  | 'ENTRY_DELETED'
  | 'ENTRY_REORDERED'
  | 'ENTRY_DUPLICATED'
  | 'LEDGER_TRUNCATED'
  | 'GENESIS_INVALID'
  | 'NO_PUBLIC_KEY'
  | 'CHECKPOINT_INVALID'
  | 'CHECKPOINT_MISMATCH'
  | 'ANCHOR_MISSING'
  | 'NO_CHECKPOINT'
  | 'TIMESTAMP_REGRESSION'
  | 'KEY_NOT_PINNED';

export interface Issue {
  code: IssueCode;
  severity: 'error' | 'warning';
  /** Ledger index the issue is about, when it can be pinned to one. */
  index: number | null;
  /** Last index of a missing range; same as `index` for a single entry. */
  endIndex: number | null;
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
  /**
   * Latest signed checkpoint. Needed to notice entries missing from the end.
   * Pass `unreadable` when there is one but it cannot be parsed.
   */
  checkpoint?: Checkpoint | 'unreadable' | null;
  /** Entry hash noted somewhere else earlier; it must still be in the ledger. */
  expectedHash?: string;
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

/** Enough for any real report, small enough that a forged index cannot exhaust memory. */
const MAX_LISTED_INDICES = 10_000;

export function verifyLedger(text: string, options: VerifyOptions = {}): VerifyReport {
  const issues: Issue[] = [];
  const raise = (code: IssueCode, message: string, where: Partial<Issue> = {}): void => {
    const index = where.index ?? null;
    issues.push({ severity: 'error', line: null, endIndex: index, ...where, index, code, message });
  };
  const flag = (status: EntryStatus, code: IssueCode, message: string, severity: Issue['severity'] = 'error'): void => {
    status.issues.push(code);
    raise(code, message, { index: status.index, line: status.line, severity });
  };

  // 1. Read every line and check it on its own.
  const problems = new Map<EntryStatus, string>();
  const entries = splitLines(text).map((line, i): EntryStatus => {
    const parsed = readLine(line);
    const entry = 'entry' in parsed ? parsed.entry : null;
    const status: EntryStatus = {
      line: i + 1,
      index: null,
      entry,
      hashOk: entry !== null && hashEntry(entry) === entry.hash,
      signatureOk: null,
      issues: [],
    };
    if ('problem' in parsed) problems.set(status, parsed.problem);
    return status;
  });

  const publicKey = options.publicKey ?? genesisKey(entries[0]);
  const keySource = options.publicKey ? 'pinned' : publicKey ? 'genesis' : 'none';
  const keyId = publicKey ? keyIdOf(publicKey) : null;
  if (publicKey) {
    for (const status of entries) {
      if (status.entry) status.signatureOk = verifyEntrySignature(status.entry, publicKey);
    }
  }

  // 2. Place the lines. With a wrong key no signature holds, so fall back to hashes.
  const anySigned = entries.some((s) => s.hashOk && s.signatureOk);
  const isTrusted = (s: EntryStatus): boolean => s.hashOk && (s.signatureOk === true || !anySigned);
  resolvePositions(entries, isTrusted);
  const { byIndex, duplicates, moved, missing } = analyseSequence(entries, isTrusted);

  // 3. Report what is wrong with each entry.
  for (const status of entries) {
    const { entry } = status;
    if (!entry) {
      flag(status, 'MALFORMED_LINE', problems.get(status) ?? 'unreadable');
      continue;
    }
    if (!status.hashOk) flag(status, 'CONTENT_TAMPERED', 'content does not match the recorded hash');
    if (publicKey && entry.keyId !== keyId) {
      flag(status, 'KEY_MISMATCH', `signed with key ${entry.keyId}, expected ${keyId}`);
    } else if (status.signatureOk === false) {
      flag(status, 'SIGNATURE_INVALID', 'Ed25519 signature does not match the recorded hash');
    }
  }
  for (const status of duplicates) {
    flag(status, 'ENTRY_DUPLICATED', `line ${status.line} is a second entry for position #${status.index}`);
  }
  for (const status of moved) {
    flag(status, 'ENTRY_REORDERED', `entry #${status.index} was moved to line ${status.line}`);
  }
  for (const { from, to } of missing) {
    const what = from === to ? `entry #${from} is` : `entries #${from} to #${to} are`;
    raise('ENTRY_DELETED', `${what} missing`, { index: from, endIndex: to });
  }

  // 4. Links between neighbours. A bad link next to a known culprit is only a symptom.
  const symptoms = new Set<Issue>();
  for (const [index, status] of byIndex) {
    const previous = byIndex.get(index - 1);
    if (!status.entry || !status.hashOk || !previous?.entry) continue;
    if (status.entry.prevHash !== previous.entry.hash) {
      const explained = previous.issues.length > 0 || status.issues.length > 0;
      flag(status, 'BROKEN_LINK', `prevHash does not match entry #${index - 1}`);
      if (explained) symptoms.add(issues.at(-1)!);
    } else if (previous.hashOk && status.entry.timestamp < previous.entry.timestamp) {
      flag(status, 'TIMESTAMP_REGRESSION', `recorded before entry #${index - 1}`, 'warning');
    }
  }

  // 5. The start of the ledger.
  const first = byIndex.get(0);
  const genesis = first?.entry?.type === GENESIS_TYPE ? first.entry : null;
  if (entries.length === 0) {
    raise('GENESIS_INVALID', 'the ledger is empty', { index: 0 });
  } else if (first?.entry && (!genesis || genesis.prevHash !== ZERO_HASH) && first.issues.length === 0) {
    flag(first, 'GENESIS_INVALID', 'the ledger does not start with a genesis entry');
  }
  if (keySource === 'none' && entries.length > 0) {
    raise('NO_PUBLIC_KEY', 'no public key was given and the genesis entry does not hold a usable one, so no signature was checked');
  } else if (keySource === 'genesis') {
    raise(
      'KEY_NOT_PINNED',
      'signatures were checked with the key inside the ledger; pass a trusted public key to rule out a full rewrite',
      { severity: 'warning' },
    );
  }

  // 6. The end of the ledger, which only outside knowledge can vouch for.
  const field = (name: 'ledgerId' | 'site'): string | null => {
    const value = genesis?.payload[name];
    return typeof value === 'string' ? value : null;
  };
  const ledgerId = field('ledgerId');
  const { checkpoint, expectedHash } = options;
  if (!checkpoint) {
    raise('NO_CHECKPOINT', 'no checkpoint was given, so entries removed from the end would go unnoticed', {
      severity: 'warning',
    });
  } else if (checkpoint === 'unreadable') {
    raise('CHECKPOINT_INVALID', 'the checkpoint file cannot be read');
  } else if (publicKey && !verifyCheckpoint(checkpoint, publicKey)) {
    raise('CHECKPOINT_INVALID', 'the checkpoint is not signed by the expected key or was edited');
  } else if (ledgerId !== null && checkpoint.ledgerId !== ledgerId) {
    raise('CHECKPOINT_INVALID', `the checkpoint belongs to ledger ${checkpoint.ledgerId}`);
  } else {
    let length = 0;
    for (const index of byIndex.keys()) length = Math.max(length, index + 1);
    if (length < checkpoint.size) {
      raise('LEDGER_TRUNCATED', `the checkpoint covers ${checkpoint.size} entries but the ledger ends after ${length}`, {
        index: length,
        endIndex: checkpoint.size - 1,
      });
    } else if (!issues.some((issue) => issue.severity === 'error')) {
      const prefix = entries.slice(0, checkpoint.size).map((s) => s.entry!.hash);
      if (prefix.at(-1) !== checkpoint.headHash || merkleRoot(prefix) !== checkpoint.merkleRoot) {
        raise('CHECKPOINT_MISMATCH', `the first ${checkpoint.size} entries differ from the ones that were checkpointed`);
      }
    }
  }
  if (expectedHash !== undefined && !entries.some((s) => s.hashOk && s.entry?.hash === expectedHash)) {
    raise('ANCHOR_MISSING', `no entry has the expected hash ${expectedHash}`);
  }

  const tampered = new Set<number>();
  for (const issue of issues) {
    if (issue.severity !== 'error' || issue.index === null || symptoms.has(issue)) continue;
    for (let i = issue.index; i <= issue.endIndex! && tampered.size < MAX_LISTED_INDICES; i++) tampered.add(i);
  }
  const hashes = entries.flatMap((s) => (s.entry ? [s.entry.hash] : []));

  return {
    ok: !issues.some((issue) => issue.severity === 'error'),
    entryCount: entries.length,
    ledgerId,
    site: field('site'),
    keyId,
    keySource,
    headHash: hashes.at(-1) ?? ZERO_HASH,
    merkleRoot: merkleRoot(hashes),
    tamperedIndices: [...tampered].sort((a, b) => a - b),
    issues: issues.sort((a, b) => (a.index ?? Infinity) - (b.index ?? Infinity) || 0),
    entries,
  };
}
