import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { canonicalize } from '../src/canonical.js';
import { readCheckpoint } from '../src/checkpoint.js';
import { hashEntry, sealEntry, type LedgerEntry } from '../src/entry.js';
import { encodePublicKey, generateKeyPair, keyIdOf } from '../src/keys.js';
import { Ledger } from '../src/ledger.js';
import { verifyLedger, type VerifyReport } from '../src/verify.js';
import { joinLines, sampleLedger, setpoint, steppingClock, tempDir, TEST_KEY } from './helpers.js';

const { path, lines } = sampleLedger(12);
const options = { publicKey: TEST_KEY.publicKey, checkpoint: readCheckpoint(path) };
const codes = (report: VerifyReport) =>
  report.issues.filter((i) => i.severity === 'error').map((i) => `${i.code}@${i.index}`);
const check = (edited: string[]) => verifyLedger(joinLines(edited), options);
const without = (...indices: number[]) => lines.filter((_, i) => !indices.includes(i));
const parse = (i: number) => JSON.parse(lines[i]!) as LedgerEntry;

describe('deleted entries', () => {
  it('pinpoints a single deletion at every position', () => {
    for (let i = 0; i < lines.length - 1; i++) {
      const report = check(without(i));
      expect(codes(report)).toEqual([`ENTRY_DELETED@${i}`]);
      expect(report.tamperedIndices).toEqual([i]);
    }
  });

  it('reports runs as ranges', () => {
    const report = check(without(3, 4, 5, 9));
    expect(codes(report)).toEqual(['ENTRY_DELETED@3', 'ENTRY_DELETED@9']);
    expect(report.issues[0]).toMatchObject({ index: 3, endIndex: 5, message: 'entries #3 to #5 are missing' });
    expect(report.tamperedIndices).toEqual([3, 4, 5, 9]);
  });

  it('notices a cut-off tail through the checkpoint', () => {
    const report = check(lines.slice(0, 9));
    expect(codes(report)).toEqual(['LEDGER_TRUNCATED@9']);
    expect(report.tamperedIndices).toEqual([9, 10, 11]);
  });

  it('only warns about the tail when there is no checkpoint', () => {
    const report = verifyLedger(joinLines(lines.slice(0, 9)), { publicKey: TEST_KEY.publicKey });
    expect(report.ok).toBe(true);
    expect(report.issues.map((i) => i.code)).toEqual(['NO_CHECKPOINT']);
  });

  it('notices a cut-off tail through a hash noted earlier', () => {
    const report = verifyLedger(joinLines(lines.slice(0, 9)), {
      publicKey: TEST_KEY.publicKey,
      expectedHash: parse(10).hash,
    });
    expect(codes(report)).toEqual(['ANCHOR_MISSING@null']);
  });
});

describe('reordered and duplicated entries', () => {
  it('names the entry that was moved, not everything it passed', () => {
    const moved = without(4);
    moved.splice(8, 0, lines[4]!);
    const report = check(moved);
    expect(codes(report)).toEqual(['ENTRY_REORDERED@4']);
    expect(report.issues[0]!.line).toBe(9);
  });

  it('names both ends of a swap', () => {
    const swapped = [...lines];
    [swapped[3], swapped[8]] = [swapped[8]!, swapped[3]!];
    expect(check(swapped).tamperedIndices).toEqual([3, 8]);
  });

  it('finds a replayed entry', () => {
    const report = check([...lines, lines[6]!]);
    expect(codes(report)).toEqual(['ENTRY_DUPLICATED@6']);
    expect(report.issues[0]!.line).toBe(13);
  });
});

describe('forged entries', () => {
  it('finds an entry inserted by someone without the key', () => {
    const attacker = generateKeyPair();
    const forged = sealEntry(
      setpoint({ newValue: 200 }),
      { index: 5, prevHash: parse(4).hash, timestamp: parse(5).timestamp },
      { privateKey: attacker.privateKey, keyId: keyIdOf(TEST_KEY.publicKey) },
    );
    const edited = [...lines];
    edited.splice(5, 0, canonicalize(forged));
    const report = check(edited);
    expect(codes(report)).toEqual(['SIGNATURE_INVALID@5', 'ENTRY_DUPLICATED@5']);
    expect(report.issues.every((i) => i.line === 6)).toBe(true);
  });

  it('is not fooled by an edited index', () => {
    const entry = { ...parse(4), index: 999_999_999 };
    for (const hash of [entry.hash, hashEntry(entry)]) {
      const edited = [...lines];
      edited[4] = canonicalize({ ...entry, hash });
      expect(check(edited).tamperedIndices).toEqual([4]);
    }
  });

  it('places a run of edited entries', () => {
    const edited = lines.map((line, i) => (i >= 4 && i <= 7 ? line.replace('op.reyes', 'op.other') : line));
    expect(codes(check(edited))).toEqual([4, 5, 6, 7].map((i) => `CONTENT_TAMPERED@${i}`));
  });

  it('handles several kinds of damage in one file', () => {
    const edited = [...lines];
    edited[2] = edited[2]!.replace('"newValue":72', '"newValue":99');
    edited[10] = 'not json';
    edited.splice(6, 1);
    expect(codes(check(edited))).toEqual(['CONTENT_TAMPERED@2', 'ENTRY_DELETED@6', 'MALFORMED_LINE@10']);
  });

  it('catches a full rewrite only when the key is pinned', () => {
    const other = join(tempDir(), 'rewrite.jsonl');
    const attacker = generateKeyPair();
    Ledger.create(other, { privateKey: attacker.privateKey, site: 'Plant 4', clock: steppingClock() }).append(setpoint());
    const text = readFileSync(other, 'utf8');
    const checkpoint = readCheckpoint(other);
    expect(verifyLedger(text, { checkpoint }).ok).toBe(true);
    expect(verifyLedger(text, { checkpoint, publicKey: TEST_KEY.publicKey }).ok).toBe(false);
  });

  it('does not pass a rewrite that drops the public key', () => {
    const signer = { privateKey: TEST_KEY.privateKey, keyId: 'none' };
    const genesis = sealEntry(
      { type: 'ledger.genesis', actor: 'x', source: 'x', payload: { ledgerId: 'x', site: 'x', publicKey: 'nope' } },
      { index: 0, prevHash: '0'.repeat(64), timestamp: parse(0).timestamp },
      signer,
    );
    expect(codes(verifyLedger(joinLines([canonicalize(genesis)])))).toEqual(['NO_PUBLIC_KEY@null']);
  });
});

describe('checkpoint checks', () => {
  it('rejects an edited checkpoint', () => {
    const checkpoint = { ...options.checkpoint!, size: 5 };
    expect(codes(verifyLedger(joinLines(lines), { ...options, checkpoint }))).toEqual(['CHECKPOINT_INVALID@null']);
  });

  it('rejects the checkpoint of another ledger with the same key', () => {
    const other = sampleLedger(12);
    expect(codes(verifyLedger(other.text, options))).toEqual(['CHECKPOINT_INVALID@null']);
  });

  it('accepts an older checkpoint', () => {
    const { path: file, text } = sampleLedger(5);
    const checkpoint = readCheckpoint(file);
    Ledger.open(file, { privateKey: TEST_KEY.privateKey }).append(setpoint());
    expect(verifyLedger(readFileSync(file, 'utf8'), { ...options, checkpoint }).ok).toBe(true);
    expect(text).not.toBe('');
    expect(encodePublicKey(TEST_KEY.publicKey)).toBe(parse(0).payload['publicKey']);
  });
});
