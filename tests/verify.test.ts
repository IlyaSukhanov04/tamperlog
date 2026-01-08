import { describe, expect, it } from 'vitest';
import { canonicalize } from '../src/canonical.js';
import { readCheckpoint } from '../src/checkpoint.js';
import { hashEntry, type LedgerEntry } from '../src/entry.js';
import { generateKeyPair } from '../src/keys.js';
import { verifyLedger, type VerifyReport } from '../src/verify.js';
import { joinLines, sampleLedger, TEST_KEY } from './helpers.js';

const pinned = { publicKey: TEST_KEY.publicKey };
const errors = (report: VerifyReport) => report.issues.filter((i) => i.severity === 'error');
const codes = (report: VerifyReport) => errors(report).map((i) => `${i.code}@${i.index}`);

/** Change one line; with `rehash` the attacker also fixes up the hash. */
function edit(lines: string[], index: number, change: (entry: LedgerEntry) => void, rehash = false): string {
  const copy = [...lines];
  const entry = JSON.parse(copy[index]!) as LedgerEntry;
  change(entry);
  if (rehash) entry.hash = hashEntry(entry);
  copy[index] = canonicalize(entry);
  return joinLines(copy);
}

describe('verifyLedger', () => {
  it('accepts an untouched ledger', () => {
    const { path, text } = sampleLedger();
    const report = verifyLedger(text, { ...pinned, checkpoint: readCheckpoint(path) });
    expect(report).toMatchObject({ ok: true, entryCount: 10, site: 'Plant 4', keySource: 'pinned', issues: [] });
    expect(report.entries.every((e) => e.hashOk && e.signatureOk)).toBe(true);
  });

  it('accepts CRLF line endings', () => {
    expect(verifyLedger(sampleLedger().text.replaceAll('\n', '\r\n'), pinned).ok).toBe(true);
  });

  it('warns when the key comes from the ledger itself', () => {
    const report = verifyLedger(sampleLedger().text);
    expect(report.ok).toBe(true);
    expect(report.keySource).toBe('genesis');
    expect(report.issues.map((i) => i.code)).toEqual(['KEY_NOT_PINNED', 'NO_CHECKPOINT']);
  });

  it('pinpoints an edited value at every position', () => {
    const { lines } = sampleLedger();
    for (let i = 0; i < lines.length; i++) {
      const report = verifyLedger(edit(lines, i, (e) => (e.actor = 'someone.else')), pinned);
      expect(report.ok).toBe(false);
      expect(report.tamperedIndices).toEqual([i]);
      expect(codes(report)).toEqual([`CONTENT_TAMPERED@${i}`]);
    }
  });

  it('catches an edit whose hash was recomputed', () => {
    const report = verifyLedger(edit(sampleLedger().lines, 4, (e) => (e.payload['newValue'] = 180), true), pinned);
    expect(codes(report)).toEqual(['SIGNATURE_INVALID@4', 'BROKEN_LINK@5']);
    expect(report.tamperedIndices).toEqual([4]);
  });

  it('flags every entry when the ledger is checked against another key', () => {
    const report = verifyLedger(sampleLedger(4).text, { publicKey: generateKeyPair().publicKey });
    expect(errors(report).map((i) => i.code)).toEqual(Array(4).fill('KEY_MISMATCH'));
  });

  it('reports unreadable lines and hidden duplicate keys', () => {
    const { lines } = sampleLedger();
    const broken = [...lines];
    broken[3] = broken[3]!.slice(0, 40);
    expect(codes(verifyLedger(joinLines(broken), pinned))).toEqual(['MALFORMED_LINE@3']);

    const doubled = [...lines];
    doubled[6] = doubled[6]!.replace('{"actor":', '{"actor":"op.fake","actor":');
    expect(codes(verifyLedger(joinLines(doubled), pinned))).toEqual(['MALFORMED_LINE@6']);
  });

  it('survives hostile input', () => {
    const { lines } = sampleLedger(3);
    for (const line of ['null', '[]', '"\\ud800"', '1e999', `${'['.repeat(20_000)}${']'.repeat(20_000)}`]) {
      const report = verifyLedger(joinLines([...lines, line]), pinned);
      expect(codes(report)).toEqual(['MALFORMED_LINE@3']);
    }
  });

  it('rejects an empty file', () => {
    expect(codes(verifyLedger('', pinned))).toEqual(['GENESIS_INVALID@0']);
  });
});
