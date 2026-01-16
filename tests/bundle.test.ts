import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createBundle, verifyBundle, type Bundle } from '../src/bundle.js';
import { readCheckpoint } from '../src/checkpoint.js';
import { generateKeyPair } from '../src/keys.js';
import { createSimulatedLedger, type SimulationOptions } from '../src/simulate.js';
import { tamper } from '../src/tamper.js';
import { joinLines, tempDir, TEST_KEY } from './helpers.js';

function shift(options: SimulationOptions = { incidents: ['burst'] }) {
  const path = join(tempDir(), 'shift.jsonl');
  createSimulatedLedger(path, TEST_KEY.privateKey, options);
  return { text: readFileSync(path, 'utf8'), checkpoint: readCheckpoint(path) };
}
const { text, checkpoint } = shift();
const options = { privateKey: TEST_KEY.privateKey, checkpoint };
const reseal = (bundle: Bundle, change: (copy: Bundle) => void): string => {
  const copy = structuredClone(bundle);
  change(copy);
  return JSON.stringify(copy);
};

describe('compliance bundles', () => {
  it('hold every entry, the anomalies and a valid signature', () => {
    const bundle = createBundle(text, options);
    expect(bundle.records).toHaveLength(text.trimEnd().split('\n').length);
    expect(bundle.ledger).toMatchObject({ ok: true, site: 'Demo plant', issues: [] });
    expect(bundle.anomalies.map((a) => a.rule)).toEqual(['SETPOINT_BURST']);
    expect(verifyBundle(JSON.stringify(bundle), TEST_KEY.publicKey)).toMatchObject({ ok: true, problems: [] });
  });

  it('can be filtered and still prove membership', () => {
    const filter = { types: ['plc.setpoint_override'], from: '2025-12-22T07:00:00.000Z', to: '2025-12-22T10:00:00.000Z' };
    const bundle = createBundle(text, { ...options, filter });
    expect(bundle.records.length).toBeGreaterThan(0);
    for (const { entry } of bundle.records) {
      expect(entry.type).toBe('plc.setpoint_override');
      expect(entry.timestamp >= filter.from && entry.timestamp <= filter.to).toBe(true);
    }
    expect(verifyBundle(JSON.stringify(bundle), TEST_KEY.publicKey).ok).toBe(true);
  });

  it('do not verify after an edit', () => {
    const bundle = createBundle(text, options);
    const edited = reseal(bundle, (b) => (b.records[3]!.entry.actor = 'op.other'));
    expect(verifyBundle(edited).problems).toEqual([
      'the bundle signature is invalid',
      'entry #3: content does not match its hash',
    ]);
    const hidden = reseal(bundle, (b) => (b.anomalies = []));
    expect(verifyBundle(hidden).problems).toEqual(['the bundle signature is invalid']);
    const otherRoot = reseal(bundle, (b) => (b.ledger.merkleRoot = 'a'.repeat(64)));
    expect(verifyBundle(otherRoot).ok).toBe(false);
  });

  it('do not verify against another key', () => {
    const bundle = JSON.stringify(createBundle(text, options));
    expect(verifyBundle(bundle, generateKeyPair().publicKey).problems[0]).toMatch(/signed with key/);
  });

  it('are refused for a broken ledger unless asked for, and then say so', () => {
    const broken = joinLines(tamper(text.trimEnd().split('\n'), 'edit', 4));
    expect(() => createBundle(broken, options)).toThrow(/does not verify \(CONTENT_TAMPERED/);
    const bundle = createBundle(broken, { ...options, allowBroken: true });
    expect(bundle.ledger.ok).toBe(false);
    expect(bundle.ledger.issues[0]).toMatchObject({ code: 'CONTENT_TAMPERED', index: 4 });
    expect(verifyBundle(JSON.stringify(bundle)).problems).toContain('the ledger did not verify when the bundle was made');
  });

  it('report unreadable input instead of throwing', () => {
    for (const input of ['', '{}', 'null', '{"format":"tamperlog.bundle/v1"}']) {
      expect(verifyBundle(input).ok).toBe(false);
    }
  });
});
