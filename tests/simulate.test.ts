import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { detectAnomalies, type AnomalyRule } from '../src/anomalies.js';
import { readCheckpoint } from '../src/checkpoint.js';
import type { LedgerEntry } from '../src/entry.js';
import { validateEvent } from '../src/schema.js';
import { createSimulatedLedger, INCIDENTS, simulateShift, type Incident } from '../src/simulate.js';
import { tamper, TAMPER_KINDS, type TamperKind } from '../src/tamper.js';
import { verifyLedger } from '../src/verify.js';
import { joinLines, tempDir, TEST_KEY } from './helpers.js';

function build(options: Parameters<typeof createSimulatedLedger>[2] = {}) {
  const path = join(tempDir(), 'shift.jsonl');
  createSimulatedLedger(path, TEST_KEY.privateKey, options);
  const text = readFileSync(path, 'utf8');
  const lines = text.trimEnd().split('\n');
  return { path, text, lines, entries: lines.map((l) => JSON.parse(l) as LedgerEntry) };
}

describe('simulateShift', () => {
  it('is reproducible for a seed and differs between seeds', () => {
    expect(simulateShift({ seed: 7 })).toEqual(simulateShift({ seed: 7 }));
    expect(simulateShift({ seed: 7 })).not.toEqual(simulateShift({ seed: 8 }));
  });

  it('only produces valid events in time order', () => {
    const shift = simulateShift({ events: 300, incidents: INCIDENTS });
    expect(shift.flatMap((item) => validateEvent(item.event))).toEqual([]);
    const times = shift.map((item) => item.at.getTime());
    expect(times).toEqual([...times].sort((a, b) => a - b));
  });

  it('does not raise anomalies in a routine shift', () => {
    for (const seed of [1, 2, 3, 4, 5]) {
      expect(detectAnomalies(build({ seed, events: 150 }).entries)).toEqual([]);
    }
  });

  it.each<[Incident, AnomalyRule]>([
    ['burst', 'SETPOINT_BURST'],
    ['jump', 'SETPOINT_OUT_OF_BAND'],
    ['bypass', 'SETPOINT_DISCONTINUITY'],
    ['mass-ack', 'ALARM_MASS_ACK'],
    ['brute-force', 'LOGIN_BRUTE_FORCE'],
    ['self-approve', 'DEPLOY_UNAPPROVED'],
  ])('incident "%s" triggers %s', (incident, rule) => {
    for (const seed of [1, 2, 3]) {
      const found = detectAnomalies(build({ seed, incidents: [incident] }).entries).map((a) => a.rule);
      expect(found).toContain(rule);
    }
  });

  it('writes a ledger that verifies', () => {
    const { path, text } = build({ incidents: INCIDENTS });
    const report = verifyLedger(text, { publicKey: TEST_KEY.publicKey, checkpoint: readCheckpoint(path) });
    expect(report.issues).toEqual([]);
  });

  it('places incidents even when there are no routine events', () => {
    expect(simulateShift({ events: 0, incidents: ['self-approve'] })).toHaveLength(4);
  });
});

describe('tamper', () => {
  const { path, lines } = build({ events: 20 });
  const options = { publicKey: TEST_KEY.publicKey, checkpoint: readCheckpoint(path) };
  const expected: Record<TamperKind, string> = {
    edit: 'CONTENT_TAMPERED',
    forge: 'SIGNATURE_INVALID',
    delete: 'ENTRY_DELETED',
    reorder: 'ENTRY_REORDERED',
    truncate: 'LEDGER_TRUNCATED',
  };

  it.each(TAMPER_KINDS)('"%s" is pinned to the entry it was applied to', (kind) => {
    for (const index of [1, 4, 11, lines.length - 1]) {
      const report = verifyLedger(joinLines(tamper(lines, kind, index)), options);
      const last = kind === 'delete' && index === lines.length - 1;
      const issue = report.issues.find((i) => i.code === (last ? 'LEDGER_TRUNCATED' : expected[kind]));
      expect(issue?.index).toBe(index);
    }
  });

  it('leaves the input alone and checks the index', () => {
    const before = [...lines];
    tamper(lines, 'edit', 3);
    expect(lines).toEqual(before);
    expect(() => tamper(lines, 'edit', lines.length)).toThrow(/there is no entry/);
  });
});
