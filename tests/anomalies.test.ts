import { describe, expect, it } from 'vitest';
import { detectAnomalies } from '../src/anomalies.js';
import { sealEntry, type LedgerEntry } from '../src/entry.js';
import { ZERO_HASH } from '../src/hash.js';
import type { EventInput } from '../src/schema.js';
import { setpoint, T0, TEST_KEY } from './helpers.js';

/** Entries at the given offsets in seconds. */
function timeline(...events: [seconds: number, event: EventInput][]): LedgerEntry[] {
  return events.map(([seconds, event], index) =>
    sealEntry(
      event,
      { index, prevHash: ZERO_HASH, timestamp: new Date(T0 + seconds * 1_000).toISOString() },
      { privateKey: TEST_KEY.privateKey, keyId: 'test' },
    ),
  );
}
const rules = (entries: LedgerEntry[], config = {}) =>
  detectAnomalies(entries, config).map((a) => `${a.rule}:${a.indices.join(',')}`);

/** Small steps that continue from each other. */
const step = (i: number, extra = {}) => setpoint({ oldValue: 70 + i, newValue: 71 + i, ...extra });

describe('setpoint rules', () => {
  it('stays quiet for a normal shift', () => {
    expect(rules(timeline([0, step(0)], [900, step(1)], [1_800, step(2)]))).toEqual([]);
  });

  it('finds a burst and leaves out the overrides around it', () => {
    const entries = timeline(
      [0, step(0)],
      ...[1_000, 1_010, 1_020, 1_030, 1_040, 1_050].map((s, i): [number, EventInput] => [s, step(i + 1)]),
      [5_000, step(7)],
    );
    const [burst, ...rest] = detectAnomalies(entries);
    expect(rest).toEqual([]);
    expect(burst).toMatchObject({
      rule: 'SETPOINT_BURST',
      severity: 'high',
      indices: [1, 2, 3, 4, 5, 6],
      subject: 'PLC-07/TIC-101.SP',
      actors: ['op.reyes'],
      message: '6 overrides within 50 s',
    });
  });

  it('treats the window edge as inside and counts tags separately', () => {
    const spread = (gap: number) => timeline(...[0, 1, 2, 3, 4].map((i): [number, EventInput] => [i * gap, step(i)]));
    expect(rules(spread(30))).toEqual(['SETPOINT_BURST:0,1,2,3,4']);
    expect(rules(spread(31))).toEqual([]);
    const mixed = timeline(
      ...[0, 1, 2, 3, 4, 5].map((i): [number, EventInput] => [i, step(Math.floor(i / 2), { tag: `T${i % 2}` })]),
    );
    expect(rules(mixed)).toEqual([]);
  });

  it('reports separate bursts separately', () => {
    const entries = timeline(
      ...[0, 1, 2, 3, 4, 3_600, 3_601, 3_602, 3_603, 3_604].map((s, i): [number, EventInput] => [s, step(i)]),
    );
    expect(rules(entries)).toEqual(['SETPOINT_BURST:0,1,2,3,4', 'SETPOINT_BURST:5,6,7,8,9']);
  });

  it('finds values outside the engineering limits', () => {
    expect(rules(timeline([0, setpoint({ oldValue: 90, newValue: 96 })]))).toEqual(['SETPOINT_OUT_OF_BAND:0']);
    expect(rules(timeline([0, setpoint({ oldValue: 90, newValue: 95 })]))).toEqual([]);
    expect(rules(timeline([0, setpoint({ oldValue: 42, newValue: 39, highLimit: undefined })]))).toEqual([
      'SETPOINT_OUT_OF_BAND:0',
    ]);
  });

  it('finds large single steps, with or without limits', () => {
    const [jump] = detectAnomalies(timeline([0, setpoint({ oldValue: 50, newValue: 80 })]));
    expect(jump).toMatchObject({ rule: 'SETPOINT_JUMP', message: 'moved 30 °C in one step (50 to 80), 55% of range' });
    const open = { lowLimit: undefined, highLimit: undefined };
    expect(rules(timeline([0, setpoint({ oldValue: 100, newValue: 130, ...open })]))).toEqual(['SETPOINT_JUMP:0']);
    expect(rules(timeline([0, setpoint({ oldValue: 0, newValue: 1, ...open })]))).toEqual([]);
  });

  it('finds a change that bypassed the ledger', () => {
    const entries = timeline([0, step(0)], [900, setpoint({ oldValue: 78, newValue: 79 })]);
    expect(rules(entries)).toEqual(['SETPOINT_DISCONTINUITY:0,1']);
  });

  it('can be tuned', () => {
    const entries = timeline([0, step(0)], [10, step(1)], [20, step(2)]);
    expect(rules(entries, { burstCount: 3 })).toEqual(['SETPOINT_BURST:0,1,2']);
    expect(rules(entries, { jumpFraction: 0.01 })).toHaveLength(3);
  });
});
