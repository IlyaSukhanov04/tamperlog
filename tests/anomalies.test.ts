import { describe, expect, it } from 'vitest';
import { detectAnomalies } from '../src/anomalies.js';
import { sealEntry, type LedgerEntry } from '../src/entry.js';
import { ZERO_HASH } from '../src/hash.js';
import type { EventInput } from '../src/schema.js';
import { login, setpoint, T0, TEST_KEY } from './helpers.js';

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

  it('does not guess about a gap left by a damaged entry', () => {
    const entries = timeline([0, step(0)], [900, step(1)], [1_800, step(2)]);
    expect(rules([entries[0]!, entries[2]!])).toEqual([]);
  });

  it('skips entries whose payload makes no sense', () => {
    const [entry] = timeline([0, setpoint({ oldValue: 50, newValue: 80 })]);
    expect(rules([{ ...entry!, payload: {} }, { ...entry!, payload: { ...entry!.payload, newValue: 'x' } }])).toEqual([]);
  });

  it('can be tuned', () => {
    const entries = timeline([0, step(0)], [10, step(1)], [20, step(2)]);
    expect(rules(entries, { burstCount: 3 })).toEqual(['SETPOINT_BURST:0,1,2']);
    expect(rules(entries, { jumpFraction: 0.01 })).toHaveLength(3);
  });
});

describe('alarm rules', () => {
  const ack = (severity: 'low' | 'critical', actor = 'op.reyes'): EventInput => ({
    type: 'alarm.acknowledged',
    actor,
    source: 'SCADA-A',
    payload: { alarmId: 'A', tag: 'PT-204', severity, message: 'Pressure high', raisedAt: '2025-12-22T06:00:00.000Z' },
  });
  const acks = (count: number, gap: number, make = (_i: number) => ack('low')) =>
    timeline(...Array.from({ length: count }, (_, i): [number, EventInput] => [i * gap, make(i)]));

  it('finds alarms acknowledged faster than anyone can read them', () => {
    expect(detectAnomalies(acks(8, 2))).toMatchObject([{ rule: 'ALARM_MASS_ACK', severity: 'medium', subject: 'op.reyes' }]);
    expect(detectAnomalies(acks(8, 2, (i) => ack(i === 3 ? 'critical' : 'low')))[0]!.severity).toBe('high');
  });

  it('ignores a slower pace and several operators', () => {
    expect(rules(acks(8, 10))).toEqual([]);
    expect(rules(acks(8, 2, (i) => ack('low', `op.${i % 2}`)))).toEqual([]);
  });
});

describe('login rules', () => {
  const failures = [0, 5, 10, 15, 20].map((s): [number, EventInput] => [s, login(false, `guess.${s}`)]);

  it('finds repeated failures on a workstation across account names', () => {
    expect(detectAnomalies(timeline(...failures))).toMatchObject([
      { rule: 'LOGIN_BRUTE_FORCE', severity: 'medium', indices: [0, 1, 2, 3, 4], subject: 'HMI-02' },
    ]);
  });

  it('raises the severity when a login then succeeds', () => {
    const [hit] = detectAnomalies(timeline(...failures, [40, login(true, 'op.admin')]));
    expect(hit).toMatchObject({ severity: 'high', indices: [0, 1, 2, 3, 4, 5] });
    expect(hit!.message).toBe('5 failed logins within 20 s, then a success as op.admin');
  });

  it('does not blame a success hours later', () => {
    expect(detectAnomalies(timeline(...failures, [7_200, login()]))[0]!.severity).toBe('medium');
  });
});

describe('deployment rules', () => {
  const deploy = (approvedBy?: string): EventInput => ({
    type: 'ci.deployment',
    actor: 'eng.novak',
    source: 'ci',
    payload: { pipeline: 'plc-logic', commit: 'a1b2c3d4e5', environment: 'line-2', status: 'succeeded', approvedBy },
  });

  it('finds missing approval and self-approval', () => {
    const found = detectAnomalies(timeline([0, deploy()], [60, deploy('eng.novak')], [120, deploy('eng.okafor')]));
    expect(found.map((a) => a.message)).toEqual([
      'plc-logic a1b2c3d was deployed without a recorded approver',
      'plc-logic a1b2c3d was approved by the person who deployed it',
    ]);
  });
});
