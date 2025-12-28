import { describe, expect, it } from 'vitest';
import { assertEvent, EVENT_TYPES, isTimestamp, SchemaError, validateEvent, type EventInput } from '../src/schema.js';
import { login, setpoint } from './helpers.js';

const valid: EventInput[] = [
  setpoint(),
  login(),
  {
    type: 'alarm.acknowledged',
    actor: 'op.reyes',
    source: 'SCADA-A',
    payload: {
      alarmId: 'ALM-2041',
      tag: 'PT-204.HI',
      severity: 'high',
      message: 'Discharge pressure high',
      raisedAt: '2025-12-22T06:00:00.000Z',
    },
  },
  {
    type: 'safety.ppe',
    actor: 'cam-gateway-1',
    source: 'CAM-14',
    payload: { camera: 'CAM-14', zone: 'Press line 2', item: 'hard_hat', compliant: false, confidence: 0.94 },
  },
  {
    type: 'ci.deployment',
    actor: 'ci-runner',
    source: 'gitlab-ot',
    payload: { pipeline: 'plc-logic', commit: 'a1b2c3d', environment: 'line-2', status: 'succeeded', approvedBy: 'eng.novak' },
  },
];

describe('event schema', () => {
  it.each(valid.map((e) => [e.type, e] as const))('accepts %s', (_type, event) => {
    expect(validateEvent(event)).toEqual([]);
  });

  it('has a valid sample for every event type', () => {
    expect(new Set(valid.map((e) => e.type))).toEqual(new Set(EVENT_TYPES));
  });

  it('reports all problems at once', () => {
    const problems = validateEvent({
      type: 'plc.setpoint_override',
      actor: '',
      source: 'HMI-02',
      payload: { plc: 'PLC-07', tag: 'T', unit: 'C', oldValue: '72', newVaule: 74 },
    });
    expect(problems).toEqual([
      'actor must be a non-empty string',
      'payload.oldValue must be a finite number',
      'payload.newValue is required',
      'unknown field "payload.newVaule"',
    ]);
  });

  it('rejects inverted limits', () => {
    expect(validateEvent(setpoint({ lowLimit: 90, highLimit: 40 }))).toContain(
      'payload.lowLimit must be below payload.highLimit',
    );
  });

  it('rejects unknown types, prototype names and non-objects', () => {
    for (const type of ['ledger.genesis', 'constructor', 7]) {
      expect(validateEvent({ type, actor: 'a', source: 'b', payload: {} })[0]).toMatch(/^type must be one of/);
    }
    expect(validateEvent(null)).toEqual(['event must be an object']);
    expect(validateEvent({ type: 'operator.login', actor: 'a', source: 'b', payload: [] })).toEqual([
      'payload must be an object',
    ]);
  });

  it('assertEvent throws a SchemaError that lists the problems', () => {
    expect(() => assertEvent({ ...login(), extra: 1 })).toThrow(SchemaError);
    expect(() => assertEvent({ ...login(), extra: 1 })).toThrow(/unknown field "extra"/);
  });

  it('accepts one timestamp spelling only', () => {
    expect(isTimestamp('2025-12-22T06:00:00.000Z')).toBe(true);
    expect(isTimestamp('2025-12-22T06:00:00Z')).toBe(false);
    expect(isTimestamp('2025-12-22 06:00')).toBe(false);
    expect(isTimestamp('2025-02-30T06:00:00.000Z')).toBe(false);
  });
});
