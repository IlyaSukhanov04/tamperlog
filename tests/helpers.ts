import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach } from 'vitest';
import type { EventInput, SetpointOverride } from '../src/schema.js';

const created: string[] = [];

afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Temporary directory that is removed after the current test. */
export function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tamperlog-'));
  created.push(dir);
  return dir;
}

export const T0 = Date.parse('2025-12-22T06:00:00.000Z');

/** Clock that starts at T0 and moves forward by `stepMs` on every call. */
export function steppingClock(stepMs = 60_000, start = T0): () => Date {
  let now = start - stepMs;
  return () => new Date((now += stepMs));
}

export function setpoint(overrides: Partial<SetpointOverride> = {}): EventInput {
  return {
    type: 'plc.setpoint_override',
    actor: 'op.reyes',
    source: 'HMI-02',
    payload: {
      plc: 'PLC-07',
      tag: 'TIC-101.SP',
      unit: '°C',
      oldValue: 72.5,
      newValue: 74,
      lowLimit: 40,
      highLimit: 95,
      reason: 'batch recipe change',
      ...overrides,
    },
  };
}

export function login(success = true, actor = 'op.reyes'): EventInput {
  return {
    type: 'operator.login',
    actor,
    source: 'HMI-02',
    payload: { workstation: 'HMI-02', method: 'badge', success, role: 'operator' },
  };
}
