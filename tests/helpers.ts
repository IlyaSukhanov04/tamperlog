import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach } from 'vitest';
import { generateKeyPair, type KeyPair } from '../src/keys.js';
import { Ledger } from '../src/ledger.js';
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

const pair = generateKeyPair();
export const TEST_KEY: KeyPair = pair;

/** Ledger with `size` entries, returned as text so tests can damage it freely. */
export function sampleLedger(size = 10): { path: string; text: string; lines: string[] } {
  const path = join(tempDir(), 'audit.jsonl');
  const ledger = Ledger.create(path, { privateKey: pair.privateKey, site: 'Plant 4', clock: steppingClock() });
  ledger.appendMany(Array.from({ length: size - 1 }, (_, i) => setpoint({ oldValue: 70 + i, newValue: 71 + i })));
  const text = readFileSync(path, 'utf8');
  return { path, text, lines: text.trimEnd().split('\n') };
}

export const joinLines = (lines: string[]): string => lines.map((line) => `${line}\n`).join('');
