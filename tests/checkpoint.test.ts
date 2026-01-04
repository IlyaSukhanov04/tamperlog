import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { checkpointPath, parseCheckpoint, readCheckpoint, verifyCheckpoint } from '../src/checkpoint.js';
import { generateKeyPair } from '../src/keys.js';
import { Ledger } from '../src/ledger.js';
import { login, setpoint, steppingClock, tempDir } from './helpers.js';

const { privateKey, publicKey } = generateKeyPair();

function create(events = 3) {
  const path = join(tempDir(), 'audit.jsonl');
  const ledger = Ledger.create(path, { privateKey, site: 'Plant 4', clock: steppingClock() });
  for (let i = 0; i < events; i++) ledger.append(setpoint());
  return { path, ledger };
}

describe('checkpoints', () => {
  it('follow the ledger head', () => {
    const { path, ledger } = create();
    const checkpoint = readCheckpoint(path)!;
    expect(checkpoint).toMatchObject({ size: 4, headHash: ledger.headHash, merkleRoot: ledger.merkleRoot });
    expect(verifyCheckpoint(checkpoint, publicKey)).toBe(true);
  });

  it('do not verify after an edit or with another key', () => {
    const checkpoint = readCheckpoint(create().path)!;
    expect(verifyCheckpoint({ ...checkpoint, size: 3 }, publicKey)).toBe(false);
    expect(verifyCheckpoint(checkpoint, generateKeyPair().publicKey)).toBe(false);
  });

  it('are parsed strictly', () => {
    expect(() => parseCheckpoint('{')).toThrow(/not valid JSON/);
    expect(() => parseCheckpoint('{"format":"tamperlog.checkpoint/v1"}')).toThrow(/does not match/);
  });

  it('stop a truncated ledger from being extended', () => {
    const { path } = create();
    const lines = readFileSync(path, 'utf8').split('\n');
    writeFileSync(path, `${lines.slice(0, 3).join('\n')}\n`);
    expect(() => Ledger.open(path, { privateKey })).toThrow(/covers 4 entries but only 3 are left/);
  });

  it('stop a replaced prefix from being extended', () => {
    const { path } = create();
    const checkpoint = readFileSync(checkpointPath(path));
    rmSync(path);
    const forged = Ledger.create(path, { privateKey, site: 'Plant 4', clock: steppingClock() });
    forged.appendMany([login(), login(), login()]);
    writeFileSync(checkpointPath(path), checkpoint);
    expect(() => Ledger.open(path, { privateKey })).toThrow(/do not match the signed checkpoint/);
  });

  it('may lag behind after a crash', () => {
    const { path, ledger } = create();
    const older = readFileSync(checkpointPath(path));
    ledger.append(login());
    writeFileSync(checkpointPath(path), older);
    expect(Ledger.open(path, { privateKey }).append(login()).index).toBe(5);
    expect(readCheckpoint(path)!.size).toBe(6);
  });
});
