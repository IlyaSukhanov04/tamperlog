import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { canonicalize } from '../src/canonical.js';
import { checkpointPath, readCheckpoint } from '../src/checkpoint.js';
import type { LedgerEntry } from '../src/entry.js';
import { ZERO_HASH } from '../src/hash.js';
import { generateKeyPair } from '../src/keys.js';
import { Ledger, LedgerError, splitLines } from '../src/ledger.js';
import { merkleRoot } from '../src/merkle.js';
import { login, setpoint, steppingClock, tempDir } from './helpers.js';

const { privateKey } = generateKeyPair();
const read = (path: string): LedgerEntry[] => splitLines(readFileSync(path, 'utf8')).map((l) => JSON.parse(l));

function create() {
  const path = join(tempDir(), 'nested', 'audit.jsonl');
  return { path, ledger: Ledger.create(path, { privateKey, site: 'Plant 4', clock: steppingClock() }) };
}

describe('Ledger', () => {
  it('starts with a genesis entry that names the site and public key', () => {
    const { path, ledger } = create();
    const [genesis] = read(path);
    expect(genesis).toMatchObject({ index: 0, type: 'ledger.genesis', prevHash: ZERO_HASH, payload: { site: 'Plant 4' } });
    expect(ledger.size).toBe(1);
  });

  it('chains entries and writes canonical lines', () => {
    const { path, ledger } = create();
    ledger.append(setpoint());
    ledger.append(login());
    const entries = read(path);
    expect(entries.map((e) => e.index)).toEqual([0, 1, 2]);
    expect(entries[1]!.prevHash).toBe(entries[0]!.hash);
    expect(entries[2]!.prevHash).toBe(entries[1]!.hash);
    expect(ledger.headHash).toBe(entries[2]!.hash);
    expect(ledger.merkleRoot).toBe(merkleRoot(entries.map((e) => e.hash)));
    expect(readFileSync(path, 'utf8')).toBe(entries.map((e) => `${canonicalize(e)}\n`).join(''));
  });

  it('continues an existing ledger after reopening', () => {
    const { path, ledger } = create();
    ledger.append(setpoint());
    const again = Ledger.open(path, { privateKey });
    again.append(login());
    // The first writer notices the entry it did not write itself.
    ledger.append(login());
    expect(read(path).map((e) => e.index)).toEqual([0, 1, 2, 3]);
    expect(read(path)[3]!.prevHash).toBe(read(path)[2]!.hash);
  });

  it('writes nothing when one event in a batch is invalid', () => {
    const { path, ledger } = create();
    const before = readFileSync(path, 'utf8');
    expect(() => ledger.appendMany([setpoint(), setpoint({ tag: '' })])).toThrow(/payload.tag/);
    expect(readFileSync(path, 'utf8')).toBe(before);
    expect(ledger.appendMany([])).toEqual([]);
  });

  it('treats undefined optional fields as absent', () => {
    const { path, ledger } = create();
    ledger.append(setpoint({ reason: undefined }));
    expect(read(path)[1]!.payload).not.toHaveProperty('reason');
  });

  it('never overwrites an existing ledger', () => {
    const { path } = create();
    expect(() => Ledger.create(path, { privateKey, site: 'Plant 4' })).toThrow(/already exists/);
  });

  it('releases its lock, also after an error', () => {
    const { path } = create();
    expect(() => Ledger.create(path, { privateKey, site: 'x' })).toThrow(LedgerError);
    expect(existsSync(`${path}.lock`)).toBe(false);
  });

  it('refuses to extend a ledger with a different key', () => {
    const { path } = create();
    expect(() => Ledger.open(path, { privateKey: generateKeyPair().privateKey })).toThrow(/signed with key/);
  });

  it('refuses to extend a damaged ledger', () => {
    const { path, ledger } = create();
    ledger.append(setpoint());
    const good = readFileSync(path, 'utf8');
    const attempts: [string, RegExp][] = [
      ['', /empty/],
      [good.trimEnd(), /incomplete/],
      [`${good}{"v":1\n`, /line 3 is not valid JSON/],
      [good.replace('"newValue":74', '"newValue":174'), /entry #1 fails verification/],
      [good.split('\n').slice(1).join('\n'), /line 1 holds entry #1/],
    ];
    for (const [text, message] of attempts) {
      writeFileSync(path, text);
      expect(() => Ledger.open(path, { privateKey })).toThrow(message);
    }
    writeFileSync(path, good);
    appendFileSync(path, 'garbage\n');
    expect(() => ledger.append(login())).toThrow(/line 3 is not valid JSON/);
  });

  it('says so when entries were recorded but the checkpoint was not', () => {
    const { path, ledger } = create();
    // A folder in the way makes the checkpoint impossible to replace on any system.
    rmSync(checkpointPath(path));
    mkdirSync(join(checkpointPath(path), 'x'), { recursive: true });
    expect(() => ledger.append(login())).toThrow(/up to #1 were recorded, but the checkpoint could not be updated/);
    rmSync(checkpointPath(path), { recursive: true });
    expect(ledger.append(login()).index).toBe(2);
    expect(readCheckpoint(path)!.size).toBe(3);
  });
});
