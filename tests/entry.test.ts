import { describe, expect, it } from 'vitest';
import { describeEntryProblem, hashEntry, sealEntry, verifyEntrySignature } from '../src/entry.js';
import { ZERO_HASH } from '../src/hash.js';
import { generateKeyPair, keyIdOf } from '../src/keys.js';
import { setpoint } from './helpers.js';

const pair = generateKeyPair();
const signer = { privateKey: pair.privateKey, keyId: keyIdOf(pair.publicKey) };
const seal = () =>
  sealEntry(setpoint(), { index: 3, prevHash: ZERO_HASH, timestamp: '2025-12-22T06:00:00.000Z' }, signer);

describe('entries', () => {
  it('seals an event with a hash and a valid signature', () => {
    const entry = seal();
    expect(entry.hash).toBe(hashEntry(entry));
    expect(verifyEntrySignature(entry, pair.publicKey)).toBe(true);
    expect(describeEntryProblem(entry)).toBeNull();
  });

  it('covers every body field with the hash', () => {
    const entry = seal();
    const changes = [
      { index: 4 },
      { timestamp: '2025-12-22T06:00:00.001Z' },
      { type: 'operator.login' },
      { actor: 'op.other' },
      { source: 'HMI-03' },
      { payload: { ...entry.payload, newValue: 140 } },
      { prevHash: 'a'.repeat(64) },
      { keyId: '0'.repeat(16) },
      { v: 2 },
    ];
    for (const change of changes) {
      expect(hashEntry({ ...entry, ...change })).not.toBe(entry.hash);
    }
  });

  it('does not hash the signature', () => {
    const entry = seal();
    expect(hashEntry({ ...entry, signature: 'x' } as typeof entry)).toBe(entry.hash);
  });

  it('describes structural problems', () => {
    const entry = seal();
    const { hash: _hash, ...withoutHash } = entry;
    expect(describeEntryProblem([])).toBe('not a JSON object');
    expect(describeEntryProblem(withoutHash)).toBe('missing field "hash"');
    expect(describeEntryProblem({ ...entry, note: 'hi' })).toBe('unexpected field "note"');
    expect(describeEntryProblem({ ...entry, index: -1 })).toBe('index is not a whole number');
    expect(describeEntryProblem({ ...entry, v: 9 })).toBe('unsupported entry version 9');
    expect(describeEntryProblem({ ...entry, prevHash: 'zz' })).toBe('prevHash is not a SHA-256 digest');
  });
});
