import { describe, expect, it } from 'vitest';
import { hashObject, isHexDigest, sha256Hex, ZERO_HASH } from '../src/hash.js';

describe('hash helpers', () => {
  it('matches the FIPS 180-2 test vector', () => {
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('hashes objects independently of key order', () => {
    expect(hashObject('t/v1', { a: 1, b: 2 })).toBe(hashObject('t/v1', { b: 2, a: 1 }));
  });

  it('separates domains', () => {
    expect(hashObject('entry/v1', { a: 1 })).not.toBe(hashObject('checkpoint/v1', { a: 1 }));
  });

  it('recognises lowercase 64 character hex digests only', () => {
    expect(isHexDigest(ZERO_HASH)).toBe(true);
    expect(isHexDigest('F'.repeat(64))).toBe(false);
    expect(isHexDigest('ab')).toBe(false);
    expect(isHexDigest(42)).toBe(false);
  });
});
