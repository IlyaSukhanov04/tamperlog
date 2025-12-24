import { generateKeyPairSync } from 'node:crypto';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  decodePublicKey,
  encodePublicKey,
  generateKeyPair,
  keyIdOf,
  loadPrivateKey,
  loadPublicKey,
  parsePrivateKey,
  parsePublicKey,
  publicKeyOf,
  signDigest,
  verifyDigest,
  writeKeyPair,
} from '../src/keys.js';
import { sha256Hex } from '../src/hash.js';
import { tempDir } from './helpers.js';

const digest = sha256Hex('payload');

describe('Ed25519 keys', () => {
  it('signs and verifies a digest', () => {
    const { privateKey, publicKey } = generateKeyPair();
    const signature = signDigest('d', digest, privateKey);
    expect(verifyDigest('d', digest, signature, publicKey)).toBe(true);
  });

  it('rejects another digest, domain or key', () => {
    const { privateKey, publicKey } = generateKeyPair();
    const signature = signDigest('d', digest, privateKey);
    expect(verifyDigest('d', sha256Hex('other'), signature, publicKey)).toBe(false);
    expect(verifyDigest('e', digest, signature, publicKey)).toBe(false);
    expect(verifyDigest('d', digest, signature, generateKeyPair().publicKey)).toBe(false);
  });

  it('rejects malformed and re-spelled signatures', () => {
    const { privateKey, publicKey } = generateKeyPair();
    const signature = signDigest('d', digest, privateKey);
    expect(verifyDigest('d', digest, '', publicKey)).toBe(false);
    expect(verifyDigest('d', digest, 'AAAA', publicKey)).toBe(false);
    expect(verifyDigest('d', digest, ` ${signature}`, publicKey)).toBe(false);
  });

  it('round-trips the embedded public key and its fingerprint', () => {
    const { publicKey } = generateKeyPair();
    const copy = decodePublicKey(encodePublicKey(publicKey));
    expect(keyIdOf(copy)).toBe(keyIdOf(publicKey));
    expect(keyIdOf(publicKey)).toMatch(/^[0-9a-f]{16}$/);
  });

  it('writes PEM files and refuses to overwrite them', () => {
    const dir = tempDir();
    const paths = { privatePath: join(dir, 'k', 'site.key'), publicPath: join(dir, 'k', 'site.pub') };
    const pair = generateKeyPair();
    writeKeyPair(pair, paths);
    expect(keyIdOf(publicKeyOf(loadPrivateKey(paths.privatePath)))).toBe(keyIdOf(pair.publicKey));
    expect(keyIdOf(loadPublicKey(paths.publicPath))).toBe(keyIdOf(pair.publicKey));
    expect(() => writeKeyPair(generateKeyPair(), paths)).toThrow(/EEXIST/);
    writeKeyPair(generateKeyPair(), paths, true);
    expect(keyIdOf(loadPublicKey(paths.publicPath))).not.toBe(keyIdOf(pair.publicKey));
    if (process.platform !== 'win32') {
      expect(statSync(paths.privatePath).mode & 0o077).toBe(0);
    }
  });

  it('rejects keys of the wrong type', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    expect(() => parsePrivateKey(pem)).toThrow(/Ed25519/);
    const secret = generateKeyPair().privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    expect(() => parsePublicKey(secret)).toThrow(/private key/);
  });
});
