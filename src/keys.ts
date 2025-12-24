import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { sha256Hex } from './hash.js';

export interface KeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

export function generateKeyPair(): KeyPair {
  return generateKeyPairSync('ed25519');
}

function assertEd25519(key: KeyObject): KeyObject {
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error(`expected an Ed25519 key, got ${key.asymmetricKeyType ?? 'a symmetric key'}`);
  }
  return key;
}

export function parsePrivateKey(pem: string): KeyObject {
  return assertEd25519(createPrivateKey(pem));
}

export function publicKeyOf(privateKey: KeyObject): KeyObject {
  return createPublicKey(privateKey);
}

export function parsePublicKey(pem: string): KeyObject {
  // createPublicKey() would happily derive a public key from a private PEM.
  if (pem.includes('PRIVATE KEY')) {
    throw new Error('expected a public key but got a private key');
  }
  return assertEd25519(createPublicKey(pem));
}

/** Base64 SPKI DER. Compact form that is embedded in the genesis entry. */
export function encodePublicKey(publicKey: KeyObject): string {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

export function decodePublicKey(encoded: string): KeyObject {
  return assertEd25519(createPublicKey({ key: Buffer.from(encoded, 'base64'), type: 'spki', format: 'der' }));
}

/** Short fingerprint: the first 16 hex characters of SHA-256 over the SPKI DER. */
export function keyIdOf(publicKey: KeyObject): string {
  return sha256Hex(publicKey.export({ type: 'spki', format: 'der' })).slice(0, 16);
}

/** Sign `<domain>:<digest>` and return the signature as base64. */
export function signDigest(domain: string, digest: string, privateKey: KeyObject): string {
  return sign(null, Buffer.from(`${domain}:${digest}`), privateKey).toString('base64');
}

export function verifyDigest(domain: string, digest: string, signature: string, publicKey: KeyObject): boolean {
  const bytes = Buffer.from(signature, 'base64');
  // Buffer.from() ignores junk, so make sure there is exactly one accepted spelling.
  if (bytes.length !== 64 || bytes.toString('base64') !== signature) return false;
  return verify(null, Buffer.from(`${domain}:${digest}`), publicKey, bytes);
}

export function loadPrivateKey(path: string): KeyObject {
  return parsePrivateKey(readFileSync(path, 'utf8'));
}

export function loadPublicKey(path: string): KeyObject {
  return parsePublicKey(readFileSync(path, 'utf8'));
}

/** Write both halves as PEM. Existing files are kept unless `force` is set. */
export function writeKeyPair(
  pair: KeyPair,
  paths: { privatePath: string; publicPath: string },
  force = false,
): void {
  const flag = force ? 'w' : 'wx';
  mkdirSync(dirname(paths.privatePath), { recursive: true });
  mkdirSync(dirname(paths.publicPath), { recursive: true });
  writeFileSync(paths.privatePath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), {
    mode: 0o600,
    flag,
  });
  writeFileSync(paths.publicPath, pair.publicKey.export({ type: 'spki', format: 'pem' }), { flag });
}
