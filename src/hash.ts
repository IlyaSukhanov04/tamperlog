import { createHash } from 'node:crypto';
import { canonicalize } from './canonical.js';

/** `prevHash` of the first entry in every ledger. */
export const ZERO_HASH = '0'.repeat(64);

const HEX_DIGEST = /^[0-9a-f]{64}$/;

export function isHexDigest(value: unknown): value is string {
  return typeof value === 'string' && HEX_DIGEST.test(value);
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * Hash a value under a domain label. The label stops a digest that was produced
 * for one kind of object from being replayed as another kind.
 */
export function hashObject(domain: string, value: unknown): string {
  return sha256Hex(`${domain}\n${canonicalize(value)}`);
}
