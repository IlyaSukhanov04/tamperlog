/**
 * Canonical JSON.
 *
 * Every hash in a ledger is taken over this encoding, so it has to be
 * reproducible byte for byte in other languages (see python/verify_ledger.py).
 * The rules follow RFC 8785 (JCS): object keys sorted by UTF-16 code unit, no
 * insignificant whitespace, ECMAScript number formatting.
 */

export type Json = null | boolean | number | string | Json[] | JsonObject;
export interface JsonObject {
  [key: string]: Json;
}

export class CanonicalizationError extends Error {
  override name = 'CanonicalizationError';
}

// With the `u` flag a surrogate only matches when it is not part of a pair.
const LONE_SURROGATE = /\p{Surrogate}/u;

function encodeString(value: string, path: string): string {
  if (LONE_SURROGATE.test(value)) {
    throw new CanonicalizationError(`${path}: string contains an unpaired surrogate`);
  }
  return JSON.stringify(value);
}

function encode(value: unknown, path: string): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) {
        throw new CanonicalizationError(`${path}: ${value} cannot be represented in JSON`);
      }
      return JSON.stringify(value);
    case 'string':
      return encodeString(value, path);
    case 'object': {
      if (Array.isArray(value)) {
        return `[${value.map((item, i) => encode(item, `${path}[${i}]`)).join(',')}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalizationError(`${path}: only plain objects are allowed`);
      }
      const record = value as Record<string, unknown>;
      const parts = Object.keys(record)
        .sort()
        .map((key) => `${encodeString(key, path)}:${encode(record[key], `${path}.${key}`)}`);
      return `{${parts.join(',')}}`;
    }
    default:
      throw new CanonicalizationError(`${path}: ${typeof value} cannot be represented in JSON`);
  }
}

export function canonicalize(value: unknown): string {
  return encode(value, '$');
}
