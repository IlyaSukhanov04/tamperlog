import type { KeyObject } from 'node:crypto';
import type { JsonObject } from './canonical.js';
import { hashObject, isHexDigest } from './hash.js';
import { signDigest, verifyDigest } from './keys.js';
import { isPlainObject, isTimestamp, type EventInput } from './schema.js';

export const ENTRY_VERSION = 1;
export const GENESIS_TYPE = 'ledger.genesis';
const ENTRY_DOMAIN = 'tamperlog/entry/v1';

/** The part of an entry that is hashed. */
export interface EntryBody {
  v: number;
  index: number;
  timestamp: string;
  type: string;
  actor: string;
  source: string;
  payload: JsonObject;
  /** Hash of the entry before this one, or 64 zeros for the genesis entry. */
  prevHash: string;
  /** Fingerprint of the signing key. */
  keyId: string;
}

export interface LedgerEntry extends EntryBody {
  hash: string;
  /** Base64 Ed25519 signature over the hash. */
  signature: string;
}

export interface GenesisPayload {
  ledgerId: string;
  site: string;
  publicKey: string;
}

export type RecordInput = EventInput | { type: typeof GENESIS_TYPE; actor: string; source: string; payload: GenesisPayload };

export function hashEntry(entry: EntryBody): string {
  // Pick the fields explicitly so `hash` and `signature` never leak into the digest.
  const { v, index, timestamp, type, actor, source, payload, prevHash, keyId } = entry;
  return hashObject(ENTRY_DOMAIN, { v, index, timestamp, type, actor, source, payload, prevHash, keyId });
}

export function sealEntry(
  record: RecordInput,
  position: { index: number; prevHash: string; timestamp: string },
  signer: { privateKey: KeyObject; keyId: string },
): LedgerEntry {
  const body: EntryBody = {
    v: ENTRY_VERSION,
    index: position.index,
    timestamp: position.timestamp,
    type: record.type,
    actor: record.actor,
    source: record.source,
    // Optional fields passed as `undefined` count as absent.
    payload: Object.fromEntries(Object.entries(record.payload).filter(([, value]) => value !== undefined)),
    prevHash: position.prevHash,
    keyId: signer.keyId,
  };
  const hash = hashEntry(body);
  return { ...body, hash, signature: signDigest(ENTRY_DOMAIN, hash, signer.privateKey) };
}

export function verifyEntrySignature(entry: LedgerEntry, publicKey: KeyObject): boolean {
  return verifyDigest(ENTRY_DOMAIN, entry.hash, entry.signature, publicKey);
}

const ENTRY_FIELDS = [
  'v',
  'index',
  'timestamp',
  'type',
  'actor',
  'source',
  'payload',
  'prevHash',
  'keyId',
  'hash',
  'signature',
];

/** Structural check for a parsed line. Returns a problem description or null. */
export function describeEntryProblem(value: unknown): string | null {
  if (!isPlainObject(value)) return 'not a JSON object';
  for (const field of ENTRY_FIELDS) {
    if (!Object.hasOwn(value, field)) return `missing field "${field}"`;
  }
  for (const field of Object.keys(value)) {
    if (!ENTRY_FIELDS.includes(field)) return `unexpected field "${field}"`;
  }
  if (value['v'] !== ENTRY_VERSION) return `unsupported entry version ${JSON.stringify(value['v'])}`;
  if (!Number.isSafeInteger(value['index']) || (value['index'] as number) < 0) return 'index is not a whole number';
  if (!isTimestamp(value['timestamp'])) return 'timestamp is not in the expected format';
  if (!isPlainObject(value['payload'])) return 'payload is not an object';
  if (!isHexDigest(value['hash'])) return 'hash is not a SHA-256 digest';
  if (!isHexDigest(value['prevHash'])) return 'prevHash is not a SHA-256 digest';
  for (const field of ['type', 'actor', 'source', 'keyId', 'signature']) {
    if (typeof value[field] !== 'string') return `${field} is not a string`;
  }
  return null;
}
