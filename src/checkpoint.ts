import type { KeyObject } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { hashObject, isHexDigest } from './hash.js';
import { keyIdOf, publicKeyOf, signDigest, verifyDigest } from './keys.js';
import { retryWhileBusy } from './lock.js';
import { isPlainObject, isTimestamp } from './schema.js';

/**
 * Signed statement about how long a ledger is and what its Merkle root was.
 *
 * A hash chain alone cannot tell that entries were cut off the end, because
 * what is left is still a valid chain. Comparing against a checkpoint can.
 */
export interface Checkpoint {
  format: typeof CHECKPOINT_FORMAT;
  ledgerId: string;
  size: number;
  headHash: string;
  merkleRoot: string;
  timestamp: string;
  keyId: string;
  signature: string;
}

export const CHECKPOINT_FORMAT = 'tamperlog.checkpoint/v1';
const CHECKPOINT_DOMAIN = 'tamperlog/checkpoint/v1';

export const checkpointPath = (ledgerPath: string): string => `${ledgerPath}.head.json`;

function digestOf(checkpoint: Omit<Checkpoint, 'signature'>): string {
  const { format, ledgerId, size, headHash, merkleRoot, timestamp, keyId } = checkpoint;
  return hashObject(CHECKPOINT_DOMAIN, { format, ledgerId, size, headHash, merkleRoot, timestamp, keyId });
}

export function signCheckpoint(
  state: Pick<Checkpoint, 'ledgerId' | 'size' | 'headHash' | 'merkleRoot' | 'timestamp'>,
  privateKey: KeyObject,
): Checkpoint {
  const body = { format: CHECKPOINT_FORMAT, ...state, keyId: keyIdOf(publicKeyOf(privateKey)) } as const;
  return { ...body, signature: signDigest(CHECKPOINT_DOMAIN, digestOf(body), privateKey) };
}

export function verifyCheckpoint(checkpoint: Checkpoint, publicKey: KeyObject): boolean {
  return (
    checkpoint.keyId === keyIdOf(publicKey) &&
    verifyDigest(CHECKPOINT_DOMAIN, digestOf(checkpoint), checkpoint.signature, publicKey)
  );
}

export function parseCheckpoint(text: string): Checkpoint {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error('checkpoint is not valid JSON');
  }
  if (
    !isPlainObject(value) ||
    value['format'] !== CHECKPOINT_FORMAT ||
    typeof value['ledgerId'] !== 'string' ||
    !Number.isSafeInteger(value['size']) ||
    (value['size'] as number) < 1 ||
    !isHexDigest(value['headHash']) ||
    !isHexDigest(value['merkleRoot']) ||
    !isTimestamp(value['timestamp']) ||
    typeof value['keyId'] !== 'string' ||
    typeof value['signature'] !== 'string'
  ) {
    throw new Error(`checkpoint does not match ${CHECKPOINT_FORMAT}`);
  }
  return value as unknown as Checkpoint;
}

/**
 * Checkpoint stored next to a ledger, or null when there is none.
 *
 * Read this before the ledger itself. If a writer appends in between, an older
 * checkpoint still holds, while a newer one would look like a truncation.
 */
export function readCheckpoint(ledgerPath: string): Checkpoint | null {
  const path = checkpointPath(ledgerPath);
  return existsSync(path) ? parseCheckpoint(retryWhileBusy(() => readFileSync(path, 'utf8'))) : null;
}

/** Like `readCheckpoint`, but reports a damaged file as a finding instead of throwing. */
export function readCheckpointForVerify(ledgerPath: string): Checkpoint | 'unreadable' | null {
  try {
    return readCheckpoint(ledgerPath);
  } catch {
    return 'unreadable';
  }
}

/** Replace the checkpoint atomically, so a crash leaves either the old or the new one. */
export function writeCheckpoint(ledgerPath: string, checkpoint: Checkpoint): void {
  const path = checkpointPath(ledgerPath);
  const temporary = `${path}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(checkpoint, null, 2)}\n`);
  const fd = openSync(temporary, 'r+');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  retryWhileBusy(() => renameSync(temporary, path));
}
