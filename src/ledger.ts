import { randomUUID, type KeyObject } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  writeSync,
} from 'node:fs';
import { dirname } from 'node:path';
import { canonicalize } from './canonical.js';
import { readCheckpoint, signCheckpoint, verifyCheckpoint, writeCheckpoint } from './checkpoint.js';
import {
  describeEntryProblem,
  GENESIS_TYPE,
  hashEntry,
  sealEntry,
  verifyEntrySignature,
  type LedgerEntry,
  type RecordInput,
} from './entry.js';
import { ZERO_HASH } from './hash.js';
import { encodePublicKey, keyIdOf, publicKeyOf } from './keys.js';
import { withLock } from './lock.js';
import { MerkleAccumulator } from './merkle.js';
import { assertEvent, type EventInput } from './schema.js';

export class LedgerError extends Error {
  override name = 'LedgerError';
}

export interface LedgerOptions {
  privateKey: KeyObject;
  /** Source of entry timestamps. Defaults to the system clock. */
  clock?: () => Date;
}

export interface CreateOptions extends LedgerOptions {
  site: string;
  ledgerId?: string;
  actor?: string;
}

interface Tail {
  ledgerId: string;
  entry: LedgerEntry;
  tree: MerkleAccumulator;
  bytes: number;
}

/** Split ledger text into lines, tolerating CRLF and the final newline. */
export function splitLines(text: string): string[] {
  const lines = text.split(/\r?\n/);
  if (lines.at(-1) === '') lines.pop();
  return lines;
}

/** Append-only writer. There is deliberately no way to edit or remove an entry. */
export class Ledger {
  readonly keyId: string;
  readonly #privateKey: KeyObject;
  readonly #publicKey: KeyObject;
  readonly #clock: () => Date;
  #tail: Tail | null = null;

  private constructor(
    readonly path: string,
    options: LedgerOptions,
  ) {
    this.#privateKey = options.privateKey;
    this.#publicKey = publicKeyOf(options.privateKey);
    this.#clock = options.clock ?? (() => new Date());
    this.keyId = keyIdOf(this.#publicKey);
  }

  static create(path: string, options: CreateOptions): Ledger {
    if (options.site.trim() === '') throw new LedgerError('site must not be empty');
    const ledger = new Ledger(path, options);
    mkdirSync(dirname(path), { recursive: true });
    ledger.#locked(() => {
      if (existsSync(path)) throw new LedgerError(`${path} already exists`);
      ledger.#write([
        {
          type: GENESIS_TYPE,
          actor: options.actor ?? 'tamperlog',
          source: 'tamperlog',
          payload: {
            ledgerId: options.ledgerId ?? randomUUID(),
            site: options.site,
            publicKey: encodePublicKey(ledger.#publicKey),
          },
        },
      ]);
    });
    return ledger;
  }

  static open(path: string, options: LedgerOptions): Ledger {
    const ledger = new Ledger(path, options);
    ledger.#locked(() => (ledger.#tail = ledger.#load()));
    return ledger;
  }

  /** Number of entries, including genesis. */
  get size(): number {
    return this.#tail?.tree.size ?? 0;
  }

  get headHash(): string {
    return this.#tail?.entry.hash ?? ZERO_HASH;
  }

  get merkleRoot(): string {
    return (this.#tail?.tree ?? new MerkleAccumulator()).root();
  }

  append(event: EventInput): LedgerEntry {
    return this.appendMany([event])[0]!;
  }

  /** Append a batch in one write. Nothing is written if any event is invalid. */
  appendMany(events: readonly EventInput[]): LedgerEntry[] {
    events.forEach(assertEvent);
    if (events.length === 0) return [];
    return this.#locked(() => {
      // Another process may have appended since we last looked.
      if (!this.#tail || statSync(this.path).size !== this.#tail.bytes) this.#tail = this.#load();
      return this.#write(events);
    });
  }

  #locked<T>(fn: () => T): T {
    return withLock(`${this.path}.lock`, fn);
  }

  #write(records: readonly RecordInput[]): LedgerEntry[] {
    const entries: LedgerEntry[] = [];
    let previous = this.#tail?.entry;
    for (const record of records) {
      previous = sealEntry(
        record,
        {
          index: previous ? previous.index + 1 : 0,
          prevHash: previous?.hash ?? ZERO_HASH,
          timestamp: this.#clock().toISOString(),
        },
        { privateKey: this.#privateKey, keyId: this.keyId },
      );
      entries.push(previous);
    }

    const data = Buffer.from(entries.map((entry) => `${canonicalize(entry)}\n`).join(''));
    const fd = openSync(this.path, 'a');
    try {
      const before = fstatSync(fd).size;
      try {
        for (let done = 0; done < data.length; ) done += writeSync(fd, data, done);
        fsyncSync(fd);
      } catch (error) {
        // Do not leave half a line behind, e.g. when the disk is full.
        ftruncateSync(fd, before);
        throw error;
      }
    } finally {
      closeSync(fd);
    }

    const tree = this.#tail?.tree ?? new MerkleAccumulator();
    for (const entry of entries) tree.append(entry.hash);
    this.#tail = {
      ledgerId: this.#tail?.ledgerId ?? String(entries[0]!.payload['ledgerId']),
      entry: previous!,
      tree,
      bytes: (this.#tail?.bytes ?? 0) + data.length,
    };
    // Written after the entries: if we crash in between, the old checkpoint is
    // still a true statement about a prefix of the ledger.
    const checkpoint = signCheckpoint(
      {
        ledgerId: this.#tail.ledgerId,
        size: tree.size,
        headHash: previous!.hash,
        merkleRoot: tree.root(),
        timestamp: previous!.timestamp,
      },
      this.#privateKey,
    );
    try {
      writeCheckpoint(this.path, checkpoint);
    } catch (error) {
      throw new LedgerError(
        `entries up to #${previous!.index} were recorded, but the checkpoint could not be updated ` +
          `(${(error as Error).message}). Do not append them again; the next append renews the checkpoint`,
      );
    }
    return entries;
  }

  /**
   * Read the file and make sure the last entry is one we can extend. This is a
   * check of the tail only; `verifyLedger` does the full job.
   */
  #load(): Tail {
    const refuse = (why: string): never => {
      throw new LedgerError(`${this.path}: ${why}. Refusing to append; run "tamperlog verify" first`);
    };
    const raw = readFileSync(this.path);
    const text = raw.toString('utf8');
    if (text === '') refuse('the ledger is empty');
    if (!text.endsWith('\n')) refuse('the last line is incomplete');

    const checkpoint = readCheckpoint(this.path);
    const tree = new MerkleAccumulator();
    let ledgerId = '';
    let entry: unknown;
    splitLines(text).forEach((line, i) => {
      try {
        entry = JSON.parse(line);
      } catch {
        refuse(`line ${i + 1} is not valid JSON`);
      }
      const problem = describeEntryProblem(entry);
      if (problem) refuse(`line ${i + 1}: ${problem}`);
      if ((entry as LedgerEntry).index !== i) refuse(`line ${i + 1} holds entry #${(entry as LedgerEntry).index}`);
      if (i === 0) ledgerId = String((entry as LedgerEntry).payload['ledgerId']);
      tree.append((entry as LedgerEntry).hash);
      if (checkpoint?.size === tree.size && checkpoint.merkleRoot !== tree.root()) {
        refuse(`the first ${tree.size} entries do not match the signed checkpoint`);
      }
    });

    const last = entry as LedgerEntry;
    if (last.keyId !== this.keyId) refuse(`the ledger is signed with key ${last.keyId}, not ${this.keyId}`);
    if (hashEntry(last) !== last.hash || !verifyEntrySignature(last, this.#publicKey)) {
      refuse(`entry #${last.index} fails verification`);
    }
    // Appending would replace the checkpoint, and with it the proof of a truncation.
    if (checkpoint) {
      if (!verifyCheckpoint(checkpoint, this.#publicKey)) refuse('the checkpoint signature is invalid');
      if (checkpoint.ledgerId !== ledgerId) refuse('the checkpoint belongs to another ledger');
      if (checkpoint.size > tree.size) {
        refuse(`the checkpoint covers ${checkpoint.size} entries but only ${tree.size} are left`);
      }
    }
    return { ledgerId, entry: last, tree, bytes: raw.length };
  }
}
