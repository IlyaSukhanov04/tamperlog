import { join } from 'node:path';
import { generateKeyPair, keyIdOf, loadPrivateKey, writeKeyPair } from '../keys.js';
import { Ledger, splitLines } from '../ledger.js';
import { assertEvent, EVENT_TYPES, type EventInput } from '../schema.js';
import { EXIT, ledgerOption, ledgerPath, readText, UsageError, type Command } from './command.js';
import { painter } from './io.js';

export const keyOption = { key: { type: 'string', value: 'file', help: 'Ed25519 private key (PEM)' } } as const;

export const keygen: Command = {
  name: 'keygen',
  summary: 'Create an Ed25519 key pair for signing.',
  options: {
    out: { type: 'string', value: 'dir', help: 'directory for the key files (default: keys)' },
    name: { type: 'string', value: 'name', help: 'base name of the key files (default: tamperlog)' },
    force: { type: 'boolean', help: 'overwrite existing key files' },
  },
  run(args, io) {
    const base = join(args.text('out') ?? 'keys', args.text('name') ?? 'tamperlog');
    const paths = { privatePath: `${base}.key`, publicPath: `${base}.pub` };
    const pair = generateKeyPair();
    try {
      writeKeyPair(pair, paths, args.flag('force'));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      throw new UsageError(`${(error as NodeJS.ErrnoException).path} already exists; use --force to replace it`);
    }
    io.out(`${painter(io)('green', '✔')} key ${keyIdOf(pair.publicKey)}`);
    io.out(`  private  ${paths.privatePath}  (keep it on the recording host)`);
    io.out(`  public   ${paths.publicPath}  (hand it to whoever verifies)`);
    return EXIT.ok;
  },
};

export const init: Command = {
  name: 'init',
  summary: 'Start a new ledger with a signed genesis entry.',
  positional: 'ledger',
  options: {
    ...ledgerOption,
    ...keyOption,
    site: { type: 'string', value: 'name', help: 'plant or system this ledger belongs to' },
    id: { type: 'string', value: 'id', help: 'ledger id (default: random UUID)' },
  },
  run(args, io) {
    const path = ledgerPath(args);
    const ledgerId = args.text('id');
    const ledger = Ledger.create(path, {
      privateKey: loadPrivateKey(args.required('key')),
      site: args.required('site'),
      ...(ledgerId ? { ledgerId } : {}),
    });
    io.out(`${painter(io)('green', '✔')} created ${path}`);
    io.out(`  genesis  ${ledger.headHash}`);
    return EXIT.ok;
  },
};

function parseJson(text: string, problem: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new UsageError(problem);
  }
}

function checked(event: unknown, where: string): EventInput {
  try {
    assertEvent(event);
    return event;
  } catch (error) {
    throw new UsageError(`${where}${(error as Error).message}`);
  }
}

export const append: Command = {
  name: 'append',
  summary: 'Validate, sign and append one event, or a batch from stdin.',
  positional: 'ledger',
  options: {
    ...ledgerOption,
    ...keyOption,
    type: { type: 'string', value: 'type', help: EVENT_TYPES.join(' | ') },
    actor: { type: 'string', value: 'id', help: 'who did it' },
    source: { type: 'string', value: 'id', help: 'where it was recorded' },
    data: { type: 'string', value: 'json|@file', help: 'payload as JSON, or @file to read it from a file' },
    stdin: { type: 'boolean', help: 'read one {type, actor, source, payload} object per line instead' },
  },
  async run(args, io) {
    const path = ledgerPath(args);
    const key = args.required('key');
    let events: EventInput[];
    if (args.flag('stdin')) {
      events = splitLines(await io.readStdin()).flatMap((line, i) => {
        if (line.trim() === '') return [];
        const where = `stdin line ${i + 1}`;
        return [checked(parseJson(line, `${where} is not valid JSON`), `${where}: `)];
      });
    } else {
      const data = args.required('data');
      const json = data.startsWith('@') ? readText(data.slice(1)) : data;
      const event = {
        type: args.required('type'),
        actor: args.required('actor'),
        source: args.required('source'),
        payload: parseJson(json, '--data is not valid JSON; if the shell strips quotes, use --data @file'),
      };
      events = [checked(event, '')];
    }
    const ledger = Ledger.open(path, { privateKey: loadPrivateKey(key) });
    for (const entry of ledger.appendMany(events)) {
      io.out(`${painter(io)('green', '✔')} #${entry.index}  ${entry.type}  ${entry.hash}`);
    }
    return EXIT.ok;
  },
};
