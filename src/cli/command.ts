import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import type { Io } from './io.js';

export class UsageError extends Error {
  override name = 'UsageError';
}

export const EXIT = { ok: 0, failed: 1, usage: 2 } as const;

interface OptionSpec {
  type: 'string' | 'boolean';
  /** Placeholder shown in the help text. */
  value?: string;
  help: string;
}

export interface Args {
  positionals: string[];
  text(name: string): string | undefined;
  required(name: string): string;
  flag(name: string): boolean;
  /** Parse a number that is at least `min`. */
  number(name: string, min: number, integer?: boolean): number | undefined;
}

export interface Command {
  name: string;
  summary: string;
  /** Name of the one accepted positional argument, if any. */
  positional?: string;
  options: Record<string, OptionSpec>;
  run(args: Args, io: Io): Promise<number> | number;
}

export function parseCommandArgs(command: Command, argv: string[]): Args {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: Object.fromEntries(Object.entries(command.options).map(([name, { type }]) => [name, { type }])),
    });
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
  const { positionals } = parsed;
  const values = parsed.values as Record<string, string | boolean | undefined>;
  if (positionals.length > (command.positional ? 1 : 0)) {
    throw new UsageError(`unexpected argument "${positionals.at(-1)}"`);
  }
  const text = (name: string): string | undefined => {
    const value = values[name];
    return typeof value === 'string' ? value : undefined;
  };
  return {
    positionals,
    text,
    required(name) {
      const value = text(name);
      if (value === undefined || value === '') throw new UsageError(`--${name} is required`);
      return value;
    },
    flag: (name) => values[name] === true,
    number(name, min, integer = true) {
      const value = text(name);
      if (value === undefined) return undefined;
      const number = Number(value);
      if (value.trim() === '' || !Number.isFinite(number) || number < min || (integer && !Number.isInteger(number))) {
        throw new UsageError(`--${name} must be a ${integer ? 'whole ' : ''}number of at least ${min}`);
      }
      return number;
    },
  };
}

export function helpFor(command: Command): string {
  const rows = Object.entries(command.options).map(([name, { value, help }]) => ({
    left: `--${name}${value ? ` <${value}>` : ''}`,
    help,
  }));
  const width = Math.max(...rows.map((row) => row.left.length));
  return [
    command.summary,
    '',
    `Usage: tamperlog ${command.name}${command.positional ? ` [${command.positional}]` : ''} [options]`,
    '',
    'Options:',
    ...rows.map((row) => `  ${row.left.padEnd(width)}  ${row.help}`),
  ].join('\n');
}

export const ledgerOption = {
  ledger: { type: 'string', value: 'file', help: 'ledger file; can also be given as the first argument' },
} as const;

/** Path of the ledger, from `--ledger` or the positional argument. */
export function ledgerPath(args: Args): string {
  const path = args.text('ledger') ?? args.positionals[0];
  if (!path) throw new UsageError('name a ledger file, e.g. --ledger audit.jsonl');
  return path;
}

export const readText = (path: string): string => readFileSync(path, 'utf8');
