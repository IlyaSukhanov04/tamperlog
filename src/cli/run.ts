import { readFileSync } from 'node:fs';
import { EXIT, helpFor, parseCommandArgs, UsageError, type Command } from './command.js';
import { painter, printable, type Io } from './io.js';
import { auditAnomalies, exportBundle, simulate } from './report.js';
import { serve } from './serve.js';
import { verify } from './verify.js';
import { append, init, keygen } from './write.js';

const COMMANDS: readonly Command[] = [keygen, init, append, verify, auditAnomalies, exportBundle, simulate, serve];

function version(): string {
  const manifest = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version: string };
  return manifest.version;
}

function overview(): string {
  const width = Math.max(...COMMANDS.map((command) => command.name.length));
  return [
    'tamperlog - tamper-evident audit ledger for SCADA / OT and compliance events',
    '',
    'Usage: tamperlog <command> [options]',
    '',
    'Commands:',
    ...COMMANDS.map((command) => `  ${command.name.padEnd(width)}  ${command.summary}`),
    '',
    'Run "tamperlog <command> --help" for the options of a command.',
    'Exit codes: 0 fine, 1 check failed, 2 wrong usage or unreadable input.',
  ].join('\n');
}

/** Run the CLI and return its exit code. */
export async function run(argv: string[], io: Io): Promise<number> {
  const [name, ...rest] = argv;
  if (name === undefined || name === 'help' || name === '--help' || name === '-h') {
    io.out(overview());
    return name === undefined ? EXIT.usage : EXIT.ok;
  }
  if (name === '--version' || name === '-v') {
    io.out(version());
    return EXIT.ok;
  }
  const command = COMMANDS.find((candidate) => candidate.name === name);
  if (!command) {
    io.err(`tamperlog: unknown command "${name}". Run "tamperlog help" for a list.`);
    return EXIT.usage;
  }
  if (rest.includes('--help') || rest.includes('-h')) {
    io.out(helpFor(command));
    return EXIT.ok;
  }
  try {
    return await command.run(parseCommandArgs(command, rest), io);
  } catch (error) {
    io.err(`${painter(io)('red', 'error')}  ${printable((error as Error).message)}`);
    if (error instanceof UsageError) io.err(`Run "tamperlog ${name} --help" for usage.`);
    return EXIT.usage;
  }
}
