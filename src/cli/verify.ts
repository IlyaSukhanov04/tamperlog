import type { KeyObject } from 'node:crypto';
import { existsSync } from 'node:fs';
import { verifyBundle } from '../bundle.js';
import { parseCheckpoint, readCheckpointForVerify } from '../checkpoint.js';
import { manifestPath, verifyCsvExport } from '../csv.js';
import { isHexDigest } from '../hash.js';
import { loadPublicKey } from '../keys.js';
import { verifyLedger, type VerifyReport } from '../verify.js';
import { EXIT, ledgerOption, ledgerPath, readText, UsageError, type Args, type Command } from './command.js';
import { painter, printable, type Io } from './io.js';

export const pubkeyOption = {
  pubkey: { type: 'string', value: 'file', help: 'trusted public key (PEM); without it the key in the genesis entry is used' },
} as const;

export function pinnedKey(args: Args): { publicKey?: KeyObject } {
  const path = args.text('pubkey');
  return path === undefined ? {} : { publicKey: loadPublicKey(path) };
}

export function printReport(path: string, report: VerifyReport, io: Io): void {
  const paint = painter(io);
  const count = `${report.entryCount} ${report.entryCount === 1 ? 'entry' : 'entries'}`;
  if (report.ok) {
    io.out(`${paint('green', '✔ INTACT')}  ${path}  ${count}`);
  } else {
    const shown = report.tamperedIndices.slice(0, 12).map((i) => `#${i}`);
    const hidden = report.tamperedIndices.length - shown.length;
    if (hidden > 0) shown.push(`and ${hidden} more`);
    io.out(`${paint('red', '✖ TAMPERED')}  ${path}  ${count}${shown.length > 0 ? `  at ${shown.join(', ')}` : ''}`);
  }
  if (report.site !== null) io.out(`  site    ${printable(report.site)}`);
  if (report.keyId !== null) {
    io.out(`  key     ${report.keyId} (${report.keySource === 'pinned' ? 'trusted' : 'from the genesis entry'})`);
  }
  io.out(`  head    ${report.headHash}`);
  io.out(`  merkle  ${report.merkleRoot}`);
  if (report.issues.length > 0) io.out('');
  for (const issue of report.issues) {
    const label = issue.severity === 'error' ? paint('red', 'error  ') : paint('yellow', 'warning');
    const range = issue.endIndex !== issue.index ? `-${issue.endIndex}` : '';
    const place = issue.index === null ? '' : `#${issue.index}${range}`;
    io.out(`  ${label}  ${place.padEnd(7)}  ${issue.code.padEnd(20)}  ${printable(issue.message)}`);
  }
}

function verifyExport(path: string, args: Args, io: Io): number {
  const paint = painter(io);
  const { publicKey } = pinnedKey(args);
  let problems: string[];
  if (path.toLowerCase().endsWith('.csv')) {
    const manifest = manifestPath(path);
    if (!existsSync(manifest)) throw new UsageError(`${manifest} is missing; a CSV export is only signed through it`);
    problems = verifyCsvExport(readText(path), readText(manifest), publicKey);
  } else {
    problems = verifyBundle(readText(path), publicKey).problems;
  }

  const ok = problems.length === 0;
  if (args.flag('json')) {
    io.out(JSON.stringify({ ok, keySource: publicKey ? 'pinned' : 'bundle', problems }, null, 2));
  } else {
    io.out(`${ok ? paint('green', '✔ AUTHENTIC') : paint('red', '✖ NOT AUTHENTIC')}  ${path}`);
    for (const problem of problems) io.out(`  ${paint('red', 'error  ')}  ${printable(problem)}`);
    if (!publicKey) io.out(`  ${paint('yellow', 'warning')}  checked with the key inside the export; pass --pubkey to use a trusted one`);
  }
  return ok && !(args.flag('strict') && !publicKey) ? EXIT.ok : EXIT.failed;
}

export const verify: Command = {
  name: 'verify',
  summary: 'Check a ledger or an export offline and pinpoint any tampering.',
  positional: 'ledger',
  options: {
    ...ledgerOption,
    ...pubkeyOption,
    checkpoint: { type: 'string', value: 'file', help: 'signed checkpoint (default: <ledger>.head.json if present)' },
    'expect-hash': { type: 'string', value: 'hash', help: 'entry hash noted earlier that must still be in the ledger' },
    bundle: { type: 'string', value: 'file', help: 'check an exported .json or .csv file instead of a ledger' },
    strict: { type: 'boolean', help: 'treat warnings as failures' },
    json: { type: 'boolean', help: 'print the report as JSON' },
  },
  run(args, io) {
    const bundle = args.text('bundle');
    if (bundle !== undefined) return verifyExport(bundle, args, io);

    const path = ledgerPath(args);
    const expectedHash = args.text('expect-hash')?.toLowerCase();
    if (expectedHash !== undefined && !isHexDigest(expectedHash)) {
      throw new UsageError('--expect-hash must be a 64 character SHA-256 digest');
    }
    const checkpointFile = args.text('checkpoint');
    const checkpoint =
      checkpointFile === undefined ? readCheckpointForVerify(path) : parseCheckpoint(readText(checkpointFile));
    const report = verifyLedger(readText(path), {
      ...pinnedKey(args),
      checkpoint,
      ...(expectedHash === undefined ? {} : { expectedHash }),
    });
    if (args.flag('json')) {
      const { entries: _entries, ...summary } = report;
      io.out(JSON.stringify(summary, null, 2));
    } else {
      printReport(path, report, io);
    }
    return report.ok && !(args.flag('strict') && report.issues.length > 0) ? EXIT.ok : EXIT.failed;
  },
};
