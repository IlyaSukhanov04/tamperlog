import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { detectAnomalies, SEVERITIES, type AnomalyConfig, type AnomalySeverity } from '../anomalies.js';
import { createBundle, type ExportFilter } from '../bundle.js';
import { checkpointPath, readCheckpointForVerify } from '../checkpoint.js';
import { createCsvExport, manifestPath } from '../csv.js';
import { generateKeyPair, loadPrivateKey, writeKeyPair } from '../keys.js';
import { splitLines } from '../ledger.js';
import { EVENT_TYPES } from '../schema.js';
import { createSimulatedLedger, INCIDENTS, type Incident } from '../simulate.js';
import { tamper, TAMPER_KINDS, type TamperKind } from '../tamper.js';
import { verifyLedger } from '../verify.js';
import { EXIT, ledgerOption, ledgerPath, readText, UsageError, type Args, type Command } from './command.js';
import { painter, printable } from './io.js';
import { pinnedKey, pubkeyOption } from './verify.js';
import { keyOption } from './write.js';

const tuningOptions = {
  'burst-count': { type: 'string', value: 'n', help: 'overrides of one tag that make a burst (default: 5)' },
  'burst-window': { type: 'string', value: 'seconds', help: 'time window for a burst (default: 120)' },
  jump: { type: 'string', value: 'fraction', help: 'largest normal step as a fraction of the range (default: 0.25)' },
} as const;

function tuning(args: Args): Partial<AnomalyConfig> {
  const burstCount = args.number('burst-count', 2);
  const burstWindowSeconds = args.number('burst-window', 1);
  const jumpFraction = args.number('jump', 0, false);
  return {
    ...(burstCount === undefined ? {} : { burstCount }),
    ...(burstWindowSeconds === undefined ? {} : { burstWindowSeconds }),
    ...(jumpFraction === undefined ? {} : { jumpFraction }),
  };
}

function oneOf<T extends string>(value: string, allowed: readonly T[], what: string): T {
  if (!(allowed as readonly string[]).includes(value)) {
    throw new UsageError(`${what} must be one of ${allowed.join(', ')}; got "${value}"`);
  }
  return value as T;
}

const list = (value: string): string[] =>
  value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

export const auditAnomalies: Command = {
  name: 'audit-anomalies',
  summary: 'Look for suspicious setpoint, alarm, login and deployment patterns.',
  positional: 'ledger',
  options: {
    ...ledgerOption,
    ...pubkeyOption,
    ...tuningOptions,
    'fail-on': { type: 'string', value: 'severity', help: `exit with 1 at this severity or above: ${SEVERITIES.join(', ')}` },
    json: { type: 'boolean', help: 'print the findings as JSON' },
  },
  run(args, io) {
    const paint = painter(io);
    const path = ledgerPath(args);
    const failOn = args.text('fail-on');
    const threshold = failOn === undefined ? Infinity : SEVERITIES.indexOf(oneOf(failOn, SEVERITIES, '--fail-on'));

    const checkpoint = readCheckpointForVerify(path);
    const report = verifyLedger(readText(path), { ...pinnedKey(args), checkpoint });
    // Only entries that verify are evidence of what operators did.
    const intact = report.entries.flatMap((s) => (s.entry && s.hashOk && s.signatureOk ? [s.entry] : []));
    const anomalies = detectAnomalies(intact, tuning(args));

    if (args.flag('json')) {
      io.out(JSON.stringify({ ledgerOk: report.ok, entriesChecked: intact.length, anomalies }, null, 2));
    } else {
      const color: Record<AnomalySeverity, 'red' | 'yellow' | 'dim'> = { high: 'red', medium: 'yellow', low: 'dim' };
      const count = anomalies.length === 1 ? '1 anomaly' : `${anomalies.length} anomalies`;
      io.out(`${paint(anomalies.length === 0 ? 'green' : 'yellow', count)} in ${intact.length} verified entries of ${path}`);
      for (const anomaly of anomalies) {
        const { indices, severity, rule, subject, message, actors, from } = anomaly;
        const where = indices.length > 4 ? `#${indices[0]}..#${indices.at(-1)}` : indices.map((i) => `#${i}`).join(', ');
        io.out(`  ${paint(color[severity], severity.padEnd(6))}  ${rule.padEnd(22)}  ${printable(subject)}  ${where}`);
        io.out(`          ${printable(message)}`);
        io.out(`          ${paint('dim', `${from}  ${printable(actors.join(', '))}`)}`);
      }
    }
    if (!report.ok) io.err(`${paint('red', 'error')}  the ledger does not verify; damaged entries were left out. Run "tamperlog verify".`);
    const failed = !report.ok || anomalies.some((a) => SEVERITIES.indexOf(a.severity) >= threshold);
    return failed ? EXIT.failed : EXIT.ok;
  },
};

function time(args: Args, name: string): string | undefined {
  const value = args.text(name);
  if (value === undefined) return undefined;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) throw new UsageError(`--${name} is not a date; use e.g. 2025-12-22T06:00:00Z`);
  return new Date(parsed).toISOString();
}

export const exportBundle: Command = {
  name: 'export',
  summary: 'Write a signed compliance bundle as JSON or CSV.',
  positional: 'ledger',
  options: {
    ...ledgerOption,
    ...keyOption,
    out: { type: 'string', value: 'file', help: 'output file; a .csv also gets a signed .manifest.json' },
    format: { type: 'string', value: 'json|csv', help: 'output format (default: from the file name, else json)' },
    types: { type: 'string', value: 'a,b', help: 'only these event types' },
    from: { type: 'string', value: 'time', help: 'only entries at or after this time' },
    to: { type: 'string', value: 'time', help: 'only entries at or before this time' },
    'allow-broken': { type: 'boolean', help: 'export even if the ledger does not verify, and record the failures' },
    ...tuningOptions,
  },
  run(args, io) {
    const path = ledgerPath(args);
    const out = args.required('out');
    const privateKey = loadPrivateKey(args.required('key'));
    const format = oneOf(args.text('format') ?? (out.toLowerCase().endsWith('.csv') ? 'csv' : 'json'), ['json', 'csv'], '--format');

    const types = args.text('types');
    const from = time(args, 'from');
    const to = time(args, 'to');
    const filter: ExportFilter = {
      ...(types === undefined
        ? {}
        : { types: list(types).map((type) => oneOf(type, [...EVENT_TYPES, 'ledger.genesis'], '--types')) }),
      ...(from === undefined ? {} : { from }),
      ...(to === undefined ? {} : { to }),
    };
    const options = {
      privateKey,
      checkpoint: readCheckpointForVerify(path),
      filter,
      anomalyConfig: tuning(args),
      allowBroken: args.flag('allow-broken'),
    };

    const text = readText(path);
    const files: [string, string][] = [];
    let count: number;
    try {
      if (format === 'csv') {
        const { csv, manifest } = createCsvExport(text, options);
        files.push([out, csv], [manifestPath(out), `${JSON.stringify(manifest, null, 2)}\n`]);
        count = manifest.rowCount;
      } else {
        const bundle = createBundle(text, options);
        files.push([out, `${JSON.stringify(bundle, null, 2)}\n`]);
        count = bundle.records.length;
      }
    } catch (error) {
      io.err(`${painter(io)('red', 'error')}  ${printable((error as Error).message)}`);
      return EXIT.failed;
    }
    mkdirSync(dirname(out), { recursive: true });
    for (const [file, content] of files) {
      writeFileSync(file, content);
      io.out(`${painter(io)('green', '✔')} wrote ${file}`);
    }
    io.out(`  ${count} ${count === 1 ? 'entry' : 'entries'}, signed`);
    return EXIT.ok;
  },
};

export const simulate: Command = {
  name: 'simulate',
  summary: 'Generate a realistic OT/SCADA shift with its own key, to try things out.',
  options: {
    out: { type: 'string', value: 'dir', help: 'output directory (default: demo-shift)' },
    events: { type: 'string', value: 'n', help: 'number of routine events (default: 40)' },
    seed: { type: 'string', value: 'n', help: 'seed, the same seed gives the same shift (default: 1)' },
    site: { type: 'string', value: 'name', help: 'site name (default: Demo plant)' },
    incidents: { type: 'string', value: 'a,b|all', help: `suspicious behaviour to mix in: ${INCIDENTS.join(', ')}` },
    tamper: { type: 'string', value: 'kind@index', help: `also write a damaged copy; kind is ${TAMPER_KINDS.join(', ')}` },
  },
  run(args, io) {
    const dir = args.text('out') ?? 'demo-shift';
    const path = join(dir, 'shift.jsonl');
    if (existsSync(path)) throw new UsageError(`${path} already exists; choose another --out`);

    const wanted = args.text('incidents');
    const incidents: Incident[] =
      wanted === undefined ? [] : wanted === 'all' ? [...INCIDENTS] : list(wanted).map((name) => oneOf(name, INCIDENTS, '--incidents'));
    let damage: { kind: TamperKind; index: number } | undefined;
    const tamperWith = args.text('tamper');
    if (tamperWith !== undefined) {
      const match = /^([a-z]+)@(\d+)$/.exec(tamperWith);
      if (!match) throw new UsageError('--tamper looks like edit@4');
      damage = { kind: oneOf(match[1]!, TAMPER_KINDS, '--tamper kind'), index: Number(match[2]) };
    }
    const events = args.number('events', 0);
    const seed = args.number('seed', 0);
    const site = args.text('site');

    const pair = generateKeyPair();
    const keys = { privatePath: join(dir, 'demo.key'), publicPath: join(dir, 'demo.pub') };
    writeKeyPair(pair, keys, true);
    const ledger = createSimulatedLedger(path, pair.privateKey, {
      incidents,
      ...(events === undefined ? {} : { events }),
      ...(seed === undefined ? {} : { seed }),
      ...(site ? { site } : {}),
    });
    const done = painter(io)('green', '✔');
    io.out(`${done} ${path}  ${ledger.size} entries`);
    io.out(`${done} ${keys.privatePath}, ${keys.publicPath}`);
    if (damage) {
      const copy = join(dir, 'shift.tampered.jsonl');
      const lines = tamper(splitLines(readText(path)), damage.kind, damage.index);
      writeFileSync(copy, lines.map((line) => `${line}\n`).join(''));
      writeFileSync(checkpointPath(copy), readText(checkpointPath(path)));
      io.out(`${done} ${copy}  ${damage.kind} at #${damage.index}`);
    }
    return EXIT.ok;
  },
};
