import type { KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { basename } from 'node:path';
import { detectAnomalies, type Anomaly } from './anomalies.js';
import { readCheckpointForVerify } from './checkpoint.js';
import { splitLines } from './ledger.js';
import { tamper, TAMPER_KINDS, type TamperKind } from './tamper.js';
import { verifyLedger, type EntryStatus, type VerifyReport } from './verify.js';

export interface DashboardOptions {
  ledgerPath: string;
  publicKey?: KeyObject;
}

export interface LedgerView {
  file: string;
  report: Omit<VerifyReport, 'entries'>;
  anomalies: Anomaly[];
  /** The most recent entries, in file order. */
  entries: EntryStatus[];
  /** Entries left out of `entries` because the ledger is long. */
  omitted: number;
  /** Set when the view shows a copy that was damaged on purpose. */
  tampered: { kind: TamperKind; index: number } | null;
}

const MAX_ENTRIES = 1_000;

class BadRequest extends Error {}

function parseTamper(value: string | null): LedgerView['tampered'] {
  if (value === null) return null;
  const [kind, index] = value.split('@');
  if (!TAMPER_KINDS.includes(kind as TamperKind) || !/^\d{1,9}$/.test(index ?? '')) {
    throw new BadRequest('tamper looks like edit@4');
  }
  return { kind: kind as TamperKind, index: Number(index) };
}

/** Read and verify the ledger. With `tampered`, a damaged copy in memory is checked instead. */
export function viewLedger(options: DashboardOptions, tampered: LedgerView['tampered'] = null): LedgerView {
  const checkpoint = readCheckpointForVerify(options.ledgerPath);
  let text = readFileSync(options.ledgerPath, 'utf8');
  if (tampered) {
    try {
      text = tamper(splitLines(text), tampered.kind, tampered.index).join('\n');
    } catch (error) {
      throw new BadRequest((error as Error).message);
    }
  }
  const { entries, ...report } = verifyLedger(text, {
    ...(options.publicKey ? { publicKey: options.publicKey } : {}),
    checkpoint,
  });
  const intact = entries.flatMap((s) => (s.entry && s.hashOk && s.signatureOk ? [s.entry] : []));
  return {
    file: basename(options.ledgerPath),
    report,
    anomalies: detectAnomalies(intact),
    entries: entries.slice(-MAX_ENTRIES),
    omitted: Math.max(0, entries.length - MAX_ENTRIES),
    tampered,
  };
}

const HEADERS = {
  'cache-control': 'no-store',
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
};

function send(response: ServerResponse, status: number, type: string, body: string | Uint8Array): void {
  response.writeHead(status, { ...HEADERS, 'content-type': `${type}; charset=utf-8` });
  response.end(body);
}
const sendJson = (response: ServerResponse, status: number, body: unknown): void =>
  send(response, status, 'application/json', JSON.stringify(body));

/** Another site could point its own name at 127.0.0.1, so only answer to local names. */
const isLocalHost = (host: string | undefined): boolean =>
  host !== undefined && /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(host);

/** The page itself. Fixed list, so a request can never name a file of its own. */
const ASSETS: Record<string, { file: string; type: string }> = {
  '/': { file: 'index.html', type: 'text/html' },
  '/app.js': { file: 'app.js', type: 'text/javascript' },
  '/styles.css': { file: 'styles.css', type: 'text/css' },
};
const WEB_ROOT = new URL('../web/', import.meta.url);

function handle(options: DashboardOptions, request: IncomingMessage, response: ServerResponse): void {
  if (!isLocalHost(request.headers.host)) return sendJson(response, 403, { error: 'only reachable as localhost' });
  if (request.method !== 'GET') return sendJson(response, 405, { error: 'the dashboard is read-only' });

  const url = new URL(request.url ?? '/', 'http://localhost');
  if (url.pathname === '/api/ledger') {
    return sendJson(response, 200, viewLedger(options, parseTamper(url.searchParams.get('tamper'))));
  }
  const asset = Object.hasOwn(ASSETS, url.pathname) ? ASSETS[url.pathname] : undefined;
  if (asset) return send(response, 200, asset.type, readFileSync(new URL(asset.file, WEB_ROOT)));
  sendJson(response, 404, { error: 'not found' });
}

/** Read-only HTTP server for one ledger. The caller decides where it listens. */
export function createDashboard(options: DashboardOptions): Server {
  return createServer((request, response) => {
    try {
      handle(options, request, response);
    } catch (error) {
      sendJson(response, error instanceof BadRequest ? 400 : 500, { error: (error as Error).message });
    }
  });
}

/** Start the dashboard on the loopback interface and return its address. */
export function listen(server: Server, port: number): Promise<string> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      const address = server.address();
      resolve(`http://127.0.0.1:${typeof address === 'object' && address ? address.port : port}`);
    });
  });
}
