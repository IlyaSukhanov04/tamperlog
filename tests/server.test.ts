import { readFileSync } from 'node:fs';
import { request, type Server } from 'node:http';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createDashboard, listen, type LedgerView } from '../src/server.js';
import { createSimulatedLedger } from '../src/simulate.js';
import { tempDir, TEST_KEY } from './helpers.js';

let path: string;
let server: Server;
let base: string;

beforeEach(async () => {
  path = join(tempDir(), 'shift.jsonl');
  createSimulatedLedger(path, TEST_KEY.privateKey, { events: 12, incidents: ['burst'] });
  server = createDashboard({ ledgerPath: path, publicKey: TEST_KEY.publicKey });
  base = await listen(server, 0);
});
afterEach(() => new Promise((done) => server.close(done)));

const view = async (query = '') => (await (await fetch(`${base}/api/ledger${query}`)).json()) as LedgerView;

describe('dashboard API', () => {
  it('returns the verified ledger and its anomalies', async () => {
    const { file, report, entries, anomalies, omitted, tampered } = await view();
    expect(file).toBe('shift.jsonl');
    expect(report).toMatchObject({ ok: true, keySource: 'pinned' });
    expect(entries).toHaveLength(report.entryCount);
    expect(anomalies.map((a) => a.rule)).toEqual(['SETPOINT_BURST']);
    expect({ omitted, tampered }).toEqual({ omitted: 0, tampered: null });
  });

  it('shows what tampering would look like without touching the file', async () => {
    const before = readFileSync(path, 'utf8');
    const damaged = await view('?tamper=edit@4');
    expect(damaged.report).toMatchObject({ ok: false, tamperedIndices: [4] });
    expect(damaged.tampered).toEqual({ kind: 'edit', index: 4 });
    expect(readFileSync(path, 'utf8')).toBe(before);
    expect((await view()).report.ok).toBe(true);
  });

  it('serves the page and nothing else from disk', async () => {
    for (const [route, type, needle] of [
      ['/', 'text/html', '<title>tamperlog</title>'],
      ['/app.js', 'text/javascript', '/api/ledger'],
      ['/styles.css', 'text/css', '--ground'],
    ] as const) {
      const response = await fetch(base + route);
      expect(response.headers.get('content-type')).toBe(`${type}; charset=utf-8`);
      expect(await response.text()).toContain(needle);
    }
    for (const route of ['/package.json', '/..%2fpackage.json', '/constructor']) {
      expect((await fetch(base + route)).status).toBe(404);
    }
  });

  it('answers bad requests with 4xx', async () => {
    for (const query of ['?tamper=melt@4', '?tamper=edit', '?tamper=edit@9999']) {
      expect((await fetch(`${base}/api/ledger${query}`)).status).toBe(400);
    }
    expect((await fetch(`${base}/api/nope`)).status).toBe(404);
    expect((await fetch(`${base}/api/ledger`, { method: 'POST' })).status).toBe(405);
  });

  it('refuses foreign host names', async () => {
    const status = await new Promise((resolve, reject) => {
      const { port } = new URL(base);
      request({ port, host: '127.0.0.1', path: '/api/ledger', headers: { host: 'evil.example' } }, (response) => {
        response.resume();
        resolve(response.statusCode);
      })
        .on('error', reject)
        .end();
    });
    expect(status).toBe(403);
  });

  it('sends a strict content security policy', async () => {
    const { headers } = await fetch(`${base}/api/ledger`);
    expect(headers.get('content-security-policy')).toContain("default-src 'none'");
  });
});
