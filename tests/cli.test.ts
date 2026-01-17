import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { run } from '../src/cli/run.js';
import { login, tempDir } from './helpers.js';

let dir: string;
const at = (...parts: string[]) => join(dir, ...parts);

async function cli(args: string[], stdin = '') {
  const out: string[] = [];
  const err: string[] = [];
  const code = await run(args, {
    out: (line) => out.push(line),
    err: (line) => err.push(line),
    readStdin: async () => stdin,
    color: false,
  });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

const ledger = () => at('audit.jsonl');
const key = () => at('keys', 'tamperlog.key');
const pub = () => at('keys', 'tamperlog.pub');

beforeEach(async () => {
  dir = tempDir();
  expect((await cli(['keygen', '--out', at('keys')])).code).toBe(0);
  expect((await cli(['init', ledger(), '--key', key(), '--site', 'Plant 4'])).code).toBe(0);
});

const appendSetpoint = () => {
  const data = { plc: 'PLC-07', tag: 'TIC-101.SP', unit: '°C', oldValue: 72, newValue: 74 };
  const who = ['--actor', 'op.reyes', '--source', 'HMI-02'];
  return cli(['append', ledger(), '--key', key(), '--type', 'plc.setpoint_override', ...who, '--data', JSON.stringify(data)]);
};

describe('general', () => {
  it('prints help, command help and the version', async () => {
    expect(await cli(['help'])).toMatchObject({ code: 0, out: expect.stringContaining('Commands:') });
    expect(await cli([])).toMatchObject({ code: 2 });
    expect(await cli(['verify', '--help'])).toMatchObject({ code: 0, out: expect.stringContaining('--pubkey <file>') });
    expect((await cli(['--version'])).out).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('exits with 2 on wrong usage', async () => {
    expect((await cli(['frobnicate'])).err).toContain('unknown command "frobnicate"');
    expect(await cli(['verify', '--nope'])).toMatchObject({ code: 2 });
    expect(await cli(['verify'])).toMatchObject({ code: 2, err: expect.stringContaining('name a ledger file') });
    expect(await cli(['verify', at('missing.jsonl')])).toMatchObject({ code: 2, err: expect.stringContaining('ENOENT') });
    expect(await cli(['verify', 'a', 'b'])).toMatchObject({ code: 2, err: expect.stringContaining('unexpected argument') });
  });
});

describe('keygen, init and append', () => {
  it('keeps existing keys and ledgers', async () => {
    const before = readFileSync(key(), 'utf8');
    expect(await cli(['keygen', '--out', at('keys')])).toMatchObject({ code: 2, err: expect.stringContaining('--force') });
    expect(readFileSync(key(), 'utf8')).toBe(before);
    expect((await cli(['keygen', '--out', at('keys'), '--force'])).code).toBe(0);
    expect(readFileSync(key(), 'utf8')).not.toBe(before);
    expect((await cli(['init', ledger(), '--key', key(), '--site', 'x'])).err).toContain('already exists');
  });

  it('appends one event from arguments', async () => {
    const result = await appendSetpoint();
    expect(result).toMatchObject({ code: 0, err: '' });
    expect(result.out).toMatch(/^✔ #1 {2}plc\.setpoint_override {2}[0-9a-f]{64}$/);
  });

  it('reads the payload from a file', async () => {
    writeFileSync(at('payload.json'), JSON.stringify(login().payload));
    const args = ['append', ledger(), '--key', key(), '--type', 'operator.login', '--actor', 'a', '--source', 'b'];
    expect((await cli([...args, '--data', `@${at('payload.json')}`])).code).toBe(0);
  });

  it('appends a batch from stdin or nothing at all', async () => {
    const good = JSON.stringify(login());
    const args = ['append', ledger(), '--key', key(), '--stdin'];
    expect((await cli(args, `${good}\n\n${good}\n`)).out.split('\n')).toHaveLength(2);
    const before = readFileSync(ledger(), 'utf8');
    expect((await cli(args, `${good}\n{"type":"operator.login"}\n`)).err).toContain('stdin line 2: invalid event');
    expect((await cli(args, `${good}\nnope\n`)).err).toContain('stdin line 2 is not valid JSON');
    expect(readFileSync(ledger(), 'utf8')).toBe(before);
  });
});

describe('verify', () => {
  it('passes an intact ledger', async () => {
    await appendSetpoint();
    const result = await cli(['verify', ledger(), '--pubkey', pub(), '--strict']);
    expect(result).toMatchObject({ code: 0, err: '' });
    expect(result.out).toMatch(/✔ INTACT .* 2 entries/);
    expect(result.out).toContain('(trusted)');
  });

  it('warns without a trusted key, and fails then in strict mode', async () => {
    const result = await cli(['verify', ledger()]);
    expect(result).toMatchObject({ code: 0, out: expect.stringContaining('KEY_NOT_PINNED') });
    expect((await cli(['verify', ledger(), '--strict'])).code).toBe(1);
  });

  it('names the tampered entry', async () => {
    for (let i = 0; i < 5; i++) await appendSetpoint();
    const lines = readFileSync(ledger(), 'utf8').split('\n');
    lines[4] = lines[4]!.replace('"newValue":74', '"newValue":140');
    writeFileSync(ledger(), lines.join('\n'));
    const result = await cli(['verify', '--ledger', ledger(), '--pubkey', pub()]);
    expect(result.code).toBe(1);
    expect(result.out).toMatch(/✖ TAMPERED .* at #4\n/);
    const json = JSON.parse((await cli(['verify', ledger(), '--pubkey', pub(), '--json'])).out);
    expect(json).toMatchObject({ ok: false, tamperedIndices: [4] });
  });

  it('treats a damaged checkpoint as a failed check', async () => {
    expect(existsSync(`${ledger()}.head.json`)).toBe(true);
    writeFileSync(`${ledger()}.head.json`, '{');
    expect(await cli(['verify', ledger()])).toMatchObject({ code: 1, out: expect.stringContaining('CHECKPOINT_INVALID') });
  });

  it('checks for a hash noted earlier', async () => {
    const hash = JSON.parse(readFileSync(ledger(), 'utf8')).hash as string;
    expect((await cli(['verify', ledger(), '--expect-hash', hash])).code).toBe(0);
    expect((await cli(['verify', ledger(), '--expect-hash', 'a'.repeat(64)])).code).toBe(1);
    expect((await cli(['verify', ledger(), '--expect-hash', 'abc'])).code).toBe(2);
  });

  it('does not let ledger text control the terminal', async () => {
    await cli(['init', at('odd.jsonl'), '--key', key(), '--site', 'Plant\u001b[2J']);
    expect((await cli(['verify', at('odd.jsonl')])).out).toContain('Plant\\x1b[2J');
  });
});
