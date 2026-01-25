import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { readCheckpoint, writeCheckpoint } from '../src/checkpoint.js';
import { Ledger } from '../src/ledger.js';
import { createSimulatedLedger } from '../src/simulate.js';
import { tamper, TAMPER_KINDS } from '../src/tamper.js';
import { verifyLedger } from '../src/verify.js';
import { joinLines, setpoint, steppingClock, tempDir, TEST_KEY } from './helpers.js';

const script = fileURLToPath(new URL('../python/verify_ledger.py', import.meta.url));
const python = ['python3', 'python'].find((name) => spawnSync(name, ['--version']).status === 0);
const hasCryptography = python !== undefined && spawnSync(python, ['-c', 'import cryptography']).status === 0;

interface Summary {
  ok: boolean;
  tamperedIndices: number[];
  merkleRoot: string;
  headHash: string;
  issues: { code: string; index: number | null; endIndex: number | null; line: number | null }[];
}

const comparable = ({ ok, tamperedIndices, merkleRoot, headHash, issues }: Summary) => ({
  ok,
  tamperedIndices,
  merkleRoot,
  headHash,
  issues: issues
    .map(({ code, index, endIndex, line }) => `${code} ${index}-${endIndex} line ${line}`)
    .filter((issue) => !issue.startsWith('SIGNATURES_NOT_CHECKED'))
    .sort(),
});

function expectSameReport(path: string): void {
  const run = spawnSync(python!, [script, path, '--json'], { encoding: 'utf8' });
  expect(run.stderr).toBe('');
  const ours = verifyLedger(readFileSync(path, 'utf8'), { checkpoint: readCheckpoint(path) });
  expect(comparable(JSON.parse(run.stdout))).toEqual(comparable(ours));
  expect(run.status).toBe(ours.ok ? 0 : 1);
}

describe.skipIf(!python)('python/verify_ledger.py agrees with the TypeScript verifier', () => {
  const source = join(tempDir(), 'shift.jsonl');
  createSimulatedLedger(source, TEST_KEY.privateKey, { events: 15, incidents: ['burst'] });
  const lines = readFileSync(source, 'utf8').trimEnd().split('\n');
  const checkpoint = readCheckpoint(source)!;

  const write = (content: string[]): string => {
    const path = join(tempDir(), 'copy.jsonl');
    writeFileSync(path, joinLines(content));
    writeCheckpoint(path, checkpoint);
    return path;
  };

  it('on an intact ledger', () => expectSameReport(write(lines)));

  it.each(TAMPER_KINDS)('on "%s"', (kind) => {
    if (kind === 'forge' && !hasCryptography) return;
    for (const index of [1, 6, lines.length - 2]) expectSameReport(write(tamper(lines, kind, index)));
  });

  it('on several kinds of damage at once', () => {
    const damaged = tamper(tamper(tamper(lines, 'edit', 3), 'reorder', 8), 'delete', 14);
    expectSameReport(write([...damaged, 'garbage', lines[5]!, 'null']));
  });

  it('on awkward text and numbers', () => {
    const path = join(tempDir(), 'odd.jsonl');
    const ledger = Ledger.create(path, { privateKey: TEST_KEY.privateKey, site: 'Насосна №4 🏭', clock: steppingClock() });
    const numbers = [0, -0, 1e21, 1e-7, 1.5e-9, 123456789.125, -273.15, 2 ** 53, 5e-324, 1.7976931348623157e308, 0.1 + 0.2];
    ledger.appendMany(
      numbers.map((newValue, i) =>
        setpoint({ newValue, reason: `\u0001 "quoted" \\ tab\t \u2028 \u007f 🔧 ${i}`, lowLimit: undefined, highLimit: undefined }),
      ),
    );
    expectSameReport(path);
  });
});
