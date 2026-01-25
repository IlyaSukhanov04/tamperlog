import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';
import { readCheckpoint } from '../src/checkpoint.js';
import { loadPublicKey } from '../src/keys.js';
import { verifyLedger } from '../src/verify.js';

const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

it('still verifies a ledger written by an earlier version', () => {
  const path = fixture('shift.jsonl');
  const report = verifyLedger(readFileSync(path, 'utf8'), {
    publicKey: loadPublicKey(fixture('shift.pub')),
    checkpoint: readCheckpoint(path),
  });
  expect(report.issues).toEqual([]);
  expect(report).toMatchObject({ ok: true, entryCount: 31, keySource: 'pinned' });
});
