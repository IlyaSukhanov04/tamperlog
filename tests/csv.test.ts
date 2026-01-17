import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { readCheckpoint } from '../src/checkpoint.js';
import { createCsvExport, csvCell, plainText, verifyCsvExport } from '../src/csv.js';
import { generateKeyPair } from '../src/keys.js';
import { createSimulatedLedger } from '../src/simulate.js';
import { tempDir, TEST_KEY } from './helpers.js';

const path = join(tempDir(), 'shift.jsonl');
createSimulatedLedger(path, TEST_KEY.privateKey, { events: 25, incidents: ['jump'] });
const text = readFileSync(path, 'utf8');
const options = { privateKey: TEST_KEY.privateKey, checkpoint: readCheckpoint(path) };

describe('CSV export', () => {
  it('writes one row per entry and marks anomalies', () => {
    const { csv, manifest } = createCsvExport(text, options);
    const rows = csv.trimEnd().split('\r\n');
    expect(rows[0]).toBe('index,timestamp,type,actor,source,payload,anomalies,prevHash,hash,signature');
    expect(rows).toHaveLength(manifest.rowCount + 1);
    expect(manifest.rowCount).toBe(text.trimEnd().split('\n').length);
    expect(rows.filter((row) => row.includes('SETPOINT_OUT_OF_BAND'))).toHaveLength(1);
  });

  it('is authenticated by its manifest', () => {
    const { csv, manifest } = createCsvExport(text, options);
    const file = JSON.stringify(manifest);
    expect(verifyCsvExport(csv, file, TEST_KEY.publicKey)).toEqual([]);
    expect(verifyCsvExport(csv.replace('op.reyes', 'op.other'), file)).toEqual([
      'the CSV file was changed after it was exported',
    ]);
    expect(verifyCsvExport(csv, JSON.stringify({ ...manifest, rowCount: 1 }))).toEqual([
      'the manifest signature is invalid',
    ]);
    expect(verifyCsvExport(csv, file, generateKeyPair().publicKey)[0]).toMatch(/signed with key/);
    expect(verifyCsvExport(csv, '{}')[0]).toMatch(/^not a/);
    expect(verifyCsvExport(csv, '{')[0]).toMatch(/^unreadable/);
  });

  it('quotes cells and neutralises formulas', () => {
    expect(csvCell('plain')).toBe('plain');
    expect(csvCell('a "b", c')).toBe('"a ""b"", c"');
    expect(plainText('op.reyes')).toBe('op.reyes');
    expect(plainText('=HYPERLINK("http://x")')).toBe('\'=HYPERLINK("http://x")');
    expect(plainText('-1+1')).toBe("'-1+1");
  });
});
