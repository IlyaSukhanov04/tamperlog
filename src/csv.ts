import type { KeyObject } from 'node:crypto';
import type { Anomaly } from './anomalies.js';
import { selectRecords, type ExportFilter, type ExportOptions, type LedgerSummary } from './bundle.js';
import { canonicalize } from './canonical.js';
import { hashObject, sha256Hex } from './hash.js';
import { decodePublicKey, encodePublicKey, keyIdOf, publicKeyOf, signDigest, verifyDigest } from './keys.js';
import { isPlainObject } from './schema.js';

export const CSV_MANIFEST_FORMAT = 'tamperlog.csv-manifest/v1';
const CSV_DOMAIN = 'tamperlog/csv-manifest/v1';

/** A CSV file has no room for a signature, so it travels with this signed manifest. */
export interface CsvManifest {
  format: typeof CSV_MANIFEST_FORMAT;
  generatedAt: string;
  csvSha256: string;
  rowCount: number;
  publicKey: string;
  keyId: string;
  ledger: LedgerSummary;
  filter: ExportFilter;
  anomalies: Anomaly[];
  signature: string;
}

export const manifestPath = (csvPath: string): string => `${csvPath}.manifest.json`;

/** Quote a cell for RFC 4180. */
export function csvCell(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

/** Stop spreadsheets from running free text as a formula. */
export function plainText(value: string): string {
  return /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
}

const COLUMNS = ['index', 'timestamp', 'type', 'actor', 'source', 'payload', 'anomalies', 'prevHash', 'hash', 'signature'];

export function createCsvExport(text: string, options: ExportOptions): { csv: string; manifest: CsvManifest } {
  const { records, ...selection } = selectRecords(text, options);
  const rows = records.map(({ entry }) => {
    const rules = new Set(selection.anomalies.filter((a) => a.indices.includes(entry.index)).map((a) => a.rule));
    return [
      String(entry.index),
      entry.timestamp,
      plainText(entry.type),
      plainText(entry.actor),
      plainText(entry.source),
      canonicalize(entry.payload),
      [...rules].join(' '),
      entry.prevHash,
      entry.hash,
      entry.signature,
    ];
  });
  const csv = [COLUMNS, ...rows].map((row) => `${row.map(csvCell).join(',')}\r\n`).join('');

  const publicKey = publicKeyOf(options.privateKey);
  const body = {
    format: CSV_MANIFEST_FORMAT,
    generatedAt: (options.now ?? new Date()).toISOString(),
    csvSha256: sha256Hex(csv),
    rowCount: rows.length,
    publicKey: encodePublicKey(publicKey),
    keyId: keyIdOf(publicKey),
    ...selection,
  } as const;
  return {
    csv,
    manifest: { ...body, signature: signDigest(CSV_DOMAIN, hashObject(CSV_DOMAIN, body), options.privateKey) },
  };
}

/** Problems found in a CSV export; an empty list means it is authentic. */
export function verifyCsvExport(csv: string | Uint8Array, manifestText: string, trustedKey?: KeyObject): string[] {
  try {
    const manifest: unknown = JSON.parse(manifestText);
    if (!isPlainObject(manifest) || manifest['format'] !== CSV_MANIFEST_FORMAT) {
      return [`not a ${CSV_MANIFEST_FORMAT} file`];
    }
    const { signature, ...body } = manifest as unknown as CsvManifest;
    const publicKey = trustedKey ?? decodePublicKey(body.publicKey);
    const problems: string[] = [];
    if (body.keyId !== keyIdOf(publicKey)) {
      problems.push(`the manifest is signed with key ${body.keyId}, expected ${keyIdOf(publicKey)}`);
    }
    if (!verifyDigest(CSV_DOMAIN, hashObject(CSV_DOMAIN, body), signature, publicKey)) {
      problems.push('the manifest signature is invalid');
    }
    if (sha256Hex(csv) !== body.csvSha256) problems.push('the CSV file was changed after it was exported');
    if (!body.ledger.ok) problems.push('the ledger did not verify when the file was exported');
    return problems;
  } catch (error) {
    return [`unreadable manifest: ${(error as Error).message}`];
  }
}
