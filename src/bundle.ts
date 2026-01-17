import type { KeyObject } from 'node:crypto';
import { detectAnomalies, type Anomaly, type AnomalyConfig } from './anomalies.js';
import type { Checkpoint } from './checkpoint.js';
import { hashEntry, verifyEntrySignature, type LedgerEntry } from './entry.js';
import { hashObject } from './hash.js';
import { decodePublicKey, encodePublicKey, keyIdOf, publicKeyOf, signDigest, verifyDigest } from './keys.js';
import { MerkleTree, verifyInclusion, type ProofStep } from './merkle.js';
import { isPlainObject } from './schema.js';
import { verifyLedger, type Issue } from './verify.js';

export const BUNDLE_FORMAT = 'tamperlog.bundle/v1';
const BUNDLE_DOMAIN = 'tamperlog/bundle/v1';

export interface ExportFilter {
  types?: string[];
  /** Inclusive ISO timestamps. */
  from?: string;
  to?: string;
}

/** Everything a bundle says about the ledger it was cut from. */
export interface LedgerSummary {
  ledgerId: string | null;
  site: string | null;
  entryCount: number;
  headHash: string;
  merkleRoot: string;
  ok: boolean;
  issues: Issue[];
}

export interface BundleRecord {
  entry: LedgerEntry;
  /** Path from the entry to `ledger.merkleRoot`. */
  proof: ProofStep[];
}

export interface Bundle {
  format: typeof BUNDLE_FORMAT;
  generatedAt: string;
  publicKey: string;
  keyId: string;
  ledger: LedgerSummary;
  filter: ExportFilter;
  anomalies: Anomaly[];
  records: BundleRecord[];
  signature: string;
}

export interface ExportOptions {
  privateKey: KeyObject;
  checkpoint?: Checkpoint | 'unreadable' | null;
  filter?: ExportFilter;
  anomalyConfig?: Partial<AnomalyConfig>;
  now?: Date;
  /** Export a ledger that fails verification. The bundle records the failures. */
  allowBroken?: boolean;
}

export interface Selection {
  ledger: LedgerSummary;
  filter: ExportFilter;
  anomalies: Anomaly[];
  records: BundleRecord[];
}

/** Verify a ledger and pick the entries a bundle should hold. */
export function selectRecords(text: string, options: ExportOptions): Selection {
  const report = verifyLedger(text, {
    publicKey: publicKeyOf(options.privateKey),
    checkpoint: options.checkpoint ?? null,
  });
  if (!report.ok && !options.allowBroken) {
    const first = report.issues.find((issue) => issue.severity === 'error')!;
    throw new Error(`the ledger does not verify (${first.code}: ${first.message}); nothing was exported`);
  }

  const filter = options.filter ?? {};
  const all = report.entries.flatMap((status) => (status.entry ? [status.entry] : []));
  const tree = new MerkleTree(all.map((entry) => entry.hash));
  const from = filter.from === undefined ? -Infinity : Date.parse(filter.from);
  const to = filter.to === undefined ? Infinity : Date.parse(filter.to);

  const records = all.flatMap((entry, position) => {
    const at = Date.parse(entry.timestamp);
    if (at < from || at > to || (filter.types && !filter.types.includes(entry.type))) return [];
    return [{ entry, proof: tree.proof(position) }];
  });
  // Rules need the whole ledger for context, but report only on what is exported.
  const exported = new Set(records.map((record) => record.entry.index));
  const intact = report.entries.flatMap((s) => (s.entry && s.hashOk && s.signatureOk ? [s.entry] : []));
  const anomalies = detectAnomalies(intact, options.anomalyConfig).filter((a) => a.indices.some((i) => exported.has(i)));

  const { ledgerId, site, entryCount, headHash, merkleRoot, ok, issues } = report;
  return { ledger: { ledgerId, site, entryCount, headHash, merkleRoot, ok, issues }, filter, anomalies, records };
}

export function createBundle(text: string, options: ExportOptions): Bundle {
  const publicKey = publicKeyOf(options.privateKey);
  const body = {
    format: BUNDLE_FORMAT,
    generatedAt: (options.now ?? new Date()).toISOString(),
    publicKey: encodePublicKey(publicKey),
    keyId: keyIdOf(publicKey),
    ...selectRecords(text, options),
  } as const;
  return { ...body, signature: signDigest(BUNDLE_DOMAIN, hashObject(BUNDLE_DOMAIN, body), options.privateKey) };
}

export interface BundleCheck {
  ok: boolean;
  keyId: string | null;
  recordCount: number;
  problems: string[];
}

/** Check a bundle without the ledger it came from. */
export function verifyBundle(text: string, trustedKey?: KeyObject): BundleCheck {
  const failed = (problem: string): BundleCheck => ({ ok: false, keyId: null, recordCount: 0, problems: [problem] });
  try {
    const bundle: unknown = JSON.parse(text);
    if (!isPlainObject(bundle) || bundle['format'] !== BUNDLE_FORMAT) return failed(`not a ${BUNDLE_FORMAT} file`);
    const { signature, ...body } = bundle as unknown as Bundle;
    const publicKey = trustedKey ?? decodePublicKey(body.publicKey);
    const keyId = keyIdOf(publicKey);

    const problems: string[] = [];
    if (body.keyId !== keyId) problems.push(`the bundle is signed with key ${body.keyId}, expected ${keyId}`);
    if (!verifyDigest(BUNDLE_DOMAIN, hashObject(BUNDLE_DOMAIN, body), signature, publicKey)) {
      problems.push('the bundle signature is invalid');
    }
    if (!body.ledger.ok) problems.push('the ledger did not verify when the bundle was made');
    for (const { entry, proof } of body.records) {
      if (hashEntry(entry) !== entry.hash) problems.push(`entry #${entry.index}: content does not match its hash`);
      else if (!verifyEntrySignature(entry, publicKey)) problems.push(`entry #${entry.index}: signature is invalid`);
      if (!verifyInclusion(entry.hash, proof, body.ledger.merkleRoot)) {
        problems.push(`entry #${entry.index}: not part of the ledger with this Merkle root`);
      }
    }
    return { ok: problems.length === 0, keyId, recordCount: body.records.length, problems };
  } catch (error) {
    return failed(`unreadable bundle: ${(error as Error).message}`);
  }
}
