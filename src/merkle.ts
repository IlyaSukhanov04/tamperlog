import { createHash } from 'node:crypto';

/**
 * RFC 6962 style Merkle tree over entry hashes. Leaves and inner nodes use
 * different prefixes so an inner node can never be passed off as a leaf.
 */

const leafHash = (entryHash: string): Buffer =>
  createHash('sha256').update(Buffer.of(0x00)).update(Buffer.from(entryHash, 'hex')).digest();

const nodeHash = (left: Buffer, right: Buffer): Buffer =>
  createHash('sha256').update(Buffer.of(0x01)).update(left).update(right).digest();

/** Root of the tree with no leaves. */
export const EMPTY_ROOT = createHash('sha256').digest('hex');

/** Keeps only the O(log n) complete subtrees needed to extend the tree. */
export class MerkleAccumulator {
  #peaks: { size: number; hash: Buffer }[] = [];
  #size = 0;

  get size(): number {
    return this.#size;
  }

  append(entryHash: string): void {
    let node = { size: 1, hash: leafHash(entryHash) };
    for (let last = this.#peaks.at(-1); last?.size === node.size; last = this.#peaks.at(-1)) {
      this.#peaks.pop();
      node = { size: node.size * 2, hash: nodeHash(last.hash, node.hash) };
    }
    this.#peaks.push(node);
    this.#size += 1;
  }

  root(): string {
    const last = this.#peaks.at(-1);
    if (!last) return EMPTY_ROOT;
    return this.#peaks
      .slice(0, -1)
      .reduceRight((acc, peak) => nodeHash(peak.hash, acc), last.hash)
      .toString('hex');
  }
}

export function merkleRoot(entryHashes: Iterable<string>): string {
  const tree = new MerkleAccumulator();
  for (const hash of entryHashes) tree.append(hash);
  return tree.root();
}

export interface ProofStep {
  side: 'left' | 'right';
  hash: string;
}

/** Sibling hashes that connect one entry to the root. */
export function inclusionProof(entryHashes: readonly string[], index: number): ProofStep[] {
  if (!Number.isInteger(index) || index < 0 || index >= entryHashes.length) {
    throw new RangeError(`entry ${index} is outside a tree of ${entryHashes.length}`);
  }
  const steps: ProofStep[] = [];
  let level = entryHashes.map(leafHash);
  let position = index;
  while (level.length > 1) {
    const sibling = level[position ^ 1];
    // The last node of an odd level has no sibling and moves up unchanged.
    if (sibling) steps.push({ side: position % 2 === 0 ? 'right' : 'left', hash: sibling.toString('hex') });
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1];
      next.push(right ? nodeHash(left, right) : left);
    }
    level = next;
    position >>= 1;
  }
  return steps;
}

export function verifyInclusion(entryHash: string, proof: readonly ProofStep[], root: string): boolean {
  let node = leafHash(entryHash);
  for (const step of proof) {
    const sibling = Buffer.from(step.hash, 'hex');
    node = step.side === 'left' ? nodeHash(sibling, node) : nodeHash(node, sibling);
  }
  return node.toString('hex') === root;
}
