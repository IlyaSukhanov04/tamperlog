import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { sha256Hex } from '../src/hash.js';
import { EMPTY_ROOT, MerkleAccumulator, merkleRoot, MerkleTree, verifyInclusion } from '../src/merkle.js';

const leaves = (n: number) => Array.from({ length: n }, (_, i) => sha256Hex(`entry ${i}`));

/** Straight transcription of the recursive definition in RFC 6962, section 2.1. */
function referenceRoot(hashes: string[]): Buffer {
  const h = (...parts: Uint8Array[]) => createHash('sha256').update(Buffer.concat(parts)).digest();
  if (hashes.length === 1) return h(Buffer.of(0), Buffer.from(hashes[0]!, 'hex'));
  let k = 1;
  while (k * 2 < hashes.length) k *= 2;
  return h(Buffer.of(1), referenceRoot(hashes.slice(0, k)), referenceRoot(hashes.slice(k)));
}

describe('merkle tree', () => {
  it('matches the RFC 6962 definition for sizes 1 to 40', () => {
    for (let n = 1; n <= 40; n++) {
      expect(merkleRoot(leaves(n))).toBe(referenceRoot(leaves(n)).toString('hex'));
    }
  });

  it('has a defined root for the empty tree', () => {
    expect(merkleRoot([])).toBe(EMPTY_ROOT);
  });

  it('can be extended one entry at a time', () => {
    const tree = new MerkleAccumulator();
    leaves(13).forEach((leaf, i) => {
      tree.append(leaf);
      expect(tree.size).toBe(i + 1);
      expect(tree.root()).toBe(merkleRoot(leaves(i + 1)));
    });
  });

  it('proves inclusion of every entry', () => {
    for (const n of [1, 2, 3, 7, 8, 21]) {
      const hashes = leaves(n);
      const root = merkleRoot(hashes);
      const tree = new MerkleTree(hashes);
      hashes.forEach((hash, i) => {
        expect(verifyInclusion(hash, tree.proof(i), root)).toBe(true);
      });
    }
  });

  it('rejects a proof for another entry or root', () => {
    const hashes = leaves(9);
    const proof = new MerkleTree(hashes).proof(4);
    expect(verifyInclusion(hashes[5]!, proof, merkleRoot(hashes))).toBe(false);
    expect(verifyInclusion(hashes[4]!, proof, merkleRoot(leaves(10)))).toBe(false);
    expect(() => new MerkleTree(hashes).proof(9)).toThrow(RangeError);
  });
});
