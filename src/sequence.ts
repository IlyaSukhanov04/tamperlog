import type { EntryStatus } from './verify.js';

/**
 * Work out which ledger position each line belongs to, even when the file was
 * cut up. Entries that verify are taken at their word. Everything else is
 * placed by following hash links from those, then by its neighbours, because
 * an index inside a damaged entry may itself be a lie.
 */
export function resolvePositions(statuses: readonly EntryStatus[], isTrusted: (s: EntryStatus) => boolean): void {
  const taken = new Set<number>();
  const byHash = new Map<string, EntryStatus[]>();
  const byPrevHash = new Map<string, EntryStatus[]>();
  const queue: EntryStatus[] = [];

  const add = (map: Map<string, EntryStatus[]>, key: string, status: EntryStatus) => {
    const list = map.get(key);
    if (list) list.push(status);
    else map.set(key, [status]);
  };
  const place = (status: EntryStatus, index: number) => {
    status.index = index;
    taken.add(index);
    queue.push(status);
  };

  for (const status of statuses) {
    status.index = null;
    if (!status.entry) continue;
    if (isTrusted(status)) {
      place(status, status.entry.index);
    } else {
      add(byHash, status.entry.hash, status);
      add(byPrevHash, status.entry.prevHash, status);
    }
  }

  // `queue` grows while we walk it, so whole runs of damaged entries resolve.
  for (const status of queue) {
    const { hash, prevHash } = status.entry!;
    const index = status.index!;
    for (const next of byPrevHash.get(hash) ?? []) if (next.index === null) place(next, index + 1);
    byPrevHash.delete(hash);
    if (index > 0) {
      for (const before of byHash.get(prevHash) ?? []) if (before.index === null) place(before, index - 1);
      byHash.delete(prevHash);
    }
  }

  statuses.forEach((status, i) => {
    if (status.index !== null) return;
    const before = i === 0 ? -1 : (statuses[i - 1]!.index ?? null);
    const after = statuses[i + 1]?.index ?? null;
    if (before !== null && !taken.has(before + 1)) status.index = before + 1;
    else if (after !== null && after > 0 && !taken.has(after - 1)) status.index = after - 1;
    if (status.index !== null) taken.add(status.index);
  });
}

/** Positions of one longest strictly increasing subsequence. */
function longestIncreasing(values: readonly number[]): Set<number> {
  const tails: number[] = [];
  const parent: number[] = [];
  values.forEach((value, i) => {
    let low = 0;
    let high = tails.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (values[tails[middle]!]! < value) low = middle + 1;
      else high = middle;
    }
    parent[i] = low > 0 ? tails[low - 1]! : -1;
    tails[low] = i;
  });
  const kept = new Set<number>();
  for (let i = tails.at(-1) ?? -1; i >= 0; i = parent[i]!) kept.add(i);
  return kept;
}

export interface SequenceFindings {
  /** The status that represents each ledger index. */
  byIndex: Map<number, EntryStatus>;
  duplicates: EntryStatus[];
  /** The fewest entries that have to move to restore the order. */
  moved: EntryStatus[];
  /** Inclusive ranges of indices that are gone. */
  missing: { from: number; to: number }[];
}

export function analyseSequence(
  statuses: readonly EntryStatus[],
  isTrusted: (s: EntryStatus) => boolean,
): SequenceFindings {
  const byIndex = new Map<number, EntryStatus>();
  for (const status of statuses) {
    if (status.index === null) continue;
    const current = byIndex.get(status.index);
    if (!current || (!isTrusted(current) && isTrusted(status))) byIndex.set(status.index, status);
  }

  const placed = statuses.filter((s) => s.index !== null);
  const originals = placed.filter((s) => byIndex.get(s.index!) === s);
  const inOrder = longestIncreasing(originals.map((s) => s.index!));

  const missing: SequenceFindings['missing'] = [];
  let expected = 0;
  for (const index of [...byIndex.keys()].sort((a, b) => a - b)) {
    if (index > expected) missing.push({ from: expected, to: index - 1 });
    expected = index + 1;
  }

  return {
    byIndex,
    duplicates: placed.filter((s) => byIndex.get(s.index!) !== s),
    moved: originals.filter((_, i) => !inOrder.has(i)),
    missing,
  };
}
