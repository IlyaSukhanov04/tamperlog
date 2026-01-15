import { canonicalize } from './canonical.js';
import { hashEntry, type LedgerEntry } from './entry.js';

/**
 * Ways to damage a copy of a ledger, for demos and for testing the verifier.
 * These work on text in memory and never touch a file.
 */
export const TAMPER_KINDS = ['edit', 'forge', 'delete', 'reorder', 'truncate'] as const;
export type TamperKind = (typeof TAMPER_KINDS)[number];

function alter(line: string): LedgerEntry {
  const entry = JSON.parse(line) as LedgerEntry;
  const { newValue } = entry.payload;
  if (typeof newValue === 'number') entry.payload['newValue'] = Number((newValue * 1.5 + 1).toFixed(2));
  else entry.actor = `${entry.actor}.altered`;
  return entry;
}

export function tamper(lines: readonly string[], kind: TamperKind, index: number): string[] {
  if (!Number.isInteger(index) || index < 0 || index >= lines.length) {
    throw new RangeError(`there is no entry #${index}; the ledger has ${lines.length} entries`);
  }
  const out = [...lines];
  switch (kind) {
    case 'edit':
      out[index] = canonicalize(alter(out[index]!));
      return out;
    case 'forge': {
      // A more careful attacker, who also recomputes the hash.
      const entry = alter(out[index]!);
      out[index] = canonicalize({ ...entry, hash: hashEntry(entry) });
      return out;
    }
    case 'delete':
      out.splice(index, 1);
      return out;
    case 'reorder': {
      const [line] = out.splice(index, 1);
      // Move it three places down, or up when it is near the end.
      out.splice(index + 3 <= out.length ? index + 3 : Math.max(0, index - 3), 0, line!);
      return out;
    }
    case 'truncate':
      return out.slice(0, index);
  }
}
