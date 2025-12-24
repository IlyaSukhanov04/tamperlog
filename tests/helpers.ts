import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach } from 'vitest';

const created: string[] = [];

afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Temporary directory that is removed after the current test. */
export function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tamperlog-'));
  created.push(dir);
  return dir;
}
