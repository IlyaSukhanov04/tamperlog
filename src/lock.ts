import { closeSync, openSync, readFileSync, rmSync, writeSync } from 'node:fs';

const sleep = (ms: number): void => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

/**
 * Retry a file operation that Windows refuses while another process has the
 * file open for a moment. Other errors are thrown right away.
 */
export function retryWhileBusy<T>(fn: () => T, timeoutMs = 2_000): T {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      return fn();
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? '';
      if (!['EPERM', 'EBUSY', 'EACCES'].includes(code) || Date.now() >= deadline) throw error;
      sleep(10);
    }
  }
}

/**
 * Run `fn` while holding an exclusive lock file, so two processes can never
 * write the same index. A lock left behind by a crash is reported, not stolen.
 */
export function withLock<T>(lockPath: string, fn: () => T, timeoutMs = 5_000): T {
  const deadline = Date.now() + timeoutMs;
  let fd: number;
  for (;;) {
    try {
      fd = openSync(lockPath, 'wx');
      break;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? '';
      // Windows answers EPERM or EBUSY while another process is deleting the file.
      if (!['EEXIST', 'EPERM', 'EBUSY'].includes(code)) throw error;
      if (Date.now() >= deadline) {
        let owner = 'unknown';
        try {
          owner = readFileSync(lockPath, 'utf8').trim() || owner;
        } catch {
          // The lock may have gone away in the meantime.
        }
        throw new Error(
          `could not lock the ledger within ${timeoutMs} ms (${lockPath}, held by pid ${owner}). ` +
            'Delete the lock file if that process is no longer running.',
        );
      }
      sleep(15);
    }
  }
  try {
    writeSync(fd, `${process.pid}\n`);
    return fn();
  } finally {
    closeSync(fd);
    rmSync(lockPath, { force: true });
  }
}
