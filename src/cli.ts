#!/usr/bin/env node
import { run } from './cli/run.js';
import type { Io } from './cli/io.js';

const io: Io = {
  out: (line) => process.stdout.write(`${line}\n`),
  err: (line) => process.stderr.write(`${line}\n`),
  readStdin: async () => {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
    return Buffer.concat(chunks).toString('utf8');
  },
  color: process.stdout.isTTY === true && !process.env['NO_COLOR'],
};

process.exitCode = await run(process.argv.slice(2), io);
