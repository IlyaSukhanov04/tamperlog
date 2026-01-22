import { createDashboard, listen } from '../server.js';
import { EXIT, ledgerOption, ledgerPath, readText, UsageError, type Command } from './command.js';
import { painter } from './io.js';
import { pinnedKey, pubkeyOption } from './verify.js';

const DEFAULT_PORT = 4173;

export const serve: Command = {
  name: 'serve',
  summary: 'Open a read-only web dashboard for a ledger on this machine.',
  positional: 'ledger',
  options: {
    ...ledgerOption,
    ...pubkeyOption,
    port: { type: 'string', value: 'n', help: `port on 127.0.0.1, 0 picks a free one (default: ${DEFAULT_PORT})` },
  },
  async run(args, io) {
    const path = ledgerPath(args);
    readText(path); // fail now rather than on the first request
    const port = args.number('port', 0) ?? DEFAULT_PORT;
    if (port > 65_535) throw new UsageError('--port must be at most 65535');

    const server = createDashboard({ ledgerPath: path, ...pinnedKey(args) });
    let address: string;
    try {
      address = await listen(server, port);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EADDRINUSE') throw error;
      throw new UsageError(`port ${port} is in use; choose another with --port`);
    }
    io.out(`${painter(io)('green', '✔')} ${path} at ${painter(io)('cyan', address)}`);
    io.out('  press Ctrl+C to stop');
    await new Promise<void>((resolve) => {
      server.once('close', resolve);
      process.once('SIGINT', () => {
        server.close();
        server.closeAllConnections();
      });
    });
    return EXIT.ok;
  },
};
