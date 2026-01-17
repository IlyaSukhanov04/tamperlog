/** Everything a command needs from the outside, so tests can stand in for a terminal. */
export interface Io {
  out(line: string): void;
  err(line: string): void;
  readStdin(): Promise<string>;
  color: boolean;
}

const CODES = { red: 31, green: 32, yellow: 33, cyan: 36, dim: 2, bold: 1 } as const;

export type Paint = (style: keyof typeof CODES, text: string) => string;

export const painter =
  (io: Io): Paint =>
  (style, text) =>
    io.color ? `\u001b[${CODES[style]}m${text}\u001b[0m` : text;

/** Ledger text can come from an attacker, so control characters must not reach the terminal. */
export const printable = (text: string): string =>
  text.replace(/[\u0000-\u001f\u007f-\u009f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
