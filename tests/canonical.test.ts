import { describe, expect, it } from 'vitest';
import { CanonicalizationError, canonicalize } from '../src/canonical.js';

describe('canonicalize', () => {
  it('sorts keys at every depth and drops whitespace', () => {
    expect(canonicalize({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null } })).toBe(
      '{"a":{"c":null,"d":[3,{"y":2,"z":1}]},"b":1}',
    );
  });

  it('is independent of insertion order', () => {
    expect(canonicalize({ x: 1, y: 2 })).toBe(canonicalize({ y: 2, x: 1 }));
  });

  it('sorts keys by UTF-16 code unit', () => {
    // U+1F600 starts with 0xD83D, which sorts before U+FB33 in UTF-16.
    expect(canonicalize({ '\uFB33': 1, '\u{1F600}': 2 })).toBe('{"\u{1F600}":2,"\uFB33":1}');
  });

  it('uses ECMAScript number formatting', () => {
    expect(canonicalize([1.0, 72.5, 1e21, 1e-7, -0, 0.000001])).toBe('[1,72.5,1e+21,1e-7,0,0.000001]');
  });

  it('round-trips through JSON.parse', () => {
    const value = { note: 'tab\t "quoted" \u0001 °C', list: [true, false, null] };
    expect(JSON.parse(canonicalize(value))).toEqual(value);
  });

  it.each([
    ['NaN', Number.NaN],
    ['Infinity', Infinity],
    ['undefined', undefined],
    ['nested undefined', { a: undefined }],
    ['bigint', 1n],
    ['Date', new Date(0)],
    ['unpaired surrogate', '\uD800'],
  ])('rejects %s', (_name, value) => {
    expect(() => canonicalize(value)).toThrow(CanonicalizationError);
  });
});
