import { describe, expect, it } from 'vitest';

import { MAX_FORMATTING_PREFIX, MIN_SPLIT_BYTES, multilinePieces, splitStandalone, splitText, textBudget, utf8Bytes } from '../src/irc/split';
import { multilineChunks } from '../src/state';

describe('splitText', () => {
  it('keeps a text that fits, even an empty one', () => {
    expect(splitText('', 20)).toEqual(['']);
    expect(splitText('short', 5)).toEqual(['short']);
  });

  it('never returns a piece over maxBytes', () => {
    for (const max of [MIN_SPLIT_BYTES, 15, 17, 40]) {
      const text = 'ab \x04ff00ff,00ff00x 😀é \x0312,04y '.repeat(20);
      const pieces = splitText(text, max);
      expect(pieces.join('')).toBe(text);
      for (const p of pieces) expect(utf8Bytes(p)).toBeLessThanOrEqual(max);
    }
  });

  it('refuses a size that cannot hold every formatting code', () => {
    expect(() => splitText('x'.repeat(20), MIN_SPLIT_BYTES - 1)).toThrow(RangeError);
    expect(() => splitText('x'.repeat(20), Number.NaN)).toThrow(RangeError);
  });

  it('cuts after a space only when that leaves at least half a piece', () => {
    expect(splitText('a bcdefghijklmnopqrstuvwxyz', 14)).toEqual(['a bcdefghijklm', 'nopqrstuvwxyz']);
    expect(splitText('abcdefghij klmnopqrst', 14)).toEqual(['abcdefghij ', 'klmnopqrst']);
  });
});

describe('splitStandalone', () => {
  it('stays within maxBytes with the restored codes', () => {
    const text = `\x02\x1d\x1f\x1e\x11\x16\x0312,04\x04ff00ff,00ff00${'x'.repeat(300)}`;
    const pieces = splitStandalone(text, 100);
    expect(pieces.length).toBeGreaterThan(1);
    for (const p of pieces) expect(utf8Bytes(p)).toBeLessThanOrEqual(100);
    for (const p of pieces.slice(1)) expect(p.startsWith('\x02\x1d\x1f\x1e\x11\x16\x0312,04\x04ff00ff,00ff00')).toBe(true);
  });

  it('pads a colour so a following digit or comma stays text', () => {
    // The first piece is exactly `\x034` and twelve x: the next starts at the 5 (or comma).
    const size = 14 + MAX_FORMATTING_PREFIX;
    const digit = splitStandalone(`\x034${'x'.repeat(12)}${'5'.repeat(30)}`, size);
    expect(digit[1]!.startsWith('\x03045')).toBe(true);
    const comma = splitStandalone(`\x034${'x'.repeat(12)},${'5'.repeat(30)}`, size);
    expect(comma[1]!.startsWith('\x0304\x02\x02,5')).toBe(true);
  });

  it('tracks colour changes and resets', () => {
    const text = `\x0304,02a\x0305b\x03c\x02d\x0fe${'z'.repeat(60)}`;
    const pieces = splitStandalone(text, 20 + MAX_FORMATTING_PREFIX);
    // The cut falls after the reset: nothing to restore.
    expect(pieces[1]!.startsWith('z')).toBe(true);
    const kept = splitStandalone(`\x0304,02a\x0305b${'z'.repeat(60)}`, 20 + MAX_FORMATTING_PREFIX);
    expect(kept[1]!.startsWith('\x0305,02z')).toBe(true);
  });

  it('adds nothing to plain text', () => {
    expect(splitStandalone('y'.repeat(30), 14)).toEqual(splitText('y'.repeat(30), 14));
  });
});

describe('textBudget', () => {
  it('uses the known prefix, else USERLEN/HOSTLEN, else the longest one', () => {
    expect(textBudget({ nick: 'me', user: 'u', host: 'h' }, '#c')).toBe(512 - `:me!u@h PRIVMSG #c :\r\n`.length);
    expect(textBudget({ nick: 'me', userLen: 9, hostLen: 64 }, '#c')).toBe(512 - `:me!~${'u'.repeat(9)}@${'h'.repeat(64)} PRIVMSG #c :\r\n`.length);
    expect(textBudget({ nick: 'me' }, '#c')).toBe(512 - `:me!~${'u'.repeat(10)}@${'h'.repeat(253)} PRIVMSG #c :\r\n`.length);
  });
});

describe('multiline helpers', () => {
  it('marks every piece after a line\'s first as concat', () => {
    expect(multilinePieces(['', 'abcdefghijklmnopqrst'], 14)).toEqual([
      { text: ' ', concat: false },
      { text: 'abcdefghijklmn', concat: false },
      { text: 'opqrst', concat: true },
    ]);
  });

  it('counts no line break before a concat piece', () => {
    const pieces = [
      { text: 'aa', concat: false },
      { text: 'bb', concat: true },
      { text: 'cc', concat: false },
    ];
    expect(multilineChunks(pieces, { maxBytes: 7, maxLines: 10 })).toEqual([pieces]);
    expect(multilineChunks(pieces, { maxBytes: 6, maxLines: 10 })).toEqual([pieces.slice(0, 2), [pieces[2]]]);
  });
});
