import { describe, expect, it } from 'vitest';

import { MAX_FORMATTING_PREFIX, MIN_SPLIT_BYTES, multilinePieces, splitStandalone, splitText, textBudget, utf8Bytes } from '../src/irc/split';
import { multilineChunks } from '../src/state';
import { styleRuns } from '../src/ui/format';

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
    // A hex foreground replaces the numeric one and keeps its background.
    const text = `\x02\x1d\x1f\x1e\x11\x16\x0312,04\x04ff00ff${'x'.repeat(300)}`;
    const pieces = splitStandalone(text, 100);
    expect(pieces.length).toBeGreaterThan(1);
    for (const p of pieces) expect(utf8Bytes(p)).toBeLessThanOrEqual(100);
    for (const p of pieces.slice(1)) expect(p.startsWith('\x02\x1d\x1f\x1e\x11\x16\x0399,04\x04ff00ff')).toBe(true);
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

/** The style each visible character is shown in, rendered as one text. */
function styles(text: string): string[] {
  return styleRuns(text).flatMap((run) => [...run.text].map(() => JSON.stringify(run.style)));
}

/** The same, with each piece rendered as a message of its own. */
function stylesApart(pieces: readonly string[]): string[] {
  return pieces.flatMap(styles);
}

describe('formatting across pieces', () => {
  it('keeps the colours reverse swapped, whichever came first', () => {
    for (const text of [`\x0304,09\x16${'x'.repeat(600)}`, `\x16\x0304,09${'x'.repeat(600)}`, `\x0304\x16${'x'.repeat(600)}`]) {
      const pieces = splitStandalone(text, 300);
      expect(pieces.length).toBeGreaterThan(1);
      expect(stylesApart(pieces)).toEqual(styles(text));
    }
  });

  it('restores formatting for the rest of a line that starts a new batch', () => {
    const text = `\x02${'x'.repeat(5000)}`;
    const chunks = multilineChunks(multilinePieces([text], 400), { maxBytes: 4096, maxLines: 100 });
    expect(chunks.length).toBe(2);
    // Each batch is a message of its own: shown as one text, it keeps the bold.
    const shown = chunks.map((chunk) => chunk.map((p) => p.text).join(''));
    expect(stylesApart(shown)).toEqual(styles(text));
    for (const chunk of chunks) for (const piece of chunk) expect(utf8Bytes(piece.text)).toBeLessThanOrEqual(400);
    expect(chunks.every((chunk) => utf8Bytes(chunk.map((p) => p.text).join('')) <= 4096)).toBe(true);
  });

  it('carries formatting over a line break where a new batch begins', () => {
    const lines = [`\x02\x0304${'a'.repeat(300)}`, 'b'.repeat(300), 'c'.repeat(300)];
    const chunks = multilineChunks(multilinePieces(lines, 400), { maxBytes: 400, maxLines: 100 });
    expect(chunks.length).toBe(3);
    // Each batch a message of its own (its lines joined by line breaks).
    const shown = chunks.map((chunk) => chunk.map((p) => p.text).join('\n'));
    // The style of each character other than a line break.
    const visible = (text: string) => styleRuns(text).flatMap((run) => [...run.text].filter((ch) => ch !== '\n').map(() => JSON.stringify(run.style)));
    expect(shown.flatMap(visible)).toEqual(visible(lines.join('\n')));
    for (const chunk of chunks) expect(utf8Bytes(chunk.map((p) => p.text).join('\n'))).toBeLessThanOrEqual(400);
  });

  it('leaves unformatted text as it is', () => {
    const pieces = multilinePieces(['plain', 'x'.repeat(500)], 400);
    expect(pieces.every((p) => p.restore === undefined)).toBe(true);
    expect(pieces.map((p) => p.text).join('')).toBe(`plain${'x'.repeat(500)}`);
  });

  it('restores a hex colour without showing its code as text', () => {
    const lines = ['\x04FF0000a', 'b'];
    const shown = multilinePieces(lines, 400).map((p) => (p.restore ?? '') + p.text);
    const text = (t: string) => styleRuns(t).map((run) => run.text).join('');
    expect(shown.map(text)).toEqual(['a', 'b']);
  });

  it('does not throw when a long target leaves no room to restore formatting', () => {
    // A 34-byte budget: too small for the codes and a piece of text.
    const pieces = multilinePieces(['\x02a', 'b'.repeat(20)], 34);
    for (const p of pieces) expect(utf8Bytes((p.restore ?? '') + p.text)).toBeLessThanOrEqual(34);
    expect(pieces.map((p) => p.text).join('')).toBe(`\x02a${'b'.repeat(20)}`);
  });

  it('reads hex and numeric colours as one colour state, as the renderer does', () => {
    const fg = (t: string) => styleRuns(t).at(-1)!.style.fg;
    // A bare hex code ends the numeric colour; a hex foreground replaces it.
    expect(fg('\x0304red\x04plain')).toBeNull();
    expect(fg('\x0304red\x040000FFblue')).toBeNull();
    expect(styleRuns('\x0304,02a\x040000FFb').at(-1)!.style.bg).toBe(2);
    // So nothing of the numeric colour is restored after them.
    for (const text of ['\x0304red\x04plain', '\x0304red\x040000FFblue']) {
      const shown = multilinePieces([text, 'next'], 400).map((p) => (p.restore ?? '') + p.text);
      expect(styleRuns(shown[1]!).at(-1)!.style.fg).toBeNull();
    }
  });

  it('keeps the colours reverse swapped when numeric and hex colours are mixed', () => {
    // A numeric background under a hex foreground, swapped: foreground 02 (or 05).
    for (const text of [`\x0304,02a\x040000FFb\x16${'x'.repeat(600)}`, `\x16\x040000FF,00FF00a\x0305b\x16${'x'.repeat(600)}`, `\x040000FF,00FF00a\x16${'x'.repeat(600)}`]) {
      const pieces = splitStandalone(text, 300);
      expect(pieces.length).toBeGreaterThan(1);
      expect(stylesApart(pieces)).toEqual(styles(text));
    }
    const lines = ['\x0304,05\x04abcdef\x16a', 'Z'];
    const shown = multilinePieces(lines, 400).map((p) => (p.restore ?? '') + p.text);
    expect(styleRuns(shown[1]!).at(-1)!.style.fg).toBe(5);
    expect(styleRuns(lines.join('')).at(-1)!.style.fg).toBe(5);
  });
});

