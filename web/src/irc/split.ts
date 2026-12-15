/**
 * Splitting outgoing text to fit IRC's line limits.
 *
 * A relayed message is limited to 512 bytes (RFC 1459), counting the
 * `:nick!user@host PRIVMSG target :` prefix the server puts in front of it
 * and the closing CRLF. Text longer than that is cut into pieces: on UTF-8
 * code point boundaries, at a space where one is near, and never inside a
 * formatting code (a colour code keeps its digits).
 */

/** RFC 1459's line, CRLF included. */
export const IRC_LINE_BYTES = 512;
/** USERLEN to assume when the server names none (a `~` ident included). */
const DEFAULT_USERLEN = 11;
/** HOSTLEN to assume when the server names none: the longest DNS name, so
 * an unknown host is never underestimated. (The welcome usually names the
 * real host before anything is sent.) */
const DEFAULT_HOSTLEN = 253;
/** `\x01ACTION ` and the closing `\x01` around a `/me` text. */
export const ACTION_OVERHEAD = 9;

const encoder = new TextEncoder();

export function utf8Bytes(text: string): number {
  return encoder.encode(text).length;
}

/** What the server will put in front of our message, as far as we know it. */
export interface Prefix {
  nick: string;
  /** Our username (ident) as the server shows it, when known. */
  user?: string | undefined;
  /** Our host as the server shows it, when known. */
  host?: string | undefined;
  /** ISUPPORT USERLEN / HOSTLEN, for the upper bound when unknown. */
  userLen?: number | undefined;
  hostLen?: number | undefined;
}

/** The bytes left for the text of `command target :text` sent by us. */
export function textBudget(prefix: Prefix, target: string, command = 'PRIVMSG'): number {
  // An unknown ident may gain a `~` beyond USERLEN.
  const user = prefix.user ? utf8Bytes(prefix.user) : prefix.userLen !== undefined ? prefix.userLen + 1 : DEFAULT_USERLEN;
  const host = prefix.host ? utf8Bytes(prefix.host) : (prefix.hostLen ?? DEFAULT_HOSTLEN);
  // `:` nick `!` user `@` host ` ` command ` ` target ` :` … CRLF
  const fixed = 1 + utf8Bytes(prefix.nick) + 1 + user + 1 + host + 1 + command.length + 1 + utf8Bytes(target) + 2 + 2;
  return IRC_LINE_BYTES - fixed;
}

/** The longest atom: `\x04RRGGBB,RRGGBB`. A smaller piece size cannot
 * keep every formatting code whole. */
export const MIN_SPLIT_BYTES = 14;

/** A formatting code with its parameters, or one code point. */
const ATOM = /\x03(?:\d{1,2}(?:,\d{1,2})?)?|\x04(?:[0-9a-fA-F]{6}(?:,[0-9a-fA-F]{6})?)?|[\s\S]/gu;

/**
 * Cut `text` into pieces of at most `maxBytes` UTF-8 bytes each, which
 * joined together give back `text` exactly. A cut goes after the last space
 * that fits (so the space ends the earlier piece), else after the last code
 * point that fits; never inside a formatting code. An empty text is one
 * empty piece. A `maxBytes` below `MIN_SPLIT_BYTES` is refused for a text
 * that needs cutting: no piece is ever longer than `maxBytes`.
 */
export function splitText(text: string, maxBytes: number): string[] {
  if (utf8Bytes(text) <= maxBytes) return [text];
  if (!(maxBytes >= MIN_SPLIT_BYTES)) throw new RangeError(`cannot split text into pieces of ${maxBytes} bytes`);
  const limit = maxBytes;
  const pieces: string[] = [];
  let piece = '';
  let bytes = 0;
  // End of the piece's text just after its last space, if any.
  let spaceEnd = -1;
  for (const [atom] of text.matchAll(ATOM)) {
    const size = utf8Bytes(atom);
    while (bytes + size > limit && piece) {
      // Prefer the space, unless it would leave a very short piece.
      const cut = spaceEnd > 0 && utf8Bytes(piece.slice(0, spaceEnd)) >= limit / 2 ? spaceEnd : piece.length;
      pieces.push(piece.slice(0, cut));
      // What follows the last space has no space of its own.
      piece = piece.slice(cut);
      bytes = utf8Bytes(piece);
      spaceEnd = -1;
    }
    piece += atom;
    bytes += size;
    if (atom === ' ') spaceEnd = piece.length;
  }
  if (piece) pieces.push(piece);
  return pieces;
}

/** One PRIVMSG of a multiline batch. */
export interface MultilinePiece {
  text: string;
  /** Sent with `draft/multiline-concat`: joined to the previous piece without a line break. */
  concat: boolean;
  /** For a piece that ends up starting a message of its own (a new batch,
   * or a message per piece): the formatting codes in effect where the
   * text before it ended, to go in front of it. */
  restore?: string;
}

/**
 * Lines of text as multiline pieces: each line cut to `maxBytes`, every
 * piece after a line's first marked as concatenated. Formatting runs on
 * across pieces and lines (as the renderer reads a message), so each piece
 * carries the codes that restore it, and a line that may need them is cut
 * shorter, leaving room for them.
 */
export function multilinePieces(lines: readonly string[], maxBytes: number): MultilinePiece[] {
  const state: FormattingState = { toggles: new Set() };
  const pieces: MultilinePiece[] = [];
  for (const line of lines) {
    const text = line || ' ';
    // Formatting carried in, or cut inside this line; not where the room
    // left would be too small to cut into (a very long target): its
    // pieces then go without it.
    const restoring =
      maxBytes - MAX_FORMATTING_PREFIX >= MIN_SPLIT_BYTES && (formattingPrefix(state, '') !== '' || (utf8Bytes(text) > maxBytes && FORMATTING.test(text)));
    splitText(text, restoring ? maxBytes - MAX_FORMATTING_PREFIX : maxBytes).forEach((piece, i) => {
      const restore = restoring ? formattingPrefix(state, piece) : '';
      advance(state, piece);
      pieces.push(restore ? { text: piece, concat: i > 0, restore } : { text: piece, concat: i > 0 });
    });
  }
  return pieces;
}

/** Any formatting code. */
const FORMATTING = /[\x02\x03\x04\x0f\x11\x16\x1d\x1e\x1f]/;
/** Toggles, in the order they are restored. */
const TOGGLES = ['\x02', '\x1d', '\x1f', '\x1e', '\x11', '\x16'] as const;
/** The most `formattingPrefix` adds: every toggle, a colour, a hex colour,
 * and a no-op pair that keeps a following comma out of a colour code. */
export const MAX_FORMATTING_PREFIX = TOGGLES.length + 6 + 14 + 2;

/** The colours in effect: numeric and hex colours are one foreground and
 * one background, as the renderer has them; a hex colour starts with `#`. */
interface FormattingState {
  toggles: Set<string>;
  fg?: string | undefined;
  bg?: string | undefined;
}

/** The formatting in effect at the end of `text`. */
function formattingAt(text: string): FormattingState {
  const state: FormattingState = { toggles: new Set() };
  advance(state, text);
  return state;
}

/** Apply the formatting codes in `text` to `state`. */
function advance(state: FormattingState, text: string): void {
  for (const [atom] of text.matchAll(ATOM)) {
    const code = atom[0];
    if (code === '\x0f') {
      state.toggles.clear();
      state.fg = state.bg = undefined;
    } else if ((TOGGLES as readonly string[]).includes(atom)) {
      if (!state.toggles.delete(atom)) state.toggles.add(atom);
      // Reverse swaps the colours in effect there and then (as the
      // renderer does): what follows a later colour code is not swapped.
      if (atom === '\x16') [state.fg, state.bg] = [state.bg, state.fg];
    } else if (code === '\x03' || code === '\x04') {
      // A code replaces the colours it sets, of either kind. A bare code
      // ends them both; a foreground alone keeps the background.
      const mark = code === '\x04' ? '#' : '';
      const [fg, bg] = atom.length > 1 ? atom.slice(1).split(',') : [];
      state.fg = fg === undefined ? undefined : mark + fg;
      if (fg === undefined || bg !== undefined) state.bg = bg === undefined ? undefined : mark + bg;
    }
  }
}

/** The codes that restore `state` in front of `next`. The reverse code
 * goes before the colours, so they are the ones in effect (already
 * swapped where reverse came after them). */
function formattingPrefix(state: FormattingState, next: string): string {
  const prefix = TOGGLES.filter((t) => state.toggles.has(t)).join('') + colourCodes(state.fg, state.bg);
  // A comma right after a colour code would be read as its background.
  const open = /[\x03\x04](?:\d\d|[0-9a-fA-F]{6})$/.test(prefix);
  return open && next.startsWith(',') ? `${prefix}\x02\x02` : prefix;
}

/** The colour codes that set `fg` and `bg` (numeric, or hex with `#`).
 * Numeric ones go first, two digits each, so a digit that follows is not
 * read as part of the code; 99 is the default foreground, for a
 * background alone. A hex foreground after them keeps their background.
 * A hex background has no code without a hex foreground: it is drawn as
 * the default, so it is left out then. */
function colourCodes(fg: string | undefined, bg: string | undefined): string {
  const hex = (c: string | undefined) => c?.startsWith('#');
  const numFg = hex(fg) ? undefined : fg;
  const numBg = hex(bg) ? undefined : bg;
  let codes = numFg !== undefined || numBg !== undefined ? `\x03${(numFg ?? '99').padStart(2, '0')}${numBg !== undefined ? `,${numBg.padStart(2, '0')}` : ''}` : '';
  if (hex(fg)) codes += `\x04${fg!.slice(1)}${hex(bg) ? `,${bg!.slice(1)}` : ''}`;
  return codes;
}

/** The codes that carry the formatting at the end of `before` (text sent
 * earlier as part of the same message) over to `next`, which starts a
 * message of its own. */
export function restoreFormatting(before: string, next: string): string {
  return formattingPrefix(formattingAt(before), next);
}

/**
 * Cut `text` for pieces sent as messages of their own (not rejoined): like
 * `splitText`, but each piece after the first starts with the formatting
 * (bold, colours, …) in effect where the previous one ended, so it looks
 * the same. Room for those codes is kept within `maxBytes`.
 */
export function splitStandalone(text: string, maxBytes: number): string[] {
  if (utf8Bytes(text) <= maxBytes || !FORMATTING.test(text)) return splitText(text, maxBytes);
  let before = '';
  return splitText(text, maxBytes - MAX_FORMATTING_PREFIX).map((piece, i) => {
    const prefix = i ? formattingPrefix(formattingAt(before), piece) : '';
    before += piece;
    return prefix + piece;
  });
}
