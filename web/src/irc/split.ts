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
/** HOSTLEN to assume when the server names none (a DNS name). */
const DEFAULT_HOSTLEN = 63;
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

/** A formatting code with its parameters, or one code point. */
const ATOM = /\x03(?:\d{1,2}(?:,\d{1,2})?)?|\x04(?:[0-9a-fA-F]{6}(?:,[0-9a-fA-F]{6})?)?|[\s\S]/gu;

/**
 * Cut `text` into pieces of at most `maxBytes` UTF-8 bytes each, which
 * joined together give back `text` exactly. A cut goes after the last space
 * that fits (so the space ends the earlier piece), else after the last code
 * point that fits; never inside a formatting code. An empty text is one
 * empty piece.
 */
export function splitText(text: string, maxBytes: number): string[] {
  if (utf8Bytes(text) <= maxBytes) return [text];
  const limit = Math.max(maxBytes, 16); // room for the longest code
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
}

/** The limits a server advertises in its `draft/multiline` cap value. */
export interface MultilineLimits {
  maxBytes: number;
  maxLines?: number | undefined;
}

/** Parse `max-bytes=4096,max-lines=100`. */
export function parseMultilineCap(value: string | undefined): MultilineLimits | null {
  if (value === undefined) return null;
  const limits: Partial<MultilineLimits> = {};
  for (const item of value.split(',')) {
    const [key, raw] = item.split('=');
    const n = Number(raw);
    if (!Number.isInteger(n) || n <= 0) continue;
    if (key === 'max-bytes') limits.maxBytes = n;
    else if (key === 'max-lines') limits.maxLines = n;
  }
  // `max-bytes` is mandatory; without it, assume a modest batch.
  return { maxBytes: limits.maxBytes ?? 4096, maxLines: limits.maxLines };
}

/**
 * Lines of text as multiline pieces: each line cut to `maxBytes`, every
 * piece after a line's first marked as concatenated.
 */
export function multilinePieces(lines: readonly string[], maxBytes: number): MultilinePiece[] {
  return lines.flatMap((line) => splitText(line || ' ', maxBytes).map((text, i) => ({ text, concat: i > 0 })));
}

/**
 * Group pieces into batches within the server's limits: at most
 * `maxLines` pieces, and at most `maxBytes` bytes of text counting a line
 * feed between pieces that are not concatenated. A batch never starts with
 * a concatenated piece (there is nothing in it to join to): one that would
 * starts a new message instead.
 */
export function multilineChunks(pieces: readonly MultilinePiece[], limits: MultilineLimits): MultilinePiece[][] {
  const chunks: MultilinePiece[][] = [];
  let chunk: MultilinePiece[] = [];
  let bytes = 0;
  for (const piece of pieces) {
    const size = utf8Bytes(piece.text);
    const joiner = chunk.length && !piece.concat ? 1 : 0;
    const full = (limits.maxLines !== undefined && chunk.length >= limits.maxLines) || bytes + joiner + size > limits.maxBytes;
    if (chunk.length && full) {
      chunks.push(chunk);
      chunk = [];
      bytes = 0;
    }
    const first = !chunk.length;
    chunk.push(first ? { text: piece.text, concat: false } : piece);
    bytes += (first || piece.concat ? 0 : 1) + size;
  }
  if (chunk.length) chunks.push(chunk);
  return chunks;
}
