/**
 * A small Markdown dialect for chat messages, parsed into a plain syntax
 * tree (no DOM, no HTML). `format.ts` turns the tree into DOM nodes with
 * `document.createElement` and text nodes only, so raw HTML in a message
 * is always shown as text: there is no HTML block, no inline HTML and no
 * entity decoding.
 *
 * Supported: **bold**, *italic* / _italic_, ~~strikethrough~~, `code`,
 * fenced code blocks, > quotes, - / 1. lists, # headings (1–3), [links](url)
 * and bare or <angle-bracket> links. Link targets must be http(s) URLs;
 * anything else (javascript:, data:, relative paths) stays literal text.
 * ![images](url) become plain links: nothing is fetched while rendering.
 * mIRC formatting codes pass through untouched as text.
 */

export type Inline =
  | { t: 'text'; v: string }
  | { t: 'code'; v: string }
  | { t: 'strong' | 'em' | 'del'; c: Inline[] }
  | { t: 'link'; href: string; c: Inline[] }
  | { t: 'image'; href: string; alt: string }
  | { t: 'url'; href: string };

export type Block =
  | { t: 'para'; c: Inline[] }
  | { t: 'code'; v: string }
  | { t: 'quote'; c: Block[] }
  | { t: 'list'; ordered: boolean; start: number; items: Inline[][] }
  | { t: 'heading'; level: number; c: Inline[] };

/** Longer messages are shown without Markdown (keeps parsing cheap). */
export const MAX_MARKDOWN = 16_000;
/** How deep emphasis, links and quotes may nest. */
const MAX_DEPTH = 6;

/** A bare URL. Unlike the preview scanner it stops at control characters,
 * so a mIRC code right after a link is not swallowed into it. A trailing
 * `_`, `~` or `*` stays part of it: emphasis around a URL is matched before
 * the URL is looked at, so such a character never closes one here. */
const BARE_URL = /https?:\/\/[^\s<>"'\x00-\x1f\x7f]+[^\s<>"'.,;:!?)\]}\x00-\x1f\x7f]/y;
const ESCAPABLE = new Set('\\`*_~[]()#+-.!>|<'.split(''));

/** An http(s) URL that is safe as a link target, or null. */
export function safeHref(url: string): string | null {
  if (!/^https?:\/\//i.test(url) || /[\s\x00-\x1f\x7f<>"]/.test(url)) return null;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? url : null;
  } catch {
    return null;
  }
}

const isSpace = (c: string | undefined) => c === undefined || /\s/.test(c);
const isWordChar = (c: string | undefined) => c !== undefined && /[\p{L}\p{N}]/u.test(c);

/** Whether `text` uses any Markdown at all (a fast path for plain chat). */
export function hasMarkdown(text: string): boolean {
  return /[*_~`[\]<>#\\]|^\s*(?:[-+]|\d+[.)])\s|https?:\/\//m.test(text);
}

// ----- blocks ---------------------------------------------------------------

const FENCE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const QUOTE = /^ {0,3}> ?(.*)$/;
// Only the prefix: the closing hashes are cut by `heading` with linear
// scans (a lazy `(.*?)( +#+)? *$` backtracks quadratically on long runs
// of spaces).
const HEADING = /^ {0,3}(#{1,3}) +/;

/** A heading line's level and text, or null. */
function heading(line: string): { level: number; text: string } | null {
  const m = HEADING.exec(line);
  if (!m) return null;
  let end = line.length;
  while (end > m[0].length && line[end - 1] === ' ') end--;
  // Optional closing hashes, after a space.
  let hashes = end;
  while (hashes > m[0].length && line[hashes - 1] === '#') hashes--;
  if (hashes < end && hashes > m[0].length && line[hashes - 1] === ' ') {
    end = hashes;
    while (end > m[0].length && line[end - 1] === ' ') end--;
  }
  return { level: m[1]?.length ?? 1, text: line.slice(m[0].length, end) };
}
const BULLET = /^ {0,3}[-*+] +(.*)$/;
const ORDERED = /^ {0,3}(\d{1,9})[.)] +(.*)$/;

function startsBlock(line: string): boolean {
  return FENCE.test(line) || QUOTE.test(line) || HEADING.test(line) || BULLET.test(line) || ORDERED.test(line);
}

/** Parse a whole message into blocks. */
export function parseMarkdown(text: string, depth = 0): Block[] {
  const lines = text.split('\n');
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? '';
    const fence = FENCE.exec(line);
    // A backtick fence's info string cannot hold a backtick (CommonMark):
    // "```a``` b" on one line is inline code, not a block.
    if (fence && !(fence[1]?.startsWith('`') && fence[2]?.includes('`'))) {
      const marker = fence[1] ?? '```';
      const body: string[] = [];
      i++;
      while (i < lines.length) {
        const close = /^ {0,3}(`{3,}|~{3,})[ \t]*$/.exec(lines[i] ?? '');
        if (close && close[1]?.[0] === marker[0] && (close[1]?.length ?? 0) >= marker.length) {
          i++;
          break;
        }
        body.push(lines[i] ?? '');
        i++;
      }
      blocks.push({ t: 'code', v: body.join('\n') });
      continue;
    }
    if (QUOTE.test(line) && depth < MAX_DEPTH) {
      const inner: string[] = [];
      while (i < lines.length) {
        const m = QUOTE.exec(lines[i] ?? '');
        if (!m) break;
        inner.push(m[1] ?? '');
        i++;
      }
      blocks.push({ t: 'quote', c: parseMarkdown(inner.join('\n'), depth + 1) });
      continue;
    }
    const head = heading(line);
    if (head && head.text) {
      blocks.push({ t: 'heading', level: head.level, c: parseInline(head.text, depth) });
      i++;
      continue;
    }
    const ordered = ORDERED.exec(line);
    if (BULLET.test(line) || ordered) {
      const re = ordered ? ORDERED : BULLET;
      const items: Inline[][] = [];
      while (i < lines.length) {
        const m = re.exec(lines[i] ?? '');
        if (!m) break;
        items.push(parseInline((ordered ? m[2] : m[1]) ?? '', depth));
        i++;
      }
      blocks.push({ t: 'list', ordered: Boolean(ordered), start: ordered ? Number(ordered[1]) : 1, items });
      continue;
    }
    const para: string[] = [];
    while (i < lines.length && (para.length === 0 || !startsBlock(lines[i] ?? ''))) {
      para.push(lines[i] ?? '');
      i++;
    }
    // Blank lines around blocks are spacing, not content.
    while (para.length && !para[0]?.trim()) para.shift();
    while (para.length && !para.at(-1)?.trim()) para.pop();
    if (para.length) blocks.push({ t: 'para', c: parseInline(para.join('\n'), depth) });
  }
  return blocks;
}

// ----- inlines --------------------------------------------------------------

/** The end of a code span opening at `i` (a run of backticks), or -1. */
function codeSpanEnd(s: string, i: number): { len: number; close: number } {
  let len = 0;
  while (s[i + len] === '`') len++;
  let j = i + len;
  while (j < s.length) {
    const k = s.indexOf('`', j);
    if (k === -1) break;
    let run = 0;
    while (s[k + run] === '`') run++;
    if (run === len) return { len, close: k };
    j = k + run;
  }
  return { len, close: -1 };
}

/** Work shared by one message's scans: once used up, delimiters that are
 * still open stay text. Code spans found once are remembered. */
interface ScanBudget {
  left: number;
  spans: Map<number, { len: number; close: number }>;
}

function newBudget(s: string): ScanBudget {
  return { left: s.length * 8 + 8192, spans: new Map() };
}

/** Find the closer for a `len`-long run of `ch` opened before `from`, or -1
 * (also once the message's scan budget is used up). */
function findCloser(s: string, from: number, ch: string, len: number, budget: ScanBudget): number {
  let j = from;
  while (j < s.length) {
    if (--budget.left < 0) return -1;
    const c = s[j];
    if (c === '\\') {
      j += 2;
      continue;
    }
    if (c === '`') {
      let span = budget.spans.get(j);
      if (!span) {
        span = codeSpanEnd(s, j);
        // Charged by the distance it looked ahead.
        budget.left -= (span.close === -1 ? s.length : span.close) - j;
        budget.spans.set(j, span);
      }
      j = span.close === -1 ? j + span.len : span.close + span.len;
      continue;
    }
    if (c === '[' && ch !== '[') {
      // A complete link is one unit (links bind tighter than emphasis): a
      // delimiter inside its destination cannot close the emphasis.
      const link = linkAt(s, j, budget);
      if (link) {
        j = link.end;
        continue;
      }
    }
    if (c !== ch) {
      j++;
      continue;
    }
    let run = 0;
    while (s[j + run] === ch) run++;
    const before = s[j - 1];
    const after = s[j + run];
    const canClose = !isSpace(before) && (ch !== '_' || !isWordChar(after));
    // A run of exactly two is a strong delimiter, never an emphasis closer.
    const fits = len === 1 ? run !== 2 : run >= len;
    if (canClose && fits) return j + run - len;
    j += run;
  }
  return -1;
}

/** `[label](url)` starting at `i` (the `[`): the label and URL, or null. */
function linkAt(s: string, i: number, budget: ScanBudget): { label: string; url: string; end: number } | null {
  let depth = 0;
  let j = i;
  for (; j < s.length; j++) {
    // A bounded amount of scanning per message: many unclosed brackets
    // would otherwise rescan the rest of the text from each one.
    if (--budget.left < 0) return null;
    const c = s[j];
    if (c === '\\') j++;
    else if (c === '`') {
      // A bracket inside a code span is code, not the label's end.
      let span = budget.spans.get(j);
      if (!span) {
        span = codeSpanEnd(s, j);
        budget.left -= (span.close === -1 ? s.length : span.close) - j;
        budget.spans.set(j, span);
      }
      j = (span.close === -1 ? j + span.len : span.close + span.len) - 1;
    } else if (c === '[') depth++;
    else if (c === ']' && --depth === 0) break;
    else if (c === '\n') return null;
  }
  if (j >= s.length || s[j + 1] !== '(') return null;
  let parens = 0;
  let k = j + 2;
  for (; k < s.length; k++) {
    // The URL scan counts too: many `[x](` would rescan the rest each.
    if (--budget.left < 0) return null;
    const c = s[k];
    if (c === '(') parens++;
    else if (c === ')' && parens-- === 0) break;
    else if (isSpace(c)) return null;
  }
  if (k >= s.length) return null;
  return { label: s.slice(i + 1, j), url: s.slice(j + 2, k), end: k + 1 };
}

/** Parse inline Markdown. Links inside links are left as text. */
export function parseInline(s: string, depth = 0, inLink = false, budget: ScanBudget = newBudget(s)): Inline[] {
  const out: Inline[] = [];
  let buf = '';
  const flush = () => {
    if (buf) out.push({ t: 'text', v: buf });
    buf = '';
  };
  const nested = depth < MAX_DEPTH;
  let i = 0;
  while (i < s.length) {
    const c = s[i] ?? '';
    if (c === '\\' && ESCAPABLE.has(s[i + 1] ?? '')) {
      buf += s[i + 1];
      i += 2;
      continue;
    }
    if (c === '`') {
      const span = codeSpanEnd(s, i);
      if (span.close === -1) {
        buf += s.slice(i, i + span.len);
        i += span.len;
        continue;
      }
      let code = s.slice(i + span.len, span.close).replace(/\n/g, ' ');
      if (code.length > 2 && code.startsWith(' ') && code.endsWith(' ') && code.trim()) code = code.slice(1, -1);
      flush();
      out.push({ t: 'code', v: code });
      i = span.close + span.len;
      continue;
    }
    if (!inLink && (c === 'h' || c === 'H') && !isWordChar(s[i - 1])) {
      BARE_URL.lastIndex = i;
      const m = BARE_URL.exec(s);
      const href = m ? safeHref(m[0]) : null;
      if (m && href) {
        flush();
        out.push({ t: 'url', href });
        i += m[0].length;
        continue;
      }
    }
    if (!inLink && c === '<') {
      const close = s.indexOf('>', i);
      const href = close > i ? safeHref(s.slice(i + 1, close)) : null;
      if (href) {
        flush();
        out.push({ t: 'url', href });
        i = close + 1;
        continue;
      }
    }
    if (!inLink && nested && (c === '[' || (c === '!' && s[i + 1] === '['))) {
      const image = c === '!';
      const link = linkAt(s, image ? i + 1 : i, budget);
      const href = link ? safeHref(link.url) : null;
      if (link && href) {
        flush();
        if (image) out.push({ t: 'image', href, alt: link.label });
        else out.push({ t: 'link', href, c: link.label ? parseInline(link.label, depth + 1, true, newBudget(link.label)) : [{ t: 'text', v: href }] });
        i = link.end;
        continue;
      }
    }
    if (nested && (c === '*' || c === '_' || c === '~')) {
      let run = 0;
      while (s[i + run] === c) run++;
      const after = s[i + run];
      const canOpen = !isSpace(after) && (c !== '_' || !isWordChar(s[i - 1]));
      if (canOpen) {
        const tries: [number, 'strong' | 'em' | 'del'][] = c === '~' ? (run >= 2 ? [[2, 'del']] : []) : run >= 2 ? [[2, 'strong'], [1, 'em']] : [[1, 'em']];
        let matched = false;
        for (const [len, kind] of tries) {
          // The opener is the first `len` characters of the run; the rest
          // of the run belongs to the content ("***x***" is strong(em(x))).
          const close = findCloser(s, i + run, c, len, budget);
          if (close === -1) continue;
          flush();
          // The content is scanned on the same budget.
          const innerBudget: ScanBudget = { left: budget.left, spans: new Map() };
          out.push({ t: kind, c: parseInline(s.slice(i + len, close), depth + 1, inLink, innerBudget) });
          budget.left = innerBudget.left;
          i = close + len;
          matched = true;
          break;
        }
        if (matched) continue;
      }
      buf += s.slice(i, i + run);
      i += run;
      continue;
    }
    buf += c;
    i++;
  }
  flush();
  return out;
}

/** The plain text of inline nodes (for labels and comparisons). */
export function plainText(nodes: Inline[]): string {
  return nodes
    .map((n) => {
      switch (n.t) {
        case 'text':
        case 'code':
          return n.v;
        case 'url':
          return n.href;
        case 'image':
          return n.alt;
        default:
          return plainText(n.c);
      }
    })
    .join('');
}
