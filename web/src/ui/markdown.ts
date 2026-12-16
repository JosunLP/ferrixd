/**
 * A small Markdown dialect for chat messages, parsed into a plain syntax
 * tree (no DOM, no HTML). `format.ts` turns the tree into DOM nodes with
 * `document.createElement` and text nodes only, so raw HTML in a message
 * is always shown as text: there is no HTML block, no inline HTML and no
 * entity decoding.
 *
 * Supported: **bold**, *italic* / _italic_, ~~strikethrough~~, `code`,
 * fenced code blocks, > quotes, - / 1. lists (nested by indenting, with
 * continuation lines and `[ ]` / `[x]` task items), # headings (1–6),
 * --- rules, GFM tables, ==highlight==, H~2~O subscript, X^2^ superscript,
 * footnotes ([^1] with a `[^1]: …` line), definition lists (`: ` lines after
 * a term), heading IDs (`{#id}`, dropped: a message has no anchors),
 * [links](url) and bare or <angle-bracket> links. Link targets must be http(s) URLs;
 * anything else (javascript:, data:, relative paths) stays literal text.
 * ![images](url) become plain links: nothing is fetched while rendering.
 * mIRC formatting codes pass through untouched as text.
 */

export type Inline =
  | { t: 'text'; v: string }
  | { t: 'code'; v: string }
  | { t: 'strong' | 'em' | 'del' | 'mark' | 'sub' | 'sup'; c: Inline[] }
  | { t: 'fnref'; n: number }
  | { t: 'link'; href: string; c: Inline[]; title?: string }
  | { t: 'image'; href: string; alt: string; title?: string }
  | { t: 'url'; href: string; v?: string };

/** One list item: its blocks (the first is usually its text) and, for a
 * task item (`- [ ]` / `- [x]`), whether it is ticked. */
export interface ListItem {
  checked: boolean | null;
  c: Block[];
}

/** A table column's alignment (from `:--`, `--:`, `:-:`). */
export type Align = 'left' | 'center' | 'right' | null;

export type Block =
  | { t: 'para'; c: Inline[] }
  | { t: 'code'; v: string }
  | { t: 'quote'; c: Block[] }
  | { t: 'list'; ordered: boolean; start: number; items: ListItem[] }
  | { t: 'heading'; level: number; c: Inline[] }
  | { t: 'hr' }
  | { t: 'table'; align: Align[]; head: Inline[][]; rows: Inline[][][] }
  | { t: 'deflist'; items: DefItem[] }
  | { t: 'footnotes'; items: Footnote[] };

/** A definition list's term and its definitions. */
export interface DefItem {
  term: Inline[];
  defs: Block[][];
}

/** A footnote: its number (by first reference) and its text. */
export interface Footnote {
  n: number;
  c: Block[];
}

/** Longer messages are shown without Markdown (keeps parsing cheap). */
export const MAX_MARKDOWN = 16_000;
/** How deep emphasis, links and quotes may nest. */
const MAX_DEPTH = 6;

/** A bare URL. Unlike the preview scanner it stops at control characters,
 * so a mIRC code right after a link is not swallowed into it. A trailing
 * `_`, `~` or `*` stays part of it: emphasis around a URL is matched before
 * the URL is looked at, so such a character never closes one here. */
const BARE_URL = /https?:\/\/[^\s<>"'\x00-\x1f\x7f]+[^\s<>"'.,;:!?)\]}\x00-\x1f\x7f]/y;
/** A bare `www.` address (linked as https://). The path's trailing
 * punctuation is cut by {@link bareLinkAt}. */
const WWW_URL = /www\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:[/?#][^\s<>"'\x00-\x1f\x7f]*)?/iy;
/** What may not come right before a bare link (it would be inside a word,
 * an address or a path). */
const LINK_GLUE = /[\p{L}\p{N}._\-/@:]/u;

type BareLink = { len: number; text: string; href: string };

/** Whether a bare link may start at `i`: not glued to a word, address or
 * path before it. An mIRC colour code (numeric or hex) right before the link is
 * formatting, not text: its digits do not glue (plain text strips them
 * first). */
function linkMayStart(s: string, i: number): boolean {
  if (/(?:\x03(?:\d{1,2}(?:,\d{1,2})?)?|\x04(?:[0-9a-fA-F]{6}(?:,[0-9a-fA-F]{6})?)?)$/.test(s.slice(Math.max(0, i - 14), i))) return true;
  const before = s[i - 1];
  return before === undefined || !LINK_GLUE.test(before);
}

/** An `http(s)://` link at `i`. */
function urlLinkAt(s: string, i: number): BareLink | null {
  BARE_URL.lastIndex = i;
  const m = BARE_URL.exec(s);
  const href = m ? safeHref(m[0]) : null;
  return m && href ? { len: m[0].length, text: m[0], href } : null;
}

/** Cut trailing punctuation (keeping at least `www.`). */
const trimPunct = (text: string) => {
  while (text.length > 4 && /[.,;:!?)\]}']$/.test(text)) text = text.slice(0, -1);
  return text;
};

/** The emphasis closing a link that `**`, `_`, `~~` … open right before
 * `i` (`**www.example.org**`), or ''. A lone `~` is no delimiter
 * (strikethrough takes two). */
function closingMarks(s: string, i: number): string {
  let open = i;
  while (open > 0 && i - open < 3 && '*_~'.includes(s[open - 1] ?? '')) open--;
  const wrap = s.slice(open, i);
  return /^(?:[*_]{1,3}|~~)$/.test(wrap) ? [...wrap].reverse().join('') : '';
}

/** A `www.` link at `i`. Trailing `*`, `_` or `~` are cut only when they
 * close the emphasis opening right before it; otherwise they belong to
 * the path. */
function wwwLinkAt(s: string, i: number): BareLink | null {
  WWW_URL.lastIndex = i;
  const m = WWW_URL.exec(s);
  if (!m) return null;
  let text = trimPunct(m[0]);
  const close = closingMarks(s, i);
  if (close && text.endsWith(close) && text.length - close.length > 4) text = trimPunct(text.slice(0, -close.length));
  const href = safeHref(`https://${text}`);
  return href ? { len: text.length, text, href } : null;
}

/** A bare link (`https://…`, `http://…` or `www.…`) starting at `i`: its
 * length, shown text and target, or null. Plain text and Markdown find
 * links with this one function, so both agree on what is a link. */
export function bareLinkAt(s: string, i: number): BareLink | null {
  if (!linkMayStart(s, i)) return null;
  const c = s[i]?.toLowerCase();
  if (c === 'h') return urlLinkAt(s, i);
  if (c === 'w') return wwwLinkAt(s, i);
  return null;
}

/** Every bare link in `text`, in order. */
export function findLinks(text: string): { index: number; text: string; href: string }[] {
  const out: { index: number; text: string; href: string }[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c !== 'h' && c !== 'H' && c !== 'w' && c !== 'W') continue;
    const link = bareLinkAt(text, i);
    if (!link) continue;
    out.push({ index: i, text: link.text, href: link.href });
    i += link.len - 1;
  }
  return out;
}

const ESCAPABLE_TITLE = new Set(['"', "'", ')', '(', '\\']);
const ESCAPABLE = new Set('\\`*_~[]()#+-.!>|<=^:{}'.split(''));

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
  return /[*_~`[\]<>#\\|^]|==|^\s*(?:[-+]|\d+[.)])\s|^ {0,3}:\s|^ {0,3}-{3,}\s*$|https?:\/\//m.test(text);
}

// ----- blocks ---------------------------------------------------------------

const FENCE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const QUOTE = /^ {0,3}> ?(.*)$/;
// Only the prefix: the closing hashes are cut by `heading` with linear
// scans (a lazy `(.*?)( +#+)? *$` backtracks quadratically on long runs
// of spaces).
const HEADING = /^ {0,3}(#{1,6}) +/;
/** A thematic break: three or more `-`, `*` or `_` (spaces allowed). */
const RULE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
/** A list item: indent, marker, the spaces after it, and its text. */
const ITEM = /^( {0,3})([-*+]|\d{1,9}[.)])( +)(\S.*)$/;
const TASK = /^\[([ xX])\][ \t]+(?=\S)/;
/** One delimiter-row cell: `---`, `:--`, `--:` or `:-:`. */
const DELIM_CELL = /^:?-+:?$/;

/** A table's delimiter row. Checked cell by cell: one regex over the whole
 * row has overlapping whitespace runs that backtrack quadratically. */
function isDelimRow(line: string): boolean {
  if (leading(line) > 3) return false;
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|')) s = s.slice(0, -1);
  return s.split('|').every((cell) => DELIM_CELL.test(cell.trim()));
}
/** Columns beyond this are dropped (a hostile row cannot blow up the DOM). */
const MAX_COLUMNS = 32;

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
  let text = line.slice(m[0].length, end);
  return { level: m[1]?.length ?? 1, text: withoutHeadingId(text) };
}

/** A heading's text without a custom heading ID (`{#id}`) at its end: it
 * names an anchor, and a message has none. Linear scans only: a regex
 * like `/[ \t]+\{#[\w-]+\}$/` retries from every space of a long run. */
function withoutHeadingId(text: string): string {
  if (!text.endsWith('}')) return text;
  const open = text.lastIndexOf('{#');
  if (open < 1 || !/^[\w-]+$/.test(text.slice(open + 2, -1))) return text;
  let end = open;
  while (end > 0 && (text[end - 1] === ' ' || text[end - 1] === '\t')) end--;
  return end < open && end > 0 ? text.slice(0, end) : text;
}
/** A definition: `: ` and its text, after a term. */
const DEFINITION = /^ {0,3}:[ \t]+(\S.*)$/;
/** A footnote definition: `[^label]: text`. */
const FOOTNOTE_DEF = /^ {0,3}\[\^([^\]\s]{1,32})\]:[ \t]*(.*)$/;

const leading = (line: string) => line.length - line.trimStart().length;
const isOrdered = (marker: string) => marker[0] !== undefined && marker[0] >= '0' && marker[0] <= '9';

/** Whether the character at `i` follows an odd number of backslashes. */
function escapedAt(s: string, i: number): boolean {
  let n = 0;
  while (i - n - 1 >= 0 && s[i - n - 1] === '\\') n++;
  return n % 2 === 1;
}

/** How an escape at `i` reads inside a cell: `\\` stays (it escapes
 * nothing after it), `\|` is a literal pipe, `\`` stays escaped (it
 * opens no code span; the cell's own parse unescapes it). Null when
 * `s[i]` starts no such escape. */
function cellEscape(s: string, i: number): string | null {
  if (s[i] !== '\\') return null;
  const next = s[i + 1];
  if (next === '|') return '|';
  return next === '\\' || next === '`' ? `\\${next}` : null;
}

/** Split a table row into its cells: `|` separates them, except escaped
 * (`\|`) or inside a code span. */
function splitRow(line: string): string[] {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !escapedAt(s, s.length - 1)) s = s.slice(0, -1);
  const cells: string[] = [];
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i] ?? '';
    const escape = cellEscape(s, i);
    if (escape !== null) {
      cur += escape;
      i++;
    } else if (c === '`') {
      // A code span keeps its pipes (unclosed: just the backtick run).
      const span = codeSpanEnd(s, i);
      const end = span.close === -1 ? i + span.len : span.close + span.len;
      cur += s.slice(i, end);
      i = end - 1;
    } else if (c !== '|') {
      cur += c;
    } else {
      cells.push(cur.trim());
      cur = '';
      if (cells.length >= MAX_COLUMNS) return cells;
    }
  }
  cells.push(cur.trim());
  return cells;
}

/** Whether `lines[i]` starts a table: a header row, then a delimiter row
 * with as many cells. */
function tableAt(lines: string[], i: number): boolean {
  const head = lines[i] ?? '';
  const delim = lines[i + 1] ?? '';
  if (!head.includes('|') || !delim.includes('-') || !isDelimRow(delim)) return false;
  if (!delim.includes('|') && !head.trim().startsWith('|')) return false;
  return splitRow(head).length === splitRow(delim).length;
}

/** Whether `lines[i]`, after a paragraph line, starts a block of its own.
 * An ordered list interrupts a paragraph only from 1, so "born in\n1999.
 * Then…" stays text. */
function interrupts(lines: string[], i: number): boolean {
  const line = lines[i] ?? '';
  if (FENCE.test(line) || QUOTE.test(line) || HEADING.test(line) || RULE.test(line) || tableAt(lines, i)) return true;
  const item = ITEM.exec(line);
  return !!item && (!isOrdered(item[2] ?? '') || Number.parseInt(item[2] ?? '', 10) === 1);
}

/** A block reader: the block that starts at `lines[i]` and the index of the
 * line after it, or null when the line does not start such a block. */
type Read = { block: Block | null; next: number } | null;

/** A fenced code block. A backtick fence's info string cannot hold a
 * backtick (CommonMark): "```a``` b" on one line is inline code. */
function readFence(lines: string[], i: number): Read {
  const line = lines[i] ?? '';
  const fence = FENCE.exec(line);
  if (!fence || (fence[1]?.startsWith('`') && fence[2]?.includes('`'))) return null;
  const marker = fence[1] ?? '```';
  // An indented fence takes that indent off its lines.
  const indent = leading(line);
  const body: string[] = [];
  let j = i + 1;
  for (; j < lines.length; j++) {
    const raw = lines[j] ?? '';
    const close = /^ {0,3}(`{3,}|~{3,})[ \t]*$/.exec(raw);
    if (close && close[1]?.[0] === marker[0] && (close[1]?.length ?? 0) >= marker.length) {
      j++;
      break;
    }
    body.push(raw.slice(Math.min(indent, leading(raw))));
  }
  return { block: { t: 'code', v: body.join('\n') }, next: j };
}

function readQuote(lines: string[], i: number, depth: number): Read {
  if (depth >= MAX_DEPTH || !QUOTE.test(lines[i] ?? '')) return null;
  const inner: string[] = [];
  let j = i;
  for (let m = QUOTE.exec(lines[j] ?? ''); m; m = QUOTE.exec(lines[++j] ?? '')) inner.push(m[1] ?? '');
  return { block: { t: 'quote', c: parseMarkdown(inner.join('\n'), depth + 1) }, next: j };
}

function readHeading(lines: string[], i: number, depth: number): Read {
  const head = heading(lines[i] ?? '');
  if (!head?.text) return null;
  return { block: { t: 'heading', level: head.level, c: parseInline(head.text, depth) }, next: i + 1 };
}

function cellAlign(cell: string): Align {
  const left = cell.startsWith(':');
  const right = cell.endsWith(':');
  if (left && right) return 'center';
  if (right) return 'right';
  return left ? 'left' : null;
}

function readTable(lines: string[], i: number, depth: number): Read {
  if (!tableAt(lines, i)) return null;
  const header = splitRow(lines[i] ?? '');
  const align = splitRow(lines[i + 1] ?? '').map(cellAlign);
  const rows: Inline[][][] = [];
  let j = i + 2;
  for (; j < lines.length; j++) {
    const row = lines[j] ?? '';
    // Another block's start ends the table, even with a `|` in it.
    if (!row.trim() || !row.includes('|') || FENCE.test(row) || QUOTE.test(row) || HEADING.test(row) || ITEM.test(row) || RULE.test(row)) break;
    const cells = splitRow(row);
    rows.push(header.map((_, n) => parseInline(cells[n] ?? '', depth)));
  }
  return { block: { t: 'table', align, head: header.map((cell) => parseInline(cell, depth)), rows }, next: j };
}

/** The lines of one list item after its first: lines indented by two or
 * more spaces (more text, a nested list, a code block), and blank lines
 * followed by such a line. Returns the index after the item. */
function itemBody(lines: string[], i: number, indent: number, width: number, body: string[], sameList: (j: number) => boolean): number {
  // A marker no deeper than this item's own starts a sibling, not a child.
  const continues = (line: string) => {
    const lead = leading(line);
    return lead >= 2 && !(lead <= indent && ITEM.test(line));
  };
  while (i < lines.length) {
    const next = lines[i] ?? '';
    if (!next.trim()) {
      let j = i;
      while (j < lines.length && !lines[j]?.trim()) j++;
      if (j < lines.length && continues(lines[j] ?? '')) {
        for (; i < j; i++) body.push('');
        continue;
      }
      // Blank lines between two items keep one list ("loose" list).
      return sameList(j) ? j : i;
    }
    if (!continues(next)) return i;
    const lead = leading(next);
    body.push(next.slice(Math.min(lead, width)));
    i++;
  }
  return i;
}

function readList(lines: string[], i: number, depth: number): Read {
  const first = ITEM.exec(lines[i] ?? '');
  if (!first) return null;
  const ordered = isOrdered(first[2] ?? '');
  const delimiter = (first[2] ?? '').slice(-1);
  // Another kind of marker starts another list.
  const itemAt = (j: number): RegExpExecArray | null => {
    const m = ITEM.exec(lines[j] ?? '');
    if (!m || RULE.test(lines[j] ?? '') || isOrdered(m[2] ?? '') !== ordered) return null;
    return !ordered || (m[2] ?? '').endsWith(delimiter) ? m : null;
  };
  const items: ListItem[] = [];
  let j = i;
  for (let m = itemAt(j); m; m = itemAt(j)) {
    const width = (m[1]?.length ?? 0) + (m[2]?.length ?? 0) + (m[3]?.length ?? 0);
    const body = [m[4] ?? ''];
    j = itemBody(lines, j + 1, m[1]?.length ?? 0, width, body, (k) => !!itemAt(k));
    const task = TASK.exec(body[0] ?? '');
    if (task) body[0] = (body[0] ?? '').slice(task[0].length);
    const content = body.join('\n');
    items.push({
      checked: task ? task[1] !== ' ' : null,
      c: depth < MAX_DEPTH ? parseMarkdown(content, depth + 1) : [{ t: 'para', c: parseInline(content, depth) }],
    });
  }
  const start = ordered ? Number.parseInt(first[2] ?? '1', 10) : 1;
  return { block: { t: 'list', ordered, start, items }, next: j };
}

/** Whether `lines[i]` ends the paragraph before it: any block start does,
 * and after a blank line so does an ordered item at any number (only a
 * `1.` may interrupt a paragraph directly, as in CommonMark). */
function endsPara(lines: string[], i: number): boolean {
  return interrupts(lines, i) || (!(lines[i - 1] ?? '').trim() && ITEM.test(lines[i] ?? '')) || DEFINITION.test(lines[i + 1] ?? '') || DEFINITION.test(lines[i] ?? '');
}

/** Collect the indented, non-blank lines from `lines[j]` on into `body`,
 * up to a line `stops` names: they continue a definition or a footnote.
 * The indent they share is taken off, so a code block in them keeps its
 * own. Returns the index after them. */
function continuation(lines: string[], j: number, body: string[], stops: (line: string) => boolean = () => false): number {
  const start = j;
  // Inside a code block a line is code: it stops nothing. The lines are
  // read as the body will be: after what `body` holds already (the text
  // on the opening line, which may open a fence), without the indent they
  // share; a fence in a list item ends with the item, as `itemBody` ends
  // it. When a line shares less indent, the lines before it are read again.
  const head = [...body];
  let code: CodeTracker | null = null;
  let shared = Infinity;
  for (; j < lines.length; j++) {
    const line = lines[j] ?? '';
    const lead = leading(line);
    if (lead < 2 || !line.trim()) break;
    if (!code || lead < shared) {
      shared = Math.min(shared, lead);
      code = new CodeTracker();
      for (const before of head) code.outside(before);
      for (let k = start; k < j; k++) code.outside((lines[k] ?? '').slice(shared));
    }
    if (code.outside(line.slice(shared)) && stops(line)) break;
  }
  const taken = lines.slice(start, j);
  const indent = Math.min(...taken.map(leading));
  for (const line of taken) body.push(line.slice(indent).trimEnd());
  return j;
}

/** Blocks for a definition's or a footnote's text. */
function nestedBlocks(content: string, depth: number): Block[] {
  return depth < MAX_DEPTH ? parseMarkdown(content, depth + 1) : [{ t: 'para', c: parseInline(content, depth) }];
}

/** Whether `lines[j]` is a term: a line with a definition right after it. */
const isTerm = (lines: string[], j: number) => !!(lines[j] ?? '').trim() && !DEFINITION.test(lines[j] ?? '') && DEFINITION.test(lines[j + 1] ?? '');

/** The `: definition` lines from `lines[j]` on, with their continuations. */
function readDefinitions(lines: string[], j: number, depth: number): { defs: Block[][]; next: number } {
  const defs: Block[][] = [];
  for (let m = DEFINITION.exec(lines[j] ?? ''); m; m = DEFINITION.exec(lines[j] ?? '')) {
    const body = [m[1] ?? ''];
    // A further `: ` line is the next definition, not a continuation.
    j = continuation(lines, j + 1, body, (line) => DEFINITION.test(line));
    defs.push(nestedBlocks(body.join('\n'), depth));
  }
  return { defs, next: j };
}

/** Where the next term of a definition list starts after a blank line, or
 * `j` when the list ends there. */
function nextTerm(lines: string[], j: number): number {
  let k = j;
  while (k < lines.length && !(lines[k] ?? '').trim()) k++;
  return k > j && isTerm(lines, k) && !interrupts(lines, k) ? k : j;
}

/** A definition list: a term line, then one or more `: definition` lines
 * (indented lines continue a definition); further terms may follow, a
 * blank line apart. */
function readDefList(lines: string[], i: number, depth: number): Read {
  if (!isTerm(lines, i)) return null;
  const items: DefItem[] = [];
  let j = i;
  while (isTerm(lines, j)) {
    const term = parseInline((lines[j] ?? '').trim(), depth);
    const read = readDefinitions(lines, j + 1, depth);
    items.push({ term, defs: read.defs });
    j = nextTerm(lines, read.next);
  }
  return { block: { t: 'deflist', items }, next: j };
}

function readPara(lines: string[], i: number, depth: number): Read {
  const para: string[] = [];
  let j = i;
  while (j < lines.length && (para.length === 0 || !endsPara(lines, j))) para.push(lines[j++] ?? '');
  while (para.length && !para.at(-1)?.trim()) para.pop();
  return { block: para.length ? { t: 'para', c: parseInline(para.join('\n'), depth) } : null, next: j };
}

/** The footnotes of the message being parsed: their texts by label and
 * the numbers given to them, in the order they are first referenced. */
interface Notes {
  defs: Map<string, string>;
  order: Map<string, number>;
}
let notes: Notes | null = null;

/** A fence open while footnotes are taken: its marker and the indent a
 * closing fence may have at most. */
interface OpenFence {
  marker: string;
  maxClose: number;
}

/** List markers a fence may follow on its line (`- ```` `), spaced as
 * `ITEM` takes them. */
const ITEM_PREFIX = /^[ \t]*(?:(?:[-*+]|\d{1,9}[.)]) +)*/;

/** The fence open after `line`: a fence it opens, null when it closes
 * the `open` one, else `open` unchanged. */
function fenceAfter(line: string, open: OpenFence | null, itemColumn = 0): OpenFence | null {
  if (open) {
    // As in `readFence`: up to three spaces past the fence's container.
    const close = /^( *)(`{3,}|~{3,})[ \t]*$/.exec(line);
    const closes = close && (close[1]?.length ?? 0) <= open.maxClose && close[2]?.[0] === open.marker[0] && (close[2]?.length ?? 0) >= open.marker.length;
    return closes ? null : open;
  }
  // A fence in a list item follows its marker, or is indented to its text.
  const prefix = ITEM_PREFIX.exec(line)?.[0] ?? '';
  const fence = /^(`{3,}|~{3,})(.*)$/.exec(line.slice(prefix.length));
  if (!fence || (fence[1]?.startsWith('`') && fence[2]?.includes('`'))) return null;
  const marked = prefix.trim() !== '';
  const indent = prefix.length;
  // A fence on an item's own line or indented to the text of the item it
  // continues (`itemColumn`) has that item as its container, as `readList`
  // takes the item's indent off before `readFence` reads it; like
  // `FENCE`, it may sit up to three spaces past it. Indented further, or
  // past three spaces outside a list, it is no fence (indentation alone
  // makes no container).
  let container: number;
  if (marked) container = indent;
  else if (itemColumn > 0 && indent >= itemColumn && indent - itemColumn <= 3) container = itemColumn;
  else if (indent <= 3) container = 0;
  else return null;
  return { marker: fence[1] ?? '```', maxClose: container + 3 };
}

/** A list marker at the start of a line, with the spaces after it. */
const MARKER = /^ *(?:[-*+]|\d{1,9}[.)]) +(?=\S)/;

/** Follows the code blocks of a message line by line, as footnotes are
 * taken out of it. */
class CodeTracker {
  private fence: OpenFence | null = null;
  // The list items the lines are in, outermost first: the indent of each
  // marker and the column of its text.
  private items: { marker: number; column: number }[] = [];
  // The marker indent of the item an open fence is in (-1 outside a list).
  private owner = -1;

  /** Whether `line` is outside code; moves past it either way. */
  outside(line: string): boolean {
    if (this.fence && this.owner >= 0 && this.endsOwner(line)) this.fence = null;
    if (this.fence) {
      this.fence = fenceAfter(line, this.fence, this.items.at(-1)?.column ?? 0);
      return false;
    }
    this.follow(line);
    const top = this.items.at(-1);
    this.fence = fenceAfter(line, null, top?.column ?? 0);
    this.owner = this.fence && top ? top.marker : -1;
    return true;
  }

  /** Whether `line` ends the item a fence is in, as `itemBody` ends it: a
   * line indented less than two spaces, or a marker at or left of the
   * item's own. Any other line stays in the fence, as code. */
  private endsOwner(line: string): boolean {
    const lead = leading(line);
    return !!line.trim() && (lead < 2 || (lead <= this.owner && MARKER.test(line)));
  }

  /** Move the item stack past `line` (outside code). */
  private follow(line: string): void {
    if (!line.trim()) return;
    const lead = leading(line);
    const marker = MARKER.exec(line);
    // A marker ends the items it is not nested in; any other line ends
    // those it is not indented two spaces into.
    while (this.items.length) {
      const below = this.items.at(-2)?.column ?? 0;
      const top = this.items.at(-1);
      const ends = marker ? lead <= (top?.marker ?? 0) : lead < below + 2;
      if (!ends) break;
      this.items.pop();
    }
    // `- - x` opens two items: the text is after both markers.
    if (marker) this.items.push({ marker: lead, column: (ITEM_PREFIX.exec(line)?.[0] ?? marker[0]).length });
  }
}

/** Take footnote definitions (`[^label]: text`, with indented lines that
 * continue it) out of a message's lines, outside code blocks. */
function takeFootnotes(lines: string[]): { lines: string[]; defs: Map<string, string> } {
  const out: string[] = [];
  const defs = new Map<string, string>();
  const code = new CodeTracker();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const def = code.outside(line) ? FOOTNOTE_DEF.exec(line) : null;
    if (!def || defs.size >= MAX_FOOTNOTES) {
      out.push(line);
      continue;
    }
    const body = [def[2] ?? ''];
    i = continuation(lines, i + 1, body) - 1;
    const label = (def[1] ?? '').toLowerCase();
    if (!defs.has(label)) defs.set(label, body.join('\n'));
  }
  return { lines: out, defs };
}

/** Footnotes beyond this stay text. */
const MAX_FOOTNOTES = 32;

/** Parse a whole message into blocks. Footnotes referenced in it follow
 * as a last block. */
export function parseMarkdown(text: string, depth = 0): Block[] {
  if (depth > 0 || notes) return parseBlocks(text, depth);
  const taken = takeFootnotes(text.split('\n'));
  if (!taken.defs.size) return parseBlocks(text, depth);
  notes = { defs: taken.defs, order: new Map() };
  try {
    const blocks = parseBlocks(taken.lines.join('\n'), depth);
    const used = notes;
    // A footnote's own text may reference no further footnote.
    notes = { defs: new Map(), order: new Map() };
    const items: Footnote[] = [...used.order].map(([label, n]) => ({ n, c: parseBlocks(used.defs.get(label) ?? '', 1) }));
    if (items.length) blocks.push({ t: 'footnotes', items });
    return blocks;
  } finally {
    notes = null;
  }
}

function parseBlocks(text: string, depth: number): Block[] {
  const lines = text.split('\n');
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? '';
    // Blank lines between blocks are spacing, not content.
    const read: Read = !line.trim()
      ? { block: null, next: i + 1 }
      : (readFence(lines, i) ??
        (RULE.test(line) ? { block: { t: 'hr' }, next: i + 1 } : null) ??
        readQuote(lines, i, depth) ??
        readHeading(lines, i, depth) ??
        readTable(lines, i, depth) ??
        readList(lines, i, depth) ??
        readDefList(lines, i, depth) ??
        readPara(lines, i, depth));
    if (read?.block) blocks.push(read.block);
    i = Math.max(read?.next ?? i + 1, i + 1);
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
function linkAt(s: string, i: number, budget: ScanBudget): { label: string; url: string; end: number; title?: string } | null {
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
  // `(url)`, `(<url>)`, either with an optional title: `(url "title")`,
  // `(url 'title')` or `(url (title))`. All on one line.
  let k = j + 2;
  const blanks = () => {
    while (s[k] === ' ' || s[k] === '\t') k++;
  };
  blanks();
  let url: string;
  if (s[k] === '<') {
    const close = s.indexOf('>', k + 1);
    const nl = s.indexOf('\n', k + 1);
    if (close === -1 || (nl !== -1 && nl < close)) return null;
    budget.left -= close - k;
    if (budget.left < 0) return null;
    url = s.slice(k + 1, close);
    if (url.includes('<')) return null;
    k = close + 1;
  } else {
    const start = k;
    let parens = 0;
    for (; k < s.length; k++) {
      // The URL scan counts too: many `[x](` would rescan the rest each.
      if (--budget.left < 0) return null;
      const c = s[k];
      if (c === '(') parens++;
      else if (c === ')' && parens === 0) break;
      else if (c === ')') parens--;
      else if (isSpace(c)) break;
    }
    if (parens !== 0) return null;
    url = s.slice(start, k);
  }
  const afterUrl = k;
  blanks();
  let title: string | undefined;
  const open = s[k];
  if (k > afterUrl && (open === '"' || open === "'" || open === '(')) {
    const closer = open === '(' ? ')' : open;
    let t = '';
    k++;
    for (; k < s.length; k++) {
      if (--budget.left < 0) return null;
      const c = s[k];
      if (c === '\n' || (open === '(' && c === '(')) return null;
      if (c === '\\' && ESCAPABLE_TITLE.has(s[k + 1] ?? '')) {
        t += s[k + 1];
        k++;
      } else if (c === closer) break;
      else t += c;
    }
    if (k >= s.length) return null;
    title = t;
    k++;
    blanks();
  }
  if (s[k] !== ')') return null;
  return { label: s.slice(i + 1, j), url, end: k + 1, ...(title !== undefined ? { title } : {}) };
}

type Emphasis = 'strong' | 'em' | 'del' | 'mark' | 'sub' | 'sup';

/** Whether `text` may be sub- or superscript. */
function scriptContent(text: string): boolean {
  return text.length <= 32 && !/[\s/]/.test(text) && !findLinks(text).length;
}

/** The emphasis a run of `run` delimiters `c` may open, longest first. */
function delimiterTries(c: string, run: number): [number, Emphasis][] {
  switch (c) {
    case '~':
      return run >= 2 ? [[2, 'del']] : [[1, 'sub']];
    case '=':
      return run >= 2 ? [[2, 'mark']] : [];
    case '^':
      return run === 1 ? [[1, 'sup']] : [];
    default:
      return run >= 2 ? [[2, 'strong'], [1, 'em']] : [[1, 'em']];
  }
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
    if (!inLink && (c === 'h' || c === 'H' || c === 'w' || c === 'W')) {
      const link = bareLinkAt(s, i);
      if (link) {
        flush();
        out.push(link.text === link.href ? { t: 'url', href: link.href } : { t: 'url', href: link.href, v: link.text });
        i += link.len;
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
    if (c === '[' && s[i + 1] === '^' && notes) {
      // A label is at most 32 characters: look no further for its `]`.
      const close = s.slice(i + 2, i + 35).indexOf(']') + i + 2;
      const label = close > i + 2 ? s.slice(i + 2, close).toLowerCase() : '';
      if (label && notes.defs.has(label)) {
        let n = notes.order.get(label);
        if (n === undefined) {
          n = notes.order.size + 1;
          notes.order.set(label, n);
        }
        flush();
        out.push({ t: 'fnref', n });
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
        const title = link.title ? { title: link.title } : {};
        if (image) out.push({ t: 'image', href, alt: link.label, ...title });
        else out.push({ t: 'link', href, c: link.label ? parseInline(link.label, depth + 1, true, newBudget(link.label)) : [{ t: 'text', v: href }], ...title });
        i = link.end;
        continue;
      }
    }
    if (nested && (c === '*' || c === '_' || c === '~' || c === '=' || c === '^')) {
      let run = 0;
      while (s[i + run] === c) run++;
      const after = s[i + run];
      const canOpen = !isSpace(after) && (c !== '_' || !isWordChar(s[i - 1]));
      if (canOpen) {
        const tries: [number, Emphasis][] = delimiterTries(c, run);
        let matched = false;
        for (const [len, kind] of tries) {
          // The opener is the first `len` characters of the run; the rest
          // of the run belongs to the content ("***x***" is strong(em(x))).
          const close = findCloser(s, i + run, c, len, budget);
          if (close === -1) continue;
          // Sub- and superscript are short and hold no spaces, paths or
          // links (H~2~O, X^2^), so a lone `~` or `^` in a sentence, or
          // around a path or link, stays text.
          if ((kind === 'sub' || kind === 'sup') && !scriptContent(s.slice(i + len, close))) continue;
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
          return n.v ?? n.href;
        case 'image':
          return n.alt;
        case 'fnref':
          return `[${n.n}]`;
        default:
          return plainText(n.c);
      }
    })
    .join('');
}

/** The plain text of a message's blocks, a line per block: for previews
 * (a quoted reply, a notification) that show no formatting. */
export function blocksText(blocks: Block[]): string {
  return blocks
    .map((b): string => {
      switch (b.t) {
        case 'para':
        case 'heading':
          return plainText(b.c);
        case 'code':
          return b.v;
        case 'quote':
          return blocksText(b.c);
        case 'list':
          return b.items.map((item) => blocksText(item.c)).join('\n');
        case 'table':
          return [b.head, ...b.rows].map((row) => row.map(plainText).join(' · ')).join('\n');
        case 'hr':
          return '';
        case 'deflist':
          return b.items.map((item) => [plainText(item.term), ...item.defs.map(blocksText)].join('\n')).join('\n');
        case 'footnotes':
          return b.items.map((item) => `[${item.n}] ${blocksText(item.c)}`).join('\n');
      }
    })
    .filter(Boolean)
    .join('\n');
}
