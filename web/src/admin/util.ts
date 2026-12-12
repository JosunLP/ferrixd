/**
 * Pure helpers of the admin dashboard: formatting, sorting, filtering,
 * CSV export, ban-mask matching and password generation. No DOM access, so
 * everything here is unit-tested directly.
 */

export type Json = Record<string, unknown>;

/** `3d 4h`, `2h 5m`, `4m 10s`. */
export function fmtDuration(secs: number): string {
  if (!Number.isFinite(secs) || secs < 0) return '—';
  const s = Math.floor(secs);
  const d = Math.floor(s / 86400);
  const hrs = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${hrs}h` : hrs ? `${hrs}h ${m}m` : `${m}m ${s % 60}s`;
}

/** `just now`, `5m ago`, `3h ago`, `2d ago` for a Unix time in seconds. */
export function fmtAgo(unixSecs: number, nowMs = Date.now()): string {
  if (!Number.isFinite(unixSecs) || unixSecs <= 0) return '—';
  const secs = Math.max(0, Math.floor(nowMs / 1000 - unixSecs));
  if (secs < 10) return 'just now';
  if (secs < 60) return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

/** A Unix time (seconds) as a local date and time. */
export function fmtDate(unixSecs: number): string {
  if (!Number.isFinite(unixSecs) || unixSecs <= 0) return '—';
  return new Date(unixSecs * 1000).toLocaleString();
}

/** A count with digit grouping (`12,345`). */
export function fmtNumber(n: number): string {
  return Number.isFinite(n) ? Math.round(n).toLocaleString('en-US') : '—';
}

/** A rate with one decimal below 100 (`3.4`, `120`). */
export function fmtRate(n: number): string {
  if (!Number.isFinite(n)) return '—';
  return n >= 100 ? Math.round(n).toLocaleString('en-US') : n.toFixed(1);
}

export type Sortable = string | number | boolean | null | undefined;

/** Order two cell values: empty last, numbers numerically, text naturally. */
export function compareValues(a: Sortable, b: Sortable): number {
  const emptyA = a === null || a === undefined || a === '';
  const emptyB = b === null || b === undefined || b === '';
  if (emptyA || emptyB) return emptyA === emptyB ? 0 : emptyA ? 1 : -1;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'boolean' && typeof b === 'boolean') return Number(b) - Number(a);
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
}

/** Sort rows by a key function; stable, `desc` flips the order (empty stays last). */
export function sortRows<T>(rows: readonly T[], key: (row: T) => Sortable, desc = false): T[] {
  return rows
    .map((row, index) => ({ row, index, value: key(row) }))
    .sort((x, y) => {
      const emptyX = x.value === null || x.value === undefined || x.value === '';
      const emptyY = y.value === null || y.value === undefined || y.value === '';
      if (emptyX !== emptyY) return emptyX ? 1 : -1;
      const c = compareValues(x.value, y.value);
      return (desc ? -c : c) || x.index - y.index;
    })
    .map((entry) => entry.row);
}

/**
 * Whether a row matches a search query: every whitespace-separated term
 * must occur (case-insensitively) in at least one of the values. A term
 * `-foo` excludes rows containing `foo`.
 */
export function matchesQuery(values: readonly Sortable[], query: string): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return true;
  const haystack = values
    .filter((v) => v !== null && v !== undefined)
    .map((v) => String(v).toLowerCase());
  return terms.every((term) => {
    if (term.startsWith('-') && term.length > 1) return !haystack.some((v) => v.includes(term.slice(1)));
    return haystack.some((v) => v.includes(term));
  });
}

/** One CSV field: quoted when needed, spreadsheet formulas neutralised. */
export function csvField(value: Sortable): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/** RFC 4180 CSV with a header row and CRLF line ends. */
export function toCsv(header: readonly string[], rows: readonly (readonly Sortable[])[]): string {
  return [header, ...rows].map((row) => row.map(csvField).join(',')).join('\r\n') + '\r\n';
}

/** Fold ASCII letters only, as the server's mask matching does
 * (`crates/ferrixd/src/mask.rs`): the Kelvin sign is not a `k` there. */
function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

/** ASCII-case-insensitive IRC glob match (`*` any run, `?` one character,
 * by code point), the server's rule. */
export function globMatch(pattern: string, text: string): boolean {
  const p = [...asciiLower(pattern)];
  const t = [...asciiLower(text)];
  let pi = 0;
  let ti = 0;
  let star = -1;
  let mark = 0;
  while (ti < t.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === t[ti])) {
      pi++;
      ti++;
    } else if (pi < p.length && p[pi] === '*') {
      star = pi++;
      mark = ti;
    } else if (star !== -1) {
      pi = star + 1;
      ti = ++mark;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') pi++;
  return pi === p.length;
}

/** Whether an IP matches a D-line mask. The server compares D-lines as
 * globs against the IP text, so a CIDR range matches nothing. */
export function ipMatches(mask: string, ip: string): boolean {
  if (mask.includes('/')) return false;
  return globMatch(mask, ip);
}

export interface BanTarget {
  nick?: string;
  user: string;
  host: string;
  ip: string;
}

/** A K/G-line mask in the server's full `nick!user@host` form (as
 * `normalize_ban_mask` does): `user@host` → `*!user@host`, `nick!user` →
 * `nick!user@*`, a bare word → `word!*@*`. A mask starting with `~` is an
 * extended ban there and stays as it is (so `~alice@host` is not read as
 * the user `~alice`). */
export function normalizeBanMask(mask: string): string {
  if (mask.startsWith('~')) return mask;
  if (mask.includes('!')) return mask.includes('@') ? mask : `${mask}@*`;
  return mask.includes('@') ? `*!${mask}` : `${mask}!*@*`;
}

/** Whether a K/G-line or D-line hits a user, as the server judges it: a
 * K/G-line against the full real hostmask `nick!user@ip` (never the shown,
 * possibly cloaked host), a D-line against the IP. */
export function banHits(kind: 'kline' | 'gline' | 'dline', mask: string, target: BanTarget): boolean {
  const m = mask.trim();
  if (!m) return false;
  if (kind === 'dline') return ipMatches(m, target.ip);
  return globMatch(normalizeBanMask(m), `${target.nick ?? '*'}!${target.user}@${target.ip}`);
}

/** The suggested ban mask for a user: `*@ip` for K/G-lines (they match the
 * real address, not a cloaked host), the IP for D-lines. */
export function suggestBanMask(kind: 'kline' | 'gline' | 'dline', target: BanTarget): string {
  return kind === 'dline' ? target.ip : `*@${target.ip}`;
}

const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_';

/** A random password from an unambiguous alphabet (no rejection bias). */
export function generatePassword(length = 20, random: (bytes: Uint8Array<ArrayBuffer>) => Uint8Array = (b) => crypto.getRandomValues(b)): string {
  const out: string[] = [];
  const limit = 256 - (256 % PASSWORD_ALPHABET.length);
  while (out.length < length) {
    for (const byte of random(new Uint8Array(new ArrayBuffer(length * 2)))) {
      if (byte < limit && out.length < length) out.push(PASSWORD_ALPHABET[byte % PASSWORD_ALPHABET.length] ?? '');
    }
  }
  return out.join('');
}

export type Level = 'ok' | 'warn' | 'critical' | 'unknown';

/** Days left as `12 days`, `3 years` (long-lived dev certificates), or `expired`. */
export function fmtDaysLeft(days: number): string {
  if (days < 0) return 'expired';
  if (days >= 730) return `${Math.floor(days / 365)} years`;
  return days === 1 ? '1 day' : `${days} days`;
}

/** Days until a certificate expires and how worried to be about it. */
export function certStatus(notAfterSecs: number, nowMs = Date.now()): { days: number | null; level: Level } {
  if (!Number.isFinite(notAfterSecs) || notAfterSecs <= 0) return { days: null, level: 'unknown' };
  const days = Math.floor((notAfterSecs * 1000 - nowMs) / 86_400_000);
  return { days, level: days < 7 ? 'critical' : days < 21 ? 'warn' : 'ok' };
}

export interface Sample {
  time: number;
  messages: number;
  commands: number;
  connections: number;
}

export interface Rate {
  time: number;
  messages: number;
  commands: number;
  /** New connections per minute. */
  connections: number;
}

/** Per-second rates between consecutive counter samples (counter resets are skipped). */
export function ratesOf(samples: readonly Sample[]): Rate[] {
  const out: Rate[] = [];
  for (let i = 1; i < samples.length; i++) {
    const a = samples[i - 1];
    const b = samples[i];
    if (!a || !b || b.time <= a.time) continue;
    if (b.messages < a.messages || b.commands < a.commands || b.connections < a.connections) continue;
    const secs = (b.time - a.time) / 1000;
    out.push({
      time: b.time,
      messages: (b.messages - a.messages) / secs,
      commands: (b.commands - a.commands) / secs,
      connections: ((b.connections - a.connections) / secs) * 60,
    });
  }
  return out;
}

/** The configured web-client URL as a link: a slash ends the path, the
 * query string and fragment stay as configured. */
export function webClientHref(url: string): string {
  try {
    const parsed = new URL(url);
    if (!parsed.pathname.endsWith('/')) parsed.pathname += '/';
    return parsed.href;
  } catch {
    return url;
  }
}

/** How often the dashboard samples the server's counters. */
export const POLL_MS = 3000;
/** How long one overview poll may take, body included. */
export const POLL_TIMEOUT_MS = 15_000;

/** An SVG path through `values` scaled into a `width`×`height` box.
 *
 * Without `times` the values sit in evenly spaced slots, newest on the
 * right. With `times` (one per value, in ms) each point is placed by its
 * age relative to the newest one over `slots - 1` steps of `stepMs`, and
 * a gap of more than 2.5 steps (a stalled poll, a sleeping tab) breaks
 * the line instead of drawing a straight segment across it. */
export function linePath(values: readonly number[], width: number, height: number, max: number, slots: number, times?: readonly number[], stepMs = POLL_MS): string {
  if (!values.length) return `M0,${height - 2} L${width},${height - 2}`;
  const step = width / Math.max(1, slots - 1);
  const offset = (slots - values.length) * step;
  const top = Math.max(max, 1e-9);
  const y = (v: number) => (height - (v / top) * (height - 6) - 3).toFixed(1);
  if (!times || times.length !== values.length) {
    return values.map((v, i) => `${i ? 'L' : 'M'}${(offset + i * step).toFixed(1)},${y(v)}`).join(' ');
  }
  const newest = times.at(-1) ?? 0;
  const span = Math.max(1, slots - 1) * stepMs;
  // Runs of points joined by line segments; a point alone (gaps on both
  // sides) gets a short tick, since a bare move draws nothing.
  const runs: { x: number; y: string }[][] = [];
  let prev: number | undefined;
  values.forEach((v, i) => {
    const t = times[i] ?? newest;
    const x = width - ((newest - t) / span) * width;
    if (x < 0) {
      prev = undefined;
      return;
    }
    const jump = prev === undefined || t - prev > stepMs * 2.5;
    if (jump) runs.push([]);
    runs.at(-1)?.push({ x, y: y(v) });
    prev = t;
  });
  const parts = runs.map((run) => {
    const [only] = run;
    if (run.length === 1 && only) {
      const right = Math.min(width, only.x + 1.5);
      const left = Math.max(0, right - 3);
      return `M${left.toFixed(1)},${only.y} L${right.toFixed(1)},${only.y}`;
    }
    return run.map((p, i) => `${i ? 'L' : 'M'}${p.x.toFixed(1)},${p.y}`).join(' ');
  });
  return parts.length ? parts.join(' ') : `M0,${height - 2} L${width},${height - 2}`;
}

export type Tab = 'overview' | 'users' | 'channels' | 'accounts' | 'bans' | 'network' | 'plugins' | 'server' | 'activity';

export const TAB_IDS: readonly Tab[] = ['overview', 'users', 'channels', 'accounts', 'bans', 'network', 'plugins', 'server', 'activity'];

/** `#users?q=alice` → `{ tab: 'users', query: 'alice' }`; unknown tabs fall back to the overview. */
export function parseHash(hash: string): { tab: Tab; query: string } {
  const raw = hash.replace(/^#/, '');
  const [name = '', search = ''] = raw.split('?', 2);
  const tab = (TAB_IDS as readonly string[]).includes(name) ? (name as Tab) : 'overview';
  const query = new URLSearchParams(search).get('q') ?? '';
  return { tab, query };
}

/** The hash for a tab and optional search query. */
export function formatHash(tab: Tab, query = ''): string {
  return query ? `#${tab}?${new URLSearchParams({ q: query }).toString()}` : `#${tab}`;
}

/** Split a mode change like `+lk 10 key` into the flags and their arguments. */
export function splitModes(input: string): { flags: string; args: string[] } | null {
  const parts = input.trim().split(/\s+/).filter(Boolean);
  const flags = parts.shift() ?? '';
  if (!/^[+-][A-Za-z+-]*$/.test(flags) || !/[A-Za-z]/.test(flags)) return null;
  return { flags, args: parts };
}

/** A console command line safe to keep in history and the Activity log:
 * everything after the account name of `account create` /
 * `account set-password` (or a mistyped `account` subcommand) and the
 * arguments of a `channel set-modes` with `k` are replaced, mirroring the
 * server's own log redaction. */
export function redactConsole(cmd: string, args: string[]): string {
  // Compared case-insensitively: a mistyped `ACCOUNT create` is refused by
  // the server, but its password must not be kept in the history either.
  const command = cmd.toLowerCase();
  const sub = args[0]?.toLowerCase();
  // A password with spaces arrives split into several words, and for
  // `account create` a word after it may still be part of it rather than
  // the e-mail: redact everything after the account name. A mistyped
  // subcommand (`set-pasword`) may carry a password too, so only `delete`
  // keeps its arguments.
  const secretRest = command === 'account' && sub !== undefined && sub !== 'delete';
  const secret = secretRest ? 2 : -1;
  // `channel set-modes <#chan> <modes> [args…]`: with k (any case) in the modes, the arguments may include a channel key.
  const keyed = command === 'channel' && sub === 'set-modes' && /k/i.test(args[2] ?? '');
  return [cmd, ...args.map((a, i) => (i === secret || (secretRest && i > secret) || (keyed && i >= 3) ? '<redacted>' : a))].join(' ');
}
