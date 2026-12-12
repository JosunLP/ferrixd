import { auditA11y } from '@bquery/bquery/a11y';
import { signal } from '@bquery/bquery/reactive';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { type SectionContext, accountsSection, clearConsoleHistory, bansSection, channelsSection, overviewSection, serverSection, topology, usersSection } from '../src/admin/sections';
import { Scope } from '../src/ui/dom';
import { isReadCommand } from '../src/admin/api';
import { activity, confirmDialog, dataTable, formDialog, resetTableState, setTableQuery, toasts } from '../src/admin/ui';
import {
  type Rate,
  webClientHref,
  banHits,
  certStatus,
  compareValues,
  csvField,
  fmtAgo,
  fmtDuration,
  formatHash,
  generatePassword,
  globMatch,
  ipMatches,
  linePath,
  matchesQuery,
  parseHash,
  ratesOf,
  redactConsole,
  sortRows,
  splitModes,
  toCsv,
} from '../src/admin/util';

describe('admin helpers', () => {
  it('formats durations and relative times', () => {
    expect(fmtDuration(42)).toBe('0m 42s');
    expect(fmtDuration(3 * 3600 + 120)).toBe('3h 2m');
    expect(fmtDuration(2 * 86400 + 5 * 3600)).toBe('2d 5h');
    expect(fmtDuration(-1)).toBe('—');
    const now = 1_000_000_000_000;
    expect(fmtAgo(now / 1000 - 3, now)).toBe('just now');
    expect(fmtAgo(now / 1000 - 300, now)).toBe('5m ago');
    expect(fmtAgo(now / 1000 - 7200, now)).toBe('2h ago');
    expect(fmtAgo(0, now)).toBe('—');
  });

  it('sorts naturally with empty values last', () => {
    expect(compareValues(2, 10)).toBeLessThan(0);
    expect(compareValues('item2', 'item10')).toBeLessThan(0);
    expect(compareValues('Bob', 'alice')).toBeGreaterThan(0);
    const rows = [{ v: 'b' }, { v: null }, { v: 'a' }, { v: 'c' }];
    expect(sortRows(rows, (r) => r.v).map((r) => r.v)).toEqual(['a', 'b', 'c', null]);
    expect(sortRows(rows, (r) => r.v, true).map((r) => r.v)).toEqual(['c', 'b', 'a', null]);
  });

  it('matches search terms across cells, with exclusions', () => {
    expect(matchesQuery(['alice', 'example.org'], 'ALI exam')).toBe(true);
    expect(matchesQuery(['alice', 'example.org'], 'ali bob')).toBe(false);
    expect(matchesQuery(['alice', 'example.org'], '-bob')).toBe(true);
    expect(matchesQuery(['alice', 'example.org'], '-alice')).toBe(false);
    expect(matchesQuery([null, 3], '3')).toBe(true);
    expect(matchesQuery(['x'], '   ')).toBe(true);
  });

  it('writes CSV safely', () => {
    expect(csvField('a,b')).toBe('"a,b"');
    expect(csvField('say "hi"')).toBe('"say ""hi"""');
    expect(csvField('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
    expect(csvField(null)).toBe('');
    expect(toCsv(['A', 'B'], [[1, 'x']])).toBe('A,B\r\n1,x\r\n');
  });

  it('keeps console passwords out of history', () => {
    expect(redactConsole('account', ['set-password', 'alice', 'hunter2'])).toBe('account set-password alice <redacted>');
    expect(redactConsole('account', ['set-password', 'alice', 'correct', 'horse'])).toBe('account set-password alice <redacted> <redacted>');
    // The e-mail may be the rest of a password with spaces: hidden too.
    expect(redactConsole('account', ['create', 'bob', 'pw', 'b@example.org'])).toBe('account create bob <redacted> <redacted>');
    expect(redactConsole('account', ['create', 'bob', 'correct', 'horse@example.com'])).toBe('account create bob <redacted> <redacted>');
    expect(redactConsole('clients', [])).toBe('clients');
    expect(redactConsole('account', ['set-pasword', 'bob', 's3cret'])).toBe('account set-pasword bob <redacted>');
    expect(redactConsole('account', ['delete', 'bob'])).toBe('account delete bob');
    expect(redactConsole('channel', ['set-modes', '#c', '+k', 'hunter2'])).toBe('channel set-modes #c +k <redacted>');
    expect(redactConsole('channel', ['set-modes', '#c', '+o', 'bob'])).toBe('channel set-modes #c +o bob');
    // Whatever the casing (the server refuses it, the history still hides it).
    expect(redactConsole('ACCOUNT', ['Create', 'bob', 'pw'])).toBe('ACCOUNT Create bob <redacted>');
    expect(redactConsole('Channel', ['SET-MODES', '#c', '+K', 'hunter2'])).toBe('Channel SET-MODES #c +K <redacted>');
  });

  it('matches ban masks like the server', () => {
    expect(globMatch('*@*.example.org', 'u@host.example.org')).toBe(true);
    expect(globMatch('a?c', 'ABC')).toBe(true);
    // ASCII folding only, as on the server; `?` is one code point.
    expect(globMatch('\u212Aate!*@*', 'kate!u@h')).toBe(false);
    expect(globMatch('?!*@*', '\u{1F600}!u@h')).toBe(true);
    expect(globMatch('a*', 'b')).toBe(false);
    // The server matches D-lines as globs, so CIDR ranges hit nobody.
    expect(ipMatches('203.0.113.0/24', '203.0.113.77')).toBe(false);
    expect(ipMatches('203.0.113.*', '203.0.113.77')).toBe(true);
    expect(ipMatches('0.0.0.0/0', '8.8.8.8')).toBe(false);
    expect(ipMatches('2001:db8::/32', '2001:db8::1')).toBe(false);
    const target = { nick: 'eve', user: '~eve', host: 'evil.example', ip: '198.51.100.9' };
    // As the server: the full real hostmask nick!user@ip, never the shown host.
    expect(banHits('kline', '*@evil.example', target)).toBe(false);
    expect(banHits('kline', '*!*@198.51.100.9', target)).toBe(true);
    expect(banHits('gline', '*@198.51.100.*', target)).toBe(true);
    expect(banHits('kline', 'bob@*', target)).toBe(false);
    // A leading `~` is kept as the server keeps it: no `*!` in front.
    expect(banHits('kline', '~eve@198.51.100.9', target)).toBe(false);
    expect(banHits('kline', '*!~eve@198.51.100.9', target)).toBe(true);
    // A nick qualifier picks one of two users on the same address.
    const sibling = { ...target, nick: 'mallory' };
    expect(banHits('kline', 'eve!*@198.51.100.9', target)).toBe(true);
    expect(banHits('kline', 'eve!*@198.51.100.9', sibling)).toBe(false);
    expect(banHits('kline', 'eve', target)).toBe(true);
    expect(banHits('kline', 'eve', sibling)).toBe(false);
    expect(banHits('dline', '198.51.100.*', target)).toBe(true);
    expect(banHits('dline', '', target)).toBe(false);
  });

  it('generates unbiased passwords of the requested length', () => {
    const pw = generatePassword(24);
    expect(pw).toHaveLength(24);
    expect(pw).toMatch(/^[A-Za-z2-9_-]+$/);
    expect(generatePassword(16)).not.toBe(generatePassword(16));
    // Bytes above the rejection limit are skipped.
    let calls = 0;
    const fake = (b: Uint8Array) => {
      calls++;
      b.fill(calls === 1 ? 255 : 0);
      return b;
    };
    expect(generatePassword(4, fake)).toBe('AAAA');
  });

  it('rates certificates and traffic', () => {
    const now = Date.UTC(2026, 0, 1);
    expect(certStatus(0, now)).toEqual({ days: null, level: 'unknown' });
    expect(certStatus(now / 1000 + 3 * 86400, now).level).toBe('critical');
    expect(certStatus(now / 1000 + 14 * 86400, now).level).toBe('warn');
    expect(certStatus(now / 1000 + 60 * 86400, now)).toEqual({ days: 60, level: 'ok' });
    const rates = ratesOf([
      { time: 0, messages: 0, commands: 0, connections: 0 },
      { time: 2000, messages: 10, commands: 4, connections: 1 },
      { time: 4000, messages: 3, commands: 6, connections: 1 }, // restart: skipped
    ]);
    expect(rates).toEqual([{ time: 2000, messages: 5, commands: 2, connections: 30 }]);
    expect(linePath([], 100, 50, 1, 10)).toBe('M0,48 L100,48');
    expect(linePath([0, 1], 100, 50, 1, 2)).toBe('M0.0,47.0 L100.0,3.0');
  });

  it('places timed points by age and breaks the line at a gap', () => {
    // 5 slots of 1 s: points 0 s, 1 s, then a 3 s gap to 4 s.
    expect(linePath([0, 1, 1], 100, 50, 1, 5, [0, 1000, 4000], 1000)).toBe('M0.0,47.0 L25.0,3.0 M97.0,3.0 L100.0,3.0');
    // A point older than the window is left out.
    expect(linePath([1, 0], 100, 50, 1, 2, [0, 5000], 1000)).toBe('M97.0,47.0 L100.0,47.0');
  });

  it('round-trips the address bar', () => {
    expect(parseHash('#users?q=alice%20bob')).toEqual({ tab: 'users', query: 'alice bob' });
    expect(parseHash('#nope')).toEqual({ tab: 'overview', query: '' });
    expect(parseHash('')).toEqual({ tab: 'overview', query: '' });
    expect(formatHash('bans', 'plugin:spam')).toBe('#bans?q=plugin%3Aspam');
    expect(parseHash(formatHash('bans', 'plugin:spam'))).toEqual({ tab: 'bans', query: 'plugin:spam' });
    expect(formatHash('users')).toBe('#users');
  });

  it('splits mode changes', () => {
    expect(splitModes('+lk 10 key')).toEqual({ flags: '+lk', args: ['10', 'key'] });
    expect(splitModes('-m')).toEqual({ flags: '-m', args: [] });
    expect(splitModes('m')).toBeNull();
    expect(splitModes('+')).toBeNull();
  });
});

function auditErrors(el: HTMLElement): string[] {
  document.body.replaceChildren(el);
  return auditA11y(document.body)
    .findings.filter((f) => f.severity === 'error')
    .map((f) => `${f.rule}: ${f.message} <${f.element.tagName.toLowerCase()} class="${f.element.getAttribute('class') ?? ''}">`);
}

describe('admin table', () => {
  beforeEach(() => resetTableState());

  const rows = [
    { nick: 'alice', channels: 3 },
    { nick: 'bob', channels: 10 },
    { nick: 'carol', channels: 1 },
  ];
  const make = (extra: Partial<Parameters<typeof dataTable<(typeof rows)[number]>>[0]> = {}) =>
    dataTable({
      id: 't',
      rows,
      rowKey: (r) => r.nick,
      columns: [
        { key: 'nick', label: 'Nick', value: (r) => r.nick },
        { key: 'channels', label: 'Channels', numeric: true, value: (r) => r.channels },
      ],
      ...extra,
    });
  const names = (el: HTMLElement) => [...el.querySelectorAll('tbody tr')].map((tr) => tr.querySelector('td')?.textContent);

  it('searches, sorts and counts', () => {
    const el = make();
    document.body.replaceChildren(el);
    expect(names(el)).toEqual(['alice', 'bob', 'carol']);
    const sortChannels = el.querySelectorAll<HTMLButtonElement>('th button.sort')[1];
    sortChannels?.click(); // numeric columns sort descending first
    expect(names(el)).toEqual(['bob', 'alice', 'carol']);
    expect(el.querySelectorAll('th')[1]?.getAttribute('aria-sort')).toBe('descending');
    // The header is rebuilt: click the current button, which keeps focus.
    const again = el.querySelectorAll<HTMLButtonElement>('th button.sort')[1];
    expect(again).not.toBe(sortChannels);
    expect(document.activeElement).toBe(again);
    again?.click();
    expect(names(el)).toEqual(['carol', 'alice', 'bob']);
    expect(el.querySelectorAll('th')[1]?.getAttribute('aria-sort')).toBe('ascending');
    // Phones sort from the toolbar (the header row is hidden there).
    const sortBy = el.querySelector<HTMLSelectElement>('select.table-sort');
    expect(sortBy?.value).toBe('channels:asc');
    if (!sortBy) throw new Error('no sort select');
    sortBy.value = 'nick:desc';
    sortBy.dispatchEvent(new Event('change'));
    expect(names(el)).toEqual(['carol', 'bob', 'alice']);
    const search = el.querySelector<HTMLInputElement>('[data-admin-search]');
    if (!search) throw new Error('no search');
    search.value = 'o';
    search.dispatchEvent(new Event('input'));
    expect(names(el)).toEqual(['carol', 'bob']);
    expect(el.querySelector('.table-count')?.textContent).toBe('2 of 3');
    search.value = 'zzz';
    search.dispatchEvent(new Event('input'));
    expect(el.querySelector('tr.empty')?.textContent).toBe('No rows match the search.');
  });

  it('remembers sort and search across re-renders and follows navigation', () => {
    const first = make();
    first.querySelectorAll<HTMLButtonElement>('th button.sort')[1]?.click();
    expect(names(make())).toEqual(['bob', 'alice', 'carol']);
    setTableQuery('t', 'car');
    expect(names(make())).toEqual(['carol']);
    expect(names(make({ query: 'ali' }))).toEqual(['alice']);
  });

  it('filters and runs bulk actions on the selection', () => {
    const run = vi.fn();
    const el = make({
      filter: { label: 'Show', options: [['all', 'All', () => true], ['busy', 'Busy', (r) => r.channels > 2]] },
      bulk: [{ label: 'Kick', run }],
    });
    document.body.replaceChildren(el);
    const filter = el.querySelector<HTMLSelectElement>('.table-filter');
    if (!filter) throw new Error('no filter');
    filter.value = 'busy';
    filter.dispatchEvent(new Event('change'));
    expect(names(el).length).toBe(2);
    const all = el.querySelector<HTMLInputElement>('th.select input');
    if (!all) throw new Error('no select-all');
    all.checked = true;
    all.dispatchEvent(new Event('change'));
    expect(el.querySelector('.bulk-bar')?.hasAttribute('hidden')).toBe(false);
    expect(el.querySelector('.bulk-bar strong')?.textContent).toBe('2 selected');
    [...el.querySelectorAll<HTMLButtonElement>('.bulk-bar button')].find((b) => b.textContent === 'Kick')?.click();
    expect(run).toHaveBeenCalledWith([rows[0], rows[1]]);
  });

  it('has no accessibility errors', () => {
    expect(auditErrors(make({ bulk: [{ label: 'x', run: () => undefined }], filter: { label: 'Show', options: [['a', 'A', () => true]] }, exportName: 'x', actions: () => [] }))).toEqual([]);
  });
});

describe('admin dialogs', () => {
  afterEach(() => document.body.replaceChildren());

  it('collects values, validates and cancels', async () => {
    const pending = formDialog({
      title: 'Ban',
      fields: [
        { name: 'kind', label: 'Type', type: 'select', options: [['kline', 'K'], ['dline', 'D']], value: 'kline' },
        { name: 'mask', label: 'Mask', required: true },
      ],
      onInput: (v, set, changed) => changed === 'kind' && set('mask', v.kind === 'dline' ? '1.2.3.4' : '*@x'),
      preview: (v) => `mask=${v.mask}`,
      validate: (v) => (v.mask === '*' ? 'too broad' : null),
    });
    const dialog = document.querySelector('dialog');
    if (!dialog) throw new Error('no dialog');
    expect(auditErrors(dialog)).toEqual([]);
    const form = dialog.querySelector('form');
    const submit = () => form?.dispatchEvent(new Event('submit', { cancelable: true }));
    submit();
    expect(dialog.querySelector('.field-error')?.textContent).toBe('Mask is required.');
    const mask = dialog.querySelector<HTMLInputElement>('input[name=mask]');
    if (!mask) throw new Error('no mask');
    mask.value = '*';
    submit();
    expect(dialog.querySelector('.field-error')?.textContent).toBe('too broad');
    const kind = dialog.querySelector<HTMLSelectElement>('select[name=kind]');
    if (!kind) throw new Error('no kind');
    kind.value = 'dline';
    kind.dispatchEvent(new Event('change', { bubbles: true }));
    expect(mask.value).toBe('1.2.3.4');
    expect(dialog.querySelector('.dialog-preview')?.textContent).toBe('mask=1.2.3.4');
    submit();
    await expect(pending).resolves.toEqual({ kind: 'dline', mask: '1.2.3.4' });
    expect(document.querySelector('dialog')).toBeNull();

    const cancelled = confirmDialog('Sure?', 'Really.');
    [...document.querySelectorAll<HTMLButtonElement>('dialog button')].find((b) => b.textContent === 'Cancel')?.click();
    await expect(cancelled).resolves.toBe(false);
  });

  it('requires typing the name for irreversible actions', async () => {
    const pending = confirmDialog('Delete bob?', 'Gone for good.', { typeToConfirm: 'bob', danger: true, confirmLabel: 'Delete' });
    const dialog = document.querySelector('dialog');
    const submit = dialog?.querySelector<HTMLButtonElement>('button[type=submit]');
    expect(submit?.disabled).toBe(true);
    const input = dialog?.querySelector<HTMLInputElement>('input');
    if (!input || !submit) throw new Error('missing');
    input.value = 'bob';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    expect(submit.disabled).toBe(false);
    dialog?.querySelector('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await expect(pending).resolves.toBe(true);
  });

  it('generates and reveals passwords', async () => {
    const pending = formDialog({ title: 'pw', fields: [{ name: 'password', label: 'Password', type: 'password', generate: true }] });
    const input = document.querySelector<HTMLInputElement>('input[name=password]');
    [...document.querySelectorAll<HTMLButtonElement>('dialog button')].find((b) => b.textContent === 'Generate')?.click();
    expect(input?.value).toHaveLength(20);
    expect(input?.type).toBe('text');
    document.querySelector('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    const values = await pending;
    expect(values?.password).toHaveLength(20);
  });
});

// ----- sections against a fake admin API ------------------------------------------

type Handler = (cmd: string, args: string[]) => unknown;

function fakeApi(handler: Handler, calls: [string, string[]][] = []) {
  vi.stubGlobal('fetch', async (path: string, init?: RequestInit) => {
    if (path === '/api/control') {
      const { cmd, args } = JSON.parse(String(init?.body)) as { cmd: string; args: string[] };
      calls.push([cmd, args]);
      try {
        return new Response(JSON.stringify({ ok: true, data: handler(cmd, args) }), { status: 200 });
      } catch (err) {
        return new Response(JSON.stringify({ ok: false, error: (err as Error).message }), { status: 200 });
      }
    }
    return new Response(JSON.stringify({ error: 'no such endpoint' }), { status: 404 });
  });
  return calls;
}

/** The scope of the current test's sections, disposed after the test so
 * their cleanups (timers, effects) run as when a section is left. */
let testScope = new Scope();

function context(extra: Partial<SectionContext> = {}): SectionContext {
  const scope = testScope;
  return {
    refresh: vi.fn(),
    go: vi.fn(),
    query: '',
    setQuery: vi.fn(),
    overview: signal(null),
    rates: signal<Rate[]>([]),
    slots: 10,
    pollNow: vi.fn(),
    onCleanup: (fn) => scope.onCleanup(fn),
    effect: (fn) => scope.effect(fn),
    ...extra,
  };
}

const CLIENTS = [
  { nick: 'alice', user: '~a', host: 'home.example', ip: '192.0.2.1', realname: 'Alice', account: 'alice', oper: true, secure: true, service: false, registered: true, away: false, channels: 2, connected_secs: 4000, idle_secs: 5 },
  { id: 7, nick: 'eve', user: '~e', host: 'evil.example', ip: '198.51.100.9', realname: '', account: null, oper: false, secure: false, service: false, registered: true, away: true, channels: 0, connected_secs: 30, idle_secs: 30 },
];

describe('admin sections', () => {
  beforeEach(() => {
    testScope = new Scope();
    resetTableState();
    clearConsoleHistory();
    activity.value = [];
    toasts.value = [];
  });
  afterEach(() => {
    testScope.dispose();
    vi.unstubAllGlobals();
    document.body.replaceChildren();
  });

  it('lists users with badges and disconnects one through a dialog', async () => {
    const calls = fakeApi((cmd) => (cmd === 'clients' ? CLIENTS : { killed: 'eve' }));
    const ctx = context();
    const el = await usersSection(ctx);
    document.body.replaceChildren(el);
    expect(el.querySelectorAll('tbody tr').length).toBe(2);
    expect(el.querySelector('tbody tr')?.textContent).toContain('oper');
    expect([...el.querySelectorAll('tbody tr')][1]?.textContent).toContain('no TLS');
    expect(auditErrors(el)).toEqual([]);
    const kill = [...el.querySelectorAll<HTMLButtonElement>('tbody tr')][1]?.querySelector<HTMLButtonElement>('button.danger');
    kill?.click();
    const dialog = document.querySelector('dialog');
    expect(dialog?.querySelector('h2')?.textContent).toBe('Disconnect eve');
    dialog?.querySelector('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await vi.waitFor(() => expect(calls.some(([c]) => c === 'kill-id')).toBe(true));
    // By connection id, not by nick (which may have moved on).
    expect(calls.find(([c]) => c === 'kill-id')?.[1]).toEqual(['7', 'Killed by admin']);
    await vi.waitFor(() => expect(ctx.refresh).toHaveBeenCalled());
    expect(activity.peek()[0]).toMatchObject({ action: 'kill eve', ok: true });
  });

  it('previews who a ban would hit', async () => {
    fakeApi((cmd) => (cmd === 'clients' ? CLIENTS : { klines: [{ mask: '*@spam.example', reason: 'spam', set_by: 'plugin:guard', set_at: 1 }], dlines: [] }));
    const ctx = context();
    const el = await bansSection(ctx);
    document.body.replaceChildren(el);
    expect(el.querySelector('tbody')?.textContent).toContain('plugin:guard');
    [...el.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent?.includes('Add ban'))?.click();
    const mask = document.querySelector<HTMLInputElement>('dialog input[name=mask]');
    if (!mask) throw new Error('no mask');
    // K-lines match the real address (the server ignores a shown host).
    mask.value = '*@19*';
    mask.dispatchEvent(new Event('input', { bubbles: true }));
    expect(document.querySelector('.dialog-preview')?.textContent).toContain('2 local user(s): alice, eve');
    mask.value = '*@*.example';
    mask.dispatchEvent(new Event('input', { bubbles: true }));
    expect(document.querySelector('.dialog-preview')?.textContent).toContain('Matches no local user');
    mask.value = '198.51.100.*';
    const kind = document.querySelector<HTMLSelectElement>('dialog select[name=kind]');
    if (!kind) throw new Error('no kind');
    kind.value = 'dline';
    kind.dispatchEvent(new Event('change', { bubbles: true }));
    expect(document.querySelector('.dialog-preview')?.textContent).toContain('1 local user(s): eve');
  });

  it('marks ban hits unknown when the user list fails', async () => {
    fakeApi((cmd) => {
      if (cmd === 'clients') throw new Error('down');
      return { klines: [{ mask: '*@192.0.2.*', reason: 'x', set_by: 'oper', set_at: 1 }], dlines: [] };
    });
    const el = await bansSection(context());
    document.body.replaceChildren(el);
    expect(el.querySelector('tbody')?.textContent).toContain('unknown');
  });

  it('joins live and registered channels on the server key', async () => {
    fakeApi((cmd) =>
      cmd === 'channels'
        ? // The live row knows nothing of the registration...
          [{ name: '#[work]', key: '#{work}', members: 1, remote_members: 0, modes: '+nt', topic: '', bans: 0, created_at: 1, registered: false }]
        : // ...which only the registration list has, under another spelling.
          [{ name: '#{work}', key: '#{work}', founder: 'alice' }],
    );
    const el = await channelsSection(context());
    document.body.replaceChildren(el);
    const rows = el.querySelectorAll('tbody tr');
    expect(rows.length).toBe(1);
    expect(rows[0]?.textContent).toContain('registered');
    expect(rows[0]?.textContent).toContain('alice');
  });

  it('shows registered-but-empty channels and links founders to accounts', async () => {
    fakeApi((cmd) =>
      cmd === 'channels'
        ? [{ name: '#rust', members: 3, remote_members: 1, modes: '+nt', topic: 'Rust!', bans: 0, created_at: 1, registered: true, founder: 'alice' }]
        : [{ name: '#rust', founder: 'alice' }, { name: '#quiet', founder: 'bob' }],
    );
    const ctx = context();
    const el = await channelsSection(ctx);
    document.body.replaceChildren(el);
    const rows = [...el.querySelectorAll('tbody tr')];
    expect(rows.length).toBe(2);
    expect(rows[1]?.classList.contains('dim')).toBe(true);
    expect(rows[0]?.textContent).toContain('3 + 1 remote');
    [...el.querySelectorAll<HTMLButtonElement>('button.inline-link')].find((b) => b.textContent === 'alice')?.click();
    expect(ctx.go).toHaveBeenCalledWith('accounts', 'alice');
    expect(auditErrors(el)).toEqual([]);
  });

  it('counts online sessions per account', async () => {
    fakeApi((cmd) => (cmd === 'clients' ? CLIENTS : [{ name: 'alice', managed: true, email: 'a@example.org', verified: true, certificates: 1 }, { name: 'ops', managed: false }]));
    const el = await accountsSection(context());
    document.body.replaceChildren(el);
    expect(el.querySelector('tbody')?.textContent).toContain('1 connection(s)');
    expect(el.querySelector('.chips')?.textContent).toContain('1 online');
    expect(auditErrors(el)).toEqual([]);
  });

  it('renders the overview from the live signal', async () => {
    fakeApi(() => null);
    const overview = signal<Record<string, unknown> | null>({
      status: { name: 'irc.test', sid: '1AA', network: 'Test', version: 'v', clients: 4, remote_users: 2, channels: 3, servers: 2, links: 1, opers: 1, accounts: 5, services: 0, uptime_secs: 100, tls_cert_not_after: Math.floor(Date.now() / 1000) + 3 * 86400, connections_total: 9, commands_total: 50, messages_total: 20, log_filter: 'info', draining: true },
      settings: [{ key: 'registration', description: 'Account registration', value: true, overridden: true }],
      commands: [{ command: 'PRIVMSG', count: 10, mean_us: 30 }],
    });
    // A real scope: the section must follow later polls, not only the
    // first snapshot.
    const scope = new Scope();
    try {
      const el = await overviewSection(context({ overview, effect: (fn) => scope.effect(fn), onCleanup: (fn) => scope.onCleanup(fn) }));
      document.body.replaceChildren(el);
      expect(el.querySelector('.stats')?.textContent).toContain('Users network-wide6');
      expect(el.querySelector('.banner.danger')?.textContent).toContain('Draining');
      expect(el.textContent).toContain('expires in');
      expect(el.querySelector('.setting')?.textContent).toContain('overridden');
      expect(auditErrors(el)).toEqual([]);
      const status = { ...(overview.peek()?.status as Record<string, unknown>), clients: 10, remote_users: 5 };
      overview.value = { ...overview.peek(), status };
      await vi.waitFor(() => expect(el.querySelector('.stats')?.textContent).toContain('Users network-wide15'));
    } finally {
      scope.dispose();
    }
  });

  it('runs console commands and shows their output', async () => {
    const calls = fakeApi((cmd) => {
      if (cmd === 'help') return [{ command: 'status', description: 'server summary' }];
      if (cmd === 'status') return { name: 'irc.test', sid: '1AA', clients: 1, tls_cert_not_after: 0, log_filter: 'info' };
      if (cmd === 'drain-status') return { accepting_connections: false };
      throw new Error('unknown command');
    });
    const el = await serverSection(context());
    document.body.replaceChildren(el);
    // The server's drain status: draining, so not accepting.
    expect(el.textContent).toContain('no, draining');
    const input = el.querySelector<HTMLInputElement>('#console-input');
    if (!input) throw new Error('no console');
    input.value = 'frobnicate now';
    el.querySelector('.console-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await vi.waitFor(() => expect(el.querySelector('.console-entry.failed')?.textContent).toContain('unknown command'));
    expect(calls.at(-1)).toEqual(['frobnicate', ['now']]);
    expect(auditErrors(el)).toEqual([]);
  });

  it('draws the server tree', () => {
    const tree = topology('1AA', 'hub', [
      { name: 'leaf1', sid: '2BB', direct: true, uplink: '1AA', servers: 1, users: 3 },
      { name: 'leaf2', sid: '3CC', direct: false, uplink: '2BB', servers: 0, users: 0 },
    ]);
    expect(tree.querySelectorAll('li').length).toBe(3);
    expect(tree.querySelector('li li li')?.textContent).toContain('leaf2');
  });

  it('links the web client without breaking its query string', () => {
    expect(webClientHref('https://chat.example')).toBe('https://chat.example/');
    expect(webClientHref('https://chat.example/app?net=x')).toBe('https://chat.example/app/?net=x');
    expect(webClientHref('https://chat.example/app/')).toBe('https://chat.example/app/');
  });

  it('gives only reading control commands a deadline', () => {
    expect(isReadCommand('clients', [])).toBe(true);
    expect(isReadCommand('channel', ['list'])).toBe(true);
    expect(isReadCommand('bans', ['list'])).toBe(true);
    expect(isReadCommand('bans', ['add', 'kline', 'x'])).toBe(false);
    expect(isReadCommand('kill-id', ['1'])).toBe(false);
    expect(isReadCommand('channel', ['drop', '#x'])).toBe(false);
  });
});
