/**
 * The ferrixd admin dashboard (served by the `[admin]` listener): operator
 * login, live stats, runtime switches, and management of users, channels,
 * accounts, bans, links and plugins through `/api/control`.
 */

import { computed, signal } from '@bquery/bquery/reactive';

import '../styles.css';
import './admin.css';
import { applyTheme, theme } from '../ui/app';
import { Scope, h } from '../ui/dom';

type Json = Record<string, unknown>;

class ApiError extends Error {}

async function api(method: 'GET' | 'POST', path: string, body?: unknown): Promise<Json> {
  const response = await fetch(path, {
    method,
    headers: { 'X-Ferrixd-Admin': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    credentials: 'same-origin',
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const data = (await response.json().catch(() => ({}))) as Json;
  if (response.status === 401) throw new ApiError('unauthorised');
  if (!response.ok) throw new ApiError(String(data.error ?? response.statusText));
  return data;
}

/** Run a control command; throws its error message. */
async function control(cmd: string, ...args: string[]): Promise<unknown> {
  const reply = await api('POST', '/api/control', { cmd, args });
  if (reply.ok !== true) throw new ApiError(String(reply.error ?? 'failed'));
  return reply.data;
}

const root = document.getElementById('app') ?? document.body;
let screen = new Scope();
const toast = signal<string>('');
let toastTimer: ReturnType<typeof setTimeout> | undefined;

function notify(text: string): void {
  toast.value = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (toast.value = ''), 5000);
}

function show(build: (scope: Scope) => HTMLElement): void {
  screen.dispose();
  screen = new Scope();
  root.replaceChildren(build(screen));
}

function fmtDuration(secs: number): string {
  const d = Math.floor(secs / 86400);
  const hrs = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  return d ? `${d}d ${hrs}h` : hrs ? `${hrs}h ${m}m` : `${m}m ${secs % 60}s`;
}

function table(columns: string[], rows: (string | Node)[][], empty = 'Nothing here.'): HTMLElement {
  if (!rows.length) return h('p', { class: 'muted' }, empty);
  return h(
    'div',
    { class: 'table-wrap' },
    h(
      'table',
      {},
      h('thead', {}, h('tr', {}, ...columns.map((c) => h('th', { scope: 'col' }, c)))),
      h('tbody', {}, ...rows.map((r) => h('tr', {}, ...r.map((cell) => h('td', {}, cell))))),
    ),
  );
}

async function act(label: string, fn: () => Promise<unknown>, refresh: () => void): Promise<void> {
  try {
    await fn();
    notify(`${label}: done`);
    refresh();
  } catch (err) {
    notify(`${label}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function confirmed(text: string): boolean {
  return window.confirm(text);
}

// ----- login -----------------------------------------------------------------

function loginScreen(): HTMLElement {
  const name = h('input', { id: 'name', required: true, autocomplete: 'username' });
  const password = h('input', { id: 'password', type: 'password', required: true, autocomplete: 'current-password' });
  const error = h('p', { class: 'error', role: 'alert', hidden: true });
  return h(
    'main',
    { class: 'login-screen' },
    h(
      'form',
      {
        class: 'card login',
        onsubmit: async (e: Event) => {
          e.preventDefault();
          try {
            await api('POST', '/api/login', { name: name.value, password: password.value });
            void boot();
          } catch (err) {
            error.textContent = err instanceof Error ? err.message : String(err);
            error.hidden = false;
          }
        },
      },
      h('h1', {}, 'ferrixd admin'),
      h('p', { class: 'muted' }, 'Log in with an IRC operator account.'),
      h('div', { class: 'field' }, h('label', { for: 'name' }, 'Operator'), name),
      h('div', { class: 'field' }, h('label', { for: 'password' }, 'Password'), password),
      error,
      h('button', { type: 'submit', class: 'primary' }, 'Log in'),
    ),
  );
}

// ----- dashboard ---------------------------------------------------------------

type Tab = 'overview' | 'users' | 'channels' | 'accounts' | 'bans' | 'network' | 'plugins';
const TABS: [Tab, string][] = [
  ['overview', 'Overview'],
  ['users', 'Users'],
  ['channels', 'Channels'],
  ['accounts', 'Accounts'],
  ['bans', 'Bans'],
  ['network', 'Links'],
  ['plugins', 'Plugins'],
];

interface Sample {
  time: number;
  messages: number;
  commands: number;
  connections: number;
}

function dashboard(scope: Scope, admin: string): HTMLElement {
  const tab = signal<Tab>((location.hash.slice(1) as Tab) || 'overview');
  const overview = signal<Json | null>(null);
  const samples = signal<Sample[]>([]);
  const content = h('section', { class: 'content', 'aria-live': 'polite' });

  const poll = async () => {
    try {
      const data = await api('GET', '/api/overview');
      overview.value = data;
      const s = data.status as Json;
      const sample: Sample = { time: Number(data.time_ms), messages: Number(s.messages_total), commands: Number(s.commands_total), connections: Number(s.connections_total) };
      samples.value = [...samples.peek(), sample].slice(-60);
    } catch (err) {
      if (err instanceof ApiError && err.message === 'unauthorised') show(loginScreen);
    }
  };
  void poll();
  const timer = setInterval(() => void poll(), 3000);
  scope.onCleanup(() => clearInterval(timer));

  const rate = computed(() => {
    const s = samples.value;
    const a = s.at(-2);
    const b = s.at(-1);
    if (!a || !b || b.time <= a.time) return { messages: 0, commands: 0 };
    const secs = (b.time - a.time) / 1000;
    return { messages: (b.messages - a.messages) / secs, commands: (b.commands - a.commands) / secs };
  });

  const nav = h('nav', { class: 'tabs admin-tabs', 'aria-label': 'Sections' });
  for (const [id, label] of TABS) {
    const b = h('button', { type: 'button', onclick: () => { tab.value = id; location.hash = id; } }, label);
    scope.attr(b, 'aria-current', () => (tab.value === id ? 'page' : null));
    nav.append(b);
  }

  const renderTab = async () => {
    const which = tab.peek();
    const refresh = () => void renderTab();
    try {
      content.replaceChildren(await sections[which](refresh));
    } catch (err) {
      content.replaceChildren(h('p', { class: 'error' }, err instanceof Error ? err.message : String(err)));
    }
  };

  const sections: Record<Tab, (refresh: () => void) => Promise<HTMLElement>> = {
    overview: async () => {
      const box = h('div', {});
      const local = new Scope();
      scope.onCleanup(() => local.dispose());
      local.effect(() => {
        const data = overview.value;
        if (!data) {
          box.replaceChildren(h('p', { class: 'muted' }, 'Loading…'));
          return;
        }
        const s = data.status as Json;
        const r = rate.value;
        const card = (label: string, value: string) => h('div', { class: 'stat card' }, h('span', { class: 'muted' }, label), h('strong', {}, value));
        const settings = (data.settings as Json[]).map((setting) => {
          const toggle = h('input', { type: 'checkbox', role: 'switch', id: `set-${String(setting.key)}`, checked: setting.value === true });
          toggle.addEventListener('change', () =>
            void act(`set ${String(setting.key)}`, () => control('set', String(setting.key), toggle.checked ? 'on' : 'off'), () => void poll()),
          );
          const reset = h('button', { type: 'button', class: 'link', hidden: setting.overridden !== true, onclick: () => void act(`reset ${String(setting.key)}`, () => control('set', String(setting.key), 'default'), () => void poll()) }, 'reset to config');
          return h('div', { class: 'field inline setting' }, toggle, h('label', { for: `set-${String(setting.key)}` }, String(setting.description)), reset);
        });
        const commands = (data.commands as Json[]).map((c) => [String(c.command), String(c.count), `${Number(c.mean_us)} µs`]);
        const certDays = Number(s.tls_cert_not_after) ? Math.floor((Number(s.tls_cert_not_after) * 1000 - Date.now()) / 86_400_000) : null;
        box.replaceChildren(
          h(
            'div',
            { class: 'stats' },
            card('Users (local)', String(s.clients)),
            card('Users (network)', String(Number(s.clients) + Number(s.remote_users))),
            card('Channels', String(s.channels)),
            card('Servers', String(s.servers)),
            card('Messages / s', r.messages.toFixed(1)),
            card('Commands / s', r.commands.toFixed(1)),
            card('Uptime', fmtDuration(Number(s.uptime_secs))),
            card('Certificate', certDays === null ? '—' : `${certDays} days left`),
          ),
          sparkline(samples.value),
          h('h2', {}, 'Runtime settings'),
          h('div', { class: 'card' }, ...settings),
          h('h2', {}, 'Busiest commands'),
          table(['Command', 'Count', 'Mean latency'], commands),
          h('p', { class: 'muted small' }, `${String(s.name)} · ${String(s.network)} · ${String(s.version)} · log filter ${String(s.log_filter)}${s.draining ? ' · DRAINING' : ''}`),
        );
      });
      return box;
    },
    users: async (refresh) => {
      const rows = (await control('clients')) as Json[];
      return table(
        ['Nick', 'Account', 'Host', 'Channels', 'Connected', 'Idle', ''],
        rows.map((u) => [
          `${String(u.nick)}${u.oper ? ' ★' : ''}${u.away ? ' (away)' : ''}`,
          String(u.account ?? '—'),
          `${String(u.user)}@${String(u.host)} (${String(u.ip)})`,
          String(u.channels),
          fmtDuration(Number(u.connected_secs)),
          fmtDuration(Number(u.idle_secs)),
          h('button', { type: 'button', class: 'danger', onclick: () => { const reason = window.prompt(`Kill ${String(u.nick)} — reason?`, 'Killed by admin'); if (reason !== null) void act(`kill ${String(u.nick)}`, () => control('kill', String(u.nick), reason), refresh); } }, 'Kill'),
        ]),
        'No local users.',
      );
    },
    channels: async (refresh) => {
      const rows = (await control('channels')) as Json[];
      const name = h('input', { placeholder: '#channel', 'aria-label': 'Channel' });
      const founder = h('input', { placeholder: 'founder account', 'aria-label': 'Founder account' });
      return h(
        'div',
        {},
        table(
          ['Channel', 'Members', 'Modes', 'Topic', 'Registered', ''],
          rows.map((c) => [
            String(c.name),
            `${String(c.members)}${Number(c.remote_members) ? ` + ${String(c.remote_members)} remote` : ''}`,
            String(c.modes),
            String(c.topic ?? ''),
            c.registered ? 'yes' : 'no',
            c.registered
              ? h('button', { type: 'button', class: 'danger', onclick: () => confirmed(`Drop registration of ${String(c.name)}?`) && void act('drop', () => control('channel', 'drop', String(c.name)), refresh) }, 'Drop')
              : '',
          ]),
          'No channels.',
        ),
        h('h2', {}, 'Register a channel'),
        h('form', { class: 'row', onsubmit: (e: Event) => { e.preventDefault(); void act('register', () => control('channel', 'register', name.value.trim(), founder.value.trim()), refresh); } }, name, founder, h('button', { type: 'submit' }, 'Register')),
      );
    },
    accounts: async (refresh) => {
      const rows = (await control('accounts')) as Json[];
      const name = h('input', { placeholder: 'account', 'aria-label': 'Account name', autocomplete: 'off' });
      const password = h('input', { type: 'password', placeholder: 'password', 'aria-label': 'Password', autocomplete: 'new-password' });
      return h(
        'div',
        {},
        table(
          ['Account', 'Details', ''],
          rows.map((a) => {
            const label = String(a.name);
            const details = [a.managed ? 'self-registered' : 'from config', a.email ? String(a.email) : '', a.verified === false ? 'unverified' : '', Number(a.certificates) ? `${String(a.certificates)} certificate(s)` : ''].filter(Boolean).join(' · ');
            return [
              label,
              details,
              h('div', { class: 'row' },
                h('button', { type: 'button', onclick: () => { const pw = window.prompt(`New password for ${label}`); if (pw) void act('set-password', () => control('account', 'set-password', label, pw), refresh); } }, 'Password'),
                h('button', { type: 'button', class: 'danger', onclick: () => confirmed(`Delete account ${label}? This cannot be undone.`) && void act('delete', () => control('account', 'delete', label), refresh) }, 'Delete')),
            ];
          }),
          'No accounts.',
        ),
        h('h2', {}, 'Create an account'),
        h('form', { class: 'row', onsubmit: (e: Event) => { e.preventDefault(); void act('create', () => control('account', 'create', name.value.trim(), password.value), refresh); } }, name, password, h('button', { type: 'submit' }, 'Create')),
      );
    },
    bans: async (refresh) => {
      const data = (await control('bans', 'list')) as Record<string, Json[]>;
      const kind = h('select', { 'aria-label': 'Ban type' }, h('option', { value: 'kline' }, 'K-line (this server, user@host)'), h('option', { value: 'gline' }, 'G-line (network-wide, user@host)'), h('option', { value: 'dline' }, 'D-line (IP or CIDR)'));
      const mask = h('input', { placeholder: '*@203.0.113.* or 203.0.113.0/24', 'aria-label': 'Mask', required: true });
      const reason = h('input', { placeholder: 'reason', 'aria-label': 'Reason' });
      const section = (title: string, kindForDel: string, list: Json[] = []) => [
        h('h2', {}, title),
        table(
          ['Mask', 'Reason', 'Set by', ''],
          list.map((b) => [
            String(b.mask),
            String(b.reason ?? ''),
            String(b.set_by ?? ''),
            b.set_by === 'config' ? 'config' : h('button', { type: 'button', onclick: () => void act('remove ban', () => control('bans', 'del', kindForDel, String(b.mask)), refresh) }, 'Remove'),
          ]),
          'None.',
        ),
      ];
      return h(
        'div',
        {},
        h('h2', {}, 'Add a ban'),
        h('form', { class: 'row', onsubmit: (e: Event) => { e.preventDefault(); void act('add ban', () => control('bans', 'add', kind.value, mask.value.trim(), ...(reason.value.trim() ? [reason.value.trim()] : [])), refresh); } }, kind, mask, reason, h('button', { type: 'submit' }, 'Add')),
        ...section('K-lines and G-lines', 'kline', data.klines),
        ...section('D-lines', 'dline', data.dlines),
      );
    },
    network: async (refresh) => {
      const list = (await control('links')) as Json[];
      const name = h('input', { placeholder: 'configured link name', 'aria-label': 'Link name', required: true });
      return h(
        'div',
        {},
        table(
          ['Server', 'SID', 'Route', 'Behind it', ''],
          list.map((l) => [
            String(l.name),
            String(l.sid),
            l.direct ? 'direct link' : `via ${String(l.uplink)}`,
            l.direct ? `${String(l.servers_behind)} servers, ${String(l.users_behind)} users` : '',
            l.direct ? h('button', { type: 'button', class: 'danger', onclick: () => confirmed(`SQUIT ${String(l.name)}?`) && void act('squit', () => control('squit', String(l.name), 'Requested by admin'), refresh) }, 'SQUIT') : '',
          ]),
          'Not linked to any server.',
        ),
        h('h2', {}, 'Connect a configured link'),
        h('form', { class: 'row', onsubmit: (e: Event) => { e.preventDefault(); void act('connect', () => control('connect', name.value.trim()), refresh); } }, name, h('button', { type: 'submit' }, 'Connect')),
      );
    },
    plugins: async (refresh) => {
      const list = (await control('plugins')) as Json[];
      return table(
        ['Plugin', 'Calls', 'Blocks', 'Traps', 'Grants (click to revoke)'],
        list.map((p) => [
          String(p.name),
          String(p.calls ?? 0),
          String(p.blocks ?? 0),
          String(p.traps ?? 0),
          h(
            'div',
            { class: 'row' },
            ...((p.grants as string[] | undefined) ?? []).map((grant) =>
              h('button', { type: 'button', title: `Revoke ${grant}`, onclick: () => confirmed(`Revoke ${grant} from ${String(p.name)}?`) && void act('revoke', () => control('plugin', 'revoke', String(p.name), grant), refresh) }, grant),
            ),
          ),
        ]),
        'No plugins loaded.',
      );
    },
  };

  scope.effect(() => {
    void tab.value;
    void renderTab();
  });

  const toastBox = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
  scope.children(toastBox, () => (toast.value ? [h('div', { class: 'toast' }, toast.value)] : []));

  return h(
    'div',
    { class: 'admin' },
    h(
      'header',
      { class: 'topbar' },
      h('div', { class: 'titles' }, h('h1', { class: 'title' }, 'ferrixd admin'), h('p', { class: 'topic' }, `Logged in as ${admin}`)),
      h('button', { type: 'button', class: 'link', onclick: async () => { await api('POST', '/api/logout').catch(() => undefined); show(loginScreen); } }, 'Log out'),
    ),
    nav,
    content,
    toastBox,
  );
}

/** A tiny inline SVG chart of messages per second over the last samples. */
function sparkline(samples: Sample[]): HTMLElement {
  const ns = 'http://www.w3.org/2000/svg';
  const rates: number[] = [];
  for (let i = 1; i < samples.length; i++) {
    const a = samples[i - 1];
    const b = samples[i];
    if (a && b && b.time > a.time) rates.push(((b.messages - a.messages) * 1000) / (b.time - a.time));
  }
  const width = 600;
  const height = 80;
  const max = Math.max(1, ...rates);
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('class', 'spark');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', `Messages per second, last ${rates.length} samples, peak ${max.toFixed(1)}`);
  const path = document.createElementNS(ns, 'path');
  const step = width / Math.max(1, 59);
  path.setAttribute('d', rates.map((r, i) => `${i ? 'L' : 'M'}${(i * step).toFixed(1)},${(height - (r / max) * (height - 8) - 4).toFixed(1)}`).join(' ') || 'M0,76 L600,76');
  svg.append(path);
  return h('figure', { class: 'card chart' }, h('figcaption', { class: 'muted' }, 'Messages per second'), svg);
}

async function boot(): Promise<void> {
  applyTheme(theme.peek());
  try {
    const session = await api('GET', '/api/session');
    show((scope) => dashboard(scope, String(session.name)));
  } catch {
    show(loginScreen);
  }
}

void boot();
