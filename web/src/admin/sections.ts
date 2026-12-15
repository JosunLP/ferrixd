/**
 * The dashboard's sections. Each one fetches what it shows through
 * `/api/control` and returns its view; `ctx.refresh()` re-renders it.
 */

import type { Computed, Signal } from '@bquery/bquery/reactive';

import { h, icon } from '../ui/dom';
import { ApiError, control, errorText, sessionGeneration } from './api';
import {
  type Activity,
  type Column,
  act,
  activity,
  badge,
  confirmDialog,
  csv,
  dataTable,
  details,
  download,
  formDialog,
  infoDialog,
  jsonBlock,
  notify,
  rateChart,
  record,
  section,
  stat,
} from './ui';
import {
  type BanTarget,
  type Json,
  type Rate,
  type Tab,
  banHits,
  certStatus,
  fmtAgo,
  fmtDate,
  fmtDaysLeft,
  fmtDuration,
  fmtNumber,
  fmtRate,
  redactConsole,
  splitModes,
  suggestBanMask,
} from './util';

export interface SectionContext {
  /** Re-render the current section. */
  refresh: () => void;
  /** Switch section, optionally with a search query. */
  go: (tab: Tab, query?: string) => void;
  /** The search query from the address bar. */
  query: string;
  setQuery: (query: string) => void;
  overview: Signal<Json | null>;
  rates: Signal<Rate[]> | Computed<Rate[]>;
  slots: number;
  /** Poll `/api/overview` now. */
  pollNow: () => void;
  /** Register a cleanup for when the section is left or re-rendered. */
  onCleanup: (fn: () => void) => void;
  effect: (fn: () => void) => void;
}

const str = (v: unknown): string => (v === null || v === undefined ? '' : String(v));
const num = (v: unknown): number => Number(v ?? 0) || 0;

/** Run `fn` for every item, then report one summary toast and log entry. */
async function bulk<T>(action: string, items: T[], label: (item: T) => string, fn: (item: T) => Promise<unknown | false>, after: () => void): Promise<void> {
  // Bound to the session that started it: once that ends (even if another
  // login follows at once), nothing more is sent and nothing reported.
  const session = sessionGeneration();
  const failed: string[] = [];
  const unchanged: string[] = [];
  let done = 0;
  let skipped = 0;
  let unconfirmed: string | null = null;
  for (const [index, item] of items.entries()) {
    if (session !== sessionGeneration()) return;
    try {
      // `false`: the server had nothing to do for this item.
      if ((await fn(item)) === false) unchanged.push(label(item));
      else done++;
    } catch (err) {
      // Signed out: stop here instead of sending the rest without a session.
      if (err instanceof ApiError && err.unauthorised) {
        skipped = items.length - index;
        break;
      }
      // No answer in time: this one may have been applied, so it is
      // neither counted nor replayed, and the rest wait for a fresh look.
      if (err instanceof ApiError && err.unconfirmed) {
        unconfirmed = label(item);
        skipped = items.length - index - 1;
        break;
      }
      failed.push(`${label(item)} (${errorText(err)})`);
    }
  }
  if (session !== sessionGeneration()) return;
  const parts = [`${done} done`];
  if (unchanged.length) parts.push(`${unchanged.length} not set any more: ${unchanged.join(', ')}`);
  if (failed.length) parts.push(`${failed.length} failed: ${failed.join(', ')}`);
  if (unconfirmed !== null) parts.push(`${unconfirmed} unconfirmed (no answer in time; check the refreshed list)`);
  if (skipped) parts.push(`${skipped} not attempted${unconfirmed === null ? ' (session ended)' : ''}`);
  const detail = parts.join(', ');
  const clean = failed.length === 0 && skipped === 0 && unconfirmed === null;
  record(action, clean, detail);
  notify(`${action}: ${detail}`, clean ? 'ok' : 'error');
  after();
}

function linkButton(text: string, onclick: () => void, title?: string): HTMLElement {
  return h('button', { type: 'button', class: 'link inline-link', onclick, title }, text);
}

// ----- shared dialogs ---------------------------------------------------------------

type BanKind = 'kline' | 'gline' | 'dline';

const BAN_KINDS: [string, string][] = [
  ['kline', 'K-line: this server, user@host'],
  ['gline', 'G-line: network-wide, user@host'],
  ['dline', 'D-line: IP address (wildcards allowed)'],
];

/** Ask for a ban (optionally aimed at one user) and add it. */
export async function banDialog(clients: BanTarget[] | null, preset: BanTarget | null, after: () => void): Promise<void> {
  const initialKind: BanKind = 'kline';
  const values = await formDialog({
    title: preset ? `Ban ${preset.nick ?? preset.host}` : 'Add a ban',
    description: 'Matching local users are disconnected at once.',
    fields: [
      { name: 'kind', label: 'Type', type: 'select', options: BAN_KINDS, value: initialKind },
      { name: 'mask', label: 'Mask', required: true, value: preset ? suggestBanMask(initialKind, preset) : '', placeholder: '*@203.0.113.* or 203.0.113.*', hint: 'Wildcards * and ? work. D-lines match the IP address as text; CIDR ranges are not supported, use 203.0.113.* instead.' },
      { name: 'reason', label: 'Reason', placeholder: 'Banned', maxlength: 300 },
    ],
    confirmLabel: 'Add ban',
    danger: true,
    onInput: (v, set, changed) => {
      if (changed === 'kind' && preset) set('mask', suggestBanMask(v.kind as BanKind, preset));
    },
    preview: (v) => {
      const mask = (v.mask ?? '').trim();
      if (!mask) return 'Enter a mask to see who it would hit.';
      if (mask === '*' || mask === '*@*' || mask === '*!*@*') return '⚠ This mask matches everyone.';
      if (!clients) return 'Who it would hit is unknown: the user list could not be loaded.';
      const hits = clients.filter((c) => banHits(v.kind as BanKind, mask, c));
      return hits.length
        ? `Would disconnect ${hits.length} local user(s): ${hits.slice(0, 8).map((c) => c.nick ?? c.ip).join(', ')}${hits.length > 8 ? '…' : ''}`
        : 'Matches no local user right now.';
    },
    validate: (v) => {
      const mask = (v.mask ?? '').trim();
      if (/^[*?!@.]*$/.test(mask)) return 'That mask would ban everyone; be more specific.';
      if (v.kind === 'dline' && mask.includes('/')) return 'CIDR ranges are not supported; use wildcards such as 203.0.113.* instead.';
      return null;
    },
  });
  if (!values) return;
  const reason = values.reason?.trim() ?? '';
  await act(
    `${values.kind} ${values.mask}`,
    () => control<Json>('bans', 'add', values.kind ?? 'kline', (values.mask ?? '').trim(), ...(reason ? [reason] : [])),
    after,
    (r) => `added, ${num(r.affected)} user(s) disconnected`,
  );
}

async function killDialog(users: Pick<Client, 'id' | 'nick'>[], after: () => void): Promise<void> {
  const nicks = users.map((u) => u.nick);
  const values = await formDialog({
    title: nicks.length === 1 ? `Disconnect ${nicks[0]}` : `Disconnect ${nicks.length} users`,
    description: nicks.length > 1 ? nicks.join(', ') : 'The user can reconnect unless you also ban them.',
    fields: [{ name: 'reason', label: 'Reason', value: 'Killed by admin', maxlength: 300 }],
    confirmLabel: 'Disconnect',
    danger: true,
  });
  if (!values) return;
  const reason = values.reason?.trim() || 'Killed by admin';
  // By connection id: a nick may have passed to someone else since the
  // table was loaded, and that connection must not be the one that ends.
  const kill = (u: Pick<Client, 'id' | 'nick'>) => control('kill-id', String(u.id), reason);
  const [only] = users;
  if (users.length === 1 && only) await act(`kill ${only.nick}`, () => kill(only), after, () => 'disconnected');
  else await bulk('kill', users, (u) => u.nick, kill, after);
}

async function noticeDialog(users: Pick<Client, 'id' | 'nick'>[], after: () => void): Promise<void> {
  const values = await formDialog({
    title: users.length === 1 ? `Notice to ${users[0]?.nick ?? ''}` : `Notice to ${users.length} users`,
    description: 'Sent as a server NOTICE.',
    fields: [{ name: 'text', label: 'Message', type: 'textarea', required: true, maxlength: 400 }],
    confirmLabel: 'Send',
    preview: (v) => `${(v.text ?? '').length} / 400 characters`,
  });
  if (!values) return;
  const text = (values.text ?? '').replace(/\s*\n\s*/g, ' ').trim();
  // By connection id, like Disconnect: the nick may belong to someone else
  // by now, and an ended connection is reported, not noticed.
  const send = (u: Pick<Client, 'id' | 'nick'>) => control('notice-id', String(u.id), text);
  const [only] = users;
  if (users.length === 1 && only) await act(`notice ${only.nick}`, () => send(only), after, () => 'sent');
  else await bulk('notice', users, (u) => u.nick, send, after);
}

async function announceDialog(): Promise<void> {
  const values = await formDialog({
    title: 'Announce to everyone',
    // Not a count of connections: users still registering and services get
    // nothing. The server reports how many it reached.
    description: 'A server NOTICE to every local user who has finished connecting (services excluded); you see how many it reached once it is sent. Use it for maintenance windows and incidents.',
    fields: [{ name: 'text', label: 'Announcement', type: 'textarea', required: true, maxlength: 400, placeholder: 'The server restarts at 22:00 UTC for an upgrade.' }],
    confirmLabel: 'Send to all',
    preview: (v) => `${(v.text ?? '').length} / 400 characters`,
  });
  if (!values) return;
  const text = (values.text ?? '').replace(/\s*\n\s*/g, ' ').trim();
  await act('announce', () => control<Json>('announce', text), undefined, (r) => `sent to ${num(r.recipients)} user(s)`);
}

async function logLevelDialog(current: string, after: () => void): Promise<void> {
  const values = await formDialog({
    title: 'Change the log filter',
    description: 'Takes effect immediately and lasts until the next restart. Uses tracing directive syntax.',
    fields: [
      { name: 'preset', label: 'Preset', type: 'select', value: '', options: [['', 'Custom…'], ['error', 'error'], ['warn', 'warn'], ['info', 'info'], ['debug', 'debug'], ['ferrixd=debug,info', 'debug ferrixd only'], ['trace', 'trace (very verbose)']] },
      { name: 'filter', label: 'Filter', value: current, required: true, placeholder: 'info,ferrixd::link=debug' },
    ],
    confirmLabel: 'Apply',
    onInput: (v, set, changed) => {
      if (changed === 'preset' && v.preset) set('filter', v.preset);
    },
  });
  if (!values) return;
  await act('log level', () => control<Json>('log-level', (values.filter ?? '').trim()), after, (r) => `now ${str(r.filter)}`);
}

// ----- overview -------------------------------------------------------------------

function commandsTable(commands: { command: string; count: number; mean: number }[]): HTMLElement {
  const maxCount = Math.max(1, ...commands.map((c) => c.count));
  return dataTable({
    id: 'commands',
    rows: commands,
    rowKey: (c) => c.command,
    defaultSort: { key: 'count', desc: true },
    exportName: 'ferrixd-commands',
    empty: 'No commands yet.',
    columns: [
      { key: 'command', label: 'Command', value: (c) => c.command, cell: (c) => h('code', {}, c.command) },
      { key: 'count', label: 'Count', numeric: true, value: (c) => c.count, cell: (c) => h('span', { class: 'bar-cell' }, h('span', { class: 'bar', style: `width:${Math.max(2, (c.count / maxCount) * 100).toFixed(1)}%` }), fmtNumber(c.count)) },
      { key: 'mean', label: 'Mean latency', numeric: true, value: (c) => c.mean, cell: (c) => h('span', { class: c.mean > 5000 ? 'warn-text' : '' }, c.mean >= 1000 ? `${(c.mean / 1000).toFixed(1)} ms` : `${c.mean} µs`) },
    ],
  });
}

export async function overviewSection(ctx: SectionContext): Promise<HTMLElement> {
  const stats = h('div', { class: 'stats' });
  const chartBox = h('div', {});
  const settingsBox = h('div', { class: 'card settings-card' });
  const banners = h('div', { class: 'banners' });
  const footer = h('p', { class: 'muted small' });
  const commandsBox = h('div', {});
  let settingsKey = '';
  const toggles = new Map<string, HTMLInputElement>();
  let commandsKey = '';

  ctx.effect(() => {
    const data = ctx.overview.value;
    const rates = ctx.rates.value;
    if (!data) {
      stats.replaceChildren(h('p', { class: 'muted' }, h('span', { class: 'spinner' }), ' Loading…'));
      return;
    }
    const s = data.status as Json;
    const r = rates.at(-1);
    const cert = certStatus(num(s.tls_cert_not_after));
    // A card that has the keyboard focus keeps it across the refresh.
    const focusedCard = [...stats.children].findIndex((c) => c === document.activeElement || c.contains(document.activeElement));
    stats.replaceChildren(
      stat('Users here', fmtNumber(num(s.clients)), { iconName: 'user', hint: `${fmtNumber(num(s.opers))} operator(s)`, onClick: () => ctx.go('users') }),
      stat('Users network-wide', fmtNumber(num(s.clients) + num(s.remote_users)), { iconName: 'users', hint: `${fmtNumber(num(s.remote_users))} on other servers` }),
      stat('Channels', fmtNumber(num(s.channels)), { iconName: 'hash', onClick: () => ctx.go('channels') }),
      stat('Servers', fmtNumber(num(s.servers)), { iconName: 'server', hint: `${fmtNumber(num(s.links))} direct link(s)`, onClick: () => ctx.go('network') }),
      stat('Accounts', fmtNumber(num(s.accounts)), { iconName: 'key', hint: `${fmtNumber(num(s.services))} service(s)`, onClick: () => ctx.go('accounts') }),
      stat('Messages / s', fmtRate(r?.messages ?? 0), { iconName: 'send', hint: `${fmtNumber(num(s.messages_total))} total` }),
      stat('Commands / s', fmtRate(r?.commands ?? 0), { iconName: 'sliders', hint: `${fmtNumber(num(s.commands_total))} total` }),
      stat('Connections / min', fmtRate(r?.connections ?? 0), { iconName: 'link', hint: `${fmtNumber(num(s.connections_total))} since start` }),
      stat('Uptime', fmtDuration(num(s.uptime_secs)), { iconName: 'clock', hint: str(s.version) }),
      stat('Certificate', cert.days === null ? 'no TLS' : fmtDaysLeft(cert.days), { iconName: 'lock', level: cert.level === 'unknown' ? undefined : cert.level, hint: cert.days === null ? undefined : `until ${fmtDate(num(s.tls_cert_not_after))}`, onClick: () => ctx.go('server') }),
    );
    if (focusedCard >= 0) (stats.children[focusedCard] as HTMLElement | undefined)?.focus();
    chartBox.replaceChildren(
      rateChart(rates, [
        { key: 'messages', label: 'Messages', unit: '/s' },
        { key: 'commands', label: 'Commands', unit: '/s' },
        { key: 'connections', label: 'Connections', unit: '/min' },
      ], ctx.slots),
    );
    banners.replaceChildren(
      ...(s.draining ? [h('div', { class: 'banner danger', role: 'alert' }, icon('alert'), h('span', {}, h('strong', {}, 'Draining. '), 'The server refuses new connections and is shutting down.'))] : []),
      ...(cert.level === 'critical' || cert.level === 'warn'
        ? [h('div', { class: `banner ${cert.level === 'critical' ? 'danger' : 'warn'}` }, icon('lock'), h('span', {}, h('strong', {}, 'TLS certificate '), cert.days !== null && cert.days < 0 ? 'has expired.' : `expires in ${cert.days} day(s).`, ' Renew it, then reload it from the Server tab.'))]
        : []),
    );
    footer.textContent = `${str(s.name)} (${str(s.sid)}) · ${str(s.network)} · ${str(s.version)} · log filter ${str(s.log_filter)}${s.draining ? ' · DRAINING' : ''}`;

    // The commands table follows the live data unless it is being used.
    const commandRows = ((data.commands as Json[] | undefined) ?? []).map((c) => ({ command: str(c.command), count: num(c.count), mean: num(c.mean_us) }));
    const cKey = JSON.stringify(commandRows);
    if (cKey !== commandsKey && !commandsBox.contains(document.activeElement)) {
      commandsKey = cKey;
      commandsBox.replaceChildren(commandsTable(commandRows));
    }

    // Settings re-render only when their set changes, so a toggle keeps
    // focus; every snapshot still sets each idle switch to the server's
    // value (one that a failed write left flipped comes back).
    const settings = (data.settings as Json[] | undefined) ?? [];
    const busy = (t: HTMLInputElement) => t.disabled || document.activeElement === t;
    const key = JSON.stringify(settings.map((st) => ({ ...st, value: undefined })));
    const sync = () => {
      for (const setting of settings) {
        const toggle = toggles.get(str(setting.key));
        if (toggle && !busy(toggle)) toggle.checked = setting.value === true;
      }
    };
    // (A switch in use is never replaced: the next snapshot rebuilds.)
    if (key === settingsKey || [...toggles.values()].some(busy)) return sync();
    settingsKey = key;
    toggles.clear();
    settingsBox.replaceChildren(
      ...(settings.length
        ? settings.map((setting) => {
            const id = `set-${str(setting.key)}`;
            const toggle = h('input', { type: 'checkbox', role: 'switch', id, checked: setting.value === true });
            toggles.set(str(setting.key), toggle);
            // One write per setting at a time: the switch and its reset
            // share the pending state.
            let reset: HTMLButtonElement | null = null;
            const pending = (on: boolean) => {
              toggle.disabled = on;
              if (reset) reset.disabled = on;
            };
            toggle.addEventListener('change', () => {
              const wanted = toggle.checked;
              pending(true);
              // In effect but not saved: the server applied it (the
              // warning stays in the log), so the switch keeps it.
              let applied = false;
              const write = async () => {
                try {
                  return await control('set', str(setting.key), wanted ? 'on' : 'off');
                } catch (err) {
                  if (err instanceof ApiError && /but not persisted/.test(err.message)) applied = true;
                  throw err;
                }
              };
              void act(`set ${str(setting.key)}`, write, () => ctx.pollNow(), () => (wanted ? 'on' : 'off')).then((ok) => {
                pending(false);
                // Refused before it applied: show what the server still has.
                if (!ok && !applied) toggle.checked = !wanted;
                // Either way the next snapshot shows the effective value.
                if (!ok) ctx.pollNow();
              });
            });
            reset = setting.overridden === true
              ? h('button', {
                  type: 'button',
                  class: 'link',
                  onclick: () => {
                    if (toggle.disabled) return;
                    pending(true);
                    void act(`reset ${str(setting.key)}`, () => control('set', str(setting.key), 'default'), () => ctx.pollNow(), () => 'back to the config value').then(() => {
                      pending(false);
                      ctx.pollNow();
                    });
                  },
                }, 'Reset to config')
              : null;
            return h(
              'div',
              { class: 'field inline setting' },
              toggle,
              h('label', { for: id }, h('span', {}, str(setting.description)), h('code', { class: 'muted small' }, str(setting.key))),
              setting.overridden === true ? badge('overridden', 'warn', 'Changed at runtime; differs from the config file') : null,
              reset,
            );
          })
        : [h('p', { class: 'muted' }, 'No runtime switches.')]),
    );
  });

  return h(
    'div',
    {},
    banners,
    stats,
    chartBox,
    section(
      'Quick actions',
      h(
        'div',
        { class: 'quick-actions' },
        h('button', { type: 'button', onclick: () => void announceDialog() }, icon('bell'), 'Announce to everyone'),
        h('button', { type: 'button', onclick: () => void confirmDialog('Reload the configuration?', 'Re-reads the config file (REHASH). Listener and storage settings need a restart.', { confirmLabel: 'Rehash' }).then((ok) => ok && act('rehash', () => control('rehash'), () => ctx.pollNow(), () => 'configuration reloaded')) }, icon('upload'), 'Rehash config'),
        h('button', { type: 'button', onclick: () => void act('reload certificates', () => control<Json>('reload-certs'), () => ctx.pollNow(), (r) => `valid until ${fmtDate(num(r.not_after))}`) }, icon('lock'), 'Reload TLS certificate'),
        h('button', { type: 'button', onclick: () => void logLevelDialog(str((ctx.overview.peek()?.status as Json | undefined)?.log_filter), () => ctx.pollNow()) }, icon('sliders'), 'Log filter'),
        h('button', { type: 'button', onclick: () => ctx.go('bans') }, icon('shield'), 'Add a ban'),
      ),
    ),
    section('Runtime switches', h('p', { class: 'muted small section-hint' }, 'Changes apply immediately and survive restarts when [admin] overrides are persisted.'), settingsBox),
    section('Busiest commands', commandsBox),
    footer,
  );
}

// ----- users -------------------------------------------------------------------------

interface Client extends BanTarget {
  /** The connection's id: stable while it lasts, unlike its nick. */
  id: number;
  nick: string;
  realname: string;
  account: string | null;
  oper: boolean;
  secure: boolean;
  service: boolean;
  registered: boolean;
  away: boolean;
  channels: number;
  connected_secs: number;
  idle_secs: number;
}

function toClient(u: Json): Client {
  return {
    id: typeof u.id === 'number' ? u.id : -1,
    nick: str(u.nick),
    user: str(u.user),
    host: str(u.host),
    ip: str(u.ip),
    realname: str(u.realname),
    account: u.account ? str(u.account) : null,
    oper: u.oper === true,
    secure: u.secure === true,
    service: u.service === true,
    registered: u.registered !== false,
    away: u.away === true,
    channels: num(u.channels),
    connected_secs: num(u.connected_secs),
    idle_secs: num(u.idle_secs),
  };
}

export async function usersSection(ctx: SectionContext): Promise<HTMLElement> {
  // One row per connection: a snapshot taken mid-registration can repeat
  // an id, or show two connections under one temporary nick.
  const seen = new Set<number>();
  const clients = ((await control<Json[]>('clients')) ?? []).map(toClient).filter((u) => {
    if (u.id < 0) return true;
    if (seen.has(u.id)) return false;
    seen.add(u.id);
    return true;
  });
  const showUser = (u: Client) =>
    void infoDialog(
      u.nick,
      details([
        ['Nick', u.nick],
        ['Real name', u.realname || '—'],
        ['Account', u.account ?? 'not logged in'],
        ['User@host', `${u.user}@${u.host}`],
        ['IP address', u.ip],
        ['Connection', u.secure ? 'TLS' : 'plain text'],
        ['Status', [u.registered ? 'registered' : 'still registering', u.oper ? 'IRC operator' : '', u.service ? 'service' : '', u.away ? 'away' : ''].filter(Boolean).join(', ')],
        ['Channels', String(u.channels)],
        ['Connected', `${fmtDuration(u.connected_secs)} ago`],
        ['Idle', fmtDuration(u.idle_secs)],
      ]),
      h('div', { class: 'row' },
        h('button', { type: 'button', onclick: () => void noticeDialog([u], ctx.refresh) }, 'Send notice'),
        h('button', { type: 'button', class: 'danger', onclick: () => void killDialog([u], ctx.refresh) }, 'Disconnect'),
        h('button', { type: 'button', class: 'danger', onclick: () => void banDialog(clients, u, ctx.refresh) }, 'Ban'),
        u.account ? h('button', { type: 'button', onclick: (e: Event) => { (e.currentTarget as HTMLElement).closest('dialog')?.close(); ctx.go('accounts', u.account ?? ''); } }, 'Open account') : null),
    );
  const columns: Column<Client>[] = [
    {
      key: 'nick',
      label: 'Nick',
      value: (u) => u.nick,
      cell: (u) =>
        h('span', { class: 'cell-main' },
          linkButton(u.nick, () => showUser(u), 'Show details'),
          u.oper ? badge('oper', 'info', 'IRC operator') : null,
          u.service ? badge('service', 'info') : null,
          u.away ? badge('away', 'neutral') : null,
          !u.registered ? badge('registering', 'warn') : null,
          u.secure ? null : badge('no TLS', 'warn', 'Plain-text connection')),
    },
    { key: 'account', label: 'Account', value: (u) => u.account, cell: (u) => (u.account ? linkButton(u.account, () => ctx.go('accounts', u.account ?? '')) : h('span', { class: 'muted' }, 'not logged in')) },
    { key: 'host', label: 'Host', value: (u) => `${u.user}@${u.host}`, cell: (u) => h('span', { class: 'cell-stack' }, h('code', { class: 'wrap' }, `${u.user}@${u.host}`), u.ip !== u.host ? h('small', { class: 'muted' }, u.ip) : null) },
    { key: 'channels', label: 'Channels', numeric: true, value: (u) => u.channels },
    { key: 'connected', label: 'Connected', numeric: true, value: (u) => u.connected_secs, cell: (u) => fmtDuration(u.connected_secs) },
    { key: 'idle', label: 'Idle', numeric: true, value: (u) => u.idle_secs, cell: (u) => fmtDuration(u.idle_secs) },
  ];
  return h(
    'div',
    {},
    dataTable({
      id: 'users',
      rows: clients,
      // Selected by connection, not nick: two connections can show one
      // nick while registering, and a nick can pass to someone else.
      rowKey: (u) => (u.id >= 0 ? `id:${u.id}` : `nick:${u.nick}`),
      freshSelection: true,
      query: ctx.query,
      onQuery: ctx.setQuery,
      columns,
      empty: 'No local users.',
      exportName: 'ferrixd-users',
      defaultSort: { key: 'nick' },
      rowClass: (u) => (u.oper ? 'is-oper' : ''),
      searchExtra: (u) => [u.realname, u.ip],
      filter: {
        label: 'Show',
        options: [
          ['all', 'Everyone', () => true],
          ['opers', 'Operators', (u) => u.oper],
          ['accounts', 'Logged in', (u) => !!u.account],
          ['guests', 'Not logged in', (u) => !u.account],
          ['away', 'Away', (u) => u.away],
          ['plain', 'Without TLS', (u) => !u.secure],
          ['idle', 'Idle > 1 hour', (u) => u.idle_secs > 3600],
          ['new', 'Connected < 10 min', (u) => u.connected_secs < 600],
        ],
      },
      actions: (u) => [
        h('button', { type: 'button', class: 'ghost', title: `Send ${u.nick} a notice`, onclick: () => void noticeDialog([u], ctx.refresh) }, 'Notice'),
        h('button', { type: 'button', class: 'danger', onclick: () => void killDialog([u], ctx.refresh) }, 'Kill'),
        h('button', { type: 'button', class: 'danger ghost', title: `Ban ${u.nick}`, onclick: () => void banDialog(clients, u, ctx.refresh) }, 'Ban'),
      ],
      bulk: [
        { label: 'Send notice', run: (rows) => noticeDialog(rows, ctx.refresh) },
        { label: 'Disconnect', danger: true, run: (rows) => killDialog(rows, ctx.refresh) },
      ],
      toolbar: [h('button', { type: 'button', class: 'ghost', onclick: () => void announceDialog() }, icon('bell'), 'Announce')],
    }),
  );
}

// ----- channels ---------------------------------------------------------------------

interface Channel {
  name: string;
  members: number;
  remote: number;
  modes: string;
  topic: string;
  bans: number;
  created: number;
  registered: boolean;
  founder: string | null;
  live: boolean;
}

export async function channelsSection(ctx: SectionContext): Promise<HTMLElement> {
  // A failed registration list must not look like "nothing registered":
  // keep the live rows and say so, with a way to try again.
  let registrationError: string | null = null;
  // Registrations are read after the live snapshot: a channel registered
  // meanwhile then shows as registered rather than the other way round.
  const live = await control<Json[]>('channels');
  const registered = await control<Json[]>('channel', 'list').catch((err: unknown) => {
    registrationError = errorText(err);
    return [] as Json[];
  });
  const rows: Channel[] = (live ?? []).map((c) => ({
    name: str(c.name),
    members: num(c.members),
    remote: num(c.remote_members),
    modes: str(c.modes),
    topic: str(c.topic),
    bans: num(c.bans),
    created: num(c.created_at),
    registered: c.registered === true,
    founder: c.founder ? str(c.founder) : null,
    live: true,
  }));
  // Joined on the server's case-folded key (its case mapping, e.g.
  // rfc1459's `[` = `{`); older servers send none, so fall back to lowercase.
  const keyOf = (c: Json) => (c.key ? str(c.key) : str(c.name).toLowerCase());
  const liveRows = new Map((live ?? []).map((c, i) => [keyOf(c), rows[i]]));
  // The registration list is the newer word on registration: a channel
  // dropped after the live list was read is not shown as registered. (If
  // that list failed, the live rows keep what they said.)
  if (registrationError === null) {
    const listed = new Set((registered ?? []).map(keyOf));
    for (const [key, row] of liveRows) {
      if (row && !listed.has(key)) {
        row.registered = false;
        row.founder = null;
      }
    }
  }
  for (const r of registered ?? []) {
    // The two lists are read one after the other: a channel registered in
    // between is live in one and registered in the other.
    const row = liveRows.get(keyOf(r));
    if (row) {
      row.registered = true;
      row.founder = str(r.founder);
      continue;
    }
    rows.push({ name: str(r.name), members: 0, remote: 0, modes: '', topic: '', bans: 0, created: 0, registered: true, founder: str(r.founder), live: false });
  }

  const registerDialog = async (name = '') => {
    const values = await formDialog({
      title: 'Register a channel',
      description: 'The founder account gets full control. With persistence enabled, the channel keeps its topic and modes across restarts.',
      fields: [
        { name: 'channel', label: 'Channel', value: name, required: true, placeholder: '#channel' },
        { name: 'founder', label: 'Founder account', required: true, placeholder: 'account name' },
      ],
      confirmLabel: 'Register',
      // The server checks the prefix against its CHANTYPES (which may
      // include `+`); this only catches a forgotten prefix.
      validate: (v) => (/^[#&+!]/.test((v.channel ?? '').trim()) ? null : 'Channel names start with a channel prefix such as # or &.'),
    });
    if (values) await act(`register ${values.channel}`, () => control('channel', 'register', (values.channel ?? '').trim(), (values.founder ?? '').trim()), ctx.refresh, () => `founder ${values.founder}`);
  };
  const modesDialog = async (c: Channel) => {
    const values = await formDialog({
      title: `Modes of ${c.name}`,
      description: `Current: ${c.modes || 'none'}. Applied as the server, e.g. +nt, -k, +l 50, +b *!*@spam.example, +o alice.`,
      fields: [{ name: 'modes', label: 'Mode change', required: true, placeholder: '+m' }],
      confirmLabel: 'Apply',
      validate: (v) => (splitModes(v.modes ?? '') ? null : 'Start with + or - followed by mode letters.'),
    });
    const parsed = values && splitModes(values.modes ?? '');
    if (parsed) await act(`mode ${c.name} ${parsed.flags}`, () => control('channel', 'set-modes', c.name, parsed.flags, ...parsed.args), ctx.refresh, () => 'requested (check the modes column)');
  };
  const drop = async (c: Channel) => {
    if (await confirmDialog(`Drop the registration of ${c.name}?`, `Founder ${c.founder ?? 'unknown'} loses control and stored settings are removed. The channel itself stays open while it has members.`, { confirmLabel: 'Drop registration', danger: true, typeToConfirm: c.name })) {
      await act(`drop ${c.name}`, () => control('channel', 'drop', c.name), ctx.refresh, () => 'registration dropped');
    }
  };

  const table = dataTable({
    id: 'channels',
    rows,
    rowKey: (c) => c.name,
    query: ctx.query,
    onQuery: ctx.setQuery,
    exportName: 'ferrixd-channels',
    empty: 'No channels.',
    defaultSort: { key: 'members', desc: true },
    rowClass: (c) => (c.live ? '' : 'dim'),
    filter: {
      label: 'Show',
      options: [
        ['all', 'All channels', () => true],
        ['registered', 'Registered', (c) => c.registered],
        ['unregistered', 'Unregistered', (c) => !c.registered],
        ['empty', 'Registered, empty', (c) => !c.live],
        ['busy', '10+ members', (c) => c.members + c.remote >= 10],
      ],
    },
    columns: [
      { key: 'name', label: 'Channel', value: (c) => c.name, cell: (c) => h('span', { class: 'cell-main' }, h('strong', {}, c.name), c.registered ? badge('registered', 'ok') : null, c.live ? null : badge('empty', 'neutral')) },
      { key: 'members', label: 'Members', numeric: true, value: (c) => c.members + c.remote, cell: (c) => (c.remote ? `${c.members} + ${c.remote} remote` : String(c.members)) },
      { key: 'modes', label: 'Modes', value: (c) => c.modes, cell: (c) => (c.modes ? h('code', {}, c.modes) : '—') },
      { key: 'topic', label: 'Topic', value: (c) => c.topic, cell: (c) => h('span', { class: 'topic-cell', title: c.topic }, c.topic || '—') },
      { key: 'bans', label: 'Bans', numeric: true, value: (c) => c.bans },
      { key: 'created', label: 'Created', numeric: true, value: (c) => c.created || null, cell: (c) => h('span', { title: fmtDate(c.created) }, fmtAgo(c.created)) },
      { key: 'founder', label: 'Founder', value: (c) => c.founder, cell: (c) => (c.founder ? linkButton(c.founder, () => ctx.go('accounts', c.founder ?? '')) : '—') },
    ],
    actions: (c) => [
      c.live ? h('button', { type: 'button', class: 'ghost', onclick: () => void modesDialog(c) }, 'Modes') : null,
      c.registered
        ? h('button', { type: 'button', class: 'danger', onclick: () => void drop(c) }, 'Drop')
        : h('button', { type: 'button', onclick: () => void registerDialog(c.name) }, 'Register'),
    ],
    toolbar: [h('button', { type: 'button', class: 'primary', onclick: () => void registerDialog() }, icon('plus'), 'Register channel')],
  });
  if (registrationError === null) return table;
  return h(
    'div',
    {},
    h('div', { class: 'banner warn', role: 'alert' }, icon('alert'), h('span', {}, h('strong', {}, 'Registrations unavailable. '), `Only live channels are shown; registered channels without members are missing (${registrationError}).`), h('button', { type: 'button', onclick: ctx.refresh }, 'Try again')),
    table,
  );
}

// ----- accounts --------------------------------------------------------------------

interface Account {
  name: string;
  managed: boolean;
  email: string | null;
  verified: boolean | null;
  certificates: number;
  /** Connections logged in to it; null when the client list failed. */
  online: number | null;
}

export async function accountsSection(ctx: SectionContext): Promise<HTMLElement> {
  // A failed client list leaves the sessions unknown, not zero.
  const [list, clients] = await Promise.all([control<Json[]>('accounts'), control<Json[]>('clients').catch(() => null)]);
  const sessions = new Map<string, number>();
  // A user row stands for all its connections (multiclient): count those.
  for (const c of clients ?? []) {
    if (!c.account) continue;
    const key = str(c.account).toLowerCase();
    // An empty list means none left; only an older server without the
    // field counts the row as one.
    const connections = Array.isArray(c.connections) ? c.connections.length : 1;
    if (connections === 0) continue;
    sessions.set(key, (sessions.get(key) ?? 0) + connections);
  }
  const rows: Account[] = (list ?? []).map((a) => ({
    name: str(a.name),
    managed: a.managed === true,
    email: a.email ? str(a.email) : null,
    verified: typeof a.verified === 'boolean' ? a.verified : null,
    certificates: num(a.certificates),
    online: clients ? (sessions.get(str(a.name).toLowerCase()) ?? 0) : null,
  }));

  const create = async () => {
    const values = await formDialog({
      title: 'Create an account',
      fields: [
        { name: 'name', label: 'Account name', required: true, autocomplete: 'off', hint: 'Same rules as a nickname.' },
        { name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password', generate: true },
        { name: 'email', label: 'E-mail (optional)', type: 'email', autocomplete: 'off' },
      ],
      confirmLabel: 'Create',
      validate: (v) => ((v.password ?? '').length < 8 ? 'Use at least 8 characters for the password.' : null),
    });
    if (!values) return;
    const email = values.email?.trim();
    await act(`create ${values.name}`, () => control('account', 'create', (values.name ?? '').trim(), values.password ?? '', ...(email ? [email] : [])), ctx.refresh, () => 'created');
  };
  const password = async (a: Account) => {
    const values = await formDialog({
      title: `New password for ${a.name}`,
      fields: [{ name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password', generate: true }],
      confirmLabel: 'Set password',
      validate: (v) => ((v.password ?? '').length < 8 ? 'Use at least 8 characters.' : null),
    });
    if (values) await act(`password ${a.name}`, () => control('account', 'set-password', a.name, values.password ?? ''), ctx.refresh, () => 'changed');
  };
  const remove = async (a: Account) => {
    if (await confirmDialog(`Delete account ${a.name}?`, 'Deletes the account and its data (channel registrations, read markers, push subscriptions). This cannot be undone.', { confirmLabel: 'Delete account', danger: true, typeToConfirm: a.name })) {
      await act(`delete ${a.name}`, () => control('account', 'delete', a.name), ctx.refresh, () => 'deleted');
    }
  };

  const managed = rows.filter((a) => a.managed).length;
  const unverified = rows.filter((a) => a.verified === false).length;
  return h(
    'div',
    {},
    h('div', { class: 'chips' }, badge(`${rows.length} accounts`), badge(`${managed} self-registered`, 'info'), badge(`${rows.length - managed} from config`), unverified ? badge(`${unverified} unverified`, 'warn') : null, clients ? badge(`${rows.filter((a) => a.online).length} online`, 'ok') : badge('sessions unknown', 'warn')),
    dataTable({
      id: 'accounts',
      rows,
      rowKey: (a) => a.name,
      query: ctx.query,
      onQuery: ctx.setQuery,
      exportName: 'ferrixd-accounts',
      empty: 'No accounts.',
      defaultSort: { key: 'name' },
      filter: {
        label: 'Show',
        options: [
          ['all', 'All accounts', () => true],
          ['managed', 'Self-registered', (a) => a.managed],
          ['config', 'From config', (a) => !a.managed],
          ['unverified', 'Unverified', (a) => a.verified === false],
          ['online', 'Online now', (a) => (a.online ?? 0) > 0],
          ['certs', 'With certificates', (a) => a.certificates > 0],
        ],
      },
      columns: [
        { key: 'name', label: 'Account', value: (a) => a.name, cell: (a) => h('strong', {}, a.name) },
        { key: 'type', label: 'Source', value: (a) => (a.managed ? 'self-registered' : 'config'), cell: (a) => (a.managed ? badge('self-registered', 'info') : badge('config')) },
        { key: 'email', label: 'E-mail', value: (a) => a.email },
        { key: 'verified', label: 'Verified', value: (a) => (a.verified === null ? '' : a.verified ? 'yes' : 'no'), cell: (a) => (a.verified === null ? '—' : a.verified ? badge('yes', 'ok') : badge('no', 'warn')) },
        { key: 'certificates', label: 'Certificates', numeric: true, value: (a) => a.certificates },
        { key: 'online', label: 'Online', numeric: true, value: (a) => a.online ?? '', cell: (a) => (a.online === null ? h('span', { class: 'muted' }, 'unknown') : a.online ? linkButton(`${a.online} connection(s)`, () => ctx.go('users', a.name)) : h('span', { class: 'muted' }, 'offline')) },
      ],
      actions: (a) => [
        a.managed ? h('button', { type: 'button', class: 'ghost', onclick: () => void password(a) }, 'Password') : null,
        a.managed ? h('button', { type: 'button', class: 'danger', onclick: () => void remove(a) }, 'Delete') : h('span', { class: 'muted small', title: 'Edit config accounts in the config file' }, 'config'),
      ],
      toolbar: [h('button', { type: 'button', class: 'primary', onclick: () => void create() }, icon('userPlus'), 'Create account')],
    }),
  );
}

// ----- bans ---------------------------------------------------------------------------

interface Ban {
  kind: 'kline' | 'dline';
  mask: string;
  reason: string;
  setBy: string;
  setAt: number;
  /** Every setter of a ban on this mask (the server removes them together). */
  setters: string[];
}

export async function bansSection(ctx: SectionContext): Promise<HTMLElement> {
  // Without the user list the bans still show, but who they hit is unknown.
  const [data, clientRows] = await Promise.all([control<Record<string, Json[]>>('bans', 'list'), control<Json[]>('clients').catch(() => null)]);
  const clients = clientRows ? clientRows.map(toClient) : null;
  const toBan = (kind: Ban['kind']) => (b: Json): Ban => ({ kind, mask: str(b.mask), reason: str(b.reason), setBy: str(b.set_by), setAt: num(b.set_at), setters: [str(b.set_by)] });
  const entries = [...(data.klines ?? []).map(toBan('kline')), ...(data.dlines ?? []).map(toBan('dline'))];
  // One row per mask: removing a ban removes every entry on its mask (that
  // is what the server does), so the row shows them all, newest first.
  const byMask = new Map<string, Ban>();
  for (const b of [...entries].sort((x, y) => y.setAt - x.setAt)) {
    const key = `${b.kind}:${b.mask}`;
    const row = byMask.get(key);
    if (!row) byMask.set(key, b);
    else if (!row.setters.includes(b.setBy)) row.setters.push(b.setBy);
  }
  const rows = [...byMask.values()];
  // Purging covers K-/G-lines only (as the server does): D-lines neither
  // offer a setter nor count.
  const purgeable = entries.filter((b) => b.kind === 'kline');
  const setters = [...new Set(purgeable.map((b) => b.setBy).filter((s) => s && s !== 'config'))].sort();

  const remove = async (bans: Ban[]) => {
    const removable = bans.filter((b) => !b.setters.includes('config'));
    if (!removable.length) return notify('Bans from the config file are removed by editing the file.', 'error');
    // Several setters on one mask: all their entries go, and the dialog says so.
    const shared = removable.filter((b) => b.setters.length > 1);
    const sharedNote = shared.length ? ` Every entry on ${shared.length === 1 ? 'this mask' : 'these masks'} is removed, also those set by ${[...new Set(shared.flatMap((b) => b.setters))].join(', ')}.` : '';
    const values = await formDialog({
      title: removable.length === 1 ? `Remove ban on ${removable[0]?.mask}` : `Remove ${removable.length} bans`,
      description: ((removable.length > 1 ? removable.map((b) => b.mask).join(', ') + '.' : '') + sharedNote).trim() || undefined,
      fields: removable.some((b) => b.kind === 'kline') ? [{ name: 'network', label: 'Also lift it network-wide (G-line)', type: 'checkbox', hint: 'Use this for G-lines.' }] : [],
      confirmLabel: 'Remove',
      danger: true,
    });
    if (!values) return;
    const kindOf = (b: Ban) => (b.kind === 'dline' ? 'dline' : values.network === 'on' ? 'gline' : 'kline');
    // A G-line lift is sent to the network; what the reply tells is only
    // this server's removal, never whether the peers applied it.
    const local = (r: Json) => (r.removed === false ? 'was not set here' : 'removed here');
    if (removable.length === 1 && removable[0]) {
      const b = removable[0];
      const gline = kindOf(b) === 'gline';
      await act(`unban ${b.mask}`, () => control<Json>('bans', 'del', kindOf(b), b.mask), ctx.refresh, (r) => (gline ? `network lift requested; ${local(r)}` : local(r).replace(' here', '')));
    } else {
      // `removed: false`: another operator lifted it first; reported apart.
      const glines = removable.some((b) => kindOf(b) === 'gline');
      await bulk(
        glines ? 'unban (network lift requested for G-lines; counts are this server\'s)' : 'unban',
        removable,
        (b) => b.mask,
        async (b) => (await control<Json>('bans', 'del', kindOf(b), b.mask)).removed !== false,
        ctx.refresh,
      );
    }
  };
  const purge = async () => {
    const values = await formDialog({
      title: 'Purge bans by setter',
      description: 'Removes every K-/G-line set by one source, e.g. a misbehaving plugin.',
      fields: [{ name: 'setter', label: 'Set by', type: 'select', options: setters.map((s) => [s, `${s} (${purgeable.filter((b) => b.setBy === s).length})`]) }],
      confirmLabel: 'Purge',
      danger: true,
    });
    if (values?.setter) await act(`purge ${values.setter}`, () => control<Json>('bans', 'purge', values.setter ?? ''), ctx.refresh, (r) => `${num(r.removed)} removed`);
  };

  // Counted once per row for this load (sorting, searching and the cell
  // all ask): the snapshot does not change until the next refresh.
  const hitCache = new Map<Ban, number | null>();
  const hits = (b: Ban) => {
    if (!hitCache.has(b)) hitCache.set(b, clients ? clients.filter((c) => banHits(b.kind, b.mask, c)).length : null);
    return hitCache.get(b) ?? null;
  };
  return dataTable({
    id: 'bans',
    rows,
    rowKey: (b) => `${b.kind}:${b.mask}`,
    query: ctx.query,
    onQuery: ctx.setQuery,
    exportName: 'ferrixd-bans',
    empty: 'No bans. Good times.',
    defaultSort: { key: 'setAt', desc: true },
    filter: {
      label: 'Show',
      options: [
        ['all', 'All bans', () => true],
        ['kline', 'K-/G-lines', (b) => b.kind === 'kline'],
        ['dline', 'D-lines', (b) => b.kind === 'dline'],
        ['config', 'From config', (b) => b.setters.includes('config')],
        ['runtime', 'Set at runtime', (b) => b.setters.some((by) => by !== 'config')],
        ['plugins', 'Set by plugins', (b) => b.setters.some((by) => by.startsWith('plugin:'))],
      ],
    },
    columns: [
      { key: 'kind', label: 'Type', value: (b) => (b.kind === 'dline' ? 'D-line' : 'K/G-line'), cell: (b) => badge(b.kind === 'dline' ? 'D-line' : 'K/G-line', b.kind === 'dline' ? 'danger' : 'warn') },
      { key: 'mask', label: 'Mask', value: (b) => b.mask, cell: (b) => h('code', { class: 'wrap' }, b.mask) },
      { key: 'reason', label: 'Reason', value: (b) => b.reason },
      {
        key: 'setBy',
        label: 'Set by',
        value: (b) => b.setters.join(', '),
        cell: (b) =>
          h('span', {}, ...b.setters.flatMap((by, i) => [i ? ', ' : '', by.startsWith('plugin:') ? linkButton(by, () => ctx.go('plugins', by.slice(7))) : by || '—'])),
      },
      { key: 'setAt', label: 'Set', numeric: true, value: (b) => b.setAt || null, cell: (b) => h('span', { title: fmtDate(b.setAt) }, fmtAgo(b.setAt)) },
      {
        key: 'hits',
        label: 'Matches now',
        numeric: true,
        value: hits,
        cell: (b) => {
          const n = hits(b);
          if (n === null) return h('span', { class: 'muted', title: 'The user list could not be loaded' }, 'unknown');
          return n ? badge(String(n), 'danger', 'Local users matching this mask right now') : '0';
        },
      },
    ],
    actions: (b) => [b.setters.includes('config') ? h('span', { class: 'muted small', title: 'Remove it from the config file' }, 'config') : h('button', { type: 'button', class: 'ghost', onclick: () => void remove([b]) }, 'Remove')],
    bulk: [{ label: 'Remove', danger: true, run: (list) => remove(list) }],
    toolbar: [
      setters.length ? h('button', { type: 'button', class: 'ghost', onclick: () => void purge() }, 'Purge by setter') : null,
      h('button', { type: 'button', class: 'primary', onclick: () => void banDialog(clients, null, ctx.refresh) }, icon('plus'), 'Add ban'),
    ].filter((n): n is HTMLButtonElement => !!n),
  });
}

// ----- links ----------------------------------------------------------------------------

interface Link {
  name: string;
  sid: string;
  direct: boolean;
  uplink: string;
  servers: number;
  users: number;
}

/** Nested list of the server tree rooted at this server. */
export function topology(rootSid: string, rootName: string, links: Link[]): HTMLElement {
  const children = new Map<string, Link[]>();
  for (const l of links) children.set(l.uplink, [...(children.get(l.uplink) ?? []), l]);
  const seen = new Set<string>([rootSid]);
  const branch = (sid: string): HTMLElement | null => {
    const kids = (children.get(sid) ?? []).filter((l) => !seen.has(l.sid));
    if (!kids.length) return null;
    return h('ul', {}, ...kids.map((l) => {
      seen.add(l.sid);
      return h('li', {}, h('span', { class: 'node' }, icon('server'), h('strong', {}, l.name), h('code', { class: 'muted' }, l.sid), l.direct ? badge('direct', 'ok') : null), branch(l.sid));
    }));
  };
  return h('div', { class: 'tree card' }, h('ul', {}, h('li', {}, h('span', { class: 'node root' }, icon('server'), h('strong', {}, rootName), h('code', { class: 'muted' }, rootSid), badge('this server', 'info')), branch(rootSid))));
}

export async function networkSection(ctx: SectionContext): Promise<HTMLElement> {
  const list = (await control<Json[]>('links')) ?? [];
  const status = (ctx.overview.peek()?.status as Json | undefined) ?? (await control<Json>('status'));
  const links: Link[] = list.map((l) => ({ name: str(l.name), sid: str(l.sid), direct: l.direct === true, uplink: str(l.uplink), servers: num(l.servers_behind), users: num(l.users_behind) }));
  const names = new Map([[str(status.sid), str(status.name)], ...links.map((l): [string, string] => [l.sid, l.name])]);
  const connect = async () => {
    const values = await formDialog({ title: 'Connect a configured link', description: 'The name of a [[links]] block in the config file.', fields: [{ name: 'name', label: 'Link name', required: true }], confirmLabel: 'Connect' });
    if (values) await act(`connect ${values.name}`, () => control('connect', (values.name ?? '').trim()), ctx.refresh, () => 'dialling');
  };
  const squit = async (l: Link) => {
    const values = await formDialog({
      title: `Disconnect ${l.name}?`,
      description: `Splits ${l.servers} server(s) and ${l.users} user(s) off the network until the link reconnects.`,
      fields: [{ name: 'reason', label: 'Reason', value: 'Requested by admin' }],
      confirmLabel: 'SQUIT',
      danger: true,
    });
    if (values) await act(`squit ${l.name}`, () => control('squit', l.name, values.reason?.trim() || 'Requested by admin'), ctx.refresh, () => 'link dropped');
  };
  return h(
    'div',
    {},
    section('Topology', links.length ? topology(str(status.sid), str(status.name), links) : h('p', { class: 'muted' }, 'This server is not linked to any other server.')),
    section(
      'Servers',
      dataTable({
        id: 'links',
        rows: links,
        rowKey: (l) => l.sid,
        query: ctx.query,
        onQuery: ctx.setQuery,
        exportName: 'ferrixd-links',
        empty: 'Not linked to any server.',
        defaultSort: { key: 'name' },
        columns: [
          { key: 'name', label: 'Server', value: (l) => l.name, cell: (l) => h('strong', {}, l.name) },
          { key: 'sid', label: 'SID', value: (l) => l.sid, cell: (l) => h('code', {}, l.sid) },
          { key: 'route', label: 'Route', value: (l) => (l.direct ? 'direct' : `via ${names.get(l.uplink) ?? l.uplink}`), cell: (l) => (l.direct ? badge('direct link', 'ok') : `via ${names.get(l.uplink) ?? l.uplink}`) },
          { key: 'servers', label: 'Servers behind', numeric: true, value: (l) => (l.direct ? l.servers : null) },
          { key: 'users', label: 'Users behind', numeric: true, value: (l) => (l.direct ? l.users : null) },
        ],
        actions: (l) => [l.direct ? h('button', { type: 'button', class: 'danger', onclick: () => void squit(l) }, 'SQUIT') : null],
        toolbar: [h('button', { type: 'button', class: 'primary', onclick: () => void connect() }, icon('link'), 'Connect link')],
      }),
    ),
  );
}

// ----- plugins ---------------------------------------------------------------------

export async function pluginsSection(ctx: SectionContext): Promise<HTMLElement> {
  const list = (await control<Json[]>('plugins')) ?? [];
  const rows = list.map((p) => ({ name: str(p.name), calls: num(p.calls), blocks: num(p.blocks), traps: num(p.traps), bot: p.bot === true, grants: ((p.grants as string[] | undefined) ?? []).map(String) }));
  return dataTable({
    id: 'plugins',
    rows,
    rowKey: (p) => p.name,
    query: ctx.query,
    onQuery: ctx.setQuery,
    exportName: 'ferrixd-plugins',
    empty: 'No plugins loaded.',
    defaultSort: { key: 'name' },
    rowClass: (p) => (p.traps ? 'has-traps' : ''),
    columns: [
      { key: 'name', label: 'Plugin', value: (p) => p.name, cell: (p) => h('span', { class: 'cell-main' }, h('strong', {}, p.name), p.bot ? badge('bot', 'info', 'Owns a bot pseudo-client') : null) },
      { key: 'calls', label: 'Calls', numeric: true, value: (p) => p.calls, cell: (p) => fmtNumber(p.calls) },
      { key: 'blocks', label: 'Blocks', numeric: true, value: (p) => p.blocks, cell: (p) => fmtNumber(p.blocks) },
      { key: 'traps', label: 'Traps', numeric: true, value: (p) => p.traps, cell: (p) => (p.traps ? badge(fmtNumber(p.traps), 'danger', 'The plugin crashed this many times') : '0') },
      {
        key: 'grants',
        label: 'Grants (click to revoke)',
        value: (p) => p.grants.join(' '),
        sortable: false,
        cell: (p) =>
          p.grants.length
            ? h('div', { class: 'chips' }, ...p.grants.map((grant) =>
                h('button', {
                  type: 'button',
                  class: 'chip',
                  title: `Revoke ${grant} until the next REHASH`,
                  onclick: () => void confirmDialog(`Revoke ${grant} from ${p.name}?`, 'The plugin loses this capability until the next REHASH.', { confirmLabel: 'Revoke', danger: true }).then((ok) => ok && act(`revoke ${p.name} ${grant}`, () => control('plugin', 'revoke', p.name, grant), ctx.refresh, () => 'revoked')),
                }, grant, ' ×')))
            : h('span', { class: 'muted' }, 'none'),
      },
    ],
    actions: (p) => [h('button', { type: 'button', class: 'ghost', title: `Bans set by plugin:${p.name}`, onclick: () => ctx.go('bans', `plugin:${p.name}`) }, 'Bans')],
  });
}

// ----- server -----------------------------------------------------------------------

const consoleHistory: { cmd: string; ok: boolean; output: unknown; time: number }[] = [];
/** Forget the console's commands and replies (logout, session end): the next
 * operator in this tab must not see them. */
export function clearConsoleHistory(): void {
  consoleHistory.length = 0;
  consoleGeneration++;
}
/** Bumped by every clear: a reply to a request from before it is dropped. */
let consoleGeneration = 0;
/** Console entries kept (and shown): older replies are dropped from memory. */
const CONSOLE_KEEP = 10;
/** The consoles mounted now: a reply redraws whichever is shown when it
 * comes, also one a refresh built while the command was running. */
const consoleViews = new Set<() => void>();
function rememberConsole(entry: (typeof consoleHistory)[number]): void {
  consoleHistory.push(entry);
  if (consoleHistory.length > CONSOLE_KEEP) consoleHistory.splice(0, consoleHistory.length - CONSOLE_KEEP);
  for (const redraw of consoleViews) redraw();
}

export async function serverSection(ctx: SectionContext): Promise<HTMLElement> {
  // A failed `help` is not an empty catalog: the reference says so.
  let helpError: string | null = null;
  const [status, help, drain] = await Promise.all([
    control<Json>('status'),
    control<Json[]>('help').catch((err: unknown) => {
      helpError = errorText(err);
      return [] as Json[];
    }),
    control<Json>('drain-status').catch(() => null),
  ]);
  const cert = certStatus(num(status.tls_cert_not_after));

  const input = h('input', { id: 'console-input', placeholder: 'e.g. clients, bans list, channel list', list: 'console-commands', spellcheck: 'false', autocomplete: 'off', 'aria-describedby': 'console-hint' });
  const datalist = h('datalist', { id: 'console-commands' }, ...(help ?? []).map((c) => h('option', { value: str(c.command).split(' ')[0] ?? '' }, str(c.description))));
  const output = h('div', { class: 'console-output', 'aria-live': 'polite' });
  const renderOutput = () =>
    output.replaceChildren(
      ...consoleHistory.slice(-CONSOLE_KEEP).reverse().map((entry) =>
        h('div', { class: `console-entry ${entry.ok ? '' : 'failed'}` }, h('div', { class: 'console-cmd' }, h('code', {}, `› ${entry.cmd}`), h('span', { class: 'muted small' }, new Date(entry.time).toLocaleTimeString())), entry.ok ? jsonBlock(entry.output) : h('p', { class: 'error' }, String(entry.output)))),
    );
  renderOutput();
  consoleViews.add(renderOutput);
  ctx.onCleanup(() => consoleViews.delete(renderOutput));
  const run = async () => {
    const parts = input.value.trim().split(/\s+/).filter(Boolean);
    const [cmd, ...args] = parts;
    if (!cmd) return;
    // Only the request itself sees the arguments unredacted.
    const shown = redactConsole(cmd, args);
    const shownArgs = shown.slice(cmd.length + 1);
    const generation = consoleGeneration;
    // Cleared now, not when the reply comes: the next command may be typed
    // meanwhile.
    input.value = '';
    // `account create <name> <password> [email]`: more words than that is a
    // password with spaces, which the console cannot pass as one argument.
    // With four words the last may be a second password word or the e-mail
    // address: the server would take it as the address. The Accounts form
    // keeps the two apart.
    // `account set-password <name> <password>` likewise: a fourth word is
    // a password with spaces, which the server would cut at the first one.
    const sub = cmd.toLowerCase() === 'account' ? args[0]?.toLowerCase() : undefined;
    if ((sub === 'create' || sub === 'set-password') && args.length > 3) {
      const why = `The console takes \`account ${sub} <name> <password>\` only (a password without spaces). For an e-mail address or a password with spaces, use the Accounts section (or \`ferrixd ctl\` with the password quoted).`;
      rememberConsole({ cmd: shown, ok: false, output: why, time: Date.now() });
      record(`console: ${cmd}`, false, why);
      return;
    }
    try {
      const result = await control(cmd, ...args);
      // The session ended meanwhile (logout): its reply is not kept.
      if (generation !== consoleGeneration) return;
      rememberConsole({ cmd: shown, ok: true, output: result, time: Date.now() });
      record(`console: ${cmd}`, true, shownArgs || 'ok');
    } catch (err) {
      if (generation !== consoleGeneration) return;
      rememberConsole({ cmd: shown, ok: false, output: errorText(err), time: Date.now() });
      record(`console: ${cmd}`, false, errorText(err));
    }
  };

  return h(
    'div',
    {},
    section(
      'This server',
      h('div', { class: 'card' },
        details([
          ['Name', str(status.name)],
          ['Network', str(status.network)],
          ['Server ID', h('code', {}, str(status.sid))],
          ['Version', str(status.version)],
          ['Uptime', fmtDuration(num(status.uptime_secs))],
          ['Log filter', h('span', { class: 'row' }, h('code', {}, str(status.log_filter)), h('button', { type: 'button', class: 'link', onclick: () => void logLevelDialog(str(status.log_filter), ctx.refresh) }, 'Change'))],
          ['TLS certificate', cert.days === null ? 'not configured' : h('span', { class: `level-text ${cert.level}` }, `${cert.days < 0 ? 'expired' : `${fmtDaysLeft(cert.days)} left`} (until ${fmtDate(num(status.tls_cert_not_after))})`)],
          ['Accepting connections', typeof drain?.accepting_connections === 'boolean' ? (drain.accepting_connections ? badge('yes', 'ok') : badge('no, draining', 'danger')) : '—'],
        ])),
    ),
    section(
      'Maintenance',
      h('div', { class: 'action-grid' },
        h('div', { class: 'card action' }, h('h3', {}, icon('upload'), 'Reload configuration'), h('p', { class: 'muted small' }, 'Re-reads the config file (REHASH): accounts, operators, bans, links, MOTD and more. Listener and storage changes need a restart.'), h('button', { type: 'button', onclick: () => void confirmDialog('Reload the configuration?', 'Equivalent to REHASH.', { confirmLabel: 'Rehash' }).then((ok) => ok && act('rehash', () => control('rehash'), ctx.refresh, () => 'configuration reloaded')) }, 'Rehash')),
        h('div', { class: 'card action' }, h('h3', {}, icon('lock'), 'Reload TLS certificate'), h('p', { class: 'muted small' }, 'Picks up a renewed certificate and key without dropping connections.'), h('button', { type: 'button', onclick: () => void act('reload certificates', () => control<Json>('reload-certs'), ctx.refresh, (r) => `valid until ${fmtDate(num(r.not_after))}`) }, 'Reload certificate')),
        h('div', { class: 'card action' }, h('h3', {}, icon('bell'), 'Announcement'), h('p', { class: 'muted small' }, 'Send a server notice to every local user, e.g. before maintenance.'), h('button', { type: 'button', onclick: () => void announceDialog() }, 'Write announcement')),
        h('div', { class: 'card action' }, h('h3', {}, icon('alert'), 'Drain and backup'), h('p', { class: 'muted small' }, 'Shutting down and database backups stay on the local control socket for safety:'), h('code', { class: 'block' }, 'ferrixd ctl drain --wait'), h('code', { class: 'block' }, 'ferrixd ctl backup <file>')),
      ),
    ),
    section(
      'Control console',
      h('p', { class: 'muted small section-hint', id: 'console-hint' }, 'Runs ferrixd ctl commands through the admin API, except drain and backup, which need the local control socket. Arguments are split on spaces, so here `account create` takes `<name> <password>` only and `account set-password` one password word: for an e-mail address or a password with spaces, use the Accounts section. Every command the server runs is logged there (drain and backup are refused before that).'),
      h('form', { class: 'row console-form', onsubmit: (e: Event) => { e.preventDefault(); void run(); } }, h('label', { for: 'console-input', class: 'sr-only' }, 'Command'), input, datalist, h('button', { type: 'submit', class: 'primary' }, 'Run')),
      output,
    ),
    section(
      'Command reference',
      helpError === null
        ? null
        : h('div', { class: 'banner warn', role: 'alert' }, icon('alert'), h('span', {}, h('strong', {}, 'Command reference unavailable. '), `The list of commands could not be loaded (${helpError}); the console still works.`), h('button', { type: 'button', onclick: ctx.refresh }, 'Try again')),
      dataTable({
        id: 'help',
        rows: (help ?? []).map((c) => ({ command: str(c.command), description: str(c.description) })),
        rowKey: (c) => c.command,
        columns: [
          { key: 'command', label: 'Command', value: (c) => c.command, cell: (c) => linkButton(c.command, () => { input.value = c.command.split(/\s[<[]/)[0] ?? c.command; input.focus(); }, 'Put into the console') },
          { key: 'description', label: 'What it does', value: (c) => c.description },
        ],
      }),
    ),
  );
}

// ----- activity --------------------------------------------------------------------

export async function activitySection(ctx: SectionContext): Promise<HTMLElement> {
  // The table follows the log while it is shown (a console reply lands
  // after its command): rebuilt under the same id, it keeps its search,
  // filter and sort, and a search field being typed in keeps the focus.
  const holder = h('div', {});
  ctx.effect(() => {
    const rows = activity.value.map((a, i) => ({ ...a, i }));
    const focused = document.activeElement;
    const searching = focused instanceof HTMLInputElement && holder.contains(focused) && focused.hasAttribute('data-admin-search') ? focused : null;
    const caret = searching ? ([searching.selectionStart, searching.selectionEnd] as const) : null;
    holder.replaceChildren(activityTable(ctx, rows));
    if (searching && caret) {
      const next = holder.querySelector<HTMLInputElement>('[data-admin-search]');
      next?.focus();
      next?.setSelectionRange(caret[0], caret[1]);
    }
  });
  return h(
    'div',
    {},
    h('p', { class: 'muted small section-hint' }, 'Actions taken from this browser, newest first. The server also logs every command (admin.command / control.command).'),
    holder,
  );
}

function activityTable(ctx: SectionContext, rows: (Activity & { i: number })[]): HTMLElement {
  return dataTable({
      id: 'activity',
      rows,
      rowKey: (a) => String(a.i),
      query: ctx.query,
      onQuery: ctx.setQuery,
      empty: 'Nothing done yet.',
      defaultSort: { key: 'time', desc: true },
      filter: { label: 'Show', options: [['all', 'Everything', () => true], ['failed', 'Failures', (a) => !a.ok], ['ok', 'Successes', (a) => a.ok]] },
      columns: [
        { key: 'time', label: 'When', numeric: true, value: (a) => a.time, cell: (a) => h('span', { title: new Date(a.time).toLocaleString() }, fmtAgo(a.time / 1000)) },
        { key: 'action', label: 'Action', value: (a) => a.action, cell: (a) => h('code', {}, a.action) },
        { key: 'ok', label: 'Result', value: (a) => (a.ok ? 'ok' : 'failed'), cell: (a) => (a.ok ? badge('ok', 'ok') : badge('failed', 'danger')) },
        { key: 'detail', label: 'Details', value: (a) => a.detail },
      ],
      toolbar: [
        h('button', { type: 'button', class: 'ghost', onclick: () => download(`ferrixd-admin-activity-${new Date().toISOString().slice(0, 10)}.csv`, ['When,Action,Result,Details', ...activity.peek().map((a) => [new Date(a.time).toISOString(), a.action, a.ok ? 'ok' : 'failed', a.detail].map(csv).join(','))].join('\r\n') + '\r\n') }, icon('download'), 'Export all'),
        h('button', { type: 'button', class: 'danger ghost', onclick: () => void confirmDialog('Clear the activity log?', 'Only this browser’s log is cleared; server logs are unaffected.', { confirmLabel: 'Clear', danger: true }).then((ok) => { if (ok) activity.value = []; }) }, icon('trash'), 'Clear'),
      ],
    });
}
