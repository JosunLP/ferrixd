/**
 * The chat shell: buffer sidebar, header, message pane, member list,
 * settings dialog and toasts. Mobile-first: below 900px the sidebar and
 * member list become drawers (buttons, edge swipes, Escape to close).
 */

import { trapFocus, releaseFocus } from '@bquery/bquery/a11y';
import { mediaQuery } from '@bquery/bquery/media';
import { computed, persistedSignal, signal } from '@bquery/bquery/reactive';

import type { CallManager } from '../calls/manager';
import { LOCALES, type Locale, i18n, setLocale, t } from '../i18n';
import type { Buffer, Chat, Member } from '../state';
import { callButtons, callPanel, privacyField, ringingView } from './call';
import { Scope, h, icon } from './dom';
import { messagePane, nickColour } from './messages';

export type Theme = 'system' | 'light' | 'dark';

export interface AppOptions {
  chat: Chat;
  calls: CallManager;
  network: string;
  canUpload: () => boolean;
  uploadTarget: () => { endpoint: string; account: string; password: string } | null;
  logout: () => void;
}

export const theme = persistedSignal<Theme>('ferrix.theme', 'system');
const showEvents = persistedSignal('ferrix.showEvents', true);

export function applyTheme(value: Theme): void {
  if (value === 'system') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = value;
}

function prefixRank(member: Member, prefixes: string): number {
  const first = member.prefix[0];
  const idx = first ? prefixes.indexOf(first) : -1;
  return idx === -1 ? prefixes.length : idx;
}

export function appView(scope: Scope, options: AppOptions): HTMLElement {
  const { chat } = options;
  const client = chat.client;
  const narrow = mediaQuery('(max-width: 899px)');
  scope.onCleanup(() => narrow.destroy());
  const sidebarOpen = signal(false);
  const membersOpen = persistedSignal('ferrix.members', true);
  const active = computed(() => chat.buffers.value.find((b) => chat.key(b.name.value) === chat.active.value) ?? chat.server);

  // ----- sidebar ------------------------------------------------------------

  const bufferButton = (buffer: Buffer) => {
    const key = () => chat.key(buffer.name.value);
    const badge = h('span', { class: 'badge' });
    const b = h(
      'button',
      {
        type: 'button',
        class: 'buffer',
        onclick: () => {
          chat.select(key());
          sidebarOpen.value = false;
          document.getElementById('messages')?.focus();
        },
      },
      icon(buffer.kind === 'channel' ? 'hash' : buffer.kind === 'query' ? 'at' : 'server'),
      h('span', { class: 'name' }, buffer.kind === 'server' ? t('nav.server') : buffer.name.peek()),
      badge,
    );
    scope.effect(() => {
      const unread = buffer.unread.value;
      const hl = buffer.highlights.value;
      badge.textContent = unread ? String(unread > 99 ? '99+' : unread) : '';
      badge.hidden = unread === 0;
      b.classList.toggle('unread', unread > 0);
      b.classList.toggle('mention', hl > 0 || (buffer.kind === 'query' && unread > 0));
      b.classList.toggle('parted', buffer.kind === 'channel' && !buffer.joined.value);
      if (chat.active.value === key()) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    });
    return h('li', {}, b);
  };

  const channelsList = h('ul', { class: 'buffers', 'aria-label': t('nav.channels') });
  const queriesList = h('ul', { class: 'buffers', 'aria-label': t('nav.direct') });
  const serverList = h('ul', { class: 'buffers' });
  let rendered: Buffer[] = [];
  scope.effect(() => {
    const buffers = chat.buffers.value;
    if (buffers.length === rendered.length && buffers.every((b, i) => b === rendered[i])) return;
    rendered = buffers;
    serverList.replaceChildren(...buffers.filter((b) => b.kind === 'server').map(bufferButton));
    channelsList.replaceChildren(...buffers.filter((b) => b.kind === 'channel').map(bufferButton));
    queriesList.replaceChildren(...buffers.filter((b) => b.kind === 'query').map(bufferButton));
  });

  const quickForm = (label: string, placeholder: string, act: (value: string) => void) => {
    const input = h('input', { placeholder, 'aria-label': label, autocapitalize: 'off', spellcheck: 'false' });
    return h(
      'form',
      {
        class: 'quick',
        onsubmit: (e: Event) => {
          e.preventDefault();
          const value = input.value.trim();
          if (value) act(value);
          input.value = '';
          sidebarOpen.value = false;
        },
      },
      input,
      h('button', { type: 'submit', class: 'icon-button', 'aria-label': label, title: label }, icon('plus')),
    );
  };

  const stateBadge = h('span', { class: 'state', role: 'status' });
  scope.effect(() => {
    const state = client.state.value;
    stateBadge.textContent = t(`state.${state}`);
    stateBadge.dataset.state = state;
  });

  const sidebar = h(
    'nav',
    { class: 'sidebar', id: 'sidebar', 'aria-label': t('nav.menu') },
    h('header', {}, h('strong', { class: 'network' }, options.network), stateBadge),
    serverList,
    h('h2', {}, t('nav.channels')),
    channelsList,
    quickForm(t('nav.join'), t('nav.joinPlaceholder'), (v) => chat.join(client.isChannel(v) ? v : `#${v}`)),
    h('h2', {}, t('nav.direct')),
    queriesList,
    quickForm(t('nav.message'), t('nav.messagePlaceholder'), (v) => chat.openQuery(v)),
    h(
      'footer',
      {},
      h('button', { type: 'button', class: 'link', onclick: () => openSettings() }, icon('gear'), t('nav.settings')),
      h('span', { class: 'me' }, (() => {
        const span = h('span', {});
        scope.text(span, () => client.nick.value + (client.account.value && client.account.value !== client.nick.value ? ` (${client.account.value})` : ''));
        return span;
      })()),
    ),
  );

  // ----- header -------------------------------------------------------------

  const title = h('h1', { class: 'title' });
  const topic = h('p', { class: 'topic' });
  scope.effect(() => {
    const buf = active.value;
    title.textContent = buf.kind === 'server' ? options.network : buf.name.value;
    topic.textContent = buf.kind === 'channel' ? buf.topic.value : '';
    topic.title = topic.textContent;
  });
  const menuButton = h('button', { type: 'button', class: 'icon-button only-narrow', 'aria-label': t('nav.menu'), 'aria-controls': 'sidebar', onclick: () => (sidebarOpen.value = !sidebarOpen.peek()) }, icon('menu'));
  scope.attr(menuButton, 'aria-expanded', () => String(sidebarOpen.value));
  const membersButton = h('button', { type: 'button', class: 'icon-button', 'aria-label': t('nav.members'), 'aria-controls': 'members', onclick: () => (membersOpen.value = !membersOpen.peek()) }, icon('users'));
  scope.attr(membersButton, 'aria-expanded', () => String(membersOpen.value));
  const leaveButton = h('button', { type: 'button', class: 'icon-button', onclick: () => chat.part(active.peek()) }, icon('close'));
  scope.effect(() => {
    const buf = active.value;
    membersButton.hidden = buf.kind !== 'channel';
    leaveButton.hidden = buf.kind === 'server';
    leaveButton.title = buf.kind === 'channel' ? t('chat.part') : t('chat.closeQuery');
    leaveButton.setAttribute('aria-label', leaveButton.title);
  });
  const reconnect = h('button', { type: 'button', class: 'link', onclick: () => client.kick() }, t('state.reconnect'));
  scope.effect(() => {
    reconnect.hidden = client.state.value !== 'disconnected';
  });
  const calling = callButtons(scope, options.calls, () => active.value, chat);
  const header = h('header', { class: 'topbar' }, menuButton, h('div', { class: 'titles' }, title, topic), reconnect, calling, membersButton, leaveButton);

  // ----- members ------------------------------------------------------------

  const membersList = h('ul', { class: 'members-list' });
  const membersCount = h('h2', {});
  scope.effect(() => {
    const buf = active.value;
    const members = [...buf.members.value.values()];
    const prefixes = (client.isupport.get('PREFIX') ?? '(ov)@+').split(')')[1] ?? '@+';
    members.sort((a, b) => prefixRank(a, prefixes) - prefixRank(b, prefixes) || a.nick.localeCompare(b.nick, undefined, { sensitivity: 'base' }));
    membersCount.textContent = `${t('nav.members')} (${members.length})`;
    membersList.replaceChildren(
      ...members.slice(0, 500).map((m) =>
        h(
          'li',
          { class: m.away ? 'away' : '' },
          h(
            'button',
            { type: 'button', class: `member c${nickColour(m.nick)}`, title: m.away ? t('chat.away') : m.nick, onclick: () => { chat.openQuery(m.nick); if (narrow.value) membersOpen.value = false; } },
            h('span', { class: 'prefix' }, m.prefix.slice(0, 1)),
            m.nick,
          ),
        ),
      ),
    );
  });
  const membersPanel = h('aside', { class: 'members', id: 'members', 'aria-label': t('nav.members') }, membersCount, membersList);

  // ----- main pane ------------------------------------------------------------

  const paneHost = h('div', { class: 'pane-host' });
  let paneScope: Scope | null = null;
  let paneFor: Buffer | null = null;
  scope.effect(() => {
    const buf = active.value;
    if (buf === paneFor) return;
    paneScope?.dispose();
    paneScope = new Scope();
    paneFor = buf;
    paneHost.replaceChildren(
      messagePane(paneScope, { chat, showEvents: () => showEvents.value, canUpload: options.canUpload, uploadTarget: options.uploadTarget }, buf),
    );
    chat.markRead(buf);
  });
  scope.onCleanup(() => paneScope?.dispose());

  // ----- toasts -------------------------------------------------------------

  const toasts = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
  scope.children(toasts, () => chat.toasts.value.map((toast) => h('div', { class: `toast ${toast.kind}` }, toast.text)));

  // ----- settings -----------------------------------------------------------

  const settings = h('dialog', { class: 'settings', 'aria-label': t('settings.heading') });
  let trap: ReturnType<typeof trapFocus> | null = null;
  const openSettings = () => {
    settings.replaceChildren(settingsForm(scope, chat, options, () => settings.close()));
    settings.showModal();
    trap = trapFocus(settings);
  };
  settings.addEventListener('close', () => {
    if (trap) releaseFocus(trap);
    trap = null;
  });

  // ----- layout and drawers ---------------------------------------------------

  const scrim = h('div', { class: 'scrim', onclick: () => { sidebarOpen.value = false; if (narrow.peek()) membersOpen.value = false; } });
  const shell = h(
    'div',
    { class: 'shell' },
    h('a', { class: 'skip', href: '#messages' }, t('app.skip')),
    sidebar,
    h('main', { class: 'main' }, header, callPanel(scope, options.calls, chat), paneHost),
    membersPanel,
    scrim,
    ringingView(scope, options.calls),
    toasts,
    settings,
  );
  scope.effect(() => {
    const isNarrow = narrow.value;
    shell.classList.toggle('narrow', isNarrow);
    shell.classList.toggle('sidebar-open', isNarrow && sidebarOpen.value);
    const showMembers = membersOpen.value && active.value.kind === 'channel';
    shell.classList.toggle('members-open', showMembers);
    scrim.hidden = !(isNarrow && (sidebarOpen.value || showMembers));
  });
  // On phones the member drawer starts closed.
  if (narrow.peek()) membersOpen.value = false;

  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'Escape') {
      sidebarOpen.value = false;
      if (narrow.peek()) membersOpen.value = false;
    }
    if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
      e.preventDefault();
      const list = chat.buffers.peek();
      const idx = list.indexOf(active.peek());
      const next = list[(idx + (e.key === 'ArrowDown' ? 1 : list.length - 1)) % list.length];
      if (next) chat.select(chat.key(next.name.peek()));
    }
  };
  document.addEventListener('keydown', onKey);
  scope.onCleanup(() => document.removeEventListener('keydown', onKey));

  // Edge swipes open the drawers on touch devices.
  let touchX = 0;
  let touchY = 0;
  shell.addEventListener('touchstart', (e) => {
    touchX = e.touches[0]?.clientX ?? 0;
    touchY = e.touches[0]?.clientY ?? 0;
  }, { passive: true });
  shell.addEventListener('touchend', (e) => {
    const touch = e.changedTouches[0];
    if (!touch || !narrow.peek()) return;
    const dx = touch.clientX - touchX;
    if (Math.abs(touch.clientY - touchY) > 60) return;
    if (dx > 70 && touchX < 30) sidebarOpen.value = true;
    else if (dx < -70 && sidebarOpen.peek()) sidebarOpen.value = false;
    else if (dx < -70 && touchX > window.innerWidth - 30 && active.peek().kind === 'channel') membersOpen.value = true;
    else if (dx > 70 && membersOpen.peek()) membersOpen.value = false;
  }, { passive: true });

  return shell;
}

function settingsForm(scope: Scope, chat: Chat, options: AppOptions, close: () => void): HTMLElement {
  const client = chat.client;
  const themeSelect = h('select', { id: 'set-theme' });
  for (const [value, label] of [['system', t('settings.themeSystem')], ['light', t('settings.themeLight')], ['dark', t('settings.themeDark')]] as const) {
    themeSelect.append(h('option', { value, selected: theme.peek() === value }, label));
  }
  themeSelect.addEventListener('change', () => {
    theme.value = themeSelect.value as Theme;
    applyTheme(theme.value);
  });
  const langSelect = h('select', { id: 'set-lang' });
  for (const [value, label] of Object.entries(LOCALES)) {
    langSelect.append(h('option', { value, selected: i18n.$locale.peek() === value }, label));
  }
  langSelect.addEventListener('change', () => {
    setLocale(langSelect.value as Locale);
    location.reload();
  });
  const nick = h('input', { id: 'set-nick', value: client.nick.peek(), autocapitalize: 'off', spellcheck: 'false' });
  const away = h('input', { id: 'set-away' });
  const events = h('input', { id: 'set-events', type: 'checkbox', checked: showEvents.peek() });
  events.addEventListener('change', () => (showEvents.value = events.checked));
  const notify = h('button', {
    type: 'button',
    onclick: async () => {
      if ('Notification' in window) await Notification.requestPermission();
      notify.disabled = !('Notification' in window) || Notification.permission !== 'default';
    },
  }, t('settings.enable'));
  notify.disabled = !('Notification' in window) || Notification.permission !== 'default';
  void scope;

  return h(
    'form',
    { method: 'dialog', class: 'card' },
    h('h2', { id: 'settings-title' }, t('settings.heading')),
    h('div', { class: 'field' }, h('label', { for: 'set-theme' }, t('settings.theme')), themeSelect),
    h('div', { class: 'field' }, h('label', { for: 'set-lang' }, t('settings.language')), langSelect),
    h('div', { class: 'field' }, h('label', { for: 'set-nick' }, t('settings.nick')), h('div', { class: 'row' }, nick, h('button', { type: 'button', onclick: () => nick.value.trim() && client.send('NICK', [nick.value.trim()]) }, t('settings.changeNick')))),
    h(
      'div',
      { class: 'field' },
      h('label', { for: 'set-away' }, t('settings.away')),
      h('div', { class: 'row' }, away, h('button', { type: 'button', onclick: () => away.value.trim() && client.send('AWAY', [away.value.trim()]) }, t('settings.setAway')), h('button', { type: 'button', onclick: () => client.send('AWAY', []) }, t('settings.back'))),
    ),
    h('div', { class: 'field inline' }, events, h('label', { for: 'set-events' }, t('settings.showEvents'))),
    h('div', { class: 'field' }, h('span', {}, t('settings.notifications')), notify),
    privacyField(options.calls),
    h('div', { class: 'row end' }, h('button', { type: 'button', class: 'danger', onclick: () => { close(); options.logout(); } }, t('nav.logout')), h('button', { type: 'submit', class: 'primary' }, t('nav.close'))),
  );
}
