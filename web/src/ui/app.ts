/**
 * The chat shell: buffer sidebar, header, message pane, member list,
 * settings dialog and toasts. Mobile-first: below 900px the sidebar and
 * member list become drawers (buttons, edge swipes, Escape to close).
 */

import type { UploadTarget } from '../upload';
import { trapFocus, releaseFocus } from '@bquery/bquery/a11y';
import { mediaQuery } from '@bquery/bquery/media';
import { computed, persistedSignal, signal } from '@bquery/bquery/reactive';

import type { CallManager } from '../calls/manager';
import { t } from '../i18n';
import type { Buffer, Chat, Member } from '../state';
import { callButtons, callPanel, ringingView } from './call';
import { Scope, h, icon } from './dom';
import { messagePane, nickColour } from './messages';
import { avatar, openProfileCard } from './profile';
import { type Density, type SettingsTab, type Theme, settingsView } from './settings';

export type { Theme } from './settings';

export interface AppOptions {
  chat: Chat;
  calls: CallManager;
  network: string;
  canUpload: () => boolean;
  uploadTarget: () => UploadTarget | null;
  logout: () => void;
  /** Ways to an account for a session without one (see `AccountOffer`). */
  accountOffer?: AccountOffer;
  /** Build the app again (in a newly chosen language). */
  relocalize?: () => void;
  /** Open the settings on this tab once shown. */
  settingsTab?: SettingsTab;
}

/** How a session without an account gets one without being lost. */
export interface AccountOffer {
  /** Back to the login screen, on the account tab. */
  login: () => void;
  /** Register the current nick as an account (when the server allows it):
   * the server's reason when it refused, or null. */
  register?: (email: string, password: string, remember: boolean) => Promise<string | null>;
  /** An account registered here that still waits for its e-mail code
   * (the verification screen was left for later), and the way back to it. */
  verification?: { account: () => string | null; resume: () => void };
}

export const theme = persistedSignal<Theme>('ferrix.theme', 'system');
export const density = persistedSignal<Density>('ferrix.density', 'comfortable');
const showEvents = persistedSignal('ferrix.showEvents', true);
const markdown = persistedSignal('ferrix.markdown', true);

/** Whether messages are shown with Markdown (for previews outside the app). */
export const markdownEnabled = (): boolean => markdown.peek();

export function applyTheme(value: Theme): void {
  if (value === 'system') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = value;
  document.documentElement.dataset.density = density.peek();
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
  // Nothing joined yet (a first visit, say): say how to start.
  const noChannels = h('p', { class: 'sidebar-empty muted small' }, t('nav.noChannels'));
  const queriesList = h('ul', { class: 'buffers', 'aria-label': t('nav.direct') });
  const serverList = h('ul', { class: 'buffers' });
  let rendered: Buffer[] = [];
  scope.effect(() => {
    const buffers = chat.buffers.value;
    if (buffers.length === rendered.length && buffers.every((b, i) => b === rendered[i])) return;
    rendered = buffers;
    serverList.replaceChildren(...buffers.filter((b) => b.kind === 'server').map(bufferButton));
    const channels = buffers.filter((b) => b.kind === 'channel');
    channelsList.replaceChildren(...channels.map(bufferButton));
    noChannels.hidden = channels.length > 0;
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
    noChannels,
    quickForm(t('nav.join'), t('nav.joinPlaceholder'), (v) => chat.join(client.isChannel(v) ? v : `#${v}`)),
    h('h2', {}, t('nav.direct')),
    queriesList,
    quickForm(t('nav.message'), t('nav.messagePlaceholder'), (v) => chat.openQuery(v)),
    accountCard(),
    h(
      'footer',
      { class: 'me-card' },
      (() => {
        const name = h('strong', {});
        const sub = h('span', { class: 'muted small' });
        scope.text(name, () => chat.profiles.displayName(client.nick.value));
        scope.text(sub, () => {
          const p = chat.profiles.get(client.nick.value);
          return p.status || (client.account.value ? `@${client.account.value}` : '');
        });
        return h(
          'button',
          { type: 'button', class: 'me', title: t('profile.edit'), onclick: () => openSettings('profile') },
          avatar(scope, chat, () => client.nick.value, 'sm'),
          h('span', { class: 'me-text' }, name, sub),
        );
      })(),
      h('button', { type: 'button', class: 'icon-button', title: t('nav.settings'), 'aria-label': t('nav.settings'), onclick: () => openSettings() }, icon('gear')),
    ),
  );

  /** Without an account: that the nick is not registered, and the way to keep it. */
  function accountCard(): HTMLElement | null {
    const offer = options.accountOffer;
    if (!offer) return null;
    const card = h(
      'div',
      { class: 'account-card' },
      h('p', {}, h('strong', {}, t('nav.noAccountTitle')), ' ', h('span', { class: 'muted' }, t('nav.noAccountText'))),
      h('button', { type: 'button', class: 'primary small-button', onclick: () => openSettings('profile') }, icon('userPlus'), offer.register ? t('upgrade.cta') : t('upgrade.login')),
    );
    // A registration waiting for its code: the way back to entering it.
    const pending = offer.verification;
    const resume = pending ? h('button', { type: 'button', class: 'small-button verify-resume', onclick: pending.resume }) : null;
    if (resume) card.append(resume);
    scope.effect(() => {
      card.hidden = Boolean(client.account.value) || client.state.value !== 'connected';
      const account = pending?.account() ?? null;
      if (!resume) return;
      resume.hidden = !account;
      resume.textContent = account ? t('upgrade.verifyPending', { account }) : '';
    });
    return card;
  }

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
  // Why the connection ended, when the client waits for "Reconnect".
  const reason = h('span', { class: 'muted state-error', role: 'status' });
  scope.effect(() => {
    const down = client.state.value === 'disconnected';
    reconnect.hidden = !down;
    reason.textContent = down ? (client.lastError.value ?? '') : '';
    reason.hidden = !reason.textContent;
    reason.title = reason.textContent;
  });
  const calling = callButtons(scope, options.calls, () => active.value, chat);
  const header = h('header', { class: 'topbar' }, menuButton, h('div', { class: 'titles' }, title, topic), reason, reconnect, calling, membersButton, leaveButton);

  // ----- members ------------------------------------------------------------

  const membersList = h('ul', { class: 'members-list' });
  let memberScopes: Scope[] = [];
  scope.onCleanup(() => memberScopes.forEach((s) => s.dispose()));
  const membersCount = h('h2', {});
  scope.effect(() => {
    const buf = active.value;
    const members = [...buf.members.value.values()];
    memberScopes.forEach((s) => s.dispose());
    memberScopes = [];
    const prefixes = (client.isupport.get('PREFIX') ?? '(ov)@+').split(')')[1] ?? '@+';
    members.sort((a, b) => prefixRank(a, prefixes) - prefixRank(b, prefixes) || a.nick.localeCompare(b.nick, undefined, { sensitivity: 'base' }));
    membersCount.textContent = `${t('nav.members')} (${members.length})`;
    const profiles = chat.profiles.all.value;
    membersList.replaceChildren(
      ...members.slice(0, 500).map((m) => {
        const p = profiles.get(client.fold(m.nick)) ?? {};
        const display = p['display-name']?.trim() || m.nick;
        const memberScope = new Scope();
        memberScopes.push(memberScope);
        return h(
          'li',
          { class: m.away ? 'away' : '' },
          h(
            'button',
            {
              type: 'button',
              class: `member c${nickColour(m.nick)}`,
              title: m.away ? `${m.nick} (${t('chat.away')})` : m.nick,
              onclick: () => {
                if (narrow.peek()) membersOpen.value = false;
                openProfileCard(chat, m.nick, { message: () => chat.openQuery(m.nick) });
              },
            },
            h('span', { class: 'presence' }, avatar(memberScope, chat, m.nick, 'sm')),
            h(
              'span',
              { class: 'member-text' },
              h('span', { class: 'member-name' }, m.prefix ? h('span', { class: 'prefix', title: m.prefix }, m.prefix.slice(0, 1)) : null, display),
              p.status ? h('span', { class: 'member-status' }, p.status) : null,
            ),
          ),
        );
      }),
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
      messagePane(paneScope, { chat, showEvents: () => showEvents.value, markdown: () => markdown.value, canUpload: options.canUpload, uploadTarget: options.uploadTarget }, buf),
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
  let settingsScope: Scope | null = null;
  const openSettings = (tab?: SettingsTab) => {
    settingsScope?.dispose();
    settingsScope = new Scope();
    settings.replaceChildren(
      settingsView(
        settingsScope,
        { chat, calls: options.calls, uploadTarget: options.uploadTarget, theme, applyTheme, density, showEvents, markdown, logout: options.logout, ...(options.accountOffer ? { accountOffer: options.accountOffer } : {}), ...(options.relocalize ? { relocalize: options.relocalize } : {}) },
        () => settings.close(),
        tab,
      ),
    );
    settings.showModal();
    trap = trapFocus(settings);
  };
  const closeSettings = () => {
    if (trap) releaseFocus(trap);
    trap = null;
    settingsScope?.dispose();
    settingsScope = null;
  };
  settings.addEventListener('close', closeSettings);
  // The app can be rebuilt with the dialog open (a language change): a
  // removed dialog fires no `close`, so its focus trap is released here.
  scope.onCleanup(closeSettings);
  settings.addEventListener('click', (e) => {
    if (e.target === settings) settings.close();
  });
  settings.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && settings.open) {
      e.preventDefault();
      settings.close();
    }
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
      // Focus can leave the dialog (e.g. after a passkey prompt).
      if (settings.open) settings.close();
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

  if (options.settingsTab) {
    const tab = options.settingsTab;
    // Once the shell is in the document (a dialog opens only there).
    setTimeout(() => {
      if (shell.isConnected) openSettings(tab);
    });
  }

  return shell;
}
