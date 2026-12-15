/**
 * The settings dialog: tabs for the profile, appearance, notifications,
 * calls and security (passkeys, connection encryption).
 */

import { signal } from '@bquery/bquery/reactive';

import { LOCALES, type Locale, i18n, setLocale, t } from '../i18n';
import { type PasskeyInfo, cancelled, defaultPasskeyName, listPasskeys, passkeySupported, registerPasskey, removePasskey, renamePasskey } from '../passkey';
import type { Chat } from '../state';
import type { UploadTarget } from '../upload';
import type { CallManager } from '../calls/manager';
import { disablePush, enablePush, pushRevokePending, pushSupported, pushWanted, serverVapidKey } from '../webpush';
import { externalMedia } from '../trust';
import { privacyField } from './call';
import { Scope, h, icon } from './dom';
import { validNick } from './login';
import { profileEditor } from './profile';
import type { AccountOffer } from './app';

export type Theme = 'system' | 'light' | 'dark';
export type Density = 'comfortable' | 'compact';

export interface SettingsOptions {
  chat: Chat;
  calls: CallManager;
  uploadTarget: () => UploadTarget | null;
  theme: { value: Theme; peek(): Theme };
  applyTheme: (theme: Theme) => void;
  density: { value: Density; peek(): Density };
  showEvents: { value: boolean; peek(): boolean };
  markdown: { value: boolean; peek(): boolean };
  logout: () => void;
  accountOffer?: AccountOffer;
  /** Show the app again in the current language (after a switch). */
  relocalize?: () => void;
}

export type SettingsTab = 'profile' | 'appearance' | 'notifications' | 'calls' | 'security';
const TABS: { id: SettingsTab; icon: string }[] = [
  { id: 'profile', icon: 'user' },
  { id: 'appearance', icon: 'palette' },
  { id: 'notifications', icon: 'bell' },
  { id: 'calls', icon: 'phone' },
  { id: 'security', icon: 'shield' },
];

export function settingsView(scope: Scope, options: SettingsOptions, close: () => void, initial: SettingsTab = 'profile'): HTMLElement {
  const tab = signal<SettingsTab>(initial);
  const panel = h('div', { class: 'settings-panel', role: 'tabpanel', id: 'settings-panel', tabindex: '0' });
  let panelScope: Scope | null = null;
  scope.onCleanup(() => panelScope?.dispose());

  const tabButtons = TABS.map(({ id, icon: ic }) => {
    const b = h('button', { type: 'button', role: 'tab', id: `settings-tab-${id}`, 'aria-controls': 'settings-panel', onclick: () => (tab.value = id) }, icon(ic), h('span', {}, t(`settings.tabs.${id}`)));
    scope.attr(b, 'aria-selected', () => String(tab.value === id));
    scope.attr(b, 'tabindex', () => (tab.value === id ? '0' : '-1'));
    return b;
  });
  const tabList = h('div', { class: 'settings-tabs', role: 'tablist', 'aria-orientation': 'vertical' }, ...tabButtons);
  tabList.addEventListener('keydown', (e) => {
    const idx = TABS.findIndex((x) => x.id === tab.peek());
    const step = e.key === 'ArrowDown' || e.key === 'ArrowRight' ? 1 : e.key === 'ArrowUp' || e.key === 'ArrowLeft' ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = TABS[(idx + step + TABS.length) % TABS.length];
    if (next) {
      tab.value = next.id;
      tabButtons[TABS.indexOf(next)]?.focus();
    }
  });

  scope.effect(() => {
    const current = tab.value;
    panelScope?.dispose();
    panelScope = new Scope();
    panel.setAttribute('aria-labelledby', `settings-tab-${current}`);
    panel.replaceChildren(section(panelScope, options, current));
  });

  return h(
    'div',
    { class: 'settings-shell' },
    h(
      'header',
      { class: 'settings-header' },
      h('h2', { id: 'settings-title' }, t('settings.heading')),
      h('button', { type: 'button', class: 'icon-button', 'aria-label': t('nav.close'), title: t('nav.close'), onclick: close }, icon('close')),
    ),
    h('div', { class: 'settings-body' }, h('nav', { class: 'settings-nav' }, tabList, logoutButton(scope, options, close)), panel),
  );
}

/** "Log out" with an account; without one there is nothing to log out of, so it
 * disconnects (and says so). */
function logoutButton(scope: Scope, options: SettingsOptions, close: () => void): HTMLElement {
  const client = options.chat.client;
  const label = h('span', {});
  const button = h('button', { type: 'button', class: 'danger ghost logout', onclick: () => { close(); options.logout(); } }, icon('logout'), label);
  scope.text(label, () => (client.account.value ? t('nav.logout') : t('nav.disconnect')));
  return button;
}

function section(scope: Scope, options: SettingsOptions, tab: SettingsTab): HTMLElement {
  switch (tab) {
    case 'profile':
      return h('div', {}, accountSection(scope, options), accountOfferSection(scope, options), profileEditor(scope, options.chat, options.uploadTarget));
    case 'appearance':
      return appearanceSection(options);
    case 'notifications':
      return notificationsSection(options);
    case 'calls':
      return h('section', { class: 'settings-section' }, h('h3', {}, t('settings.tabs.calls')), privacyField(options.calls) ?? h('p', { class: 'muted' }, t('settings.noCalls')));
    case 'security':
      return h('div', {}, connectionSection(scope, options), passkeySection(scope, options));
  }
}

function accountSection(scope: Scope, options: SettingsOptions): HTMLElement {
  const client = options.chat.client;
  const nick = h('input', { id: 'set-nick', value: client.nick.peek(), autocapitalize: 'off', spellcheck: 'false', autocomplete: 'nickname', required: true, maxlength: client.maxNickLength() });
  const away = h('input', { id: 'set-away', placeholder: t('settings.awayPlaceholder'), maxlength: 200 });
  const who = h('p', { class: 'muted' });
  scope.text(who, () => (client.account.value ? t('settings.loggedInAs', { account: client.account.value }) : t('settings.notLoggedIn')));
  // The nick field follows renames (a forced one, a change elsewhere)
  // unless it is being edited.
  scope.effect(() => {
    const current = client.nick.value;
    if (document.activeElement !== nick) nick.value = current;
  });
  const nickStatus = h('p', { class: 'muted small', role: 'status' });
  const awayStatus = h('p', { class: 'muted small', role: 'status' });
  // The server's answers: 305/306 for away, a NICK echo or an error for
  // the nick (errors also show as toasts).
  // Renames sent and not yet answered, oldest first (the same nick may be
  // asked for twice), and the nick the next echo comes from.
  const pendingNicks: string[] = [];
  let pendingFrom = '';
  // A rename answered (echoed or refused) answers those sent before it,
  // which the server handled first.
  const answer = (nick: string | undefined): boolean => {
    const at = nick === undefined ? 0 : pendingNicks.indexOf(nick);
    if (at >= 0) pendingNicks.splice(0, at + 1);
    return at >= 0;
  };
  const off = client.onMessage((msg) => {
    if (msg.command === '306') awayStatus.textContent = t('settings.awayOn');
    else if (msg.command === '305') awayStatus.textContent = t('settings.awayOff');
    // Our own rename: from the nick we had, not someone else taking it.
    // Exact: `bob` then `Bob` are two renames. Only the latest is reported.
    else if (pendingNicks.length && msg.command === 'NICK' && msg.source && client.fold(msg.source.name) === client.fold(pendingFrom)) {
      const to = msg.params[0] ?? '';
      pendingFrom = to;
      if (answer(to) && !pendingNicks.length) nickStatus.textContent = t('settings.nickChanged', { nick: to });
    } else if (pendingNicks.length && /^4(3[1-7]|84)$/.test(msg.command)) {
      nickStatus.textContent = msg.params.at(-1) ?? '';
      answer(msg.params.length > 2 ? msg.params[1] : undefined);
    }
  });
  scope.onCleanup(off);
  // A connection that ends answers none of its renames: the next one starts afresh.
  scope.onCleanup(client.onClose(() => (pendingNicks.length = 0)));
  const nickForm = h(
    'form',
    {
      class: 'row',
      onsubmit: (e: Event) => {
        e.preventDefault();
        const value = nick.value.trim();
        // Exact: a change of case only is a rename too.
        if (!value || value === client.nick.peek()) return;
        if (!validNick(value, client.maxNickLength())) {
          nickStatus.textContent = t('login.nickHint');
          return;
        }
        const from = client.nick.peek();
        if (!client.send('NICK', [value])) {
          nickStatus.textContent = t('upgrade.offline');
          return;
        }
        if (!pendingNicks.length) pendingFrom = from;
        pendingNicks.push(value);
        nickStatus.textContent = '';
      },
    },
    nick,
    h('button', { type: 'submit' }, t('settings.changeNick')),
  );
  const awayForm = h(
    'form',
    {
      class: 'row',
      onsubmit: (e: Event) => {
        e.preventDefault();
        if (away.value.trim()) client.send('AWAY', [away.value.trim()]);
      },
    },
    away,
    h('button', { type: 'submit' }, t('settings.setAway')),
    h('button', { type: 'button', class: 'ghost', onclick: () => { away.value = ''; client.send('AWAY', []); } }, t('settings.back')),
  );
  return h(
    'section',
    { class: 'settings-section' },
    h('h3', {}, t('settings.identity')),
    who,
    h('div', { class: 'field' }, h('label', { for: 'set-nick' }, t('settings.nick')), nickForm, nickStatus),
    h('div', { class: 'field' }, h('label', { for: 'set-away' }, t('settings.away')), awayForm, awayStatus),
  );
}

/** The way to an account without one: register the nick in place (when the
 * server takes registrations) or log in with an existing account. */
function accountOfferSection(scope: Scope, options: SettingsOptions): HTMLElement | null {
  const offer = options.accountOffer;
  const client = options.chat.client;
  if (!offer) return null;
  const section = h('section', { class: 'settings-section upgrade', 'aria-labelledby': 'upgrade-heading' });
  scope.effect(() => {
    section.hidden = Boolean(client.account.value);
  });
  section.append(h('h3', { id: 'upgrade-heading' }, icon('userPlus'), t('upgrade.heading')));
  const intro = h('p', { class: 'muted' });
  scope.text(intro, () => t(offer.register ? 'upgrade.intro' : 'upgrade.introLogin', { nick: client.nick.value }));
  section.append(intro);
  const capability = client.available.get('draft/account-registration');
  if (offer.register && capability !== undefined) {
    const needsEmail = capability.split(',').includes('email-required');
    const email = h('input', { id: 'upgrade-email', type: 'email', autocomplete: 'email', required: needsEmail });
    const password = h('input', { id: 'upgrade-password', type: 'password', autocomplete: 'new-password', required: true, minlength: 8 });
    const confirmPassword = h('input', { id: 'upgrade-confirm', type: 'password', autocomplete: 'new-password', required: true });
    const remember = h('input', { id: 'upgrade-remember', type: 'checkbox', checked: true });
    const error = h('p', { class: 'field-error', role: 'alert', hidden: true });
    const submit = h('button', { type: 'submit', class: 'primary' });
    scope.text(submit, () => t('upgrade.register', { nick: client.nick.value }));
    const checkMatch = () => confirmPassword.setCustomValidity(confirmPassword.value && confirmPassword.value !== password.value ? t('upgrade.mismatch') : '');
    password.addEventListener('input', checkMatch);
    confirmPassword.addEventListener('input', checkMatch);
    let alive = true;
    scope.onCleanup(() => (alive = false));
    const form = h(
      'form',
      {
        class: 'upgrade-form',
        onsubmit: async (e: Event) => {
          e.preventDefault();
          checkMatch();
          if (!form.reportValidity()) return;
          submit.disabled = true;
          error.hidden = true;
          const reason = await offer.register?.(email.value.trim(), password.value, remember.checked);
          if (!alive) return;
          submit.disabled = false;
          if (reason) {
            error.textContent = reason;
            error.hidden = false;
          } else {
            password.value = '';
            confirmPassword.value = '';
          }
        },
      },
      h('div', { class: 'field' }, h('label', { for: 'upgrade-email' }, needsEmail ? t('upgrade.email') : t('login.email')), email),
      h('div', { class: 'field' }, h('label', { for: 'upgrade-password' }, t('login.password')), password),
      h('div', { class: 'field' }, h('label', { for: 'upgrade-confirm' }, t('upgrade.confirm')), confirmPassword),
      h('div', { class: 'field inline' }, remember, h('label', { for: 'upgrade-remember' }, t('login.remember'))),
      error,
      submit,
    );
    section.append(form);
  }
  section.append(
    h('p', { class: 'upgrade-login' }, h('span', { class: 'muted' }, t('upgrade.haveAccount')), ' ', h('button', { type: 'button', class: 'link', onclick: () => offer.login() }, t('upgrade.login'))),
  );
  return section;
}

function choice<T extends string>(name: string, value: T, items: readonly (readonly [T, string, string?])[], change: (v: T) => void): HTMLElement {
  const group = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': name });
  for (const [v, label, ic] of items) {
    const id = `${name}-${v}`;
    const input = h('input', { type: 'radio', name, id, value: v, checked: v === value });
    input.addEventListener('change', () => input.checked && change(v));
    group.append(input, h('label', { for: id }, ic ? icon(ic) : null, label));
  }
  return group;
}

function appearanceSection(options: SettingsOptions): HTMLElement {
  const langSelect = h('select', { id: 'set-lang' });
  for (const [value, label] of Object.entries(LOCALES)) {
    langSelect.append(h('option', { value, selected: i18n.$locale.peek() === value }, label));
  }
  langSelect.addEventListener('change', () => {
    setLocale(langSelect.value as Locale);
    document.documentElement.lang = langSelect.value;
    // Rebuild the views in the new language; the connection stays (a
    // reload would end a session without an account).
    options.relocalize?.();
  });
  const events = h('input', { id: 'set-events', type: 'checkbox', role: 'switch', checked: options.showEvents.peek() });
  events.addEventListener('change', () => (options.showEvents.value = events.checked));
  const markdown = h('input', { id: 'set-markdown', type: 'checkbox', role: 'switch', checked: options.markdown.peek(), 'aria-describedby': 'set-markdown-help' });
  markdown.addEventListener('change', () => (options.markdown.value = markdown.checked));
  const external = h('input', { id: 'set-external-media', type: 'checkbox', role: 'switch', checked: externalMedia.peek(), 'aria-describedby': 'set-external-media-help' });
  external.addEventListener('change', () => (externalMedia.value = external.checked));
  return h(
    'section',
    { class: 'settings-section' },
    h('h3', {}, t('settings.tabs.appearance')),
    h(
      'div',
      { class: 'field' },
      h('span', { class: 'label' }, t('settings.theme')),
      choice('theme', options.theme.peek(), [['system', t('settings.themeSystem'), 'monitor'], ['light', t('settings.themeLight')], ['dark', t('settings.themeDark')]] as const, (v) => {
        options.theme.value = v;
        options.applyTheme(v);
      }),
    ),
    h(
      'div',
      { class: 'field' },
      h('span', { class: 'label' }, t('settings.density')),
      choice('density', options.density.peek(), [['comfortable', t('settings.comfortable')], ['compact', t('settings.compact')]] as const, (v) => {
        options.density.value = v;
        document.documentElement.dataset.density = v;
      }),
    ),
    h('div', { class: 'field' }, h('label', { for: 'set-lang' }, t('settings.language')), langSelect),
    h('div', { class: 'field switch' }, events, h('label', { for: 'set-events' }, t('settings.showEvents'))),
    h('div', { class: 'field switch' }, markdown, h('label', { for: 'set-markdown' }, t('settings.markdown'))),
    h('p', { class: 'muted small', id: 'set-markdown-help' }, t('settings.markdownHelp')),
    h('div', { class: 'field switch' }, external, h('label', { for: 'set-external-media' }, t('settings.externalMedia'))),
    h('p', { class: 'muted small', id: 'set-external-media-help' }, t('settings.externalMediaHelp')),
  );
}

function notificationsSection(options: SettingsOptions): HTMLElement {
  const client = options.chat.client;
  const state = h('p', { class: 'muted' });
  const button = h('button', { type: 'button', class: 'primary' }, icon('bell'), t('settings.enable'));
  const refresh = () => {
    const supported = 'Notification' in window;
    const permission = supported ? Notification.permission : 'denied';
    button.hidden = !supported || permission !== 'default';
    state.textContent = !supported ? t('settings.notifyUnsupported') : permission === 'granted' ? t('settings.notifyOn') : permission === 'denied' ? t('settings.notifyBlocked') : t('settings.notifyOff');
  };
  button.addEventListener('click', async () => {
    if ('Notification' in window) await Notification.requestPermission();
    refresh();
  });
  refresh();
  const section = h('section', { class: 'settings-section' }, h('h3', {}, t('settings.notifications')), h('p', {}, t('settings.notifyHelp')), state, button);

  // Web Push: notifications while the tab is closed, if the server offers it.
  if (pushSupported() && serverVapidKey(client) && client.account.peek()) {
    // A turn-off that could not finish stays switched on (with its error),
    // so switching off again retries it.
    const pending = pushRevokePending();
    const toggle = h('input', { id: 'set-push', type: 'checkbox', role: 'switch', checked: pushWanted(client.account.peek()) || pending }) as HTMLInputElement;
    const status = h('p', { class: 'muted', role: 'status' }, pending ? t('settings.pushOffFailed') : '');
    toggle.addEventListener('change', async () => {
      toggle.disabled = true;
      if (toggle.checked) {
        const ok = await enablePush(client);
        toggle.checked = ok;
        status.textContent = ok ? t('settings.pushOn') : Notification.permission === 'denied' ? t('settings.notifyBlocked') : t('settings.pushFailed');
      } else {
        // Off only once the server confirmed it, too.
        const off = await disablePush(client).catch(() => false);
        // Unconfirmed: stays switched on, so switching off again retries.
        toggle.checked = !off;
        status.textContent = off ? t('settings.pushOff') : t('settings.pushOffFailed');
      }
      toggle.disabled = false;
      refresh();
    });
    section.append(
      h('div', { class: 'field switch' }, toggle, h('label', { for: 'set-push' }, t('settings.push'))),
      h('p', { class: 'muted' }, t('settings.pushHelp')),
      status,
    );
  } else if (pushSupported() && serverVapidKey(client) && !client.account.peek()) {
    section.append(h('p', { class: 'hint' }, icon('alert'), t('settings.pushNeedsAccount')));
  }
  return section;
}

/** How this connection is encrypted, from the server's WHOIS 671 line. */
function connectionSection(scope: Scope, options: SettingsOptions): HTMLElement {
  const client = options.chat.client;
  const status = h('div', { class: 'security-status', role: 'status' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }));
  let alive = true;
  scope.onCleanup(() => (alive = false));
  void client.request('WHOIS', [client.nick.peek()]).then((reply) => {
    if (!alive) return;
    const secure = reply.find((m) => m.command === '671');
    const text = secure?.params.at(-1) ?? '';
    const group = /post-quantum key exchange (\S+)/.exec(text)?.[1];
    const tls = location.protocol === 'https:';
    let tone: 'pq' | 'tls' | 'none';
    let title: string;
    let detail: string;
    if (group) {
      tone = 'pq';
      title = t('security.pq');
      detail = t('security.pqDetail', { group });
    } else if (secure || tls) {
      tone = 'tls';
      title = t('security.tls');
      detail = t('security.tlsDetail');
    } else {
      tone = 'none';
      title = t('security.plain');
      detail = t('security.plainDetail');
    }
    status.className = `security-status ${tone}`;
    status.replaceChildren(icon(tone === 'none' ? 'unlock' : 'shield'), h('div', {}, h('strong', {}, title), h('p', {}, detail)));
  });
  return h('section', { class: 'settings-section' }, h('h3', {}, t('security.connection')), status);
}

function passkeySection(scope: Scope, options: SettingsOptions): HTMLElement {
  const client = options.chat.client;
  const section = h('section', { class: 'settings-section', 'aria-labelledby': 'passkeys-heading' });
  section.append(h('h3', { id: 'passkeys-heading' }, icon('key'), t('passkey.heading')), h('p', { class: 'muted' }, t('passkey.intro')));
  if (!client.account.peek()) {
    section.append(h('p', { class: 'hint' }, t('passkey.needAccount')));
    return section;
  }
  if (!passkeySupported()) {
    section.append(h('p', { class: 'hint' }, t('passkey.unsupported')));
    return section;
  }
  if (!(client.available.get('sasl') ?? '').split(',').includes('WEBAUTHN')) {
    section.append(h('p', { class: 'hint' }, t('passkey.serverOff')));
    return section;
  }

  const list = h('ul', { class: 'passkey-list', 'aria-live': 'polite' });
  const keys = signal<PasskeyInfo[] | null>(null);
  const busy = signal(false);
  let alive = true;
  scope.onCleanup(() => (alive = false));
  const load = async () => {
    try {
      const { passkeys } = await listPasskeys(client);
      if (alive) keys.value = passkeys;
    } catch (err) {
      if (alive) {
        keys.value = [];
        options.chat.toast(String((err as Error).message ?? err), 'error');
      }
    }
  };
  void load();

  const date = (ms: number) => (ms ? new Date(ms).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : t('passkey.never'));
  scope.effect(() => {
    const items = keys.value;
    if (items === null) {
      list.replaceChildren(h('li', { class: 'muted' }, h('span', { class: 'spinner', 'aria-hidden': 'true' })));
      return;
    }
    if (items.length === 0) {
      list.replaceChildren(h('li', { class: 'empty' }, t('passkey.none')));
      return;
    }
    list.replaceChildren(
      ...items.map((key) => {
        const name = key.name || t('passkey.unnamed');
        const rename = h('button', {
          type: 'button',
          class: 'icon-button',
          title: t('passkey.rename'),
          'aria-label': `${t('passkey.rename')}: ${name}`,
          onclick: async () => {
            const label = prompt(t('passkey.renamePrompt'), key.name)?.trim();
            if (!label || label === key.name) return;
            try {
              await renamePasskey(client, key.id, label);
              await load();
            } catch (err) {
              options.chat.toast(String((err as Error).message ?? err), 'error');
            }
          },
        }, icon('edit'));
        const remove = h('button', {
          type: 'button',
          class: 'icon-button danger',
          title: t('passkey.remove'),
          'aria-label': `${t('passkey.remove')}: ${name}`,
          onclick: async () => {
            if (!confirm(t('passkey.removeConfirm', { name }))) return;
            try {
              await removePasskey(client, key.id);
              await load();
              options.chat.toast(t('passkey.removed'));
            } catch (err) {
              options.chat.toast(String((err as Error).message ?? err), 'error');
            }
          },
        }, icon('trash'));
        return h(
          'li',
          { class: 'passkey' },
          h('span', { class: 'passkey-icon' }, icon('key')),
          h(
            'div',
            { class: 'passkey-main' },
            h('strong', {}, name),
            h(
              'span',
              { class: 'muted small' },
              t('passkey.meta', { created: date(key.created), used: date(key.lastUsed) }),
              ' · ',
              key.synced ? t('passkey.synced') : t('passkey.device'),
              ' · ',
              key.alg,
            ),
          ),
          rename,
          remove,
        );
      }),
    );
  });

  const label = h('input', { id: 'passkey-label', value: defaultPasskeyName(), maxlength: 64, autocomplete: 'off' });
  const add = h('button', { type: 'button', class: 'primary' }, icon('plus'), t('passkey.add'));
  scope.effect(() => {
    add.disabled = busy.value;
  });
  add.addEventListener('click', async () => {
    busy.value = true;
    try {
      await registerPasskey(client, label.value.trim(), (keys.peek() ?? []).map((k) => k.id));
      options.chat.toast(t('passkey.added'));
      await load();
    } catch (err) {
      if (!cancelled(err)) options.chat.toast(String((err as Error).message ?? err), 'error');
    } finally {
      busy.value = false;
    }
  });
  section.append(list, h('div', { class: 'field' }, h('label', { for: 'passkey-label' }, t('passkey.label')), h('div', { class: 'row' }, label, add)));
  return section;
}
