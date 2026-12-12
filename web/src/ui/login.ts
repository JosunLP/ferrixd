/**
 * The login screen: guest nick, account login (SASL), or in-client account
 * registration (`draft/account-registration`).
 */

import { signal } from '@bquery/bquery/reactive';

import { t } from '../i18n';
import type { ServerConfig } from '../config';
import { passkeySupported } from '../passkey';
import { Scope, h, icon } from './dom';

export interface LoginResult {
  url: string;
  nick: string;
  account?: string;
  password?: string;
  /** Log in with a passkey instead of a password. */
  passkey?: boolean;
  /** Register this account (with this e-mail or `*`) once connected. */
  register?: { email: string };
  remember: boolean;
  /** `password` is a saved login token, not something the user typed. */
  fromToken?: boolean;
  /** Already a retry with a token another tab saved (tried only once). */
  retried?: boolean;
}

export interface SavedLogin {
  url?: string;
  nick?: string;
  account?: string;
  /** A login token ("stay logged in"), never the password. */
  token?: string;
  /** Stored by older versions; read once to trade it for a token. */
  password?: string;
  passkey?: boolean;
}

type Mode = 'guest' | 'account' | 'register';

export function loginView(
  scope: Scope,
  config: ServerConfig,
  saved: SavedLogin,
  error: () => string | null,
  submit: (result: LoginResult) => void,
  /** Offered after a connection failed before the saved login token was
   * checked: tries again with it, no password needed. */
  retrySaved?: () => void,
): HTMLElement {
  const mode = signal<Mode>(saved.account ? 'account' : 'guest');
  const id = (name: string) => `login-${name}`;

  const field = (name: string, label: string, input: HTMLInputElement) =>
    h('div', { class: 'field' }, h('label', { for: id(name) }, label), input);

  const url = h('input', {
    id: id('url'),
    type: 'url',
    required: true,
    value: saved.url ?? config.websocketUrl ?? '',
    placeholder: 'wss://irc.example.org/irc',
    autocomplete: 'url',
  });
  const nick = h('input', {
    id: id('nick'),
    required: true,
    maxlength: 30,
    value: saved.nick ?? '',
    autocomplete: 'nickname',
    autocapitalize: 'off',
    spellcheck: 'false',
  });
  const account = h('input', {
    id: id('account'),
    value: saved.account ?? '',
    autocomplete: 'username',
    autocapitalize: 'off',
    spellcheck: 'false',
  });
  const password = h('input', {
    id: id('password'),
    type: 'password',
    autocomplete: 'current-password',
  });
  const email = h('input', { id: id('email'), type: 'email', autocomplete: 'email' });
  const remember = h('input', { id: id('remember'), type: 'checkbox', checked: Boolean(saved.token || saved.password) });

  const serverField = field('url', t('login.server'), url);
  if (config.websocketUrl) serverField.hidden = true;
  const nickField = field('nick', t('login.nick'), nick);
  const accountField = field('account', t('login.account'), account);
  const passwordField = field('password', t('login.password'), password);
  const emailField = field('email', t('login.email'), email);

  scope.effect(() => {
    const m = mode.value;
    nickField.hidden = m === 'register';
    accountField.hidden = m === 'guest';
    passwordField.hidden = m === 'guest';
    emailField.hidden = m !== 'register';
    account.required = m !== 'guest';
    password.required = m !== 'guest';
    nick.required = m !== 'register';
    password.autocomplete = m === 'register' ? 'new-password' : 'current-password';
  });

  const errorBox = h('p', { class: 'error', role: 'alert' });
  scope.effect(() => {
    const e = error();
    errorBox.textContent = e ?? '';
    errorBox.hidden = !e;
  });

  const submitButton = h('button', { type: 'submit', class: 'primary block' });
  // Passkey login: the account is optional (the authenticator offers the
  // passkeys it holds for this site); the nick defaults to the account.
  const passkeyButton = h(
    'button',
    {
      type: 'button',
      class: 'passkey-button block',
      onclick: () => {
        if (!url.reportValidity()) return;
        const acct = account.value.trim();
        const n = nick.value.trim() || acct;
        if (!n) {
          nick.required = true;
          nick.reportValidity();
          return;
        }
        submit({ url: url.value.trim(), nick: n, ...(acct ? { account: acct } : {}), passkey: true, remember: remember.checked });
      },
    },
    icon('key'),
    t('login.passkey'),
  );
  const divider = h('div', { class: 'divider', role: 'separator' }, h('span', {}, t('login.or')));
  const canPasskey = passkeySupported() && config.passkeys !== false;
  scope.effect(() => {
    const show = canPasskey && mode.value === 'account';
    passkeyButton.hidden = !show;
    divider.hidden = !show;
  });
  scope.text(submitButton, () => (mode.value === 'register' ? t('login.registerButton') : t('login.connect')));

  const tab = (m: Mode, label: string) => {
    const b = h('button', { type: 'button', role: 'tab', onclick: () => (mode.value = m) }, label);
    scope.attr(b, 'aria-selected', () => String(mode.value === m));
    return b;
  };
  const tabs = h('div', { class: 'tabs', role: 'tablist' }, tab('guest', t('login.guest')), tab('account', t('login.useAccount')));
  if (config.registration) tabs.append(tab('register', t('login.register')));

  const form = h(
    'form',
    {
      class: 'card login',
      onsubmit: (e: Event) => {
        e.preventDefault();
        const m = mode.peek();
        const result: LoginResult = {
          url: url.value.trim(),
          nick: m === 'register' ? account.value.trim() : nick.value.trim() || account.value.trim(),
          remember: remember.checked,
        };
        if (m !== 'guest') {
          result.account = account.value.trim();
          result.password = password.value;
        }
        if (m === 'register') result.register = { email: email.value.trim() || '*' };
        submit(result);
      },
    },
    h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '', width: 48, height: 48 }), h('div', {}, h('h1', {}, t('login.heading', { network: config.network ?? 'IRC' })), h('p', { class: 'muted' }, t('login.tagline')))),
    tabs,
    serverField,
    nickField,
    accountField,
    passwordField,
    emailField,
    h('div', { class: 'field inline' }, remember, h('label', { for: id('remember') }, t('login.remember'))),
    errorBox,
    retrySaved ? h('button', { type: 'button', class: 'block', onclick: retrySaved }, t('login.retrySaved')) : null,
    submitButton,
    divider,
    passkeyButton,
    h('p', { class: 'login-foot muted small' }, icon('shield'), t('login.secure')),
  );
  return h('main', { class: 'login-screen' }, h('div', { class: 'login-art', 'aria-hidden': 'true' }), form);
}

/** The e-mail verification step after `REGISTER … VERIFICATION_REQUIRED`. */
export function verifyView(account: string, submit: (code: string) => void): HTMLElement {
  const code = h('input', { id: 'verify-code', required: true, autocomplete: 'one-time-code', inputmode: 'text' });
  return h(
    'main',
    { class: 'login-screen' },
    h(
      'form',
      {
        class: 'card login',
        onsubmit: (e: Event) => {
          e.preventDefault();
          submit(code.value.trim());
        },
      },
      h('h1', {}, t('login.verifyHeading')),
      h('p', {}, t('login.verifyText', { account })),
      h('div', { class: 'field' }, h('label', { for: 'verify-code' }, t('login.code')), code),
      h('button', { type: 'submit', class: 'primary' }, t('login.verify')),
    ),
  );
}
