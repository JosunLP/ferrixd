/**
 * Web client entry point: theme and locale, server discovery, the login
 * flow (guest / SASL / in-client registration with e-mail verification),
 * then the chat shell. Registers the service worker for the PWA shell.
 */

import { effect } from '@bquery/bquery/reactive';

import './styles.css';
import { loadConfig } from './config';
import { setTrustedOrigins } from './trust';
import { i18n, t } from './i18n';
import { CallManager } from './calls/manager';
import { IrcClient } from './irc/client';
import { assertPasskey } from './passkey';
import { logoutPush, syncPush } from './webpush';
import { Chat } from './state';
import { appView, applyTheme, theme } from './ui/app';
import { Scope, h } from './ui/dom';
import { type LoginResult, type SavedLogin, loginView, verifyView } from './ui/login';
import { PushOpener, validTarget } from './pushopen';

const root = document.getElementById('app') ?? document.body;
let screen = new Scope();

function show(build: (scope: Scope) => HTMLElement): void {
  screen.dispose();
  screen = new Scope();
  root.replaceChildren(build(screen));
}

function savedLogin(): SavedLogin {
  try {
    return JSON.parse(localStorage.getItem('ferrix.login') ?? '{}') as SavedLogin;
  } catch {
    return {};
  }
}

function saveLogin(login: SavedLogin | null): void {
  try {
    if (login) localStorage.setItem('ferrix.login', JSON.stringify(login));
    else localStorage.removeItem('ferrix.login');
  } catch {
    /* no storage */
  }
}

/** Keep `--app-height` equal to the visual viewport, so the composer stays
 * above the on-screen keyboard on mobile. */
function trackViewport(): void {
  const vv = window.visualViewport;
  const update = () => document.documentElement.style.setProperty('--app-height', `${vv?.height ?? window.innerHeight}px`);
  vv?.addEventListener('resize', update);
  window.addEventListener('resize', update);
  update();
}

/** Clicked notifications' conversations, opened once a client is
 * welcomed (the login screen was showing, or the tab was opened for it). */
const pushOpener = new PushOpener(takeOpenTarget());

/** The `#open=<target>` a notification opened this tab with, if any. */
function takeOpenTarget(): string | null {
  const match = /^#open=(.+)$/.exec(location.hash);
  if (!match?.[1]) return null;
  history.replaceState(history.state, '', location.pathname + location.search);
  try {
    return validTarget(decodeURIComponent(match[1]));
  } catch {
    return null;
  }
}


async function main(): Promise<void> {
  applyTheme(theme.peek());
  document.documentElement.lang = i18n.$locale.peek();
  trackViewport();
  const config = await loadConfig();
  setTrustedOrigins(config.filehost);
  const network = config.network ?? 'IRC';
  document.title = `${network} · ${t('app.title')}`;

  let loginError: string | null = null;
  const showLogin = () =>
    show((scope) => loginView(scope, config, savedLogin(), () => loginError, (result) => start(result)));

  const start = (login: LoginResult) => {
    const client = new IrcClient();
    const chat = new Chat(client);
    const calls = new CallManager(client);
    let welcomed = false;
    let pendingRegister = login.register ? { ...login.register } : null;
    client.passkeyAsserter = (request) => assertPasskey(request);
    const passkey = login.passkey ? { passkey: true } : {};
    if (login.remember) {
      saveLogin({ url: login.url, nick: login.nick, ...(login.account ? { account: login.account } : {}), ...(login.password && !login.register ? { password: login.password } : {}), ...passkey });
    } else {
      saveLogin({ url: login.url, nick: login.nick, ...(login.account ? { account: login.account } : {}), ...passkey });
    }

    const logout = async () => {
      calls.hangup();
      // Push belongs to the account: unregister it while still logged in,
      // so a shared browser stops showing this account's messages.
      await logoutPush(client);
      // End this account's upload tokens too: a logout is a logout everywhere.
      if (client.account.peek()) client.send('ACCOUNT', ['TOKEN', 'REVOKE']);
      client.disconnect();
      saveLogin({ url: login.url, nick: login.nick });
      location.reload();
    };

    const showApp = () =>
      show((scope) =>
        appView(scope, {
          chat,
          calls,
          network,
          canUpload: () => Boolean(config.filehost && client.account.value && (client.credentials?.password || client.uploadToken.value)),
          uploadTarget: () => {
            if (!config.filehost || !client.account.value) return null;
            const creds = client.credentials;
            if (creds?.password) return { endpoint: config.filehost, auth: { account: creds.account, password: creds.password } };
            const token = client.uploadToken.value;
            return token ? { endpoint: config.filehost, auth: { token } } : null;
          },
          logout,
        }),
      );

    // A notification from the service worker was clicked: show its buffer,
    // after the welcome burst so channels and history are there. A login
    // that fails first never gets here, so the target waits for the retry.
    // Every welcome (a reconnect too) opens the target that waited.
    client.onMessage((msg) => {
      if (msg.command === '376' || msg.command === '422') {
        pushOpener.ready((target) => {
          if (!client.isChannel(target)) chat.openQuery(target);
          // A channel left since: join it again (the JOIN focuses it).
          else if (chat.find(target)) chat.select(chat.key(target));
          else chat.join(target);
        });
      }
    });

    client.onMessage((msg) => {
      // The burst (ISUPPORT, account) is complete: renew the push subscription.
      if (msg.command === '376' || msg.command === '422') void syncPush(client);
      if (msg.command === '001') {
        welcomed = true;
        if (pendingRegister && login.account && login.password) {
          client.send('REGISTER', [login.account, pendingRegister.email || '*', login.password]);
        }
      }
      if (msg.command === 'REGISTER' && msg.params[0] === 'SUCCESS' && login.account && login.password) {
        pendingRegister = null;
        client.setCredentials({ account: login.account, password: login.password });
        client.account.value = msg.params[1] ?? login.account;
        if (login.remember) saveLogin({ url: login.url, nick: login.nick, account: login.account, password: login.password });
        chat.toast(msg.params.at(-1) ?? 'Registered');
      }
      if (msg.command === 'REGISTER' && msg.params[0] === 'VERIFICATION_REQUIRED' && login.account) {
        const account = login.account;
        show(() =>
          verifyView(account, (code) => {
            client.send('VERIFY', [account, code]);
            showApp();
          }),
        );
      }
      if (msg.command === 'VERIFY' && msg.params[0] === 'SUCCESS' && login.account && login.password) {
        client.setCredentials({ account: login.account, password: login.password });
        if (login.remember) saveLogin({ url: login.url, nick: login.nick, account: login.account, password: login.password });
        chat.toast(msg.params.at(-1) ?? 'Verified');
      }
    });

    // A failure before the first welcome (bad password, unreachable
    // server) returns to the login screen with the reason.
    effect(() => {
      const state = client.state.value;
      // Disconnected: a clicked target waits for the next welcome.
      if (state !== 'connected') pushOpener.unready();
      const error = client.lastError.value;
      if (!welcomed && state === 'disconnected' && error) {
        client.disconnect();
        loginError = error;
        showLogin();
      }
    });

    // Unread count in the title; notifications for mentions and DMs.
    effect(() => {
      let unread = 0;
      for (const b of chat.buffers.value) unread += b.kind === 'server' ? 0 : b.highlights.value + (b.kind === 'query' ? b.unread.value : 0);
      document.title = `${unread ? `(${unread}) ` : ''}${network} · ${t('app.title')}`;
    });
    chat.onNotify = (buffer, line) => {
      if (!('Notification' in window) || Notification.permission !== 'granted' || document.visibilityState === 'visible') return;
      const n = new Notification(buffer.kind === 'query' ? line.nick : `${line.nick} · ${buffer.name.peek()}`, {
        body: line.text.slice(0, 200),
        // The same tag the service worker uses for a push, so a page
        // notification and a push for one conversation replace each other.
        tag: buffer.name.peek().toLowerCase(),
        icon: '/icon.svg',
      });
      n.onclick = () => {
        window.focus();
        chat.select(chat.key(buffer.name.peek()));
        n.close();
      };
    };

    const credentials = login.passkey
      ? { account: login.account ?? '', passkey: true }
      : login.account && login.password && !login.register
        ? { account: login.account, password: login.password }
        : undefined;
    client.connect({ url: login.url, nick: login.nick, ...(credentials ? { credentials } : {}) });
    loginError = null;
    showApp();
  };

  const saved = savedLogin();
  if (saved.url && saved.nick && saved.password && saved.account) {
    start({ url: saved.url, nick: saved.nick, account: saved.account, password: saved.password, remember: true });
  } else {
    showLogin();
  }
}

if ('serviceWorker' in navigator && import.meta.env.PROD) {
  window.addEventListener('load', () => {
    void navigator.serviceWorker.register('/sw.js').catch(() => undefined);
  });
  navigator.serviceWorker.addEventListener('message', (event: MessageEvent<unknown>) => {
    const data = event.data as { type?: unknown; target?: unknown } | null;
    if (data?.type !== 'ferrix-open') return;
    const target = validTarget(data.target);
    if (!target) return;
    pushOpener.request(target);
    // Confirm, so the service worker does not fall back to reloading.
    event.ports[0]?.postMessage('ok');
  });
}

void main().catch((err: unknown) => {
  root.replaceChildren(h('p', { class: 'error' }, String(err)));
});
