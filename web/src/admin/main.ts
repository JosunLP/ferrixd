/**
 * The ferrixd admin dashboard (served by the `[admin]` listener): operator
 * login, live stats, runtime switches, and management of users, channels,
 * accounts, bans, links and plugins through `/api/control`.
 *
 * Navigation lives in the address bar (`#users?q=alice`), so sections can
 * be bookmarked and the browser's back button works. Keyboard: `1`–`9`
 * switch sections, `/` searches, `r` refreshes, `?` lists the shortcuts.
 */

import { computed, persistedSignal, signal } from '@bquery/bquery/reactive';

import '../styles.css';
import './admin.css';
import { applyTheme, theme } from '../ui/app';
import { Scope, h, icon } from '../ui/dom';
import { ApiError, StaleReply, api, endSession, errorText, sessionGeneration, setReplacedHandler, setUnauthorisedHandler } from './api';
import {
  type SectionContext,
  accountsSection,
  activitySection,
  bansSection,
  channelsSection,
  clearConsoleHistory,
  networkSection,
  overviewSection,
  pluginsSection,
  serverSection,
  usersSection,
} from './sections';
import { closeAllDialogs, dismissToast, infoDialog, notify, resetTableState, setTableQuery, toasts } from './ui';
import { type Json, POLL_MS, POLL_TIMEOUT_MS, type Rate, type Sample, type Tab, TAB_IDS, fmtAgo, formatHash, parseHash, ratesOf, webClientHref } from './util';

const root = document.getElementById('app') ?? document.body;
let screen = new Scope();

function show(build: (scope: Scope) => HTMLElement): void {
  screen.dispose();
  screen = new Scope();
  root.replaceChildren(build(screen));
}

const lastOperator = persistedSignal('ferrix.admin.operator', '');
const autoRefresh = persistedSignal('ferrix.admin.autoRefresh', false);

// ----- login -----------------------------------------------------------------

function loginScreen(notice = ''): HTMLElement {
  const name = h('input', { id: 'name', required: true, autocomplete: 'username', spellcheck: 'false' });
  name.value = lastOperator.peek();
  const password = h('input', { id: 'password', type: 'password', required: true, autocomplete: 'current-password' });
  const error = h('p', { class: 'error', role: 'alert', hidden: !notice }, notice);
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Log in');
  queueMicrotask(() => (name.value ? password : name).focus());
  return h(
    'main',
    { class: 'login-screen' },
    h(
      'form',
      {
        class: 'card login',
        onsubmit: async (e: Event) => {
          e.preventDefault();
          if (submit.disabled) return;
          submit.disabled = true;
          submit.textContent = 'Logging in…';
          try {
            // A logout still on its way would clear the cookie this login
            // sets: it settles first.
            await pendingLogout;
            await api('POST', '/api/login', { name: name.value.trim(), password: password.value });
            lastOperator.value = name.value.trim();
            // The form stays disabled until the dashboard replaces it: a
            // second login meanwhile would race this one's session read.
            await boot();
            return;
          } catch (err) {
            error.textContent =
              err instanceof ApiError && err.status === 429
                ? 'Too many failed logins from this address. Failures count for 10 minutes; try again a little later.'
                : errorText(err);
            error.hidden = false;
            password.value = '';
            password.focus();
          }
          submit.disabled = false;
          submit.textContent = 'Log in';
        },
      },
      h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '', width: 48, height: 48 }), h('div', {}, h('h1', {}, 'ferrixd admin'), h('p', { class: 'muted' }, 'Log in with an IRC operator account.'))),
      h('div', { class: 'field' }, h('label', { for: 'name' }, 'Operator'), name),
      h('div', { class: 'field' }, h('label', { for: 'password' }, 'Password'), password),
      error,
      submit,
    ),
  );
}

// ----- dashboard ---------------------------------------------------------------

const TABS: Record<Tab, { label: string; icon: string; load: (ctx: SectionContext) => Promise<HTMLElement> }> = {
  overview: { label: 'Overview', icon: 'monitor', load: overviewSection },
  users: { label: 'Users', icon: 'users', load: usersSection },
  channels: { label: 'Channels', icon: 'hash', load: channelsSection },
  accounts: { label: 'Accounts', icon: 'key', load: accountsSection },
  bans: { label: 'Bans', icon: 'shield', load: bansSection },
  network: { label: 'Links', icon: 'link', load: networkSection },
  plugins: { label: 'Plugins', icon: 'sliders', load: pluginsSection },
  server: { label: 'Server', icon: 'server', load: serverSection },
  activity: { label: 'Activity', icon: 'clock', load: activitySection },
};

const SHORTCUTS: [string, string][] = [
  ['1 … 9', 'Switch section'],
  ['/', 'Search the current table'],
  ['r', 'Refresh the current section'],
  ['a', 'Toggle auto-refresh'],
  ['t', 'Cycle the colour theme'],
  ['Esc', 'Clear the search or close a dialog'],
  ['?', 'Show this list'],
];

/** How many overview samples the chart keeps (3 s apart: 6 minutes). */
const SLOTS = 120;
const AUTO_REFRESH_MS = 10_000;

/** A selector for the field in a rebuilt view that stands for `el` (the
 * table search, or a field with the same name or id), if there is one. */
function equivalentField(el: HTMLElement): string | null {
  if (el.hasAttribute('data-admin-search')) return '[data-admin-search]';
  const name = el.getAttribute('name');
  if (name) return `${el.tagName.toLowerCase()}[name="${CSS.escape(name)}"]`;
  return el.id ? `#${CSS.escape(el.id)}` : null;
}

/** A logout request still on its way (see the login form). */
let pendingLogout: Promise<unknown> | null = null;

function dashboard(scope: Scope, admin: string, webClient: string | null): HTMLElement {
  const initial = parseHash(location.hash);
  const tab = signal<Tab>(initial.tab);
  let query = initial.query;
  const overview = signal<Json | null>(null);
  const samples = signal<Sample[]>([]);
  const rates = computed<Rate[]>(() => ratesOf(samples.value));
  const online = signal(true);
  const updated = signal(0);
  // Per section: switching shows the new section's own time (or none),
  // never the previous section's.
  const updatedAt = new Map<string, number>();
  const markUpdated = (which: string) => {
    const at = Date.now();
    updatedAt.set(which, at);
    if (tab.peek() === which) updated.value = at;
  };
  const loading = signal(false);
  const now = signal(Date.now());
  const content = h('section', { class: 'content', id: 'content', tabindex: -1, 'aria-live': 'polite', 'aria-busy': 'false' });

  // One poll at a time: the timer, a refresh and an action's poll share the
  // one on its way (so a slow server still gets its answers shown), and
  // none publishes once the dashboard has closed.
  let closed = false;
  let inflight: Promise<boolean> | null = null;
  const poll = (): Promise<boolean> => {
    if (inflight) return inflight;
    const current: Promise<boolean> = pollOnce().finally(() => {
      if (inflight === current) inflight = null;
    });
    inflight = current;
    return current;
  };
  // After an action: a GET already on its way may have read the state
  // before the action, so a new one follows it.
  const pollAfterAction = (): void => {
    const pending = inflight;
    if (pending) void pending.finally(() => void poll());
    else void poll();
  };
  const pollOnce = async (): Promise<boolean> => {
    try {
      // Bounded (body included): a stalled response frees the slot for the
      // next poll or a Refresh.
      const data = await api('GET', '/api/overview', undefined, { timeoutMs: POLL_TIMEOUT_MS });
      if (closed) return false;
      overview.value = data;
      online.value = true;
      // The overview shows this sample now: "Updated" says so.
      markUpdated('overview');
      const s = data.status as Json;
      const sample: Sample = { time: Number(data.time_ms), messages: Number(s.messages_total), commands: Number(s.commands_total), connections: Number(s.connections_total) };
      samples.value = [...samples.peek(), sample].slice(-(SLOTS + 1));
      document.title = `${String(s.name)} · ferrixd admin`;
      return true;
    } catch (err) {
      if (closed) return false;
      if (!(err instanceof ApiError && err.unauthorised)) online.value = false;
      return false;
    }
  };
  void poll();
  const pollTimer = setInterval(() => {
    if (document.visibilityState !== 'hidden') void poll();
  }, POLL_MS);
  const clock = setInterval(() => (now.value = Date.now()), 1000);
  scope.onCleanup(() => {
    clearInterval(pollTimer);
    clearInterval(clock);
    closed = true;
  });

  // ----- section rendering -----
  let sectionScope = new Scope();
  let renderSeq = 0;
  // A section's load builds its table on shared state (selection, sort):
  // loads of one section run one after the other, and a load no longer
  // current by its turn does not run at all.
  const loads = new Map<Tab, Promise<unknown>>();
  const setQuery = (q: string) => {
    query = q;
    history.replaceState(null, '', formatHash(tab.peek(), q));
  };
  const go = (next: Tab, q = '') => {
    query = q;
    resetTableQuery(next, q);
    history.pushState(null, '', formatHash(next, q));
    if (tab.peek() === next) void renderTab();
    else tab.value = next;
  };
  const renderTab = async (soft = false) => {
    const seq = ++renderSeq;
    const which = tab.peek();
    const nextScope = new Scope();
    if (!soft) updated.value = updatedAt.get(which) ?? 0;
    const ctx: SectionContext = {
      // Reloads the section that asked; if the operator has moved on, the
      // shown section stays, and this one loads anew on return anyway.
      refresh: () => {
        if (tab.peek() === which) void renderTab(true);
      },
      go,
      // Read when the view is built, not when the request started: a search
      // typed while a refresh was loading must not be replaced by the old one.
      get query() {
        return query;
      },
      setQuery,
      overview,
      rates,
      slots: SLOTS,
      pollNow: pollAfterAction,
      onCleanup: (fn) => nextScope.onCleanup(fn),
      effect: (fn) => nextScope.effect(fn),
    };
    loading.value = true;
    content.setAttribute('aria-busy', 'true');
    if (!soft) content.replaceChildren(h('p', { class: 'muted loading' }, h('span', { class: 'spinner' }), ' Loading…'));
    try {
      // The overview is drawn from the polled data: a refresh fetches it
      // anew, and "Updated" moves only when that worked.
      const fresh = which !== 'overview' || (await poll());
      if (seq !== renderSeq) return nextScope.dispose();
      const previous = loads.get(which);
      const load = (async () => {
        if (previous) await previous.catch(() => undefined);
        return seq === renderSeq ? TABS[which].load(ctx) : null;
      })();
      loads.set(which, load);
      const view = await load.finally(() => {
        if (loads.get(which) === load) loads.delete(which);
      });
      if (view === null || seq !== renderSeq) return nextScope.dispose();
      sectionScope.dispose();
      sectionScope = nextScope;
      // Whatever field has the focus right now (the operator may have
      // moved on while the refresh was loading) gets it back in the new
      // view, if the view still owns it.
      const active = document.activeElement;
      const same = soft && active instanceof HTMLElement && content.contains(active) ? equivalentField(active) : null;
      content.replaceChildren(view);
      if (fresh) markUpdated(which);
      if (same) content.querySelector<HTMLElement>(same)?.focus();
    } catch (err) {
      nextScope.dispose();
      if (seq !== renderSeq) return;
      if (err instanceof ApiError && err.unauthorised) return;
      // The banner replaces the old view: its effects end with it, and
      // no data is shown, so neither is a time.
      sectionScope.dispose();
      updatedAt.delete(which);
      updated.value = 0;
      sectionScope = new Scope();
      content.replaceChildren(
        h('div', { class: 'banner danger', role: 'alert' }, icon('alert'), h('span', {}, `Could not load ${TABS[which].label.toLowerCase()}: ${errorText(err)}`), h('button', { type: 'button', onclick: () => void renderTab() }, 'Try again')),
      );
    } finally {
      if (seq === renderSeq) {
        loading.value = false;
        content.setAttribute('aria-busy', 'false');
      }
    }
  };
  scope.onCleanup(() => {
    // A load still on its way belongs to a closed dashboard.
    renderSeq++;
    sectionScope.dispose();
  });

  scope.effect(() => {
    const which = tab.value;
    document.querySelector<HTMLElement>(`[data-tab="${which}"]`)?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
    void renderTab();
  });

  const onHash = () => {
    const next = parseHash(location.hash);
    query = next.query;
    resetTableQuery(next.tab, next.query);
    if (next.tab === tab.peek()) void renderTab();
    else tab.value = next.tab;
  };
  window.addEventListener('popstate', onHash);
  scope.onCleanup(() => window.removeEventListener('popstate', onHash));

  // Auto-refresh of list sections (the overview is live anyway).
  const autoTimer = setInterval(() => {
    // The overview is live anyway; the activity log is local; the Server
    // section holds the console, whose draft a refresh would throw away.
    const which = tab.peek();
    if (!autoRefresh.peek() || which === 'overview' || which === 'activity' || which === 'server' || document.visibilityState === 'hidden') return;
    if (document.querySelector('dialog[open]')) return;
    // A slow load still running is not superseded by the next tick.
    if (loading.peek()) return;
    // Nor is a control the operator is on (a row action, a checkbox, a
    // filter): only the search keeps its focus across a refresh.
    const active = document.activeElement;
    if (active && active !== content && content.contains(active) && !(active instanceof HTMLInputElement && active.hasAttribute('data-admin-search'))) return;
    void renderTab(true);
  }, AUTO_REFRESH_MS);
  scope.onCleanup(() => clearInterval(autoTimer));

  // ----- navigation -----
  const counts = computed<Partial<Record<Tab, number>>>(() => {
    const s = overview.value?.status as Json | undefined;
    if (!s) return {};
    return { users: Number(s.clients), channels: Number(s.channels), accounts: Number(s.accounts), network: Number(s.servers) - 1 };
  });
  const nav = h('nav', { class: 'admin-nav', 'aria-label': 'Sections' });
  TAB_IDS.forEach((id, i) => {
    const info = TABS[id];
    const countEl = h('span', { class: 'badge nav-count' });
    const b = h('button', { type: 'button', 'data-tab': id, title: `${info.label} (${i + 1})`, onclick: () => go(id) }, icon(info.icon), h('span', { class: 'nav-label' }, info.label), countEl);
    scope.attr(b, 'aria-current', () => (tab.value === id ? 'page' : null));
    scope.effect(() => {
      const n = counts.value[id];
      countEl.textContent = n === undefined || !Number.isFinite(n) ? '' : String(n);
      countEl.hidden = countEl.textContent === '';
    });
    nav.append(b);
  });

  // ----- toolbar -----
  const status = h('span', { class: 'conn-state', role: 'status' });
  scope.effect(() => {
    status.dataset.state = online.value ? 'online' : 'offline';
    status.textContent = online.value ? 'Live' : 'Connection lost, retrying…';
    // Narrow screens hide the text; the tooltip still names the state.
    status.title = status.textContent;
  });
  const updatedLabel = h('span', { class: 'muted small updated' });
  scope.text(updatedLabel, () => {
    void now.value;
    return loading.value ? 'Updating…' : updated.value ? `Updated ${fmtAgo(updated.value / 1000)}` : '';
  });
  const refreshButton = h('button', { type: 'button', class: 'ghost', title: 'Refresh (r)', onclick: () => void renderTab(true) }, icon('play'), 'Refresh');
  scope.attr(refreshButton, 'disabled', () => (loading.value ? '' : null));
  const autoToggle = h('input', { type: 'checkbox', role: 'switch', id: 'auto-refresh', checked: autoRefresh.peek() });
  autoToggle.addEventListener('change', () => (autoRefresh.value = autoToggle.checked));
  scope.effect(() => (autoToggle.checked = autoRefresh.value));
  const sectionTitle = h('h2', { class: 'section-title' });
  scope.text(sectionTitle, () => TABS[tab.value].label);

  const themeButton = h('button', { type: 'button', class: 'icon-button', onclick: () => cycleTheme() }, icon('palette'));
  scope.attr(themeButton, 'title', () => `Theme: ${theme.value} (t)`);
  scope.attr(themeButton, 'aria-label', () => `Colour theme: ${theme.value}`);

  // ----- keyboard -----
  const onKey = (e: KeyboardEvent) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const target = e.target as HTMLElement | null;
    if (target && (target.closest('input, textarea, select, [contenteditable]') || target.closest('dialog'))) return;
    if (document.querySelector('dialog[open]')) return;
    const index = Number(e.key);
    if (Number.isInteger(index) && index >= 1 && index <= TAB_IDS.length) {
      const next = TAB_IDS[index - 1];
      if (next) go(next);
    } else if (e.key === '/') {
      const search = content.querySelector<HTMLInputElement>('[data-admin-search]');
      if (search) {
        e.preventDefault();
        search.focus();
        search.select();
      }
    } else if (e.key === 'r') void renderTab(true);
    else if (e.key === 'a') autoRefresh.value = !autoRefresh.peek();
    else if (e.key === 't') cycleTheme();
    else if (e.key === '?') void showShortcuts();
    else return;
    e.preventDefault();
  };
  document.addEventListener('keydown', onKey);
  scope.onCleanup(() => document.removeEventListener('keydown', onKey));

  // ----- toasts -----
  const toastBox = h('div', { class: 'toasts admin-toasts', role: 'status', 'aria-live': 'polite' });
  scope.children(toastBox, () =>
    toasts.value.map((t) =>
      h('div', { class: `toast ${t.kind === 'error' ? 'error' : t.kind}` }, h('span', {}, t.text), h('button', { type: 'button', class: 'icon-button toast-close', 'aria-label': 'Dismiss', onclick: () => dismissToast(t.id) }, icon('close'))),
    ),
  );

  const server = h('p', { class: 'topic' });
  scope.text(server, () => {
    const s = overview.value?.status as Json | undefined;
    return s ? `${String(s.name)} · ${String(s.network)} · logged in as ${admin}` : `Logged in as ${admin}`;
  });

  const root = h(
    'div',
    { class: 'admin' },
    h('a', { class: 'skip', href: '#content', onclick: (e: Event) => { e.preventDefault(); content.focus(); } }, 'Skip to content'),
    h(
      'header',
      { class: 'topbar' },
      h('div', { class: 'titles' }, h('h1', { class: 'title' }, 'ferrixd admin'), server),
      status,
      h('button', { type: 'button', class: 'icon-button', title: 'Keyboard shortcuts (?)', 'aria-label': 'Keyboard shortcuts', onclick: () => void showShortcuts() }, h('span', { class: 'kbd-icon', 'aria-hidden': 'true' }, '?')),
      themeButton,
      // The web client is served by `[web]`, not by this listener (whose
      // root is the dashboard): linked only when one is configured.
      webClient ? h('a', { class: 'icon-button', href: webClientHref(webClient), title: 'Open the web client', 'aria-label': 'Open the web client', target: '_blank', rel: 'noopener' }, icon('send')) : null,
      h('button', {
        type: 'button',
        class: 'ghost',
        // On narrow screens only the icon shows: keep the name for readers.
        'aria-label': 'Log out',
        onclick: async (e: Event) => {
          // One logout at a time; and if the session ended some other way
          // meanwhile (an expiry), a later login's dashboard is not this
          // logout's to close.
          if (pendingLogout) return;
          const button = e.currentTarget as HTMLButtonElement;
          button.disabled = true;
          const session = sessionGeneration();
          // Bounded: past the deadline the request is aborted, so the
          // browser no longer applies its reply (a login waits for this).
          // The session is gone when the server says so: it ended it, it
          // no longer knows it (401), or another tab replaced it (409).
          // 409: another tab logged in meanwhile; that session (and the
          // cookie) stay, and this dashboard is stale.
          let replaced = false;
          const request = api('POST', '/api/logout', undefined, { timeoutMs: POLL_TIMEOUT_MS }).then(
            () => true,
            (err: unknown) => {
              replaced = err instanceof ApiError && err.status === 409;
              return err instanceof ApiError && (err.status === 401 || err.status === 409);
            },
          );
          pendingLogout = request;
          const ended = await request;
          pendingLogout = null;
          if (sessionGeneration() !== session) return;
          if (!ended) {
            // Not confirmed (a timeout, the server unreachable): the
            // session may still be live, so say so and let it be retried.
            button.disabled = false;
            notify('Logging out was not confirmed by the server. Try again.', 'error');
            return;
          }
          endSession();
          closeAllDialogs();
          resetTableState();
          clearConsoleHistory();
          toasts.value = [];
          if (replaced) {
            show(() => noticeScreen('Not logged out: another tab logged in meanwhile, and that session stays. Reload to use it.', 'Reload', () => location.reload()));
            return;
          }
          show(() => loginScreen());
        },
      }, icon('logout'), h('span', { class: 'nav-label' }, 'Log out')),
    ),
    h(
      'div',
      { class: 'admin-body' },
      nav,
      h(
        'main',
        { class: 'admin-main' },
        h('div', { class: 'section-bar' }, sectionTitle, h('span', { class: 'spacer' }), updatedLabel, h('div', { class: 'field inline auto-refresh' }, autoToggle, h('label', { for: 'auto-refresh', title: `Reload lists every ${AUTO_REFRESH_MS / 1000} s (a)` }, 'Auto-refresh')), refreshButton),
        content,
      ),
    ),
    toastBox,
  );
  // The sticky navigation sits right below the top bar, whose height grows
  // with larger text or a wrapped title: follow its rendered height.
  const header = root.querySelector<HTMLElement>('header.topbar');
  if (header && typeof ResizeObserver !== 'undefined') {
    const observer = new ResizeObserver(() => root.style.setProperty('--admin-top', `${header.getBoundingClientRect().height}px`));
    observer.observe(header);
    scope.onCleanup(() => observer.disconnect());
  }
  return root;
}

/** Keep a table's remembered search in step with the address bar. */
function resetTableQuery(tab: Tab, query: string): void {
  setTableQuery(tab === 'network' ? 'links' : tab, query);
}

function cycleTheme(): void {
  const order = ['system', 'light', 'dark'] as const;
  const next = order[(order.indexOf(theme.peek()) + 1) % order.length] ?? 'system';
  theme.value = next;
  applyTheme(next);
}

function showShortcuts(): Promise<void> {
  if (document.querySelector('dialog[open]')) return Promise.resolve();
  return infoDialog('Keyboard shortcuts', h('dl', { class: 'details shortcuts' }, ...SHORTCUTS.flatMap(([key, what]) => [h('dt', {}, h('kbd', {}, key)), h('dd', {}, what)])));
}

/** Counts bootstrap attempts: only the latest may fill the screen. */
let bootAttempt = 0;

async function boot(): Promise<void> {
  const attempt = ++bootAttempt;
  applyTheme(theme.peek());
  setUnauthorisedHandler(() => {
    if (!root.querySelector('.login-screen')) {
      closeAllDialogs();
      resetTableState();
      clearConsoleHistory();
      toasts.value = [];
      show(() => loginScreen('Your session has ended. Please log in again.'));
    }
  });
  setReplacedHandler(() => {
    closeAllDialogs();
    resetTableState();
    toasts.value = [];
    show(() => noticeScreen('Another tab logged in meanwhile, so this dashboard no longer acts for its session. Reload to use the new one.', 'Reload', () => location.reload()));
  });
  try {
    const session = await api('GET', '/api/session');
    if (attempt !== bootAttempt) return;
    const webClient = typeof session.web_client === 'string' && /^https?:\/\//.test(session.web_client) ? session.web_client : null;
    show((scope) => dashboard(scope, String(session.name), webClient));
  } catch (err) {
    // A newer login is on its way: its own session read shows the result.
    if (err instanceof StaleReply || attempt !== bootAttempt) return;
    // Only a server that does not know the session asks for credentials;
    // a read that failed (unreachable, timed out) is offered again.
    if (err instanceof ApiError && err.status === 401) return show(() => loginScreen());
    if (err instanceof ApiError && err.status === 409) return show(() => noticeScreen(errorText(err), 'Reload', () => location.reload()));
    show(() => noticeScreen(`The dashboard could not be loaded: ${errorText(err)}`, 'Try again', () => void boot()));
  }
}

/** A message with one action (no credentials asked). */
function noticeScreen(text: string, action: string, run: () => void): HTMLElement {
  // One attempt at a time: the button stays disabled once pressed (a
  // retry that fails replaces this screen with a fresh one).
  const button: HTMLButtonElement = h('button', {
    type: 'button',
    class: 'primary',
    onclick: () => {
      if (button.disabled) return;
      button.disabled = true;
      run();
    },
  }, action);
  queueMicrotask(() => button.focus());
  return h(
    'main',
    { class: 'login-screen' },
    h('div', { class: 'card login', role: 'alert' }, h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '', width: 48, height: 48 }), h('div', {}, h('h1', {}, 'ferrixd admin'))), h('p', {}, text), button),
  );
}

void boot();
