/**
 * Web Push (`draft/webpush`, also offered as `soju.im/webpush`): with the
 * user's consent, subscribe this browser at its push service with the
 * server's VAPID key and register the subscription with `WEBPUSH REGISTER`,
 * so mentions and direct messages still reach a closed tab.
 *
 * The server encrypts every payload for this browser (RFC 8291) before it
 * leaves; the push service only relays ciphertext. The service worker
 * (`public/sw.js`) turns a payload into a notification.
 */

import { fromBase64Url, toBase64Url } from './filecrypt';
import type { IrcClient } from './irc/client';
import { unregisterPush } from './logout';

export const PUSH_CAPS = ['draft/webpush', 'soju.im/webpush'] as const;
const STORAGE_KEY = 'ferrix.push';

/** Whether this browser can receive Web Push at all. */
export function pushSupported(): boolean {
  return typeof navigator !== 'undefined' && 'serviceWorker' in navigator && typeof window !== 'undefined' && 'PushManager' in window && 'Notification' in window;
}

/** The server's VAPID public key, if it offers Web Push on this connection. */
export function serverVapidKey(client: Pick<IrcClient, 'available' | 'isupport'>): string | null {
  if (!PUSH_CAPS.some((c) => client.available.has(c))) return null;
  const key = client.isupport.get('VAPID');
  return key ? key : null;
}

/** Who turned push on in this browser: the account name (lowercased), or
 * null. The opt-in belongs to one account, as the subscription does. */
function wantedBy(): string | null {
  if (pageWanted !== undefined) return pageWanted;
  try {
    return localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

/** The opt-in when storage refused it (private mode, a full quota): it
 * then lasts for this page only, but the page still honours it. */
let pageWanted: string | null | undefined;

/** Written with a fresh value on every change of the choice: removing an
 * absent key fires no `storage` event in other tabs, a new stamp does. */
const CHANGED_KEY = 'ferrix.push.changed';

// Another tab changed (or cleared) the shared choice: it supersedes this
// page's fallback.
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event) => {
    if (event.key === STORAGE_KEY || event.key === CHANGED_KEY || event.key === null) pageWanted = undefined;
  });
}

/** A turn-off whose clean-up failed, so the subscription may still exist
 * (for the settings to keep offering a retry). Page-local. */
let revokeFailed = false;

/** Endpoints whose unregistration the server did not confirm: the next
 * turn-off tells the server again, even once the browser dropped them.
 * Each stays until the server confirms that one. */
const unconfirmed = new Set<string>();

/** Forget an unconfirmed unregistration (a page starts without one; for
 * tests, which share this module). */
export function forgetUnconfirmedPush(): void {
  unconfirmed.clear();
  revokeFailed = false;
}

/** Whether the last turn-off could not remove the subscription, or the
 * server did not confirm it. */
export function pushRevokePending(): boolean {
  return revokeFailed || unconfirmed.size > 0;
}

/** Whether `account` turned push on in this browser (opt-in, per account). */
export function pushWanted(account: string | null | undefined): boolean {
  return Boolean(account) && wantedBy() === account!.toLowerCase();
}

function setWanted(account: string | null): void {
  const value = account ? account.toLowerCase() : null;
  try {
    if (value) localStorage.setItem(STORAGE_KEY, value);
    else localStorage.removeItem(STORAGE_KEY);
    pageWanted = undefined;
  } catch {
    pageWanted = value;
  }
  try {
    localStorage.setItem(CHANGED_KEY, `${Date.now()} ${Math.random()}`);
  } catch {
    /* other tabs then learn of it at their next load */
  }
}

/** `p256dh=…;auth=…` for `WEBPUSH REGISTER`, from a subscription's keys. */
export function subscriptionKeys(p256dh: ArrayBuffer, auth: ArrayBuffer): string {
  return `p256dh=${toBase64Url(new Uint8Array(p256dh))};auth=${toBase64Url(new Uint8Array(auth))}`;
}

/** Whether an existing subscription was made with `vapid` (base64url). */
export function sameServerKey(existing: ArrayBuffer | null | undefined, vapid: string): boolean {
  if (!existing) return false;
  const a = new Uint8Array(existing);
  const b = fromBase64Url(vapid);
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** How long to wait for the service worker to become active. */
const READY_TIMEOUT_MS = 10_000;

async function registration(): Promise<ServiceWorkerRegistration | null> {
  if (!pushSupported()) return null;
  // The worker is registered on load in production builds; wait for it,
  // but not for ever: `ready` never settles if activation fails, and a
  // queued subscription change must still finish (as unavailable).
  const existing = await navigator.serviceWorker.getRegistration();
  if (!existing) return null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), READY_TIMEOUT_MS);
  });
  try {
    return await Promise.race([navigator.serviceWorker.ready, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** Wait for the server to confirm `WEBPUSH REGISTER <endpoint>`; false on
 * a matching FAIL, a closed connection or no answer within 15 s. */
function register(client: IrcClient, endpoint: string, keys: string): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      off();
      resolve(ok);
    };
    const off = client.onMessage((m) => {
      if (m.command === 'WEBPUSH' && m.params[0] === 'REGISTER' && m.params[1] === endpoint) finish(true);
      else if (m.command === 'FAIL' && m.params[0] === 'WEBPUSH' && m.params[2] === 'REGISTER' && m.params[3] === endpoint) finish(false);
    });
    let timer: ReturnType<typeof setTimeout> | undefined;
    // Ahead of lines waiting for the send bucket, and the 15 s for the
    // answer count from when the line went out.
    client.sendFirst('WEBPUSH', ['REGISTER', endpoint, keys]).then(
      (sent) => {
        if (!sent) finish(false);
        else if (!done) timer = setTimeout(() => finish(false), 15_000);
      },
      () => finish(false),
    );
  });
}

/** Subscriptions being made, and made so far (see `logoutPush`). */
let creating = 0;
let created = 0;

/** Subscribe (or reuse the subscription) and register it with the server. */
async function subscribe(client: IrcClient, vapid: string): Promise<boolean> {
  const reg = await registration();
  if (!reg) return false;
  let sub = await reg.pushManager.getSubscription();
  if (sub && !sameServerKey(sub.options.applicationServerKey, vapid)) {
    // Made for another server (or a rotated key): start over.
    await sub.unsubscribe();
    sub = null;
  }
  if (!sub) {
    // Counted while it is made and once made: a logout that looked for a
    // subscription meanwhile (and found none) did not see this one.
    creating++;
    try {
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromBase64Url(vapid) });
      created++;
    } finally {
      creating--;
    }
  }
  const p256dh = sub.getKey('p256dh');
  const auth = sub.getKey('auth');
  if (!p256dh || !auth) return false;
  return register(client, sub.endpoint, subscriptionKeys(p256dh, auth));
}

// Subscription changes run one at a time, in order: a sync still under way
// when the user turns push off finishes first, and the turn-off then
// removes whatever it created.
let queue: Promise<unknown> = Promise.resolve();
function serial<T>(task: () => Promise<T>): Promise<T> {
  const run = queue.then(task, task);
  queue = run.catch(() => undefined);
  return run;
}

/**
 * Re-register this browser's subscription after every (re)connect: the
 * server forgets subscriptions it has not heard of for 30 days, and push
 * services rotate endpoints. Does nothing unless this account opted in.
 */
export function syncPush(client: IrcClient): Promise<void> {
  return serial(async () => {
    const account = client.account.peek() ?? null;
    if (!pushWanted(account)) {
      // This account (or a session without one) did not turn push on here: a subscription
      // in this browser was left by another account, or by a logout that
      // could not finish. Drop it, so those messages stop showing up here
      // (their server forgets the endpoint at its next push). The other
      // account's opt-in goes only once that worked; a failure is retried
      // on the next connect.
      if (await dropBrowserSubscription()) {
        const owner = wantedBy();
        if (owner && owner !== account?.toLowerCase()) setWanted(null);
      }
      return;
    }
    const vapid = serverVapidKey(client);
    if (!vapid || Notification.permission !== 'granted') return;
    try {
      if (await subscribe(client, vapid)) markSuccess(account!);
    } catch {
      // The push service may be unreachable or blocked; local notifications
      // still work while the tab is open.
    }
  });
}

/** Unsubscribe this browser's push subscription, if any; whether none is
 * left. */
async function dropBrowserSubscription(): Promise<boolean> {
  try {
    const sub = await (await registration())?.pushManager.getSubscription();
    const dropped = sub ? await sub.unsubscribe() : true;
    if (dropped) revokeFailed = false;
    return dropped;
  } catch {
    return false;
  }
}

/** Turn push on for this browser (asks for notification permission). */
export async function enablePush(client: IrcClient): Promise<boolean> {
  const vapid = serverVapidKey(client);
  if (!vapid || !pushSupported()) return false;
  if (Notification.permission === 'default') await Notification.requestPermission();
  if (Notification.permission !== 'granted') return false;
  const account = client.account.peek();
  if (!account) return false;
  const started = Date.now();
  setWanted(account);
  return serial(async () => {
    const ok = await subscribe(client, vapid).catch(() => false);
    if (ok) {
      markSuccess(account);
      return true;
    }
    // Another tab of the same account turned push on meanwhile: the
    // browser subscription is shared and registered, so push is on here too.
    if (lastSuccess(account) >= started) return true;
    // Refused (limit reached), failed, or the answer was lost (the server
    // may still have stored it): stay opted out and undo both sides, so
    // nothing keeps pushing while the switch reads "off". Another account's
    // success meanwhile is not this one's: its opt-in is left alone.
    if (pushWanted(account)) setWanted(null);
    if (wantedBy() === null) await revoke(client).catch(() => undefined);
    return false;
  });
}

const SUCCESS_KEY = 'ferrix.push.ok';

/** Record a successful opt-in of `account` (shared by every tab of this
 * origin). */
function markSuccess(account: string): void {
  try {
    localStorage.setItem(SUCCESS_KEY, `${account.toLowerCase()} ${Date.now()}`);
  } catch {
    // Private mode: only this tab knows.
  }
}

/** When `account` last opted in successfully (any tab), or 0. */
function lastSuccess(account: string): number {
  try {
    const [who, at] = (localStorage.getItem(SUCCESS_KEY) ?? '').split(' ');
    return who === account.toLowerCase() ? Number(at) || 0 : 0;
  } catch {
    return 0;
  }
}

/** Unregister this browser's subscription at the server (when connected
 * and offered) and unsubscribe it in the browser; whether the server
 * confirmed it (true when there was nothing to tell it). The browser
 * subscription goes either way: the server then forgets the endpoint at
 * its next push. `onUnregister` runs as the request goes out. */
async function revoke(client: IrcClient, onUnregister?: () => void): Promise<boolean> {
  const reg = await registration();
  const sub = await reg?.pushManager.getSubscription();
  // This browser's endpoint, and those of earlier turn-offs not confirmed.
  // Each is pending until the server confirms it: browser cleanup below may
  // remove the only other reference to the current one.
  if (sub) unconfirmed.add(sub.endpoint);
  const endpoints = [...unconfirmed];
  if (endpoints.length === 0) return true;
  // Without the server's push offer (not connected, say) it cannot be
  // told: unconfirmed, so the next turn-off tries again.
  let told: Promise<boolean> = Promise.resolve(false);
  if (serverVapidKey(client)) {
    onUnregister?.();
    // Out before a logout closes the connection, and answered.
    told = unregisterEach(client, endpoints);
  }
  // A browser that keeps the subscription (`false`) has not turned it off.
  if (sub && !(await sub.unsubscribe())) throw new Error('The browser kept the push subscription');
  return told;
}

/** Unregister each endpoint in turn, forgetting each one the server
 * confirms; whether it confirmed them all. */
async function unregisterEach(client: IrcClient, endpoints: readonly string[]): Promise<boolean> {
  let all = true;
  for (const endpoint of endpoints) {
    if (await unregisterPush(client, endpoint)) unconfirmed.delete(endpoint);
    else all = false;
  }
  return all;
}

/** Turn push off: unregister at the server, then unsubscribe the browser.
 * Resolves with whether the server confirmed the unregistration. */
export function disablePush(client: IrcClient, onUnregister?: () => void): Promise<boolean> {
  setWanted(null);
  return serial(() => revoke(client, onUnregister)).then(
    (confirmed) => {
      revokeFailed = false;
      return confirmed;
    },
    (err: unknown) => {
      revokeFailed = true;
      throw err;
    },
  );
}

/** Turn push off when logging out: unregister at the server while still
 * logged in; whether the server confirmed it. If the turn-off does not
 * start within `timeoutMs` (a renewal still waiting for its answer holds
 * the queue), the server is told directly and the browser subscription
 * dropped, so the server forgets the endpoint at its next push even
 * unconfirmed; should even that fail, the next login's {@link syncPush}
 * drops it. Every wait is bounded (a service worker still installing never
 * settles `ready`): logout goes on. */
export async function logoutPush(client: IrcClient, timeoutMs = 5000): Promise<boolean> {
  const within = <T>(work: Promise<T>, fallback: T, ms: number): Promise<T> =>
    Promise.race([work, new Promise<T>((resolve) => setTimeout(() => resolve(fallback), ms))]);
  let unregistering = false;
  // Whether the browser kept its subscription: the turn-off failed, or did
  // not finish in time. Then it is dropped here once more.
  let browserLeft = true;
  const done = disablePush(client, () => (unregistering = true)).then(
    (confirmed) => {
      browserLeft = false;
      return confirmed;
    },
    () => false,
  );
  const finish = async (confirmed: boolean) => {
    if (browserLeft) await within(dropBrowserSubscription(), false, timeoutMs);
    return confirmed;
  };
  const first = await within(
    done.then((confirmed) => ({ confirmed })),
    null,
    timeoutMs,
  );
  if (first) return finish(first.confirmed);
  // The request is out and waits for its (retried) answer: let it finish.
  if (unregistering) return finish(await within(done, false, timeoutMs * 4));
  // A renewal still waiting for its answer holds the queue: go past it
  // (after the REGISTER it already sent, so in order).
  const createdBefore = created;
  const sub = await within(
    currentSubscription().catch(() => undefined),
    undefined,
    timeoutMs,
  );
  // Not even the browser could say whether one is left.
  if (sub === undefined) return false;
  // This browser's endpoint and those of earlier turn-offs not confirmed,
  // as the turn-off would have told the server.
  if (sub) unconfirmed.add(sub.endpoint);
  // A subscription made meanwhile (or still being made) was not looked
  // at: not done, and the next turn-off tries again.
  const raced = () => {
    const missed = creating > 0 || created !== createdBefore;
    if (missed) revokeFailed = true;
    return missed;
  };
  const endpoints = [...unconfirmed];
  if (endpoints.length === 0) return !raced();
  const told = serverVapidKey(client) ? unregisterEach(client, endpoints) : Promise.resolve(false);
  // Even unconfirmed, the server forgets the endpoint at its next push.
  const dropped = sub ? await within(dropBrowserSubscription(), false, timeoutMs) : true;
  if (!dropped) revokeFailed = true;
  const confirmed = await within(told, false, timeoutMs * 4);
  // Done only when the server confirmed every one and the browser let go.
  return !raced() && confirmed && dropped;
}

/** This browser's push subscription, or null. */
async function currentSubscription(): Promise<PushSubscription | null> {
  return (await (await registration())?.pushManager.getSubscription()) ?? null;
}

/** Whether this browser currently holds a push subscription. */
export async function pushActive(): Promise<boolean> {
  const reg = await registration();
  return Boolean(await reg?.pushManager.getSubscription());
}
