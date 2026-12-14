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

/** Whether the last turn-off could not remove the subscription. */
export function pushRevokePending(): boolean {
  return revokeFailed;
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
  sub ??= await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromBase64Url(vapid) });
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
      // This account (or a guest) did not turn push on here: a subscription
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
 * and offered) and unsubscribe it in the browser. */
async function revoke(client: IrcClient): Promise<void> {
  const reg = await registration();
  const sub = await reg?.pushManager.getSubscription();
  if (!sub) return;
  // Out before a logout closes the connection.
  if (serverVapidKey(client)) await client.sendFirst('WEBPUSH', ['UNREGISTER', sub.endpoint]);
  await sub.unsubscribe();
}

/** Turn push off: unregister at the server, then unsubscribe the browser. */
export function disablePush(client: IrcClient): Promise<void> {
  setWanted(null);
  return serial(() => revoke(client)).then(
    () => {
      revokeFailed = false;
    },
    (err: unknown) => {
      revokeFailed = true;
      throw err;
    },
  );
}

/** Turn push off when logging out: unregister at the server while still
 * logged in. If that does not finish within `timeoutMs` (a renewal still
 * waiting for its answer), the browser subscription is dropped directly,
 * so the server forgets the endpoint at its next push; should even that
 * fail, the next login's {@link syncPush} drops it. */
export async function logoutPush(client: IrcClient, timeoutMs = 5000): Promise<void> {
  const within = <T>(work: Promise<T>, fallback: T): Promise<T> =>
    Promise.race([work, new Promise<T>((resolve) => setTimeout(() => resolve(fallback), timeoutMs))]);
  const done = disablePush(client).then(
    () => true,
    () => false,
  );
  // A renewal still waiting for its answer holds the queue: tell the
  // server directly (after the REGISTER it already sent, so in order), then
  // drop the browser subscription. Bounded too (a service worker still
  // installing never settles `ready`): logout goes on, and the next login
  // cleans up.
  if (!(await within(done, false))) await within(unregisterNow(client), false);
}

/** Unregister and drop this browser's subscription without waiting for
 * queued subscription changes; whether none is left. */
async function unregisterNow(client: IrcClient): Promise<boolean> {
  try {
    const sub = await (await registration())?.pushManager.getSubscription();
    if (sub && serverVapidKey(client)) await client.sendFirst('WEBPUSH', ['UNREGISTER', sub.endpoint]);
  } catch {
    // The browser drop below still makes the server forget the endpoint
    // at its next push.
  }
  return dropBrowserSubscription();
}

/** Whether this browser currently holds a push subscription. */
export async function pushActive(): Promise<boolean> {
  const reg = await registration();
  return Boolean(await reg?.pushManager.getSubscription());
}
