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
  try {
    return localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

/** Whether `account` turned push on in this browser (opt-in, per account). */
export function pushWanted(account: string | null | undefined): boolean {
  return Boolean(account) && wantedBy() === account!.toLowerCase();
}

function setWanted(account: string | null): void {
  try {
    if (account) localStorage.setItem(STORAGE_KEY, account.toLowerCase());
    else localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Private mode: the choice lasts for this page only.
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

async function registration(): Promise<ServiceWorkerRegistration | null> {
  if (!pushSupported()) return null;
  // The worker is registered on load in production builds; wait for it.
  const existing = await navigator.serviceWorker.getRegistration();
  return existing ? navigator.serviceWorker.ready : null;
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
    const timer = setTimeout(() => finish(false), 15_000);
    try {
      client.send('WEBPUSH', ['REGISTER', endpoint, keys]);
    } catch {
      finish(false);
    }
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
 * services rotate endpoints. Does nothing unless the user opted in.
 */
export function syncPush(client: IrcClient): Promise<void> {
  return serial(async () => {
    const vapid = serverVapidKey(client);
    const account = client.account.peek();
    if (!vapid || !account) return;
    const owner = wantedBy();
    if (owner && owner !== account.toLowerCase()) {
      // Another account turned push on in this (shared) browser and did not
      // log out: drop the browser subscription, so its messages stop showing
      // up here (its server forgets the endpoint at the next push).
      setWanted(null);
      try {
        const sub = await (await registration())?.pushManager.getSubscription();
        await sub?.unsubscribe();
      } catch {
        // Nothing subscribed, or no service worker.
      }
      return;
    }
    if (!pushWanted(account) || Notification.permission !== 'granted') return;
    try {
      if (await subscribe(client, vapid)) markSuccess();
    } catch {
      // The push service may be unreachable or blocked; local notifications
      // still work while the tab is open.
    }
  });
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
      markSuccess();
      return true;
    }
    // Another tab turned push on meanwhile: the browser subscription is
    // shared and registered, so push is on here too.
    if (lastSuccess() >= started) return true;
    // Refused (limit reached), failed, or the answer was lost (the server
    // may still have stored it): stay opted out and undo both sides, so
    // nothing keeps pushing while the switch reads "off".
    setWanted(null);
    await revoke(client).catch(() => undefined);
    return false;
  });
}

const SUCCESS_KEY = 'ferrix.push.ok';

/** Record a successful opt-in (shared by every tab of this origin). */
function markSuccess(): void {
  try {
    localStorage.setItem(SUCCESS_KEY, String(Date.now()));
  } catch {
    // Private mode: only this tab knows.
  }
}

function lastSuccess(): number {
  try {
    return Number(localStorage.getItem(SUCCESS_KEY)) || 0;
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
  if (serverVapidKey(client)) client.send('WEBPUSH', ['UNREGISTER', sub.endpoint]);
  await sub.unsubscribe();
}

/** Turn push off: unregister at the server, then unsubscribe the browser. */
export function disablePush(client: IrcClient): Promise<void> {
  setWanted(null);
  return serial(() => revoke(client));
}

/** Whether this browser currently holds a push subscription. */
export async function pushActive(): Promise<boolean> {
  const reg = await registration();
  return Boolean(await reg?.pushManager.getSubscription());
}
