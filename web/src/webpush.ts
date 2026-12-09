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

/** Whether the user turned push on (opt-in, per browser). */
export function pushWanted(): boolean {
  try {
    return localStorage.getItem(STORAGE_KEY) === 'on';
  } catch {
    return false;
  }
}

function setWanted(on: boolean): void {
  try {
    if (on) localStorage.setItem(STORAGE_KEY, 'on');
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
  const reply = await client.request('WEBPUSH', ['REGISTER', sub.endpoint, subscriptionKeys(p256dh, auth)]);
  // Without labeled-response there is no reply to wait for.
  return !reply.some((m) => m.command === 'FAIL');
}

/**
 * Re-register this browser's subscription after every (re)connect: the
 * server forgets subscriptions it has not heard of for 30 days, and push
 * services rotate endpoints. Does nothing unless the user opted in.
 */
export async function syncPush(client: IrcClient): Promise<void> {
  const vapid = serverVapidKey(client);
  if (!vapid || !client.account.peek() || !pushWanted() || Notification.permission !== 'granted') return;
  try {
    await subscribe(client, vapid);
  } catch {
    // The push service may be unreachable or blocked; local notifications
    // still work while the tab is open.
  }
}

/** Turn push on for this browser (asks for notification permission). */
export async function enablePush(client: IrcClient): Promise<boolean> {
  const vapid = serverVapidKey(client);
  if (!vapid || !pushSupported()) return false;
  if (Notification.permission === 'default') await Notification.requestPermission();
  if (Notification.permission !== 'granted') return false;
  setWanted(true);
  try {
    return await subscribe(client, vapid);
  } catch {
    setWanted(false);
    return false;
  }
}

/** Turn push off: unregister at the server, then unsubscribe the browser. */
export async function disablePush(client: IrcClient): Promise<void> {
  setWanted(false);
  const reg = await registration();
  const sub = await reg?.pushManager.getSubscription();
  if (!sub) return;
  if (serverVapidKey(client)) client.send('WEBPUSH', ['UNREGISTER', sub.endpoint]);
  await sub.unsubscribe();
}

/** Whether this browser currently holds a push subscription. */
export async function pushActive(): Promise<boolean> {
  const reg = await registration();
  return Boolean(await reg?.pushManager.getSubscription());
}
