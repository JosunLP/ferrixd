import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { fromBase64Url } from '../src/filecrypt';
import { WANTED_CAPS } from '../src/irc/client';
import type { IrcClient } from '../src/irc/client';
import { PushOpener, validTarget } from '../src/pushopen';
import { PUSH_CAPS, disablePush, enablePush, forgetUnconfirmedPush, logoutPush, pushRevokePending, pushWanted, sameServerKey, serverVapidKey, subscriptionKeys, syncPush } from '../src/webpush';

interface Note {
  title: string;
  body: string;
  tag: string;
  target: string;
}

/** Load public/sw.js against a stub `self` and return its parser. */
function loadWorker(): (line: string) => Note | null {
  const source = readFileSync(resolve(__dirname, '../public/sw.js'), 'utf8');
  const listeners: string[] = [];
  const worker = { addEventListener: (type: string) => listeners.push(type) };
  const factory = new Function('self', `${source}\nreturn pushNotification;`) as (s: unknown) => (line: string) => Note | null;
  const parse = factory(worker);
  expect(listeners).toEqual(expect.arrayContaining(['push', 'notificationclick', 'fetch']));
  return parse;
}

// Each test starts without an unregistration an earlier one left unconfirmed.
afterEach(() => forgetUnconfirmedPush());

describe('web push', () => {
  const client = (caps: string[], isupport: Record<string, string>) => ({
    available: new Map(caps.map((c) => [c, ''])),
    isupport: new Map(Object.entries(isupport)),
  });

  it('takes the VAPID key only from a server that offers webpush', () => {
    expect(serverVapidKey(client(['draft/webpush'], { VAPID: 'BKey' }))).toBe('BKey');
    expect(serverVapidKey(client(['soju.im/webpush'], { VAPID: 'BKey' }))).toBe('BKey');
    expect(serverVapidKey(client([], { VAPID: 'BKey' }))).toBeNull();
    expect(serverVapidKey(client(['draft/webpush'], {}))).toBeNull();
    expect(WANTED_CAPS).toContain(PUSH_CAPS[0]);
  });

  it('is opt-in', () => {
    localStorage.removeItem('ferrix.push');
    expect(pushWanted('alice')).toBe(false);
    localStorage.setItem('ferrix.push', 'alice');
    // Per account: another account (or none) has not opted in.
    expect(pushWanted('Alice')).toBe(true);
    expect(pushWanted('bob')).toBe(false);
    expect(pushWanted(null)).toBe(false);
    localStorage.removeItem('ferrix.push');
  });

  it('encodes subscription keys as base64url for WEBPUSH REGISTER', () => {
    const p256dh = new Uint8Array(65).fill(0xfb);
    const auth = new Uint8Array(16).fill(0xff);
    const keys = subscriptionKeys(p256dh.buffer, auth.buffer);
    const [p, a] = keys.split(';');
    expect(p?.startsWith('p256dh=')).toBe(true);
    expect(a?.startsWith('auth=')).toBe(true);
    expect(p!.slice(7) + a!.slice(5)).not.toMatch(/[+/=]/);
    expect(fromBase64Url(p!.slice(7))).toEqual(p256dh);
    expect(fromBase64Url(a!.slice(5))).toEqual(auth);
  });

  it('recognises a subscription made for the same server key', () => {
    const key = new Uint8Array(65).map((_, i) => i);
    const b64 = btoa(String.fromCharCode(...key)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    expect(sameServerKey(key.buffer, b64)).toBe(true);
    expect(sameServerKey(new Uint8Array(65).buffer, b64)).toBe(false);
    expect(sameServerKey(null, b64)).toBe(false);
  });
});

describe('service worker push payloads', () => {
  const parse = loadWorker();

  it('turns a direct message into a notification for its sender', () => {
    const note = parse('@time=2026-12-09T10:00:00.000Z;msgid=abc :Bob!~bob@host PRIVMSG alice :hi there');
    expect(note).toEqual({ title: 'Bob', body: 'hi there', tag: 'bob', target: 'Bob' });
  });

  it('names the channel for a mention and strips formatting', () => {
    const note = parse(':bob!b@h PRIVMSG #Room :\x02alice\x02: \x0304,01look\x0f');
    expect(note).toEqual({ title: 'bob · #Room', body: 'alice: look', tag: '#room', target: '#Room' });
  });

  it('renders actions and truncates long text', () => {
    expect(parse(':bob!b@h PRIVMSG alice :\x01ACTION waves\x01')?.body).toBe('* bob waves');
    const body = parse(`:bob!b@h PRIVMSG alice :${'x'.repeat(500)}`)?.body ?? '';
    expect(body.length).toBe(200);
    expect(body.endsWith('…')).toBe(true);
  });

  it('ignores anything else', () => {
    expect(parse(':bob!b@h NOTICE alice :hi')).toBeNull();
    expect(parse('PRIVMSG alice :no source')).toBeNull();
    expect(parse(':bob!b@h PRIVMSG alice')).toBeNull();
    expect(parse('')).toBeNull();
  });
});

describe('push opt-in failure', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    localStorage.removeItem('ferrix.push');
  });

  it('revokes a registration whose answer was lost', async () => {
    const vapid = toB64(new Uint8Array(65).fill(4));
    const sent: string[][] = [];
    let unsubscribed = false;
    let current: PushSubscription | null = null;
    const sub = {
      endpoint: 'https://push.example/abc',
      options: { applicationServerKey: null },
      getKey: (name: string) => new Uint8Array(name === 'auth' ? 16 : 65).buffer,
      unsubscribe: async () => {
        unsubscribed = true;
        current = null;
        return true;
      },
    } as unknown as PushSubscription;
    const pushManager = {
      getSubscription: async () => current,
      subscribe: async () => (current = sub),
    };
    const reg = { pushManager } as unknown as ServiceWorkerRegistration;
    vi.stubGlobal('Notification', { permission: 'granted', requestPermission: async () => 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    vi.useFakeTimers();
    // The server stores REGISTER, but the reply never arrives.
    const client = {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', vapid]]),
      account: { peek: () => 'alice' },
      onMessage: () => () => undefined,
      send: (command: string, params: string[]) => sent.push([command, ...params]),
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: (command: string, params: string[]) => Promise.resolve(sent.push([command, ...params]) > 0),
    } as unknown as IrcClient;
    const result = enablePush(client);
    // 15 s for the lost answer, then the unregistration's (unanswered) tries.
    await vi.advanceTimersByTimeAsync(40_000);
    expect(await result).toBe(false);
    expect(pushWanted('alice')).toBe(false);
    expect(sent).toContainEqual(['WEBPUSH', 'REGISTER', sub.endpoint, expect.any(String)]);
    expect(sent).toContainEqual(['WEBPUSH', 'UNREGISTER', sub.endpoint]);
    expect(unsubscribed).toBe(true);
    Reflect.deleteProperty(navigator, 'serviceWorker');
  });

  it('leaves a subscription another tab turned on meanwhile', async () => {
    const vapid = toB64(new Uint8Array(65).fill(4));
    const sent: string[][] = [];
    let unsubscribed = false;
    let current: PushSubscription | null = null;
    const sub = {
      endpoint: 'https://push.example/shared',
      options: { applicationServerKey: null },
      getKey: (name: string) => new Uint8Array(name === 'auth' ? 16 : 65).buffer,
      unsubscribe: async () => {
        unsubscribed = true;
        return true;
      },
    } as unknown as PushSubscription;
    const reg = {
      pushManager: { getSubscription: async () => current, subscribe: async () => (current = sub) },
    } as unknown as ServiceWorkerRegistration;
    vi.stubGlobal('Notification', { permission: 'granted', requestPermission: async () => 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    vi.useFakeTimers();
    const client = {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', vapid]]),
      account: { peek: () => 'alice' },
      onMessage: () => () => undefined,
      send: (command: string, params: string[]) => sent.push([command, ...params]),
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: (command: string, params: string[]) => Promise.resolve(sent.push([command, ...params]) > 0),
    } as unknown as IrcClient;
    const result = enablePush(client);
    // Meanwhile, another tab's opt-in succeeds.
    await vi.advanceTimersByTimeAsync(1_000);
    localStorage.setItem('ferrix.push.ok', `alice ${Date.now()}`);
    await vi.advanceTimersByTimeAsync(15_000);
    // Push is on (the settings switch stays on), and nothing is revoked.
    expect(await result).toBe(true);
    expect(pushWanted('alice')).toBe(true);
    expect(unsubscribed).toBe(false);
    expect(sent.some((m) => m[1] === 'UNREGISTER')).toBe(false);
    Reflect.deleteProperty(navigator, 'serviceWorker');
    localStorage.removeItem('ferrix.push.ok');
  });
});

describe('push subscription lifecycle', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    Reflect.deleteProperty(navigator, 'serviceWorker');
    localStorage.removeItem('ferrix.push');
    localStorage.removeItem('ferrix.push.ok');
  });

  function pushClient(onSend: (command: string, params: string[], reply: (line: { command: string; params: string[] }) => void) => void) {
    let handler: ((m: { command: string; params: string[] }) => void) | null = null;
    return {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', toB64(new Uint8Array(65).fill(4))]]),
      account: { peek: () => 'alice' },
      onMessage: (h: typeof handler) => {
        handler = h;
        return () => (handler = null);
      },
      send: (command: string, params: string[]) => onSend(command, params, (m) => handler?.(m)),
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: (command: string, params: string[]) => {
        onSend(command, params, (m) => handler?.(m));
        return Promise.resolve(true);
      },
    } as unknown as IrcClient;
  }

  it('remembers a turn-off that could not remove the subscription', async () => {
    const reg: { pushManager: { getSubscription: () => Promise<null> } } = { pushManager: { getSubscription: () => Promise.reject(new Error('push service down')) } };
    vi.stubGlobal('PushManager', function PushManager() {});
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    vi.stubGlobal('Notification', { permission: 'granted', requestPermission: async () => 'granted' });
    await expect(disablePush(pushClient(() => undefined))).rejects.toThrow('push service down');
    expect(pushRevokePending()).toBe(true);
    reg.pushManager.getSubscription = async () => null;
    await disablePush(pushClient(() => undefined));
    expect(pushRevokePending()).toBe(false);
  });

  it('gives up on a service worker that never becomes ready', async () => {
    vi.stubGlobal('Notification', { permission: 'granted', requestPermission: async () => 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => ({}), ready: new Promise(() => undefined) },
    });
    vi.useFakeTimers();
    const result = enablePush(pushClient(() => undefined));
    // Subscribing gives up, and so does the clean-up after it.
    await vi.advanceTimersByTimeAsync(25_000);
    expect(await result).toBe(false);
    expect(pushWanted('alice')).toBe(false);
  });

  it('keeps the opt-in for this page when storage refuses it', async () => {
    localStorage.removeItem('ferrix.push');
    const sub = {
      endpoint: 'https://push.example/private',
      options: { applicationServerKey: null },
      getKey: (name: string) => new Uint8Array(name === 'auth' ? 16 : 65).buffer,
      unsubscribe: async () => true,
    };
    const reg = { pushManager: { getSubscription: async () => null, subscribe: async () => sub } };
    vi.stubGlobal('Notification', { permission: 'granted', requestPermission: async () => 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    const setItem = vi.spyOn(localStorage, 'setItem').mockImplementation(() => {
      throw new DOMException('quota', 'QuotaExceededError');
    });
    try {
      const client = pushClient((command, params, reply) => {
        if (command === 'WEBPUSH') reply({ command: 'WEBPUSH', params: params.slice(0, 2) });
      });
      expect(await enablePush(client)).toBe(true);
      expect(pushWanted('alice')).toBe(true);
      // Another tab turns push off. `ferrix.push` is absent, so removing it
      // fires nothing; the turn-off's new change stamp is what this tab
      // hears (as the event the browser fires for that write).
      window.dispatchEvent(new StorageEvent('storage', { key: 'ferrix.push.changed', newValue: '1 0.5' }));
      expect(pushWanted('alice')).toBe(false);
    } finally {
      setItem.mockRestore();
    }
    // A turn-off with the key absent still writes a fresh stamp (the write
    // other tabs are told about).
    const before = localStorage.getItem('ferrix.push.changed');
    await disablePush(pushClient(() => undefined)).catch(() => undefined);
    expect(localStorage.getItem('ferrix.push')).toBeNull();
    expect(localStorage.getItem('ferrix.push.changed')).not.toBe(before);
    expect(pushWanted('alice')).toBe(false);
  });

  it('finishes a pending renewal before removing the subscription when switched off', async () => {
    const endpoint = 'https://push.example/phone';
    const vapidKey = new Uint8Array(65).fill(4);
    const auth = new Uint8Array(16).fill(5);
    const sub = {
      endpoint,
      options: { applicationServerKey: vapidKey.buffer },
      getKey: (name: string) => name === 'auth' ? auth.buffer : vapidKey.buffer,
      unsubscribe: vi.fn(async () => true),
    };
    const subscribe = vi.fn();
    const reg = { pushManager: { getSubscription: async () => sub, subscribe } };
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    vi.stubGlobal('Notification', { permission: 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    vi.useFakeTimers();
    localStorage.setItem('ferrix.push', 'alice');
    const unsubscribeFromIrc = vi.fn();
    const onMessage = vi.fn((_receive: (message: { command: string; params: string[] }) => void) => unsubscribeFromIrc);
    const send = vi.fn();
    const client = {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', toB64(vapidKey)]]),
      account: { peek: () => 'alice' },
      onMessage,
      send,
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: (command: string, params: string[]) => Promise.resolve(send(command, params) ?? true),
    } as unknown as IrcClient;

    const renewal = syncPush(client);
    await vi.advanceTimersByTimeAsync(0);
    const turnOff = disablePush(client);
    await vi.advanceTimersByTimeAsync(0);
    const receive = onMessage.mock.calls[0]![0];
    receive({ command: 'WEBPUSH', params: ['REGISTER', 'https://push.example/other'] });
    await vi.advanceTimersByTimeAsync(0);

    expect(send.mock.calls).toEqual([['WEBPUSH', ['REGISTER', endpoint, subscriptionKeys(vapidKey.buffer, auth.buffer)]]]);
    expect(subscribe).not.toHaveBeenCalled();
    expect(sub.unsubscribe).not.toHaveBeenCalled();
    expect(pushWanted('alice')).toBe(false);

    receive({ command: 'WEBPUSH', params: ['REGISTER', endpoint] });
    await vi.advanceTimersByTimeAsync(0);
    expect(send).toHaveBeenLastCalledWith('WEBPUSH', ['UNREGISTER', endpoint]);
    // The turn-off waits for the server's answer before it counts.
    let off: boolean | undefined;
    void turnOff.then((r) => (off = r));
    await vi.advanceTimersByTimeAsync(0);
    expect(off).toBeUndefined();
    onMessage.mock.calls.at(-1)![0]({ command: 'WEBPUSH', params: ['UNREGISTER', endpoint] });
    await Promise.all([renewal, turnOff]);
    expect(await turnOff).toBe(true);
    expect(sub.unsubscribe).toHaveBeenCalledTimes(1);
    // The REGISTER listener is gone; unregistrations share one per endpoint.
    expect(unsubscribeFromIrc).toHaveBeenCalledTimes(1);
  });
});

describe('opening a clicked notification', () => {
  it('keeps the target across a failed login until a client is welcomed', () => {
    const opener = new PushOpener('#room');
    // The remembered login fails: no client is ever ready, nothing opens.
    expect(opener.waiting).toBe('#room');
    // The retry succeeds and its welcome burst completes.
    const opened: string[] = [];
    opener.ready((t) => opened.push(t));
    expect(opened).toEqual(['#room']);
    expect(opener.waiting).toBeNull();
    // Later clicks open straight away.
    opener.request('bob');
    expect(opened).toEqual(['#room', 'bob']);
  });

  it('holds a click that arrives before the welcome', () => {
    const opener = new PushOpener();
    opener.request('alice');
    const opened: string[] = [];
    opener.ready((t) => opened.push(t));
    expect(opened).toEqual(['alice']);
  });

  it('holds a click made while disconnected until the next welcome', () => {
    const opener = new PushOpener();
    const first: string[] = [];
    opener.ready((t) => first.push(t));
    opener.unready();
    opener.request('#lost');
    expect(first).toEqual([]);
    const second: string[] = [];
    opener.ready((t) => second.push(t));
    expect(second).toEqual(['#lost']);
  });

  it.each([
    ['#room', '#room'],
    ['bob', 'bob'],
    ['', null],
    ['#a\r\nQUIT', null],
    ['a b', null],
    ['#a,#b', null],
    [':bob', null],
    ['x'.repeat(201), null],
    [42, null],
  ])('accepts only conversation names (%j)', (value, expected) => {
    expect(validTarget(value)).toBe(expected);
  });
});

function toB64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

describe('push on a shared browser', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    Reflect.deleteProperty(navigator, 'serviceWorker');
    localStorage.removeItem('ferrix.push');
  });

  it("drops another account's subscription instead of registering it", async () => {
    const unsubscribe = vi.fn(async () => true);
    const sub = { endpoint: 'https://push.example/shared', options: { applicationServerKey: null }, getKey: () => null, unsubscribe };
    const subscribe = vi.fn();
    const reg = { pushManager: { getSubscription: async () => sub, subscribe } };
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    vi.stubGlobal('Notification', { permission: 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    localStorage.setItem('ferrix.push', 'alice');
    const send = vi.fn();
    const client = {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', toB64(new Uint8Array(65).fill(4))]]),
      account: { peek: () => 'bob' },
      onMessage: () => () => undefined,
      send,
    } as unknown as IrcClient;

    await syncPush(client);

    expect(unsubscribe).toHaveBeenCalledTimes(1);
    expect(subscribe).not.toHaveBeenCalled();
    expect(send).not.toHaveBeenCalled();
    expect(pushWanted('alice')).toBe(false);
    expect(pushWanted('bob')).toBe(false);
  });
});

describe('push ownership', () => {
  const vapidKey = new Uint8Array(65).fill(4);
  function setup(account: string | null, unsubscribeOk: () => Promise<boolean> = async () => true) {
    const auth = new Uint8Array(16).fill(5);
    const unsubscribe = vi.fn(unsubscribeOk);
    let current: unknown = {
      endpoint: 'https://push.example/shared',
      options: { applicationServerKey: vapidKey.buffer },
      getKey: (name: string) => (name === 'auth' ? auth.buffer : vapidKey.buffer),
      unsubscribe,
    };
    const reg = { pushManager: { getSubscription: async () => current, subscribe: vi.fn(async () => current) } };
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    vi.stubGlobal('Notification', { permission: 'granted', requestPermission: async () => 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    const send = vi.fn();
    const client = {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', toB64(vapidKey)]]),
      account: { peek: () => account },
      onMessage: () => () => undefined,
      send,
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: (command: string, params: string[]) => Promise.resolve(send(command, params) ?? true),
    } as unknown as IrcClient;
    return { client, send, unsubscribe, clear: () => (current = null) };
  }

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    Reflect.deleteProperty(navigator, 'serviceWorker');
    localStorage.removeItem('ferrix.push');
    localStorage.removeItem('ferrix.push.ok');
  });

  it("drops another account's subscription when someone without an account connects", async () => {
    localStorage.setItem('ferrix.push', 'alice');
    const { client, unsubscribe, send } = setup(null);
    await syncPush(client);
    expect(unsubscribe).toHaveBeenCalledTimes(1);
    expect(send).not.toHaveBeenCalled();
    expect(pushWanted('alice')).toBe(false);
  });

  it('keeps the owner when unsubscribing fails, so the next connect retries', async () => {
    localStorage.setItem('ferrix.push', 'alice');
    const { client, unsubscribe } = setup('bob', async () => {
      throw new Error('push service unreachable');
    });
    await syncPush(client);
    expect(unsubscribe).toHaveBeenCalledTimes(1);
    expect(pushWanted('alice')).toBe(true);
  });

  it("does not count another account's success as this one's opt-in", async () => {
    const { client, send, unsubscribe } = setup('alice');
    vi.useFakeTimers();
    const result = enablePush(client);
    await vi.advanceTimersByTimeAsync(1_000);
    // Meanwhile bob turns push on in another tab and takes the subscription.
    localStorage.setItem('ferrix.push', 'bob');
    localStorage.setItem('ferrix.push.ok', `bob ${Date.now()}`);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(await result).toBe(false);
    expect(pushWanted('alice')).toBe(false);
    // Bob's subscription is left alone.
    expect(pushWanted('bob')).toBe(true);
    expect(unsubscribe).not.toHaveBeenCalled();
    expect(send.mock.calls.some(([, params]) => params[0] === 'UNREGISTER')).toBe(false);
  });

  it('unregisters and drops the subscription on logout when a renewal holds the queue', async () => {
    localStorage.setItem('ferrix.push', 'alice');
    const { client, send, unsubscribe } = setup('alice');
    vi.useFakeTimers();
    // A renewal is waiting for an answer that never comes.
    const renewal = syncPush(client);
    await vi.advanceTimersByTimeAsync(0);
    const loggedOut = logoutPush(client, 1_000);
    await vi.advanceTimersByTimeAsync(1_000);
    // The server still hears of it, after the pending REGISTER.
    const lines = send.mock.calls.map(([, params]) => params[0]);
    expect(lines).toEqual(['REGISTER', 'UNREGISTER']);
    expect(unsubscribe).toHaveBeenCalled();
    // Never answered: the logout goes on, reporting it unconfirmed.
    await vi.advanceTimersByTimeAsync(4_000);
    expect(await loggedOut).toBe(false);
    expect(pushWanted('alice')).toBe(false);
    await vi.advanceTimersByTimeAsync(15_000);
    await renewal;
    // The turn-off queued behind the renewal runs (and gives up) too, so
    // the next test's turn-off does not wait behind it.
    await vi.advanceTimersByTimeAsync(30_000);
  });

  it('does not count a logout as finished while the browser keeps the subscription, even confirmed', async () => {
    localStorage.setItem('ferrix.push', 'alice');
    const { client, unsubscribe } = setup('alice', async () => false);
    // The server confirms the unregistration, never the renewal.
    const handlers = new Set<(m: { command: string; params: string[] }) => void>();
    Object.assign(client, {
      onMessage: (h: (m: { command: string; params: string[] }) => void) => {
        handlers.add(h);
        return () => handlers.delete(h);
      },
      sendFirst: (command: string, params: string[]) => {
        if (params[0] === 'UNREGISTER') queueMicrotask(() => handlers.forEach((h) => h({ command, params })));
        return Promise.resolve(true);
      },
    });
    vi.useFakeTimers();
    const renewal = syncPush(client);
    await vi.advanceTimersByTimeAsync(0);
    const loggedOut = logoutPush(client, 1_000);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(unsubscribe).toHaveBeenCalled();
    expect(await loggedOut).toBe(false);
    expect(pushRevokePending()).toBe(true);
    await vi.advanceTimersByTimeAsync(15_000);
    await renewal;
    await vi.advanceTimersByTimeAsync(30_000);
  });
});

describe('logout without a ready service worker', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    Reflect.deleteProperty(navigator, 'serviceWorker');
    localStorage.removeItem('ferrix.push');
  });

  it('still finishes when the service worker never becomes ready', async () => {
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      // Installing: registered, but `ready` never settles.
      value: { getRegistration: async () => ({}), ready: new Promise(() => undefined) },
    });
    vi.stubGlobal('Notification', { permission: 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    localStorage.setItem('ferrix.push', 'alice');
    const client = {
      available: new Map(),
      isupport: new Map(),
      account: { peek: () => 'alice' },
      onMessage: () => () => undefined,
      send: vi.fn(),
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: vi.fn(() => Promise.resolve(true)),
    } as unknown as IrcClient;
    vi.useFakeTimers();
    let finished = false;
    const done = logoutPush(client, 1_000).then(() => (finished = true));
    await vi.advanceTimersByTimeAsync(2_500);
    await done;
    expect(finished).toBe(true);
    expect(pushWanted('alice')).toBe(false);
    // The turn-off itself gives up on `ready` later: let it, so the next
    // test's turn-off does not queue behind it.
    await vi.advanceTimersByTimeAsync(10_000);
  });
});

describe('turning push off without the server confirming', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    Reflect.deleteProperty(navigator, 'serviceWorker');
    localStorage.removeItem('ferrix.push');
  });

  function setup(unsubscribe: () => Promise<boolean>) {
    type Sub = { endpoint: string; unsubscribe: () => Promise<boolean>; options?: unknown; getKey?: () => ArrayBuffer };
    const key = new Uint8Array(65).fill(4);
    const subscription = (endpoint: string): Sub => ({
      endpoint,
      // (For a renewal: made for this server's key.)
      options: { applicationServerKey: key.buffer },
      getKey: () => key.buffer,
      unsubscribe: async () => {
        const dropped = await unsubscribe();
        if (dropped) current = null;
        return dropped;
      },
    });
    let current: Sub | null = subscription('https://push.example/laptop');
    const reg = { pushManager: { getSubscription: async () => current } };
    vi.stubGlobal('Notification', { permission: 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration: async () => reg, ready: Promise.resolve(reg) },
    });
    const sent: string[][] = [];
    // The server answers every request: with a storage error until told otherwise.
    let ok = false;
    // Whether renewals go unanswered (holding the queue).
    let holdRegisters = false;
    const handlers = new Set<(m: { command: string; params: string[] }) => void>();
    const client = {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', toB64(new Uint8Array(65).fill(4))]]),
      account: { peek: () => 'alice' },
      onMessage: (h: (m: { command: string; params: string[] }) => void) => {
        handlers.add(h);
        return () => handlers.delete(h);
      },
      send: vi.fn(),
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: (command: string, params: string[]) => {
        sent.push([command, ...params]);
        if (holdRegisters && params[0] === 'REGISTER') return Promise.resolve(true);
        const reply = ok ? { command, params } : { command: 'FAIL', params: ['WEBPUSH', 'INTERNAL_ERROR', ...params] };
        queueMicrotask(() => handlers.forEach((h) => h(reply)));
        return Promise.resolve(true);
      },
    } as unknown as IrcClient;
    return {
      client,
      sent,
      present: () => current !== null,
      clear: () => (current = null),
      resubscribe: (endpoint: string) => (current = subscription(endpoint)),
      answerFromNowOn: () => (ok = true),
      holdRegisters: () => (holdRegisters = true),
    };
  }

  it('reports it, and tells the server again at the next turn-off', async () => {
    const { client, sent, present, answerFromNowOn } = setup(async () => true);
    vi.useFakeTimers();
    const first = disablePush(client);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(await first).toBe(false);
    expect(present()).toBe(false);
    expect(pushRevokePending()).toBe(true);
    // The browser subscription is gone, but its endpoint is unregistered again.
    answerFromNowOn();
    const again = disablePush(client);
    await vi.advanceTimersByTimeAsync(0);
    expect(await again).toBe(true);
    expect(sent.at(-1)).toEqual(['WEBPUSH', 'UNREGISTER', 'https://push.example/laptop']);
    expect(pushRevokePending()).toBe(false);
  });

  it('keeps an earlier unconfirmed endpoint when a newer one is turned off', async () => {
    const { client, sent, answerFromNowOn, resubscribe } = setup(async () => true);
    const vapid = (client.isupport as Map<string, string>).get('VAPID') ?? '';
    (client.isupport as Map<string, string>).delete('VAPID');
    // Not told (no push offer): the laptop endpoint stays pending.
    expect(await disablePush(client)).toBe(false);
    // Push on again, with a new endpoint, then off with the server answering.
    resubscribe('https://push.example/laptop-2');
    (client.isupport as Map<string, string>).set('VAPID', vapid);
    answerFromNowOn();
    expect(await disablePush(client)).toBe(true);
    const unregistered = sent.filter((l) => l[1] === 'UNREGISTER').map((l) => l[2]);
    expect(unregistered.sort()).toEqual(['https://push.example/laptop', 'https://push.example/laptop-2']);
    expect(pushRevokePending()).toBe(false);
  });

  it('tells the server of every pending endpoint when logging out past a held queue', async () => {
    const { client, sent, answerFromNowOn, resubscribe, holdRegisters } = setup(async () => true);
    const isupport = client.isupport as Map<string, string>;
    const vapid = isupport.get('VAPID') ?? '';
    isupport.delete('VAPID');
    // Not told (no push offer): the laptop endpoint stays pending.
    expect(await disablePush(client)).toBe(false);
    // Push on again with a new endpoint; its renewal is never answered.
    resubscribe('https://push.example/laptop-2');
    isupport.set('VAPID', vapid);
    answerFromNowOn();
    holdRegisters();
    localStorage.setItem('ferrix.push', 'alice');
    vi.useFakeTimers();
    const renewal = syncPush(client);
    await vi.advanceTimersByTimeAsync(0);
    const loggedOut = logoutPush(client, 1_000);
    await vi.advanceTimersByTimeAsync(5_000);
    // Both endpoints, not only the browser's current one.
    const unregistered = sent.filter((l) => l[1] === 'UNREGISTER').map((l) => l[2]);
    expect(unregistered.sort()).toEqual(['https://push.example/laptop', 'https://push.example/laptop-2']);
    expect(await loggedOut).toBe(true);
    expect(pushRevokePending()).toBe(false);
    await vi.advanceTimersByTimeAsync(15_000);
    await renewal;
    await vi.advanceTimersByTimeAsync(30_000);
  });

  it('counts a subscription the browser kept as not turned off', async () => {
    const { client, present, answerFromNowOn } = setup(async () => false);
    answerFromNowOn();
    await expect(disablePush(client)).rejects.toThrow();
    expect(present()).toBe(true);
    expect(pushRevokePending()).toBe(true);
  });

  it('counts a turn-off the server could not be told of (no push offer) as unconfirmed', async () => {
    const { client, sent } = setup(async () => true);
    (client.isupport as Map<string, string>).delete('VAPID');
    expect(await disablePush(client)).toBe(false);
    expect(sent).toEqual([]);
    expect(pushRevokePending()).toBe(true);
  });

  it('tells the server again of an endpoint the browser dropped before failing', async () => {
    let drop = () => undefined as unknown;
    const { client, sent, present, answerFromNowOn, clear } = setup(async () => {
      drop();
      throw new Error('push service hiccup');
    });
    drop = clear;
    await expect(disablePush(client)).rejects.toThrow();
    expect(present()).toBe(false);
    expect(pushRevokePending()).toBe(true);
    answerFromNowOn();
    expect(await disablePush(client)).toBe(true);
    expect(sent.at(-1)).toEqual(['WEBPUSH', 'UNREGISTER', 'https://push.example/laptop']);
    expect(pushRevokePending()).toBe(false);
  });

  it('still drops the browser subscription at logout when unsubscribing failed once', async () => {
    let tries = 0;
    const { client, present, answerFromNowOn } = setup(async () => {
      tries++;
      if (tries === 1) throw new Error('push service down');
      return true;
    });
    answerFromNowOn();
    vi.useFakeTimers();
    const done = logoutPush(client, 1_000);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await done).toBe(false);
    expect(tries).toBe(2);
    expect(present()).toBe(false);
  });
});

describe('logout while a subscription is being made', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    Reflect.deleteProperty(navigator, 'serviceWorker');
    localStorage.removeItem('ferrix.push');
    forgetUnconfirmedPush();
  });

  it('does not count a subscription still being made as cleaned up', async () => {
    const key = new Uint8Array(65).fill(4);
    let finish!: (sub: unknown) => void;
    const made = {
      endpoint: 'https://push.example/new',
      options: { applicationServerKey: key.buffer },
      getKey: () => key.buffer,
      unsubscribe: async () => true,
    };
    let current: unknown = null;
    const reg = {
      pushManager: {
        getSubscription: async () => current,
        // The push service takes its time.
        subscribe: () =>
          new Promise((resolve) => {
            finish = (sub) => {
              current = sub;
              resolve(sub);
            };
          }),
      },
    };
    Object.defineProperty(navigator, 'serviceWorker', { configurable: true, value: { getRegistration: async () => reg, ready: Promise.resolve(reg) } });
    vi.stubGlobal('Notification', { permission: 'granted' });
    vi.stubGlobal('PushManager', function PushManager() {});
    const client = {
      available: new Map([['draft/webpush', '']]),
      isupport: new Map([['VAPID', toB64(key)]]),
      account: { peek: () => 'alice' },
      onMessage: () => () => undefined,
      send: vi.fn(),
      has: () => false,
      onClose: () => () => undefined,
      sendFirst: () => Promise.resolve(true),
    } as unknown as IrcClient;
    localStorage.setItem('ferrix.push', 'alice');
    vi.useFakeTimers();
    const renewal = syncPush(client);
    await vi.advanceTimersByTimeAsync(0);
    const loggedOut = logoutPush(client, 1_000);
    await vi.advanceTimersByTimeAsync(1_000);
    // No subscription yet when the logout looked, but one is on its way.
    expect(await loggedOut).toBe(false);
    expect(pushRevokePending()).toBe(true);
    finish(made);
    await vi.advanceTimersByTimeAsync(60_000);
    await renewal;
  });
});
