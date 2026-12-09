import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { fromBase64Url } from '../src/filecrypt';
import { WANTED_CAPS } from '../src/irc/client';
import { PUSH_CAPS, pushWanted, sameServerKey, serverVapidKey, subscriptionKeys } from '../src/webpush';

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
    expect(pushWanted()).toBe(false);
    localStorage.setItem('ferrix.push', 'on');
    expect(pushWanted()).toBe(true);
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
