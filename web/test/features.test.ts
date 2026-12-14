import { describe, expect, it, vi } from 'vitest';

import { IrcClient } from '../src/irc/client';
import { parse } from '../src/irc/message';
import { fromBase64, toBase64 } from '../src/irc/sasl';
import { b64urlDecode, b64urlEncode } from '../src/passkey';
import { initials, localTime, validateProfile } from '../src/profiles';
import { authorization } from '../src/upload';
import { VOICE_TAG, decodeVoice, encodeVoice, formatDuration, placeholderPeaks, resample } from '../src/voice';
import { fakeChat } from './helpers';
import { externalMedia, setTrustedOrigins } from '../src/trust';
import { avatar } from '../src/ui/profile';
import { Scope } from '../src/ui/dom';

/** A client with a fake socket, returning what it sends. */
function wiredClient() {
  const client = new IrcClient();
  const sent: string[] = [];
  const raw = client as unknown as {
    handle(m: unknown): void;
    finishCap(): void;
    caps: Set<string>;
    options: unknown;
    ws: { readyState: number; send(s: string): void; close(): void } | null;
  };
  raw.ws = { readyState: 1, send: (s: string) => sent.push(s.trim()), close: () => undefined };
  (globalThis as { WebSocket?: { OPEN: number } }).WebSocket ??= { OPEN: 1 } as never;
  const feed = (line: string) => raw.handle(parse(line));
  return { client, raw, sent, feed };
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe('login tokens ("stay logged in")', () => {
  it('are sent as PLAIN passwords, never through SCRAM', () => {
    const { raw, client, sent } = wiredClient();
    raw.options = { url: 'wss://x/irc', nick: 'alice', credentials: { account: 'alice', password: 'fxlt1.abc', token: true } };
    raw.caps.add('sasl');
    client.available.set('sasl', 'PLAIN,SCRAM-SHA-256');
    raw.finishCap();
    expect(sent.at(-1)).toBe('AUTHENTICATE PLAIN');

    const password = wiredClient();
    password.raw.options = { url: 'wss://x/irc', nick: 'alice', credentials: { account: 'alice', password: 'hunter2' } };
    password.raw.caps.add('sasl');
    password.client.available.set('sasl', 'PLAIN,SCRAM-SHA-256');
    password.raw.finishCap();
    expect(password.sent.at(-1)).toBe('AUTHENTICATE SCRAM-SHA-256');

    // A typed password that merely looks like a token still uses SCRAM:
    // only a token the client saved itself is marked as one.
    const lookalike = wiredClient();
    lookalike.raw.options = { url: 'wss://x/irc', nick: 'alice', credentials: { account: 'alice', password: 'fxlt1.typed' } };
    lookalike.raw.caps.add('sasl');
    lookalike.client.available.set('sasl', 'PLAIN,SCRAM-SHA-256');
    lookalike.raw.finishCap();
    expect(lookalike.sent.at(-1)).toBe('AUTHENTICATE SCRAM-SHA-256');
  });
});

describe('passkey login (SASL WEBAUTHN)', () => {
  it('names the account, answers the challenge and chunks the assertion', async () => {
    const { client, raw, sent, feed } = wiredClient();
    raw.options = { url: 'wss://x/irc', nick: 'alice', credentials: { account: 'alice', passkey: true } };
    raw.caps.add('sasl');
    client.available.set('sasl', 'PLAIN,SCRAM-SHA-256,WEBAUTHN');
    raw.finishCap();
    expect(sent.at(-1)).toBe('AUTHENTICATE WEBAUTHN');

    const request = { challenge: 'Y2hhbGxlbmdl', rpId: 'chat.example.org', allowCredentials: ['abc'], userVerification: 'required', timeout: 60000 };
    const assertion = JSON.stringify({ id: 'abc', signature: 'x'.repeat(700) });
    const asserter = vi.fn().mockResolvedValue(assertion);
    client.passkeyAsserter = asserter;

    feed('AUTHENTICATE +');
    await flush();
    expect(sent.at(-1)).toBe(`AUTHENTICATE ${toBase64('alice')}`);

    feed(`AUTHENTICATE ${toBase64(JSON.stringify(request))}`);
    await flush();
    expect(asserter).toHaveBeenCalledWith(request);
    const chunks = sent.filter((l) => l.startsWith('AUTHENTICATE ')).slice(2).map((l) => l.slice(13));
    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.slice(0, -1).every((c) => c.length === 400)).toBe(true);
    expect(new TextDecoder().decode(fromBase64(chunks.join('').replace(/\+$/, '')))).toBe(assertion);
  });

  it('refuses when the server does not offer passkeys', () => {
    const { client, raw } = wiredClient();
    raw.options = { url: 'wss://x/irc', nick: 'alice', credentials: { account: '', passkey: true } };
    raw.caps.add('sasl');
    client.available.set('sasl', 'PLAIN');
    expect(() => raw.finishCap()).toThrow(/passkey/);
  });

  it('aborts cleanly when the user cancels the prompt', async () => {
    const { client, raw, sent, feed } = wiredClient();
    raw.options = { url: 'wss://x/irc', nick: 'bob', credentials: { account: '', passkey: true } };
    client.passkeyAsserter = () => Promise.reject(new DOMException('cancelled', 'NotAllowedError'));
    feed('AUTHENTICATE +');
    await flush();
    expect(sent.at(-1)).toBe('AUTHENTICATE +');
    feed(`AUTHENTICATE ${toBase64('{"challenge":"x"}')}`);
    await flush();
    expect(sent.at(-1)).toBe('AUTHENTICATE *');
    expect(client.lastError.value).toMatch(/cancelled/);
  });

  it('keeps an upload token from ACCOUNT TOKEN', () => {
    const { client, sent, feed } = wiredClient();
    feed(':srv 900 me me!u@h alice :You are now logged in as alice');
    feed(':srv 001 me :Welcome');
    expect(sent).toContain('ACCOUNT TOKEN');
    feed(':srv NOTE ACCOUNT TOKEN alice tok123 1700000000 :Upload token');
    expect(client.uploadToken.value).toBe('tok123');
    feed(':srv 901 me me!u@h :You are now logged out');
    expect(client.uploadToken.value).toBeNull();
  });

  it('base64url round-trips', () => {
    const bytes = new Uint8Array([0, 250, 251, 252, 253, 254, 255, 62, 63]);
    const text = b64urlEncode(bytes);
    expect(text).not.toMatch(/[+/=]/);
    expect([...b64urlDecode(text)]).toEqual([...bytes]);
  });
});

describe('uploads', () => {
  it('authenticates with a password or a bearer token', () => {
    expect(authorization({ token: 'abc' })).toBe('Bearer abc');
    expect(authorization({ account: 'alice', password: 'pw' })).toBe(`Basic ${toBase64('alice:pw')}`);
  });
});

describe('profiles', () => {
  it('shows an avatar on another site only while external media are allowed', () => {
    setTrustedOrigins('https://chat.example.org/upload');
    const { chat, feed } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('draft/metadata-2');
    feed(':srv 001 me :Welcome');
    feed(':srv METADATA bob avatar * :https://images.example.net/bob.png', ':srv METADATA carol avatar * :https://chat.example.org/files/c.png');
    const scope = new Scope();
    try {
      const bob = avatar(scope, chat, 'bob');
      const carol = avatar(scope, chat, 'carol');
      expect(bob.querySelector('img')).toBeNull();
      expect(bob.querySelector('.initials')?.textContent).toBeTruthy();
      expect(carol.querySelector('img')?.getAttribute('src')).toBe('https://chat.example.org/files/c.png');
      externalMedia.value = true;
      expect(bob.querySelector('img')?.getAttribute('src')).toBe('https://images.example.net/bob.png');
      externalMedia.value = false;
      expect(bob.querySelector('img')).toBeNull();
      expect(carol.querySelector('img')).not.toBeNull();
    } finally {
      externalMedia.value = false;
      scope.dispose();
    }
  });

  it('subscribes after the welcome and tracks METADATA per nick', () => {
    const { chat, feed, sent } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('draft/metadata-2');
    feed(':srv 001 me :Welcome');
    expect(sent.some((l) => l.startsWith('METADATA * SUB display-name pronouns'))).toBe(true);
    feed(':srv METADATA bob display-name * :Bob B.', ':srv METADATA bob pronouns * :he/him');
    expect(chat.profiles.peek('BOB')).toEqual({ 'display-name': 'Bob B.', pronouns: 'he/him' });
    expect(chat.profiles.displayName('bob')).toBe('Bob B.');
    feed(':bob!u@h NICK robert');
    expect(chat.profiles.peek('robert')['display-name']).toBe('Bob B.');
    feed(':srv METADATA robert pronouns *');
    expect(chat.profiles.peek('robert').pronouns).toBeUndefined();
    feed(':srv 761 me * status * :busy');
    expect(chat.profiles.peek('me').status).toBe('busy');
    feed(':srv METADATA #chan display-name * :ignored');
    expect(chat.profiles.peek('#chan')).toEqual({});
  });

  it('treats KEY_NOT_SET for a fetched profile as an empty field, not an error', () => {
    const { chat, feed, sent } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('draft/metadata-2');
    feed(':srv 001 me :Welcome');
    feed(':srv METADATA bot pronouns * :it/its');
    const before = chat.server.lines.peek().length;
    chat.profiles.fetch('bot');
    expect(sent.at(-1)?.trim()).toBe('METADATA bot GET display-name pronouns status bio homepage location timezone avatar color');
    for (const key of ['display-name', 'pronouns', 'status', 'bio', 'homepage', 'location', 'timezone', 'avatar', 'color']) {
      feed(`:srv FAIL METADATA KEY_NOT_SET bot ${key} :Key not set`);
    }
    expect(chat.profiles.peek('bot')).toEqual({});
    expect(chat.toasts.peek()).toEqual([]);
    expect(chat.server.lines.peek().slice(before).some((l) => l.kind === 'error')).toBe(false);
    // Other METADATA failures still surface.
    feed(':srv FAIL METADATA RATE_LIMITED bot * :Slow down');
    expect(chat.toasts.peek().map((t) => t.kind)).toEqual(['error']);
  });

  it('reads the current metadata replies: a batch with 761 and 766', () => {
    const { chat, feed } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('draft/metadata-2');
    feed(':srv 001 me :Welcome');
    feed(':srv METADATA bob status * :old');
    feed(
      ':srv BATCH +m1 metadata bob',
      '@batch=m1 :srv 761 me bob display-name * :Bob B.',
      '@batch=m1 :srv 766 me bob status :key not set',
      ':srv BATCH -m1',
    );
    expect(chat.profiles.peek('bob')).toEqual({ 'display-name': 'Bob B.' });
    expect(chat.toasts.peek()).toEqual([]);
  });

  it('counts clearing an already empty field as saved', async () => {
    const { chat, feed, sent } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('labeled-response');
    const clearing = chat.profiles.set('status', '');
    const label = /label=([^; ]+)/.exec(sent.at(-1) ?? '')?.[1];
    feed(`@label=${label} :srv FAIL METADATA KEY_NOT_SET * status :Key not set`);
    expect(await clearing).toBe('saved');
  });

  it('sets and clears my keys', async () => {
    const { chat, feed, sent } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('labeled-response');
    const label = () => /label=([^; ]+)/.exec(sent.at(-1) ?? '')?.[1];
    const setting = chat.profiles.set('status', '  on a walk ');
    expect(sent.at(-1)?.split(' ').slice(1).join(' ').trim()).toBe('METADATA * SET status :on a walk');
    expect(chat.profiles.peek('me').status).toBe('on a walk');
    feed(`@label=${label()} :srv 761 me * status * :on a walk`);
    expect(await setting).toBe('saved');
    const clearing = chat.profiles.set('status', '');
    expect(sent.at(-1)?.split(' ').slice(1).join(' ').trim()).toBe('METADATA * SET status');
    feed(`@label=${label()} :srv 761 me * status *`);
    expect(await clearing).toBe('saved');
    expect(chat.profiles.peek('me').status).toBeUndefined();
  });

  it('does not count an unanswered save as saved', async () => {
    // Without labeled-response there is no answer to wait for.
    const { chat } = fakeChat();
    expect(await chat.profiles.set('status', 'away')).toBe('unconfirmed');
    expect(chat.profiles.peek('me').status).toBe('away');
  });

  it('puts the old value back when the server refuses a save', async () => {
    const { chat, feed, sent } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('labeled-response');
    feed(':srv 761 me * status * :busy');
    const saving = chat.profiles.set('status', 'away');
    expect(chat.profiles.peek('me').status).toBe('away');
    const label = /label=([^; ]+)/.exec(sent.at(-1) ?? '')?.[1];
    expect(label).toBeTruthy();
    feed(`@label=${label} :srv FAIL METADATA TEMPORARILY_UNAVAILABLE * status :The profile could not be saved; try again later`);
    expect(await saving).toBe('refused');
    expect(chat.profiles.peek('me').status).toBe('busy');
  });

  it('goes back to the confirmed value, never another pending edit', async () => {
    const { chat, feed, sent } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.add('labeled-response');
    const label = () => /label=([^; ]+)/.exec(sent.at(-1) ?? '')?.[1];
    feed(':srv 761 me * status * :busy');
    const first = chat.profiles.set('status', 'away');
    const firstLabel = label();
    const second = chat.profiles.set('status', 'gone');
    feed(`@label=${label()} :srv FAIL METADATA TEMPORARILY_UNAVAILABLE * status :The profile could not be saved; try again later`);
    expect(await second).toBe('refused');
    expect(chat.profiles.peek('me').status).toBe('busy');
    feed(`@label=${firstLabel} :srv FAIL METADATA TEMPORARILY_UNAVAILABLE * status :The profile could not be saved; try again later`);
    expect(await first).toBe('refused');
    expect(chat.profiles.peek('me').status).toBe('busy');
  });

  it('validates like the server', () => {
    expect(validateProfile('color', '#a1b2c3')).toBeNull();
    expect(validateProfile('color', 'red')).toBe('color');
    expect(validateProfile('avatar', 'http://x/a.png')).toBe('https');
    expect(validateProfile('homepage', 'ftp://x')).toBe('url');
    expect(validateProfile('pronouns', 'x'.repeat(33))).toBe('tooLong');
    expect(validateProfile('timezone', 'Europe/Berlin')).toBeNull();
    expect(validateProfile('timezone', 'Mars/Olympus')).toBe('timezone');
    expect(validateProfile('bio', '')).toBeNull();
  });

  it('derives initials and local time', () => {
    expect(initials('ada lovelace')).toBe('AL');
    expect(initials('[bot]')).toBe('B');
    expect(initials('émile_zola')).toBe('ÉZ');
    expect(localTime('Not/AZone')).toBeNull();
    expect(localTime('UTC', new Date(Date.UTC(2026, 0, 1, 9, 5)))).toMatch(/09.05|9.05/);
  });
});

describe('voice messages', () => {
  it('encodes and decodes duration and waveform', () => {
    const peaks = Array.from({ length: 100 }, (_, i) => Math.abs(Math.sin(i / 7)));
    const value = encodeVoice({ duration: 12345.6, peaks });
    expect(value).toMatch(/^12346\.[0-9a-v]{48}$/);
    const back = decodeVoice(value);
    expect(back?.duration).toBe(12346);
    expect(back?.peaks).toHaveLength(48);
    expect(Math.max(...(back?.peaks ?? []))).toBe(1);
    expect(decodeVoice('nope')).toBeNull();
    expect(decodeVoice('500')).toEqual({ duration: 500, peaks: [] });
  });

  it('resamples and formats', () => {
    expect(resample([0, 0.5, 1, 0.25], 2)).toEqual([0.5, 1]);
    expect(resample([], 4)).toEqual([]);
    expect(formatDuration(65_000)).toBe('1:05');
    expect(placeholderPeaks('https://x/voice.ogg')).toEqual(placeholderPeaks('https://x/voice.ogg'));
  });

  it('puts the voice tag on lines and sends it', () => {
    const { chat, feed, sent } = fakeChat();
    feed('@msgid=v1;+ferrix.chat/voice=3000.0v0v :bob!u@h PRIVMSG #c :https://files.example/voice-1.ogg');
    const line = chat.find('#c')?.lines.peek().at(-1);
    expect(line?.voice?.duration).toBe(3000);
    chat.say(chat.buffer('#c', 'channel'), 'https://files.example/voice-2.ogg', undefined, { [VOICE_TAG]: '1500.' });
    expect(sent.find((l) => l.includes('voice-2'))).toContain('+ferrix.chat/voice=1500.');
  });
});
