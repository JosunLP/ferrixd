import { describe, expect, it, vi } from 'vitest';

import { appView } from '../src/ui/app';
import { Scope } from '../src/ui/dom';
import { validNick } from '../src/ui/login';
import { fakeCalls, fakeChat } from './helpers';

describe('nicknames', () => {
  it('accepts RFC 2812 nicks within the length limit', () => {
    expect(validNick('alice')).toBe(true);
    expect(validNick('[away]_^|-1')).toBe(true);
    expect(validNick('a'.repeat(30))).toBe(true);
    expect(validNick('a'.repeat(31))).toBe(false);
    expect(validNick('abcdefghij', 9)).toBe(false);
  });

  it('refuses empty nicks, a leading digit or dash, and spaces or other characters', () => {
    for (const nick of ['', '1alice', '-alice', 'al ice', 'al!ce', 'älice', '#chan']) expect(validNick(nick)).toBe(false);
  });
});

describe('connecting without an account', () => {
  function registering(nick: string) {
    const { chat, feed, sent } = fakeChat();
    const client = chat.client;
    const raw = client as unknown as { options: { nick: string } };
    raw.options = { nick } as never;
    client.state.value = 'registering';
    return { client, feed, sent };
  }

  it('tries the nick with a `_`, then with digits within NICKLEN, when it is taken', () => {
    const { client, feed, sent } = registering('alice');
    client.isupport.set('NICKLEN', '7');
    feed(':srv 433 * alice :Nickname is already in use');
    expect(sent.at(-1)).toBe('NICK alice_');
    feed(':srv 433 * alice_ :Nickname is already in use');
    expect(sent.at(-1)).toMatch(/^NICK alic\d{3}$/);
  });

  it('gives up after a few taken nicks instead of looping', () => {
    const { feed } = registering('alice');
    for (let i = 0; i < 4; i++) feed(':srv 433 * alice :Nickname is already in use');
    expect(() => feed(':srv 433 * alice :Nickname is already in use')).toThrow(/alice/);
  });

  it('stops at once on an invalid nick, naming it', () => {
    const { feed } = registering('bad nick');
    expect(() => feed(':srv 432 * bad :Erroneous nickname')).toThrow(/bad/);
  });

  it('ignores a taken nick once registered (a /nick the settings handle)', () => {
    const { client, feed, sent } = registering('alice');
    client.state.value = 'connected';
    const before = sent.length;
    feed(':srv 433 alice carol :Nickname is already in use');
    expect(sent.length).toBe(before);
  });
});

describe('a nick taken on a reconnect', () => {
  /** Sockets the client opens, driven by hand. */
  class FakeSocket {
    static OPEN = 1;
    static all: FakeSocket[] = [];
    readyState = 0;
    sent: string[] = [];
    onopen: (() => void) | null = null;
    onmessage: ((e: { data: string }) => void) | null = null;
    onclose: (() => void) | null = null;
    onerror: (() => void) | null = null;
    constructor() {
      FakeSocket.all.push(this);
    }
    send(line: string) {
      this.sent.push(line);
    }
    close() {
      this.readyState = 3;
      this.onclose?.();
    }
    open() {
      this.readyState = 1;
      this.onopen?.();
    }
    receive(...lines: string[]) {
      this.onmessage?.({ data: lines.join('\r\n') });
    }
  }

  it('waits for "Reconnect" with the reason instead of giving up for good', () => {
    vi.useFakeTimers();
    vi.stubGlobal('WebSocket', FakeSocket);
    try {
      const { chat } = fakeChat();
      const client = chat.client;
      client.connect({ url: 'wss://irc.example/', nick: 'alice' });
      const first = FakeSocket.all.at(-1)!;
      first.open();
      first.receive(':srv 001 alice :Welcome alice!u@h');
      expect(client.state.value).toBe('connected');
      first.close();
      vi.advanceTimersByTime(60_000);
      const second = FakeSocket.all.at(-1)!;
      expect(second).not.toBe(first);
      second.open();
      for (let i = 0; i < 5; i++) second.receive(':srv 433 * alice :Nickname is already in use');
      expect(client.state.value).toBe('disconnected');
      expect(client.lastError.value).toMatch(/alice/);
      // No loop on its own…
      const opened = FakeSocket.all.length;
      vi.advanceTimersByTime(600_000);
      expect(FakeSocket.all.length).toBe(opened);
      // …but "Reconnect" tries again.
      client.kick();
      expect(FakeSocket.all.length).toBe(opened + 1);
      client.disconnect();
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });

  it('shows why the connection ended next to "Reconnect"', () => {
    const { chat, calls } = fakeCalls();
    const scope = new Scope();
    document.body.replaceChildren(appView(scope, { chat, calls, network: 'Test', canUpload: () => false, uploadTarget: () => null, logout: () => undefined }));
    const reason = document.querySelector<HTMLElement>('.topbar .state-error')!;
    chat.client.state.value = 'connected';
    chat.client.lastError.value = 'Nickname alice is taken';
    expect(reason.hidden).toBe(true);
    chat.client.state.value = 'disconnected';
    expect(reason.hidden).toBe(false);
    expect(reason.textContent).toBe('Nickname alice is taken');
    chat.client.state.value = 'connected';
    expect(reason.hidden).toBe(true);
    scope.dispose();
  });
});
