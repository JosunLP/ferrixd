import { describe, expect, it } from 'vitest';

import { validNick } from '../src/ui/login';
import { fakeChat } from './helpers';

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
