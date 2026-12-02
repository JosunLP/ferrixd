import { describe, expect, it } from 'vitest';

import { escapeTagValue, fold, parse, serialize, unescapeTagValue } from '../src/irc/message';

describe('message', () => {
  it('parses tags, source and trailing', () => {
    const m = parse('@time=2026-01-01T00:00:00.000Z;+draft/reply=abc;msgid=x\\sy :nick!user@host PRIVMSG #chan :hello world');
    expect(m).toEqual({
      tags: { time: '2026-01-01T00:00:00.000Z', '+draft/reply': 'abc', msgid: 'x y' },
      source: { name: 'nick', user: 'user', host: 'host' },
      command: 'PRIVMSG',
      params: ['#chan', 'hello world'],
    });
    expect(parse(':irc.test 001 me :Welcome')?.source).toEqual({ name: 'irc.test' });
    expect(parse('ping x')?.command).toBe('PING');
    expect(parse('')).toBeNull();
  });

  it('roundtrips tag escaping', () => {
    const raw = 'a;b c\\d\r\ne';
    expect(unescapeTagValue(escapeTagValue(raw))).toBe(raw);
    expect(escapeTagValue('a;b c')).toBe('a\\:b\\sc');
  });

  it('serialises with a trailing parameter only when needed', () => {
    expect(serialize('PRIVMSG', ['#c', 'hi there'])).toBe('PRIVMSG #c :hi there');
    expect(serialize('JOIN', ['#c'])).toBe('JOIN #c');
    expect(serialize('TAGMSG', ['bob'], { '+typing': 'active' })).toBe('@+typing=active TAGMSG bob');
    expect(() => serialize('PRIVMSG', ['#c', 'evil\r\nQUIT'])).toThrow();
    expect(() => serialize('JOIN', ['a b', 'x'])).toThrow();
    expect(() => serialize('KICK', ['#c', ':nick', 'bye'])).toThrow();
  });

  it('folds per casemapping', () => {
    expect(fold('Nick[A]~', 'rfc1459')).toBe('nick{a}^');
    expect(fold('Nick[A]', 'ascii')).toBe('nick[a]');
  });
});
