import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { fakeChat } from './helpers';

describe('a message the connection did not carry', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  /** A chat in #c whose send bucket is used up: what is said next waits. */
  function waiting(multiline: boolean) {
    const fake = fakeChat();
    if (!multiline) fake.chat.client.available.delete('draft/multiline');
    fake.feed(':srv 001 me :Welcome', ':me!u@h JOIN #c');
    for (let i = 0; i < 20; i++) fake.chat.client.send('PING', [`${i}`]);
    return { ...fake, c: fake.chat.find('#c')! };
  }

  for (const multiline of [true, false]) {
    it(`is reported once when the connection closes while it waits${multiline ? ' (a multiline batch)' : ''}`, () => {
      const { chat, c, sent } = waiting(multiline);
      const unsent = vi.fn();
      chat.say(c, `first line\nsecond line\n${'long '.repeat(200)}`, undefined, {}, unsent);
      expect(sent.some((l) => l.includes('first line'))).toBe(false);
      chat.client.disconnect();
      expect(unsent).toHaveBeenCalledOnce();
    });
  }

  it('is reported when there is no connection to send it on', () => {
    const { chat, c } = waiting(false);
    chat.client.disconnect();
    const unsent = vi.fn();
    chat.say(c, 'hello', undefined, {}, unsent);
    expect(unsent).toHaveBeenCalledOnce();
  });

  it('is not reported once it went out', () => {
    const { chat, c, sent } = waiting(true);
    const unsent = vi.fn();
    chat.say(c, 'first line\nsecond line', undefined, {}, unsent);
    vi.advanceTimersByTime(60_000);
    expect(sent.some((l) => l.includes('second line'))).toBe(true);
    chat.client.disconnect();
    expect(unsent).not.toHaveBeenCalled();
  });
});
