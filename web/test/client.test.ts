import { describe, expect, it } from 'vitest';

import { joinMultiline } from '../src/irc/client';
import { parse } from '../src/irc/message';

describe('client', () => {
  it('joins multiline batches', () => {
    const lines = [
      '@batch=x :a!u@h PRIVMSG #c :first',
      '@batch=x;draft/multiline-concat :a!u@h PRIVMSG #c : half',
      '@batch=x :a!u@h PRIVMSG #c :second',
    ].map((l) => parse(l)!);
    const msg = joinMultiline({ type: 'draft/multiline', params: ['#c'], tags: { msgid: 'm1' }, messages: lines });
    expect(msg.params).toEqual(['#c', 'first half\nsecond']);
    expect(msg.tags.msgid).toBe('m1');
    expect(msg.source?.name).toBe('a');
  });
});
