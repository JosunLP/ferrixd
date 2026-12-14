import { describe, expect, it } from 'vitest';

import { joinMultiline } from '../src/irc/client';
import { parse } from '../src/irc/message';
import { fakeChat } from './helpers';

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

describe('send pacing', () => {
  it('queues a burst beyond the flood limit and sends it over time, PONG first', async () => {
    const { vi } = await import('vitest');
    vi.useFakeTimers();
    try {
      const { chat, sent } = fakeChat();
      const client = chat.client;
      for (let i = 0; i < 40; i++) client.send('JOIN', [`#c${i}`]);
      expect(sent.length).toBeLessThanOrEqual(14);
      expect(client.queued).toBeGreaterThan(0);
      client.send('PONG', ['x']);
      vi.advanceTimersByTime(200);
      expect(sent.find((l) => l.startsWith('PONG'))).toBeDefined();
      // Ahead of the 26 JOINs still waiting.
      expect(sent.indexOf('PONG x')).toBeLessThanOrEqual(14);
      vi.advanceTimersByTime(10_000);
      expect(sent.filter((l) => l.startsWith('JOIN'))).toHaveLength(40);
      expect(client.queued).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('charges multiline batch lines a fraction, so a long message goes out at once', () => {
    const { chat, sent } = fakeChat();
    const lines = Array.from({ length: 60 }, (_, i) => `line ${i}`).join('\n');
    chat.say(chat.buffer('#x', 'channel'), lines);
    expect(sent.filter((l) => l.includes('PRIVMSG #x'))).toHaveLength(60);
  });
});
