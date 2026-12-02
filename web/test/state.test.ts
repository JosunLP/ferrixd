import { describe, expect, it } from 'vitest';

import { fakeChat } from './helpers';

describe('chat model', () => {
  it('tracks channels, members and messages', () => {
    const { chat, feed, sent } = fakeChat();
    feed(
      ':me!u@h JOIN #rust',
      ':srv 353 me = #rust :@op +voice me',
      ':srv 366 me #rust :End',
      ':srv 332 me #rust :All about Rust',
      '@msgid=a1;time=2026-01-01T10:00:00.000Z :op!u@h PRIVMSG #rust :hello me!',
      ':new!u@h JOIN #rust',
      ':srv MODE #rust +o new',
    );
    const rust = chat.find('#RUST');
    expect(rust?.joined.peek()).toBe(true);
    expect(rust?.topic.peek()).toBe('All about Rust');
    expect([...rust!.members.peek().values()].map((m) => `${m.prefix}${m.nick}`).sort()).toEqual(['+voice', '@new', '@op', 'me']);
    const msg = rust!.lines.peek().find((l) => l.msgid === 'a1');
    expect(msg?.highlight).toBe(true);
    expect(sent).toContain('CHATHISTORY LATEST #rust * 50');
  });

  it('applies reactions, redactions and nick changes', () => {
    const { chat, feed } = fakeChat();
    feed(
      ':me!u@h JOIN #c',
      ':srv 353 me = #c :me bob',
      ':srv 366 me #c :End',
      '@msgid=m1 :bob!u@h PRIVMSG #c :hi',
      '@+draft/react=👍;+reply=m1 :me!u@h TAGMSG #c',
      ':bob!u@h NICK robert',
      ':robert!u@h REDACT #c m1',
    );
    const c = chat.find('#c')!;
    const line = c.lines.peek().find((l) => l.msgid === 'm1')!;
    expect(line.reactions['👍']).toEqual(['me']);
    expect(line.redacted).toBe(true);
    expect(c.members.peek().has('robert')).toBe(true);
  });

  it('opens queries and deduplicates history', () => {
    const { chat, feed } = fakeChat();
    feed(
      '@msgid=d1 :bob!u@h PRIVMSG me :psst',
      '@batch=h1 BATCH +h1 chathistory bob'.replace('@batch=h1 ', ''),
      '@batch=h1;msgid=d0;time=2026-01-01T09:00:00.000Z :bob!u@h PRIVMSG me :earlier',
      '@batch=h1;msgid=d1 :bob!u@h PRIVMSG me :psst',
      'BATCH -h1',
    );
    const q = chat.find('bob')!;
    expect(q.kind).toBe('query');
    expect(q.lines.peek().map((l) => l.text)).toEqual(['earlier', 'psst']);
    expect(q.historyDone.peek()).toBe(true);
  });

  it('sends multiline text as a batch', () => {
    const { chat, feed, sent } = fakeChat();
    feed(':me!u@h JOIN #c');
    chat.say(chat.find('#c')!, 'one\ntwo', 'parent');
    expect(sent.filter((s) => s.includes('BATCH'))).toHaveLength(2);
    expect(sent.find((s) => s.startsWith('@+reply=parent;+draft/reply=parent BATCH +'))).toBeTruthy();
    expect(sent.filter((s) => s.includes('PRIVMSG #c'))).toHaveLength(2);
  });
});
