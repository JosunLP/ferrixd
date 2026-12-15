import { describe, expect, it } from 'vitest';

import { multilineChunks } from '../src/state';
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

  it('takes reactions back with +draft/unreact', () => {
    const { chat, feed, sent } = fakeChat();
    feed(
      ':me!u@h JOIN #c',
      ':srv 353 me = #c :me bob',
      ':srv 366 me #c :End',
      '@msgid=m1 :bob!u@h PRIVMSG #c :hi',
      '@+draft/react=👍;+reply=m1 :me!u@h TAGMSG #c',
      '@+draft/react=👍;+reply=m1 :bob!u@h TAGMSG #c',
    );
    const c = chat.find('#c')!;
    // My second click on the same reaction sends an unreact.
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/unreact=👍');
    expect(sent.at(-1)).not.toContain('+draft/react=');
    feed('@+draft/unreact=👍;+reply=m1 :me!u@h TAGMSG #c');
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions['👍']).toEqual(['bob']);
    feed('@+draft/unreact=👍;+reply=m1 :bob!u@h TAGMSG #c');
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions).toEqual({});
  });

  it('takes back a reaction clicked twice before its echo', () => {
    const { chat, feed, sent } = fakeChat();
    feed(':me!u@h JOIN #c', ':srv 353 me = #c :me bob', ':srv 366 me #c :End', '@msgid=m1 :bob!u@h PRIVMSG #c :hi');
    const c = chat.find('#c')!;
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/react=👍');
    // The echo has not come back yet: the second click withdraws it.
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/unreact=👍');
    feed('@+draft/react=👍;+reply=m1 :me!u@h TAGMSG #c', '@+draft/unreact=👍;+reply=m1 :me!u@h TAGMSG #c');
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions).toEqual({});
    // Answered: the next click reacts again.
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/react=👍');
  });

  it('recognises my anonymous echoes in order when clicking fast', () => {
    const { chat, feed, sent } = fakeChat();
    feed(':me!u@h JOIN #a', ':srv 353 me = #a :me bob', ':srv 366 me #a :End', '@msgid=m1 :bob!u@h PRIVMSG #a :hi');
    const c = chat.find('#a')!;
    chat.react(c, 'm1', '👍');
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/unreact=👍');
    // Both echoes name no one; the first answers the react.
    feed('@+draft/react=👍;+reply=m1 :anonymous!anonymous@anonymous. TAGMSG #a');
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions['👍']).toEqual(['anonymous']);
    feed('@+draft/unreact=👍;+reply=m1 :anonymous!anonymous@anonymous. TAGMSG #a');
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions).toEqual({});
    // All answered: the next click reacts, and its echo is mine to undo.
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/react=👍');
    feed('@+draft/react=👍;+reply=m1 :anonymous!anonymous@anonymous. TAGMSG #a');
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/unreact=👍');
  });

  it('forgets a reaction toggle the server refused', () => {
    const { chat, feed, sent } = fakeChat();
    feed('@msgid=q1 :bob!u@h PRIVMSG me :hi');
    const q = chat.find('bob')!;
    chat.react(q, 'q1', '👍');
    expect(sent.at(-1)).toContain('+draft/react=👍');
    // bob left: no echo will come; the next click reacts again.
    feed(':srv 401 me bob :No such nick/channel');
    chat.react(q, 'q1', '👍');
    expect(sent.at(-1)).toContain('+draft/react=👍');
  });

  it('moves my reactions in a channel I left when I change nick', () => {
    const { chat, feed } = fakeChat();
    feed(
      ':me!u@h JOIN #c',
      ':srv 353 me = #c :me bob',
      ':srv 366 me #c :End',
      '@msgid=m1 :bob!u@h PRIVMSG #c :hi',
      '@+draft/react=👍;+reply=m1 :me!u@h TAGMSG #c',
      ':me!u@h PART #c',
      ':me!u@h NICK myself',
    );
    const c = chat.find('#c')!;
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions['👍']).toEqual(['myself']);
  });

  it('toggles a reaction without echo-message', () => {
    const { chat, feed, sent } = fakeChat();
    (chat.client as unknown as { caps: Set<string> }).caps.delete('echo-message');
    feed(':me!u@h JOIN #c', ':srv 353 me = #c :me bob', ':srv 366 me #c :End', '@msgid=m1 :bob!u@h PRIVMSG #c :hi');
    const c = chat.find('#c')!;
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/react=👍');
    // Shown at once, so the second click takes it back.
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions['👍']).toEqual(['me']);
    chat.react(c, 'm1', '👍');
    expect(sent.at(-1)).toContain('+draft/unreact=👍');
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions).toEqual({});
  });

  it('takes reactions back under the server case mapping', () => {
    const { chat, feed } = fakeChat();
    feed(
      ':srv 005 me CASEMAPPING=rfc1459 :are supported',
      ':me!u@h JOIN #c',
      ':srv 353 me = #c :me bob',
      ':srv 366 me #c :End',
      '@msgid=m1 :bob!u@h PRIVMSG #c :hi',
      '@+draft/react=👍;+reply=m1 :[x]!u@h TAGMSG #c',
      '@+draft/unreact=👍;+reply=m1 :{x}!u@h TAGMSG #c',
    );
    const c = chat.find('#c')!;
    expect(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions).toEqual({});
  });

  it('treats inherited names as ordinary reactions', () => {
    const { chat, feed } = fakeChat();
    feed(':me!u@h JOIN #c', ':srv 353 me = #c :me bob', ':srv 366 me #c :End', '@msgid=m1 :bob!u@h PRIVMSG #c :hi');
    const c = chat.find('#c')!;
    for (const name of ['constructor', 'toString', '__proto__']) {
      feed(`@+draft/react=${name};+reply=m1 :bob!u@h TAGMSG #c`);
      expect(Object.hasOwn(c.lines.peek().find((l) => l.msgid === 'm1')!.reactions, name)).toBe(true);
      feed(`@+draft/unreact=${name};+reply=m1 :bob!u@h TAGMSG #c`);
      feed(`@+draft/unreact=${name};+reply=m1 :bob!u@h TAGMSG #c`);
    }
    const line = c.lines.peek().find((l) => l.msgid === 'm1')!;
    expect(Object.keys(line.reactions)).toEqual([]);
    expect(Object.getPrototypeOf(line.reactions)).toBe(Object.prototype);
  });

  it('handles netsplit and netjoin batches line by line', () => {
    const { chat, feed } = fakeChat();
    feed(':me!u@h JOIN #c', ':srv 353 me = #c :me bob dan', ':srv 366 me #c :End');
    const c = chat.find('#c')!;
    feed(
      ':srv BATCH +s1 netsplit *.net *.split',
      '@batch=s1 :bob!u@h QUIT :*.net *.split',
      '@batch=s1 :dan!u@h QUIT :*.net *.split',
      ':srv BATCH -s1',
    );
    expect([...c.members.peek().keys()]).toEqual(['me']);
    feed(':srv BATCH +j1 netjoin *.net *.join', '@batch=j1 :bob!u@h JOIN #c', ':srv BATCH -j1');
    expect(c.members.peek().has('bob')).toBe(true);
  });

  it('keeps my reaction mine across a nick change', () => {
    const { chat, feed } = fakeChat();
    feed(':me!u@h JOIN #c', ':srv 353 me = #c :me', ':srv 366 me #c :End');
    const c = chat.find('#c')!;
    feed('@msgid=m9 :bob!u@h PRIVMSG #c :hi', '@+draft/react=👍;+draft/reply=m9 :me!u@h TAGMSG #c', ':me!u@h NICK newme');
    const line = c.lines.peek().find((l) => l.msgid === 'm9')!;
    expect(line.reactions['👍']).toEqual(['newme']);
  });

  it('keeps my reaction mine in a query across a nick change', () => {
    const { chat, feed } = fakeChat();
    feed('@msgid=q1 :bob!u@h PRIVMSG me :hi', '@+draft/react=👍;+draft/reply=q1 :me!u@h TAGMSG bob', ':me!u@h NICK newme');
    const q = chat.find('bob')!;
    const line = q.lines.peek().find((l) => l.msgid === 'q1')!;
    expect(line.reactions['👍']).toEqual(['newme']);
  });

  it('applies a KICK inside a netjoin span after the JOIN, not before', () => {
    const { chat, feed } = fakeChat();
    feed(':me!u@h JOIN #c', ':srv 353 me = #c :@me', ':srv 366 me #c :End');
    const c = chat.find('#c')!;
    feed(':srv BATCH +j2 netjoin *.net *.join', '@batch=j2 :bob!u@h JOIN #c', ':me!u@h KICK #c bob :bye', ':srv BATCH -j2');
    expect(c.members.peek().has('bob')).toBe(false);
  });

  it('reads ISUPPORT from a draft/isupport batch', () => {
    const { chat, feed } = fakeChat();
    feed(':srv BATCH +i1 draft/isupport', '@batch=i1 :srv 005 me NETWORK=Example NICKLEN=30 :are supported', ':srv BATCH -i1');
    expect(chat.client.isupport.get('NETWORK')).toBe('Example');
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

  it("splits a text longer than the server's multiline limits into several batches", () => {
    const { chat, feed, sent } = fakeChat();
    chat.client.available.set('draft/multiline', 'max-bytes=4096,max-lines=100');
    chat.client.isupport.set('ferrix.chat/MULTILINE-COST', '0.1');
    feed(':me!u@h JOIN #c');
    // 36 lines of 210 bytes: 7595 bytes, more than one batch may hold.
    const lines = Array.from({ length: 36 }, (_, i) => `${i}`.padEnd(210, 'x'));
    chat.say(chat.find('#c')!, lines.join('\n'));
    const opens = sent.filter((l) => / BATCH \+/.test(` ${l}`));
    expect(opens).toHaveLength(2);
    // Every line once, in order, and each batch within the limit.
    const batches = new Map<string, string[]>();
    for (const line of sent) {
      const m = /^@batch=(\S+) PRIVMSG #c :?(.*)$/.exec(line);
      if (m) batches.set(m[1]!, [...(batches.get(m[1]!) ?? []), m[2]!]);
    }
    expect([...batches.values()].flat()).toEqual(lines);
    for (const batch of batches.values()) expect(batch.join('\n').length).toBeLessThanOrEqual(4096);
  });
});

describe('multiline chunks', () => {
  it('sends a line too long for a batch on its own, outside any batch', () => {
    const { chat, feed, sent } = fakeChat();
    chat.client.available.set('draft/multiline', 'max-bytes=100,max-lines=100');
    chat.client.isupport.set('ferrix.chat/MULTILINE-COST', '0.1');
    feed(':me!u@h JOIN #c');
    const long = 'y'.repeat(150);
    chat.say(chat.find('#c')!, `a\nb\n${long}\nc\nd`);
    const out = sent.filter((l) => l.includes('BATCH') || l.includes('PRIVMSG'));
    // The long line goes untagged, between two batches.
    expect(out.find((l) => l.endsWith(long))).toBe(`PRIVMSG #c ${long}`);
    expect(out.filter((l) => / BATCH \+/.test(` ${l}`))).toHaveLength(2);
  });

  it('counts bytes (with the line breaks between lines) and lines', () => {
    expect(multilineChunks(['ab', 'cd', 'ef'], { maxBytes: 5, maxLines: 10 })).toEqual([['ab', 'cd'], ['ef']]);
    expect(multilineChunks(['ä', 'ö'], { maxBytes: 4, maxLines: 10 })).toEqual([['ä'], ['ö']]);
    expect(multilineChunks(['a', 'b', 'c'], { maxBytes: 100, maxLines: 2 })).toEqual([['a', 'b'], ['c']]);
    // A line over the limit goes alone.
    expect(multilineChunks(['a', 'toolong', 'b'], { maxBytes: 3, maxLines: 10 })).toEqual([['a'], ['toolong'], ['b']]);
  });
});

describe('rejoin', () => {
  it('joins saved channels in comma-separated batches', () => {
    const names = Array.from({ length: 60 }, (_, i) => `#kanäle-größe-ü-${i}`);
    localStorage.setItem('ferrix.channels', JSON.stringify(names));
    try {
      const { feed, sent } = fakeChat();
      feed(':srv 001 me :Welcome');
      const joins = sent.filter((l) => l.startsWith('JOIN '));
      expect(joins.length).toBeGreaterThan(1);
      expect(joins.length).toBeLessThan(10);
      for (const line of joins) expect(new TextEncoder().encode(line).length).toBeLessThanOrEqual(400);
      expect(joins.flatMap((l) => l.slice(5).split(','))).toEqual(names);
    } finally {
      localStorage.removeItem('ferrix.channels');
    }
  });
});
