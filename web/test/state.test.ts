import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { type Batch, joinMultiline } from '../src/irc/client';
import { parse } from '../src/irc/message';
import { multilineChunks } from '../src/state';
import { styleRuns } from '../src/ui/format';
import { fakeChat } from './helpers';

const bytes = (s: string) => new TextEncoder().encode(s).length;

/** The bytes a batch's lines count against `max-bytes`: their text, and a
 * line feed between them except before a concat line. */
const batchBytes = (lines: { params: string[]; tags: Record<string, string | undefined> }[]): number =>
  lines.reduce((sum, m, i) => sum + new TextEncoder().encode(m.params[1]!).length + (i && !('draft/multiline-concat' in m.tags) ? 1 : 0), 0);

/** The messages a receiver sees for what was sent (multiline batches joined). */
function received(sent: string[]): string[] {
  const out: string[] = [];
  const open = new Map<string, Batch>();
  for (const line of sent) {
    const m = parse(line)!;
    if (m.command === 'BATCH') {
      const ref = m.params[0]!;
      if (ref.startsWith('+')) open.set(ref.slice(1), { type: m.params[1]!, params: m.params.slice(2), tags: m.tags, messages: [] });
      else {
        out.push(joinMultiline(open.get(ref.slice(1))!).params[1]!);
        open.delete(ref.slice(1));
      }
    } else if (m.command === 'PRIVMSG') {
      if (m.tags.batch) open.get(m.tags.batch)!.messages.push(m);
      else out.push(m.params[1]!);
    }
  }
  return out;
}

/** Every PRIVMSG as the server relays it (`:nick!user@host …` CRLF) fits 512 bytes. */
function expectFits(sent: string[], mask = 'me!u@h'): void {
  for (const line of sent) {
    const m = parse(line)!;
    if (m.command !== 'PRIVMSG') continue;
    expect(bytes(`:${mask} PRIVMSG ${m.params[0]} :${m.params[1]}\r\n`)).toBeLessThanOrEqual(512);
  }
}

const privmsgs = (sent: string[]) => sent.map((l) => parse(l)!).filter((m) => m.command === 'PRIVMSG');
const loneSurrogate = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** A chat in #c, with or without multiline. */
function inChannel(multiline: boolean) {
  const fake = fakeChat();
  const raw = fake.chat.client as unknown as { caps: Set<string> };
  if (!multiline) raw.caps.delete('draft/multiline');
  else fake.chat.client.available.set('draft/multiline', 'max-bytes=4096,max-lines=100');
  fake.feed(':me!u@h JOIN #c');
  fake.sent.length = 0;
  return { ...fake, c: fake.chat.find('#c')! };
}

const words = (n: number) => Array.from({ length: n }, (_, i) => `word${i}`).join(' ');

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

  it('joins a multiline message nested in history and redacts it by its batch msgid', () => {
    const { chat, feed } = fakeChat();
    feed(
      ':me!u@h JOIN #c',
      ':srv BATCH +h1 chathistory #c',
      '@batch=h1;time=2026-01-01T09:00:00.000Z;msgid=m1 :bob!u@h BATCH +ml draft/multiline #c',
      '@batch=ml :bob!u@h PRIVMSG #c :| A | B |',
      '@batch=ml :bob!u@h PRIVMSG #c :|---|---|',
      '@batch=ml :bob!u@h PRIVMSG #c :| 1 | 2',
      '@batch=ml;draft/multiline-concat :bob!u@h PRIVMSG #c : |',
      '@batch=h1 :bob!u@h BATCH -ml',
      '@batch=h1;msgid=m2 :bob!u@h PRIVMSG #c :after',
      ':srv BATCH -h1',
    );
    const lines = chat.find('#c')!.lines.peek().filter((l) => l.kind === 'privmsg');
    expect(lines.map((l) => [l.msgid, l.text])).toEqual([
      ['m1', '| A | B |\n|---|---|\n| 1 | 2 |'],
      ['m2', 'after'],
    ]);
    feed('@msgid=r1 :bob!u@h REDACT #c m1');
    expect(chat.find('#c')!.lines.peek().find((l) => l.msgid === 'm1')?.redacted).toBe(true);
  });

  it('sends multiline text as a batch', () => {
    const { chat, feed, sent } = fakeChat();
    feed(':me!u@h JOIN #c');
    chat.say(chat.find('#c')!, 'one\ntwo', 'parent');
    expect(sent.filter((s) => s.includes('BATCH'))).toHaveLength(2);
    expect(sent.find((s) => s.startsWith('@+reply=parent;+draft/reply=parent BATCH +'))).toBeTruthy();
    expect(sent.filter((s) => s.includes('PRIVMSG #c'))).toHaveLength(2);
  });
  describe('long lines', () => {
    // Long texts are many lines: let the send bucket pass them all.
    beforeEach(() => vi.useFakeTimers());
    afterEach(() => vi.useRealTimers());
    const say = (chat: ReturnType<typeof fakeChat>['chat'], ...args: Parameters<ReturnType<typeof fakeChat>['chat']['say']>) => {
      chat.say(...args);
      vi.advanceTimersByTime(60_000);
    };

    it('cuts a long line into messages at spaces without multiline', () => {
      const { chat, sent, c } = inChannel(false);
      const text = words(300);
      say(chat, c, text);
      expect(sent.some((l) => l.includes('BATCH'))).toBe(false);
      const msgs = privmsgs(sent).map((m) => m.params[1]!);
      expect(msgs.length).toBeGreaterThan(1);
      expect(msgs.join('')).toBe(text);
      for (const m of msgs.slice(0, -1)) expect(m.endsWith(' ')).toBe(true);
      expectFits(sent);
    });

    it('cuts a long line inside a multi-line message without multiline', () => {
      const { chat, sent, c } = inChannel(false);
      const long = words(200);
      say(chat, c, `first\n${long}\nlast`);
      const msgs = privmsgs(sent).map((m) => m.params[1]!);
      expect(msgs[0]).toBe('first');
      expect(msgs.at(-1)).toBe('last');
      expect(msgs.slice(1, -1).join('')).toBe(long);
      expect(msgs.length).toBeGreaterThan(3);
      expectFits(sent);
    });

    it('carries formatting into the next line, a message of its own without multiline', () => {
      const { chat, sent, c } = inChannel(false);
      say(chat, c, '\x02bold\nstill bold\x02 plain\nplain');
      expect(privmsgs(sent).map((m) => m.params[1])).toEqual(['\x02bold', '\x02still bold\x02 plain', 'plain']);
    });

    it('sends a long line as concat pieces of one multiline batch', () => {
      const { chat, sent, c } = inChannel(true);
      const text = words(300);
      say(chat, c, text, 'parent');
      expect(sent.filter((l) => l.includes('BATCH'))).toHaveLength(2);
      expect(parse(sent[0]!)!.tags['+reply']).toBe('parent');
      const msgs = privmsgs(sent);
      expect(msgs.length).toBeGreaterThan(1);
      expect('draft/multiline-concat' in msgs[0]!.tags).toBe(false);
      for (const m of msgs.slice(1)) expect('draft/multiline-concat' in m.tags).toBe(true);
      expect(received(sent)).toEqual([text]);
      expectFits(sent);
    });

    it('concatenates only within a long line of a multi-line message', () => {
      const { chat, sent, c } = inChannel(true);
      const long = words(200);
      const text = `first\n${long}\n\nlast`;
      say(chat, c, text);
      const concat = privmsgs(sent).map((m) => 'draft/multiline-concat' in m.tags);
      expect(concat[0]).toBe(false);
      expect(concat[1]).toBe(false);
      expect(concat.slice(-2)).toEqual([false, false]);
      expect(concat.slice(2, -2).every(Boolean)).toBe(true);
      expect(received(sent)).toEqual([text.replace('\n\n', '\n \n')]);
      expectFits(sent);
    });

    it('keeps the batch within max-bytes and max-lines', () => {
      const { chat, sent, c } = inChannel(true);
      chat.client.available.set('draft/multiline', 'max-bytes=1000,max-lines=3');
      const lines = [words(300), 'a', 'b', 'c', 'd'];
      say(chat, c, lines.join('\n'));
      let open: string[] = [];
      for (const line of sent) {
        const m = parse(line)!;
        if (m.command === 'BATCH' && m.params[0]!.startsWith('+')) open = [];
        else if (m.command === 'PRIVMSG' && m.tags.batch) {
          open.push(('draft/multiline-concat' in m.tags || !open.length ? '' : '\n') + m.params[1]);
          expect(open.length).toBeLessThanOrEqual(3);
          expect(bytes(open.join(''))).toBeLessThanOrEqual(1000);
        }
      }
      expect(sent.filter((l) => l.startsWith('BATCH +')).length).toBeGreaterThan(1);
      // A batch boundary inside the long line starts a new message there.
      expect(received(sent).join('').replace(/\n/g, '')).toBe(lines.join(''));
      expectFits(sent);
    });

    it('cuts multibyte text on code point boundaries', () => {
      for (const multiline of [false, true]) {
        const { chat, sent, c } = inChannel(multiline);
        const text = 'é😀漢'.repeat(200);
        say(chat, c, text);
        const msgs = privmsgs(sent).map((m) => m.params[1]!);
        expect(msgs.length).toBeGreaterThan(1);
        for (const m of msgs) expect(loneSurrogate.test(m)).toBe(false);
        expect(msgs.join('')).toBe(text);
        expect(received(sent)).toEqual(multiline ? [text] : msgs);
        expectFits(sent);
      }
    });

    it('never cuts inside a formatting code', () => {
      const { chat, sent, c } = inChannel(false);
      const text = '\x0312,04x\x02'.repeat(150);
      say(chat, c, text);
      const msgs = privmsgs(sent).map((m) => m.params[1]!);
      expect(msgs.length).toBeGreaterThan(1);
      // Each later message restores the formatting, then goes on where the
      // previous one stopped: at a code or a letter, never mid-code.
      const rests = msgs.map((m, i) => (i ? m.replace(/^\x02?\x0312,04/, '') : m));
      expect(rests.join('')).toBe(text);
      for (const rest of rests.slice(1)) expect(rest).toMatch(/^[\x03x\x02]/);
      expectFits(sent);
    });

    it('restores the formatting at the start of each later message', () => {
      const { chat, sent, c } = inChannel(false);
      const text = `plain \x02bold \x1d\x0304red ${words(150)}`;
      say(chat, c, text);
      const msgs = privmsgs(sent).map((m) => m.params[1]!);
      expect(msgs.length).toBeGreaterThan(1);
      for (const m of msgs.slice(1)) expect(m.startsWith('\x02\x1d\x0304')).toBe(true);
      expect(msgs.map((m, i) => (i ? m.slice(5) : m)).join('')).toBe(text);
      expectFits(sent);
      // Rejoined multiline pieces carry nothing extra.
      const ml = inChannel(true);
      say(ml.chat, ml.c, text);
      expect(received(ml.sent)).toEqual([text]);
    });

    it('starts a /me piece after a reset without formatting', () => {
      const { chat, sent, c } = inChannel(false);
      const text = `\x02bold\x0f ${words(150)}`;
      say(chat, c, `/me ${text}`);
      const msgs = privmsgs(sent).map((m) => m.params[1]!.slice(8, -1));
      expect(msgs.length).toBeGreaterThan(1);
      expect(msgs.join('')).toBe(text);
      expectFits(sent);
    });

    it('sends a long /me as whole CTCP ACTIONs', () => {
      for (const multiline of [false, true]) {
        const { chat, sent, c } = inChannel(multiline);
        const text = words(300);
        say(chat, c, `/me ${text}`);
        expect(sent.some((l) => l.includes('BATCH'))).toBe(false);
        const msgs = privmsgs(sent).map((m) => m.params[1]!);
        expect(msgs.length).toBeGreaterThan(1);
        for (const m of msgs) expect(m).toMatch(/^\x01ACTION [^\x01]+\x01$/);
        expect(msgs.map((m) => m.slice(8, -1)).join('')).toBe(text);
        expectFits(sent);
      }
    });

    it('drops a carriage return from a /me', () => {
      const { chat, sent, c } = inChannel(false);
      say(chat, c, '/me waves\r');
      expect(privmsgs(sent).map((m) => m.params[1])).toEqual(['\x01ACTION waves\x01']);
    });

    it('sizes the prefix from CHGHOST, or assumes a long one', () => {
      const unknown = fakeChat();
      (unknown.chat.client as unknown as { caps: Set<string> }).caps.delete('draft/multiline');
      say(unknown.chat, unknown.chat.buffer('#c', 'channel'), words(300));
      expectFits(unknown.sent, `me!~${'u'.repeat(10)}@${'h'.repeat(253)}`);

      const visible = fakeChat();
      visible.feed(':srv 396 me ~web@cloaked.example :is now your displayed host');
      expect([visible.chat.client.user, visible.chat.client.host]).toEqual(['~web', 'cloaked.example']);
      visible.feed(':srv 396 me other.example :is now your displayed host');
      expect([visible.chat.client.user, visible.chat.client.host]).toEqual(['~web', 'other.example']);

      const welcomed = fakeChat();
      welcomed.feed(':srv 001 me :Welcome to the Test Network, me!~web@203.0.113.9');
      expect([welcomed.chat.client.user, welcomed.chat.client.host]).toEqual(['~web', '203.0.113.9']);

      const { chat, sent, c, feed } = inChannel(false);
      const host = 'a-rather-long-virtual-host.example.users.network.test';
      feed(`:me!u@h CHGHOST ident ${host}`);
      sent.length = 0;
      say(chat, c, words(300));
      expectFits(sent, `me!ident@${host}`);
      expect(privmsgs(sent).some((m) => bytes(`:me!ident@${host} PRIVMSG #c :${m.params[1]}\r\n`) > 500)).toBe(true);
    });

    describe('a longer prefix while lines wait for the send bucket', () => {
      const host = `cloak-${'h'.repeat(120)}.example`;
      const mask = `me!ident@${host}`;
      /** Say `text` with only the burst going out, then change our host. */
      const sayThenChghost = (multiline: boolean, text: string) => {
        const fake = inChannel(multiline);
        fake.chat.say(fake.c, text);
        const before = fake.sent.length;
        fake.feed(`:me!u@h CHGHOST ident ${host}`);
        vi.advanceTimersByTime(60_000);
        return { ...fake, before };
      };

      it('cuts the waiting messages again', () => {
        const text = words(2000);
        const { sent, before } = sayThenChghost(false, text);
        expect(before).toBeLessThan(sent.length - 1);
        expect(privmsgs(sent).map((m) => m.params[1]).join('')).toBe(text);
        expectFits(sent.slice(before), mask);
      });

      it('cuts a waiting batch line into concat lines', () => {
        const text = words(2000);
        const { sent, before } = sayThenChghost(true, text);
        expect(received(sent).join('')).toBe(text);
        expectFits(sent.slice(before), mask);
        // Without the new host the same text takes fewer lines.
        const plain = inChannel(true);
        say(plain.chat, plain.c, text);
        expect(privmsgs(sent).length).toBeGreaterThan(privmsgs(plain.sent).length);
      });

      it('cuts a waiting /me into whole ACTIONs', () => {
        const text = words(2000);
        const { sent, before } = sayThenChghost(false, `/me ${text}`);
        const msgs = privmsgs(sent).map((m) => m.params[1]!);
        expect(msgs.every((m) => /^\x01ACTION [^\x01]*\x01$/.test(m))).toBe(true);
        expect(msgs.map((m) => m.slice(8, -1)).join('')).toBe(text);
        expectFits(sent.slice(before), mask);
      });

      it('closes a full batch and carries the rest in a new one', () => {
        const fake = inChannel(true);
        // As many lines as the batch may hold: none to spare for cutting.
        fake.chat.client.available.set('draft/multiline', 'max-bytes=40000,max-lines=30');
        const text = words(2600);
        fake.chat.say(fake.c, text, 'parent');
        const before = fake.sent.length;
        fake.feed(`:me!u@h CHGHOST ident ${host}`);
        vi.advanceTimersByTime(60_000);
        const { sent } = fake;
        // Every line is in a batch that was opened (with the reply tag) and
        // closed, and none holds more than max-lines.
        const opens = sent.map((l) => parse(l)!).filter((m) => m.command === 'BATCH' && m.params[0]!.startsWith('+'));
        expect(opens.length).toBeGreaterThan(1);
        for (const open of opens) expect(open.tags['+reply']).toBe('parent');
        const batches = new Map<string, number>();
        for (const m of privmsgs(sent)) batches.set(m.tags.batch!, (batches.get(m.tags.batch!) ?? 0) + 1);
        expect([...batches.keys()].sort()).toEqual(opens.map((m) => m.params[0]!.slice(1)).sort());
        for (const n of batches.values()) expect(n).toBeLessThanOrEqual(30);
        // Nothing of the text is lost, and the batches start with no concat line.
        expect(received(sent).join('')).toBe(text);
        expectFits(sent.slice(before), mask);
        for (const ref of batches.keys()) expect('draft/multiline-concat' in privmsgs(sent).find((m) => m.tags.batch === ref)!.tags).toBe(false);
      });

      it('starts the new batch with the formatting in effect where it was cut', () => {
        const fake = inChannel(true);
        fake.chat.client.available.set('draft/multiline', 'max-bytes=40000,max-lines=30');
        const text = `\x02\x0304${words(2600)}`;
        fake.chat.say(fake.c, text);
        const before = fake.sent.length;
        fake.feed(`:me!u@h CHGHOST ident ${host}`);
        vi.advanceTimersByTime(60_000);
        const lines = privmsgs(fake.sent);
        const refs = [...new Set(lines.map((m) => m.tags.batch!))];
        expect(refs.length).toBeGreaterThan(1);
        // Every batch, a message of its own, is bold and red from its start.
        for (const ref of refs) expect(lines.find((m) => m.tags.batch === ref)!.params[1]!.startsWith('\x02\x0304')).toBe(true);
        const restored = lines.map((m, i) => (i && m.tags.batch !== lines[i - 1]!.tags.batch ? m.params[1]!.slice(4) : m.params[1]!));
        expect(restored.join('')).toBe(text);
        expectFits(fake.sent.slice(before), mask);
        // And every batch within max-bytes, restore codes included.
        for (const ref of refs) expect(batchBytes(lines.filter((m) => m.tags.batch === ref))).toBeLessThanOrEqual(40000);
      });

      it('keeps a moved line formatted when it is cut and moved again', () => {
        const fake = inChannel(true);
        // Two lines a batch: a cut takes the batch over and moves lines on.
        fake.chat.client.available.set('draft/multiline', 'max-bytes=4096,max-lines=2');
        // The send bucket is used up: the message waits.
        for (let i = 0; i < 20; i++) fake.chat.client.send('PING', [`${i}`]);
        fake.chat.say(fake.c, `\x02${'b'.repeat(300)}\n${'x'.repeat(480)}`);
        // A host (and nick) long enough to leave less than half the room:
        // the moved line, with its restore code, is cut in three and its
        // last piece moved again.
        const long = Array.from({ length: 4 }, () => 'h'.repeat(62)).join('.');
        fake.feed(`:me!u@h CHGHOST ident ${long}`);
        // And a longer nick on top.
        const nick = `me${'e'.repeat(28)}`;
        fake.feed(`:me!ident@${long} NICK ${nick}`);
        vi.advanceTimersByTime(120_000);
        // Each batch as its receiver reads it: every x is bold.
        const messages = new Map<string, string>();
        for (const m of privmsgs(fake.sent)) {
          const ref = m.tags.batch!;
          const before = messages.get(ref);
          messages.set(ref, before === undefined ? m.params[1]! : before + ('draft/multiline-concat' in m.tags ? '' : '\n') + m.params[1]!);
        }
        expect(messages.size).toBeGreaterThan(2);
        expect([...messages.values()].join('').replaceAll(/[^x]/g, '')).toHaveLength(480);
        for (const text of messages.values()) for (const run of styleRuns(text)) if (run.text.includes('x')) expect(run.style.bold).toBe(true);
        expectFits(fake.sent.filter((l) => !/^(?:PING|BATCH)/.test(l)).slice(1), `${nick}!ident@${long}`);
      });

      it('does not read a colour code across a line feed when restoring', () => {
        const fake = inChannel(true);
        fake.chat.client.available.set('draft/multiline', 'max-bytes=40000,max-lines=30');
        // A bare colour code ends the line: the next one starts with the text "04".
        fake.chat.say(fake.c, `\x03\n04 ${words(2600)}`);
        fake.feed(`:me!u@h CHGHOST ident ${host}`);
        vi.advanceTimersByTime(60_000);
        const lines = privmsgs(fake.sent);
        const refs = [...new Set(lines.map((m) => m.tags.batch!))];
        expect(refs.length).toBeGreaterThan(1);
        // No formatting is in effect where a batch was cut: nothing to restore.
        for (const ref of refs.slice(1)) expect(lines.find((m) => m.tags.batch === ref)!.params[1]).not.toMatch(/^\x03/);
      });
    });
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
  it('cuts a line too long for a batch into concat pieces that fit', () => {
    const { chat, feed, sent } = fakeChat();
    chat.client.available.set('draft/multiline', 'max-bytes=100,max-lines=100');
    chat.client.isupport.set('ferrix.chat/MULTILINE-COST', '0.1');
    feed(':me!u@h JOIN #c');
    const long = 'y'.repeat(150);
    chat.say(chat.find('#c')!, `a\nb\n${long}\nc\nd`);
    const open = new Map<string, string>();
    for (const line of sent) {
      const m = parse(line)!;
      if (m.command === 'BATCH' && m.params[0]!.startsWith('+')) open.set(m.params[0]!.slice(1), '');
      else if (m.command === 'PRIVMSG' && m.tags.batch) {
        const text = open.get(m.tags.batch)!;
        open.set(m.tags.batch, text + (text && !('draft/multiline-concat' in m.tags) ? '\n' : '') + m.params[1]);
      }
    }
    for (const text of open.values()) expect(bytes(text)).toBeLessThanOrEqual(100);
    // The text is all there; only the batch limit breaks the long line.
    expect(received(sent).join('\n').replace(/y\ny/, 'yy')).toBe(`a\nb\n${long}\nc\nd`);
  });

  it('marks no batch as starting with a concat piece', () => {
    const pieces = [
      { text: 'aaa', concat: false },
      { text: 'bbb', concat: true },
      { text: 'ccc', concat: true },
    ];
    expect(multilineChunks(pieces, { maxBytes: 6, maxLines: 10 })).toEqual([
      [pieces[0], pieces[1]],
      [{ text: 'ccc', concat: false }],
    ]);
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
