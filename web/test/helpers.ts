import { IrcClient } from '../src/irc/client';
import { parse } from '../src/irc/message';
import { Chat } from '../src/state';

/** A chat whose client is fed lines directly (no socket). */
export function fakeChat(nick = 'me'): { chat: Chat; feed: (...lines: string[]) => void; sent: string[] } {
  const client = new IrcClient();
  const sent: string[] = [];
  const raw = client as unknown as {
    handle(m: unknown): void;
    caps: Set<string>;
    ws: { readyState: number; send(s: string): void } | null;
  };
  raw.ws = { readyState: 1, send: (s: string) => sent.push(s) };
  (globalThis as { WebSocket?: { OPEN: number } }).WebSocket ??= { OPEN: 1 } as never;
  for (const cap of ['message-tags', 'echo-message', 'batch', 'draft/chathistory', 'draft/read-marker', 'draft/message-redaction', 'draft/multiline', 'server-time']) {
    raw.caps.add(cap);
  }
  client.isupport.set('PREFIX', '(ov)@+');
  client.isupport.set('CHANTYPES', '#');
  client.isupport.set('CASEMAPPING', 'ascii');
  client.nick.value = nick;
  const chat = new Chat(client);
  const feed = (...lines: string[]) => {
    for (const line of lines) raw.handle(parse(line));
  };
  return { chat, feed, sent };
}
