/**
 * The chat model: buffers (server, channels, queries) with their lines,
 * members, topic, unread state and typing indicators, kept in bQuery
 * signals and driven by an {@link IrcClient}.
 */

import { batch, effect, signal, type Signal } from '@bquery/bquery/reactive';

import { CALL_FAIL_CODES } from './calls/codes';
import type { Batch, IrcClient } from './irc/client';
import { type Message, formatTime, parseTime } from './irc/message';
import { ACTION_OVERHEAD, type MultilinePiece, multilinePieces, splitStandalone, textBudget } from './irc/split';
import { Profiles } from './profiles';
import { VOICE_TAG, type VoiceMeta, decodeVoice } from './voice';

/** Numerics kept out of the server buffer: machine-readable lines (004
 * server modes, 005 ISUPPORT) and replies other views show (names, channel
 * modes, creation and topic times). */
const QUIET_NUMERICS = new Set([4, 5, 324, 329, 333, 353, 366]);
/** Numerics shown by their text alone (their counts are in it). */
const TEXT_ONLY = new Set([265, 266]);

export type LineKind =
  | 'privmsg'
  | 'notice'
  | 'action'
  | 'join'
  | 'part'
  | 'quit'
  | 'kick'
  | 'nick'
  | 'topic'
  | 'mode'
  | 'info'
  | 'error';

export interface Line {
  /** Stable key: msgid, or a local id. */
  key: string;
  msgid?: string;
  time: number;
  kind: LineKind;
  nick: string;
  account?: string;
  text: string;
  self: boolean;
  highlight: boolean;
  replyTo?: string;
  reactions: Record<string, string[]>;
  redacted: boolean;
  /** A voice message's duration and waveform (`+ferrix.chat/voice`). */
  voice?: VoiceMeta;
}

export interface Member {
  nick: string;
  prefix: string;
  away: boolean;
  account?: string;
}

export type BufferKind = 'server' | 'channel' | 'query';

/** Most lines kept per buffer. */
export const MAX_LINES = 1000;
/** Lines asked for per history request. */
export const HISTORY_PAGE = 50;
const TYPING_MS = 6000;

let localSeq = 0;
const localKey = () => `local-${++localSeq}`;

export class Buffer {
  readonly name: Signal<string>;
  readonly lines = signal<Line[]>([]);
  readonly members = signal<Map<string, Member>>(new Map());
  readonly topic = signal('');
  readonly unread = signal(0);
  readonly highlights = signal(0);
  readonly typing = signal<string[]>([]);
  readonly joined = signal(false);
  readonly historyDone = signal(false);
  readonly loadingHistory = signal(false);
  readonly readMarker = signal(0);
  private readonly typingTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor(
    name: string,
    readonly kind: BufferKind,
  ) {
    this.name = signal(name);
  }

  /** Merge lines in, deduplicating by msgid and keeping time order. */
  add(lines: Line[], countUnread: boolean): void {
    if (!lines.length) return;
    const current = this.lines.peek();
    const known = new Set(current.map((l) => l.msgid).filter(Boolean));
    const fresh = lines.filter((l) => !l.msgid || !known.has(l.msgid));
    if (!fresh.length) return;
    const merged = [...current, ...fresh];
    const needsSort = fresh.some((l, i) => (i === 0 ? (current.at(-1)?.time ?? 0) : (fresh[i - 1]?.time ?? 0)) > l.time);
    if (needsSort) merged.sort((a, b) => a.time - b.time);
    batch(() => {
      this.lines.value = merged.slice(-MAX_LINES);
      if (countUnread) {
        const marker = this.readMarker.peek();
        const counted = fresh.filter((l) => !l.self && l.time > marker && isMessage(l.kind));
        this.unread.value += counted.length;
        this.highlights.value += counted.filter((l) => l.highlight).length;
      }
    });
  }

  update(key: string, fn: (line: Line) => Line): void {
    this.lines.value = this.lines.peek().map((l) => (l.msgid === key || l.key === key ? fn(l) : l));
  }

  setTyping(nick: string, active: boolean): void {
    clearTimeout(this.typingTimers.get(nick));
    const others = this.typing.peek().filter((n) => n !== nick);
    if (active) {
      this.typing.value = [...others, nick];
      this.typingTimers.set(
        nick,
        setTimeout(() => this.setTyping(nick, false), TYPING_MS),
      );
    } else {
      this.typing.value = others;
    }
  }

  setMembers(fn: (members: Map<string, Member>) => void): void {
    const next = new Map(this.members.peek());
    fn(next);
    this.members.value = next;
  }

  markRead(time: number): void {
    batch(() => {
      if (time > this.readMarker.peek()) this.readMarker.value = time;
      this.unread.value = 0;
      this.highlights.value = 0;
    });
  }
}

export function isMessage(kind: LineKind): boolean {
  return kind === 'privmsg' || kind === 'notice' || kind === 'action';
}

export interface Toast {
  id: number;
  kind: 'info' | 'error';
  text: string;
}

export class Chat {
  readonly buffers = signal<Buffer[]>([]);
  readonly active = signal<string>('');
  readonly toasts = signal<Toast[]>([]);
  /** Called with (buffer, line) for messages that should notify. */
  onNotify: ((buffer: Buffer, line: Line) => void) | null = null;
  private readonly byKey = new Map<string, Buffer>();
  /** A channel we asked to join and should focus once joined. */
  private pendingFocus: string | null = null;
  private pendingNames = new Map<string, Map<string, Member>>();
  private toastSeq = 0;
  readonly server: Buffer;
  /** Everyone's profiles (`draft/metadata-2`). */
  readonly profiles: Profiles;

  /** Reaction toggles sent but not answered yet, by buffer, message and
   * emoji: the state each one asked for, so a second click before the echo
   * takes the first one back instead of repeating it. */
  private readonly pendingReacts = new Map<string, { want: boolean; id: number; timer: ReturnType<typeof setTimeout> }>();
  /** The toggles sent and not yet echoed, per reaction, oldest first: an
   * echo answers the oldest (echoes come in the order the sends went). */
  private readonly sentReacts = new Map<string, { want: boolean; id: number }[]>();
  private nextReactId = 0;
  private nextBatchRef = 0;
  /** Reactions this client knows to be its own (acknowledged by the
   * server), by buffer, message and emoji: an anonymous channel's echo does
   * not name me, so my nick in the list cannot tell. */
  private readonly ownReacts = new Set<string>();
  /** When each reaction was seen and when each member joined (a running
   * count), so a rename moves only the reactions of the member's own
   * membership, never those of an earlier holder of the nick. */
  private reactSeq = 0;
  private readonly reactSeen = new Map<string, number>();
  private readonly joinSeen = new Map<string, number>();

  constructor(readonly client: IrcClient) {
    this.profiles = new Profiles(client);
    this.server = this.buffer('*', 'server');
    this.active.value = this.key('*');
    client.onMessage((msg) => this.handle(msg));
    client.onBatch((b) => this.handleBatch(b));
    // A toggle still waiting when the connection drops is not coming back.
    // Acknowledged ownership belongs to that connection, too.
    effect(() => {
      if (client.state.value !== 'connected') {
        this.clearPendingReact();
        this.ownReacts.clear();
      }
    });
  }

  private clearPendingReact(key?: string): void {
    for (const [k, pending] of this.pendingReacts) {
      if (key !== undefined && k !== key) continue;
      clearTimeout(pending.timer);
      this.pendingReacts.delete(k);
    }
    if (key === undefined) this.sentReacts.clear();
  }

  /** A refused send to `target` (no such nick or channel, cannot send):
   * replies come in the order the requests went out, so it answers the
   * oldest toggle still waiting there, and only that one. */
  private clearOldestPendingReactTo(target: string): void {
    const prefix = `${this.key(target)}\0`;
    let oldest: [string, number] | undefined;
    for (const [k, pending] of this.pendingReacts) {
      if (k.startsWith(prefix) && (!oldest || pending.id < oldest[1])) oldest = [k, pending.id];
    }
    if (oldest) this.clearPendingReact(oldest[0]);
    // The refused send is never echoed: it leaves the queue of sends.
    let first: [string, number] | undefined;
    for (const [k, sent] of this.sentReacts) {
      const head = sent[0];
      if (k.startsWith(prefix) && head && (!first || head.id < first[1])) first = [k, head.id];
    }
    if (first) {
      const sent = this.sentReacts.get(first[0]);
      sent?.shift();
      if (!sent?.length) this.sentReacts.delete(first[0]);
    }
  }

  /** Note when `nick`'s `emoji` reaction to `msgid` in `buffer` was seen. */
  private noteReaction(bufferKey: string, msgid: string, emoji: string, nick: string): void {
    const key = `${bufferKey}\0${msgid}\0${emoji}\0${this.client.fold(nick)}`;
    this.reactSeen.delete(key);
    this.reactSeen.set(key, ++this.reactSeq);
    // Bounded: the oldest notes go first (a rename then leaves those
    // reactions where they are, the safe side).
    while (this.reactSeen.size > 5000) {
      const first = this.reactSeen.keys().next().value;
      if (first === undefined) break;
      this.reactSeen.delete(first);
    }
  }

  key(name: string): string {
    return name === '*' ? '*' : this.client.fold(name);
  }

  find(name: string): Buffer | undefined {
    return this.byKey.get(this.key(name));
  }

  buffer(name: string, kind: BufferKind): Buffer {
    const key = this.key(name);
    let buf = this.byKey.get(key);
    if (!buf) {
      buf = new Buffer(name, kind);
      this.byKey.set(key, buf);
      this.buffers.value = sortBuffers([...this.buffers.peek(), buf]);
    }
    return buf;
  }

  remove(name: string): void {
    const key = this.key(name);
    const buf = this.byKey.get(key);
    if (!buf || buf.kind === 'server') return;
    this.byKey.delete(key);
    this.buffers.value = this.buffers.peek().filter((b) => b !== buf);
    if (this.active.peek() === key) this.active.value = '*';
  }

  activeBuffer(): Buffer {
    return this.byKey.get(this.active.value) ?? this.server;
  }

  toast(text: string, kind: Toast['kind'] = 'info'): void {
    const id = ++this.toastSeq;
    this.toasts.value = [...this.toasts.peek(), { id, kind, text }].slice(-4);
    setTimeout(() => {
      this.toasts.value = this.toasts.peek().filter((t) => t.id !== id);
    }, 6000);
  }

  /** Channels we are (or were, before a disconnect) in. */
  joinedChannels(): string[] {
    return this.buffers
      .peek()
      .filter((b) => b.kind === 'channel' && b.joined.peek())
      .map((b) => b.name.peek());
  }

  private me(nick: string | undefined): boolean {
    return nick !== undefined && this.client.fold(nick) === this.client.fold(this.client.nick.peek());
  }

  private mentions(text: string): boolean {
    const nick = this.client.nick.peek();
    if (!nick) return false;
    const escaped = nick.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`(^|[^\\w])${escaped}($|[^\\w])`, 'i').test(text);
  }

  private line(msg: Message, kind: LineKind, text: string): Line {
    const nick = msg.source?.name ?? '';
    const line: Line = {
      key: msg.tags.msgid ?? localKey(),
      time: parseTime(msg.tags.time),
      kind,
      nick,
      text,
      self: this.me(nick),
      highlight: false,
      reactions: {},
      redacted: false,
    };
    if (msg.tags.msgid) line.msgid = msg.tags.msgid;
    if (msg.tags.account) line.account = msg.tags.account;
    const reply = replyTag(msg.tags);
    if (reply) line.replyTo = reply;
    const voice = decodeVoice(msg.tags[VOICE_TAG]);
    if (voice) line.voice = voice;
    if (isMessage(kind) && !line.self) line.highlight = this.mentions(text);
    return line;
  }

  /** The buffer a PRIVMSG/NOTICE/TAGMSG belongs to. */
  private targetBuffer(msg: Message): Buffer {
    const target = msg.params[0] ?? '*';
    const from = msg.source?.name ?? '*';
    if (this.client.isChannel(target)) return this.buffer(target, 'channel');
    if (target.startsWith('$') || !msg.source?.user || target === '*') return this.server;
    return this.me(from) ? this.buffer(target, 'query') : this.buffer(from, 'query');
  }

  private messageLine(msg: Message): { buffer: Buffer; line: Line } | null {
    const notice = msg.command === 'NOTICE';
    let text = msg.params[1] ?? '';
    let kind: LineKind = notice ? 'notice' : 'privmsg';
    if (text.startsWith('\x01')) {
      const body = text.replace(/^\x01|\x01$/g, '');
      if (!body.startsWith('ACTION ')) return null; // other CTCP stays hidden
      kind = 'action';
      text = body.slice(7);
    }
    const buffer = this.targetBuffer(msg);
    return { buffer, line: this.line(msg, kind, text) };
  }

  private info(text: string, kind: LineKind = 'info', buffer: Buffer = this.server): void {
    buffer.add(
      [
        {
          key: localKey(),
          time: Date.now(),
          kind,
          nick: '',
          text,
          self: false,
          highlight: false,
          reactions: {},
          redacted: false,
        },
      ],
      false,
    );
  }

  private visible(buffer: Buffer): boolean {
    return (
      this.byKey.get(this.active.peek()) === buffer &&
      (typeof document === 'undefined' || document.visibilityState === 'visible')
    );
  }

  private deliver(buffer: Buffer, line: Line): void {
    const seen = this.visible(buffer);
    buffer.add([line], !seen);
    if (seen && !line.self) this.markRead(buffer);
    if (!seen && !line.self && (line.highlight || buffer.kind === 'query') && isMessage(line.kind)) {
      this.onNotify?.(buffer, line);
    }
  }

  private handle(msg: Message): void {
    const p = msg.params;
    switch (msg.command) {
      case 'PRIVMSG':
      case 'NOTICE': {
        const out = this.messageLine(msg);
        if (out) {
          out.buffer.setTyping(out.line.nick, false);
          this.deliver(out.buffer, out.line);
        }
        break;
      }
      case 'TAGMSG': {
        // Call signalling is the call manager's, never a conversation.
        if ('+ferrix.chat/call' in msg.tags) break;
        const buffer = this.targetBuffer(msg);
        const nick = msg.source?.name ?? '';
        const typing = msg.tags['+typing'];
        if (typing !== undefined && !this.me(nick)) buffer.setTyping(nick, typing === 'active');
        const react = msg.tags['+draft/react'];
        const unreact = msg.tags['+draft/unreact'];
        const target = replyTag(msg.tags);
        if ((react || unreact) && target) {
          const emoji = (react || unreact) as string;
          const bufferKey = this.key(buffer.name.peek());
          const ownKey = `${bufferKey}\0${target}\0${emoji}`;
          // Mine: by nick, or the echo of my own waiting toggle (in an
          // anonymous channel the echo's sender is not my nick).
          const anonymousEcho = msg.source?.user === 'anonymous' && this.client.fold(nick) === 'anonymous';
          // The oldest toggle still unechoed: this echo answers it when it
          // matches (rapid clicks queue several).
          const sent = this.sentReacts.get(ownKey);
          const answers = (this.me(nick) || anonymousEcho) && sent?.[0]?.want === !!react;
          if (answers) {
            sent?.shift();
            if (!sent?.length) this.sentReacts.delete(ownKey);
            // The last one answered: nothing waits any more.
            if (!sent?.length && this.pendingReacts.get(ownKey)?.want === !!react) this.clearPendingReact(ownKey);
          }
          if (this.me(nick) || (anonymousEcho && answers)) {
            if (react) this.ownReacts.add(ownKey);
            else this.ownReacts.delete(ownKey);
          }
          if (react) {
            this.noteReaction(bufferKey, target, react, nick);
            buffer.update(target, (l) => withReaction(l, react, nick, (n) => this.client.fold(n)));
          } else if (unreact) {
            buffer.update(target, (l) => withoutReaction(l, unreact, nick, (n) => this.client.fold(n)));
          }
        }
        break;
      }
      case 'REDACT': {
        const buffer = this.find(p[0] ?? '') ?? this.find(msg.source?.name ?? '');
        buffer?.update(p[1] ?? '', (l) => ({ ...l, redacted: true, text: '' }));
        break;
      }
      case 'JOIN': {
        const channel = p[0] ?? '';
        const nick = msg.source?.name ?? '';
        const buffer = this.buffer(channel, 'channel');
        if (this.me(nick)) {
          buffer.joined.value = true;
          buffer.name.value = channel;
          this.saveChannels();
          this.requestHistory(buffer);
          if (this.active.peek() === '*' || this.pendingFocus === this.key(channel)) {
            this.active.value = this.key(channel);
            this.pendingFocus = null;
          }
        } else {
          buffer.setMembers((m) => {
            const member: Member = { nick, prefix: '', away: false };
            const account = p[1];
            if (account && account !== '*') member.account = account;
            m.set(this.client.fold(nick), member);
          });
          // A new membership: reactions seen before it are not this user's.
          this.joinSeen.set(`${this.key(channel)}\0${this.client.fold(nick)}`, this.reactSeq);
          buffer.add([this.line(msg, 'join', '')], false);
        }
        break;
      }
      case 'PART':
      case 'KICK': {
        const channel = p[0] ?? '';
        const buffer = this.find(channel);
        if (!buffer) break;
        const gone = msg.command === 'KICK' ? (p[1] ?? '') : (msg.source?.name ?? '');
        const reason = (msg.command === 'KICK' ? p[2] : p[1]) ?? '';
        if (this.me(gone)) {
          buffer.joined.value = false;
          buffer.setMembers((m) => m.clear());
          this.saveChannels();
          if (msg.command === 'KICK') this.toast(`${msg.source?.name} kicked you from ${channel}: ${reason}`, 'error');
        } else {
          buffer.setMembers((m) => m.delete(this.client.fold(gone)));
        }
        const line = this.line(msg, msg.command === 'KICK' ? 'kick' : 'part', reason);
        if (msg.command === 'KICK') line.text = `${gone}${reason ? `: ${reason}` : ''}`;
        buffer.add([line], false);
        break;
      }
      case 'QUIT': {
        const nick = msg.source?.name ?? '';
        const folded = this.client.fold(nick);
        for (const buffer of this.buffers.peek()) {
          if (buffer.members.peek().has(folded)) {
            buffer.setMembers((m) => m.delete(folded));
            buffer.add([this.line(msg, 'quit', p[0] ?? '')], false);
          }
        }
        break;
      }
      case 'NICK': {
        const from = msg.source?.name ?? '';
        const to = p[0] ?? '';
        const folded = this.client.fold(from);
        // (The client may have taken the new nick already.)
        const me = this.client.fold(this.client.nick.peek());
        const selfRename = folded === me || this.client.fold(to) === me;
        for (const buffer of this.buffers.peek()) {
          const member = buffer.members.peek().get(folded);
          if (member) {
            buffer.setMembers((m) => {
              m.delete(folded);
              m.set(this.client.fold(to), { ...member, nick: to });
            });
            buffer.add([this.line(msg, 'nick', to)], false);
          }
          // Reactions follow the nick, so the renamed user can still take
          // theirs back (and is not counted twice): one pass, one update.
          // Only where that user is known to be (a channel they are in,
          // their query): an old reaction elsewhere may be of someone who
          // held the nick before.
          // Oneself reacts in every query (whose name is the peer's).
          // (Oneself also in a channel kept after leaving it, whose member
          // list is empty.)
          const theirs = !!member || (selfRename && buffer.kind !== 'server') || (buffer.kind === 'query' && this.client.fold(buffer.name.peek()) === folded);
          // In a channel, only reactions seen since the member joined (one
          // made before by an earlier holder of the nick stays with it).
          const bufferKey = this.key(buffer.name.peek());
          const joined = member && !selfRename ? this.joinSeen.get(`${bufferKey}\0${folded}`) : undefined;
          // The membership boundary moves with the member (whether or not
          // they reacted); a boundary left under the new nick by an
          // earlier holder is not theirs. A case-only rename keeps it.
          if (member && !selfRename && this.client.fold(to) !== folded) {
            const newKey = `${bufferKey}\0${this.client.fold(to)}`;
            this.joinSeen.delete(`${bufferKey}\0${folded}`);
            if (joined !== undefined) this.joinSeen.set(newKey, joined);
            else this.joinSeen.delete(newKey);
          }
          const ofThisMembership = (msgid: string | undefined, emoji: string) =>
            joined === undefined || (msgid !== undefined && (this.reactSeen.get(`${bufferKey}\0${msgid}\0${emoji}\0${folded}`) ?? -1) > joined);
          const reactedBy = (l: Line) =>
            Object.entries(l.reactions).some(([emoji, nicks]) => ofThisMembership(l.msgid, emoji) && nicks.some((n) => this.client.fold(n) === folded));
          const lines = buffer.lines.peek();
          if (theirs && lines.some(reactedBy)) {
            buffer.lines.value = lines.map((l) => {
              if (!reactedBy(l)) return l;
              const reactions = Object.fromEntries(
                Object.entries(l.reactions).map(([emoji, nicks]) => {
                  if (!ofThisMembership(l.msgid, emoji)) return [emoji, nicks];
                  if (l.msgid !== undefined) {
                    const from = `${bufferKey}\0${l.msgid}\0${emoji}\0${folded}`;
                    const seen = this.reactSeen.get(from);
                    if (seen !== undefined) {
                      this.reactSeen.delete(from);
                      this.reactSeen.set(`${bufferKey}\0${l.msgid}\0${emoji}\0${this.client.fold(to)}`, seen);
                    }
                  }
                  const renamed = nicks.map((n) => (this.client.fold(n) === folded ? to : n));
                  return [emoji, renamed.filter((n, i) => renamed.findIndex((m) => this.client.fold(m) === this.client.fold(n)) === i)];
                }),
              );
              return { ...l, reactions };
            });
          }
        }
        const query = this.byKey.get(folded);
        if (query && query.kind === 'query') {
          this.byKey.delete(folded);
          this.byKey.set(this.client.fold(to), query);
          query.name.value = to;
          if (this.active.peek() === folded) this.active.value = this.client.fold(to);
        }
        break;
      }
      case 'TOPIC': {
        const buffer = this.find(p[0] ?? '');
        if (buffer) {
          buffer.topic.value = p[1] ?? '';
          buffer.add([this.line(msg, 'topic', p[1] ?? '')], false);
        }
        break;
      }
      case '332':
      case '331': {
        const buffer = this.find(p[1] ?? '');
        if (buffer) buffer.topic.value = msg.command === '332' ? (p[2] ?? '') : '';
        break;
      }
      case '353': {
        const channel = this.key(p[2] ?? '');
        const pending = this.pendingNames.get(channel) ?? new Map<string, Member>();
        const prefixes = this.prefixChars();
        for (const raw of (p[3] ?? '').split(' ').filter(Boolean)) {
          let i = 0;
          while (i < raw.length && prefixes.includes(raw[i] ?? '')) i++;
          const nick = raw.slice(i).split('!')[0] ?? '';
          pending.set(this.client.fold(nick), { nick, prefix: raw.slice(0, i), away: false });
        }
        this.pendingNames.set(channel, pending);
        break;
      }
      case '366': {
        const channel = this.key(p[1] ?? '');
        const pending = this.pendingNames.get(channel);
        this.pendingNames.delete(channel);
        const buffer = this.byKey.get(channel);
        if (buffer && pending) buffer.members.value = pending;
        break;
      }
      case 'MODE': {
        const target = p[0] ?? '';
        const buffer = this.find(target);
        if (buffer?.kind === 'channel') {
          this.applyPrefixModes(buffer, p.slice(1));
          buffer.add([this.line(msg, 'mode', p.slice(1).join(' '))], false);
        }
        break;
      }
      case 'AWAY': {
        const folded = this.client.fold(msg.source?.name ?? '');
        for (const buffer of this.buffers.peek()) {
          const member = buffer.members.peek().get(folded);
          if (member) buffer.setMembers((m) => m.set(folded, { ...member, away: p.length > 0 }));
        }
        break;
      }
      case 'MARKREAD': {
        const buffer = this.find(p[0] ?? '');
        const stamp = (p[1] ?? '').replace(/^timestamp=/, '');
        if (buffer && stamp && stamp !== '*') {
          const time = parseTime(stamp);
          buffer.readMarker.value = Math.max(buffer.readMarker.peek(), time);
          const unread = buffer.lines.peek().filter((l) => !l.self && isMessage(l.kind) && l.time > time);
          buffer.unread.value = unread.length;
          buffer.highlights.value = unread.filter((l) => l.highlight).length;
        }
        break;
      }
      case 'RENAME': {
        const buffer = this.find(p[0] ?? '');
        if (buffer) {
          const oldKey = this.key(p[0] ?? '');
          this.byKey.delete(oldKey);
          this.byKey.set(this.key(p[1] ?? ''), buffer);
          buffer.name.value = p[1] ?? '';
          if (this.active.peek() === oldKey) this.active.value = this.key(p[1] ?? '');
          this.saveChannels();
        }
        break;
      }
      case 'INVITE':
        this.toast(`${msg.source?.name} invited you to ${p[1]}`);
        this.info(`${msg.source?.name} invited you to ${p[1]}`);
        break;
      case 'FAIL':
        // Call failures are reported by the call UI.
        if (p[0] === 'CALL' || (p[0] === 'TAGMSG' && CALL_FAIL_CODES.has(p[1] ?? ''))) break;
        // An unset profile key is an empty field, not an error: the
        // profile store clears it (see `Profiles`).
        if (p[0] === 'METADATA' && p[1] === 'KEY_NOT_SET') break;
        this.toast(p.at(-1) ?? 'Error', 'error');
        this.info(`${p[0]} ${p[1]}: ${p.at(-1)}`, 'error');
        break;
      case 'ERROR':
        this.info(p[0] ?? 'Disconnected', 'error');
        break;
      case '001':
        this.rejoin();
        this.info(p.at(-1) ?? '');
        break;
      default:
        if (/^[0-9]{3}$/.test(msg.command)) this.numeric(msg);
    }
  }

  private numeric(msg: Message): void {
    const code = Number(msg.command);
    // A refused send to a target (no such nick or channel, cannot send to
    // it) answers the reaction toggles waiting on that target: none of
    // them will come back as an echo.
    if ((code === 401 || code === 403 || code === 404) && msg.params[1]) this.clearOldestPendingReactTo(msg.params[1]);
    // Replies whose leading parameters are counts already repeated in the
    // text (265/266: "1 1 :Current local users 1, max 1") show the text.
    const text = TEXT_ONLY.has(code) ? (msg.params.at(-1) ?? '') : msg.params.slice(1).join(' ');
    // Errors (4xx/5xx) surface as toasts; the rest goes to the server buffer.
    // 422 (no MOTD) is routine, and so is 433 (nick in use) while
    // connecting, where the client picks another nick by itself.
    if (code === 433 && this.client.state.peek() !== 'connected') return;
    if (code >= 400 && code < 600 && code !== 422) {
      this.toast(msg.params.at(-1) ?? text, 'error');
      this.info(text, 'error');
    } else if (!QUIET_NUMERICS.has(code) && !(code >= 760 && code <= 775)) {
      // (760–775: metadata replies, which the profile store reads.)
      this.info(text);
    }
  }

  private prefixChars(): string {
    const prefix = this.client.isupport.get('PREFIX') ?? '(ov)@+';
    return prefix.split(')')[1] ?? '@+';
  }

  private applyPrefixModes(buffer: Buffer, args: string[]): void {
    const prefix = this.client.isupport.get('PREFIX') ?? '(ov)@+';
    const [modes = 'ov', chars = '@+'] = prefix.replace('(', '').split(')');
    const [listModes = '', alwaysArg = '', setArg = ''] = (this.client.isupport.get('CHANMODES') ?? 'beI,k,l,').split(',');
    let adding = true;
    let argIndex = 1;
    for (const c of args[0] ?? '') {
      if (c === '+' || c === '-') {
        adding = c === '+';
        continue;
      }
      const needs = modes.includes(c) || listModes.includes(c) || alwaysArg.includes(c) || (adding && setArg.includes(c));
      const arg = needs ? args[argIndex++] : undefined;
      const idx = modes.indexOf(c);
      if (idx === -1 || !arg) continue;
      const folded = this.client.fold(arg);
      const member = buffer.members.peek().get(folded);
      if (!member) continue;
      const char = chars[idx] ?? '';
      let next = member.prefix.replace(char, '');
      if (adding) next = [...chars].filter((ch) => ch === char || next.includes(ch)).join('');
      buffer.setMembers((m) => m.set(folded, { ...member, prefix: next }));
    }
  }

  private handleBatch(b: Batch): void {
    if (b.type !== 'chathistory') {
      for (const m of b.messages) this.handle(m);
      return;
    }
    const target = b.params[0] ?? '';
    const buffer = this.find(target) ?? (this.client.isChannel(target) ? this.buffer(target, 'channel') : this.buffer(target, 'query'));
    const lines: Line[] = [];
    for (const m of b.messages) {
      if (m.command !== 'PRIVMSG' && m.command !== 'NOTICE') continue;
      const out = this.messageLine(m);
      if (out) lines.push(out.line);
    }
    batch(() => {
      buffer.add(lines, false);
      buffer.loadingHistory.value = false;
      if (b.messages.length < HISTORY_PAGE) buffer.historyDone.value = true;
      const marker = buffer.readMarker.peek();
      const unread = buffer.lines.peek().filter((l) => !l.self && isMessage(l.kind) && l.time > marker);
      if (!this.visible(buffer)) {
        buffer.unread.value = unread.length;
        buffer.highlights.value = unread.filter((l) => l.highlight).length;
      }
    });
  }

  // ----- actions ---------------------------------------------------------

  /** Ask for the latest history (and the read marker) of a buffer. */
  requestHistory(buffer: Buffer): void {
    const name = buffer.name.peek();
    if (this.client.has('draft/read-marker')) this.client.send('MARKREAD', [name]);
    if (!this.client.has('draft/chathistory')) return;
    buffer.loadingHistory.value = true;
    this.client.send('CHATHISTORY', ['LATEST', name, '*', String(HISTORY_PAGE)]);
  }

  /** Load the page before the oldest line we have. */
  loadOlder(buffer: Buffer): void {
    if (!this.client.has('draft/chathistory') || buffer.loadingHistory.peek() || buffer.historyDone.peek()) return;
    const oldest = buffer.lines.peek().find((l) => isMessage(l.kind));
    const ref = oldest?.msgid ? `msgid=${oldest.msgid}` : oldest ? `timestamp=${formatTime(oldest.time)}` : '*';
    buffer.loadingHistory.value = true;
    if (ref === '*') this.client.send('CHATHISTORY', ['LATEST', buffer.name.peek(), '*', String(HISTORY_PAGE)]);
    else this.client.send('CHATHISTORY', ['BEFORE', buffer.name.peek(), ref, String(HISTORY_PAGE)]);
  }

  markRead(buffer: Buffer): void {
    const last = buffer.lines.peek().findLast((l) => isMessage(l.kind));
    const time = last?.time ?? Date.now();
    const had = buffer.unread.peek() > 0 || time > buffer.readMarker.peek();
    buffer.markRead(time);
    if (had && buffer.kind !== 'server' && this.client.has('draft/read-marker')) {
      this.client.send('MARKREAD', [buffer.name.peek(), `timestamp=${formatTime(time)}`]);
    }
  }

  select(key: string): void {
    this.active.value = key;
    const buffer = this.byKey.get(key);
    if (buffer) this.markRead(buffer);
  }

  join(channel: string, key?: string): void {
    this.pendingFocus = this.key(channel);
    this.client.send('JOIN', key ? [channel, key] : [channel]);
  }

  part(buffer: Buffer, reason = ''): void {
    if (buffer.kind === 'channel' && buffer.joined.peek()) {
      this.client.send('PART', reason ? [buffer.name.peek(), reason] : [buffer.name.peek()]);
    }
    this.remove(buffer.name.peek());
    this.saveChannels();
  }

  openQuery(nick: string): void {
    const buffer = this.buffer(nick, 'query');
    if (!buffer.lines.peek().length) this.requestHistory(buffer);
    this.select(this.key(nick));
  }

  /**
   * Send text to a buffer: one message per line, or multiline batches.
   * Lines longer than an IRC line allows are cut: inside a batch the later
   * pieces are `draft/multiline-concat`, so they join back without a line
   * break; without multiline each piece is a message of its own.
   */
  say(buffer: Buffer, text: string, replyTo?: string, extraTags: Record<string, string> = {}): void {
    const target = buffer.name.peek();
    const tags: Record<string, string> = { ...(replyTo ? replyTags(replyTo) : {}), ...(this.client.has('message-tags') ? extraTags : {}) };
    const lines = text.replace(/\r/g, '').split('\n');
    const action = lines.length === 1 && text.startsWith('/me ');
    const budget = this.textBudget(target);
    if (action) {
      // Each piece a whole CTCP ACTION: a batch would split the CTCP.
      for (const piece of splitStandalone(lines[0]!.slice(4), budget - ACTION_OVERHEAD)) {
        this.client.send('PRIVMSG', [target, `\x01ACTION ${piece}\x01`], tags);
      }
    } else if (this.client.has('draft/multiline') && this.client.has('batch')) {
      const limits = this.client.multilineLimits();
      // Within the server's limits: a longer text goes out as several
      // batches rather than one the server refuses.
      for (const chunk of multilineChunks(multilinePieces(lines, Math.min(budget, limits.maxBytes)), limits)) {
        // A run of one line (one too long for a batch) is a plain message:
        // the server counts it as a full command, and so does the bucket.
        if (chunk.length === 1) {
          this.client.send('PRIVMSG', [target, chunk[0]!.text], tags);
          continue;
        }
        const ref = `ml${Date.now().toString(36)}${(++this.nextBatchRef).toString(36)}`;
        this.client.send('BATCH', [`+${ref}`, 'draft/multiline', target], tags);
        for (const piece of chunk) {
          this.client.send('PRIVMSG', [target, piece.text], piece.concat ? { batch: ref, 'draft/multiline-concat': '' } : { batch: ref });
        }
        this.client.send('BATCH', [`-${ref}`]);
      }
    } else {
      // Each piece a message of its own, with the formatting the text
      // had where it starts.
      for (const piece of multilinePieces(lines, budget)) this.client.send('PRIVMSG', [target, (piece.restore ?? '') + piece.text], tags);
    }
    if (this.client.has('message-tags')) this.client.send('TAGMSG', [target], { '+typing': 'done' });
    if (!this.client.has('echo-message')) {
      this.deliver(buffer, {
        key: localKey(),
        time: Date.now(),
        kind: action ? 'action' : 'privmsg',
        nick: this.client.nick.peek(),
        text: action ? text.slice(4) : text,
        self: true,
        highlight: false,
        reactions: {},
        redacted: false,
        ...(replyTo ? { replyTo } : {}),
        ...(extraTags[VOICE_TAG] && decodeVoice(extraTags[VOICE_TAG]) ? { voice: decodeVoice(extraTags[VOICE_TAG]) as VoiceMeta } : {}),
      });
    }
  }

  /** The bytes a PRIVMSG to `target` leaves for its text, as relayed. */
  private textBudget(target: string): number {
    const len = (key: string) => {
      const n = Number(this.client.isupport.get(key));
      return Number.isInteger(n) && n > 0 ? n : undefined;
    };
    return textBudget(
      { nick: this.client.nick.peek(), user: this.client.user ?? undefined, host: this.client.host ?? undefined, userLen: len('USERLEN'), hostLen: len('HOSTLEN') },
      target,
    );
  }

  /** React with `emoji`, or take my reaction back when I already gave it. */
  react(buffer: Buffer, msgid: string, emoji: string): void {
    const me = this.client.nick.peek();
    const line = buffer.lines.peek().find((l) => l.msgid === msgid);
    const key = `${this.key(buffer.name.peek())}\0${msgid}\0${emoji}`;
    // Mine by nick (an ordinary echo), or acknowledged as mine (an
    // anonymous channel's echo names no one).
    const listed = line && Object.hasOwn(line.reactions, emoji) ? line.reactions[emoji] : undefined;
    // Acknowledged ownership only stands in for a reaction that names no
    // one (an anonymous channel's); an ordinary one is mine by my nick.
    const shown = (listed?.some((n) => this.client.fold(n) === this.client.fold(me)) ?? false) || (!!listed?.some((n) => this.client.fold(n) === 'anonymous') && this.ownReacts.has(key));
    // A toggle whose result shows already was answered.
    if (this.pendingReacts.get(key)?.want === shown) this.clearPendingReact(key);
    const mine = this.pendingReacts.get(key)?.want ?? shown;
    const tag = mine ? '+draft/unreact' : '+draft/react';
    const params = [buffer.name.peek()];
    const tags = { [tag]: emoji, ...replyTags(msgid) };
    // Each request has its own id: an older request's answer (or timeout)
    // never clears a newer one's entry.
    const id = ++this.nextReactId;
    const settle = () => {
      if (this.pendingReacts.get(key)?.id === id) this.clearPendingReact(key);
    };
    const expect = () => {
      this.clearPendingReact(key);
      // Refused or lost answers clear it too, after a while.
      this.pendingReacts.set(key, { want: !mine, id, timer: setTimeout(settle, 15_000) });
    };
    if (this.client.has('echo-message')) {
      // The echo shows the change once the server has taken it.
      if (this.client.send('TAGMSG', params, tags)) {
        expect();
        const sent = this.sentReacts.get(key) ?? [];
        // Bounded: echoes that never came (a refusal) are not kept forever.
        sent.push({ want: !mine, id });
        if (sent.length > 16) sent.shift();
        this.sentReacts.set(key, sent);
      }
      return;
    }
    // No echo: show the change here, an addition as well as a removal (so
    // the next click takes it back), but only one the server accepted.
    const fold = (n: string) => this.client.fold(n);
    const apply = () => {
      if (mine) this.ownReacts.delete(key);
      else {
        this.ownReacts.add(key);
        this.noteReaction(this.key(buffer.name.peek()), msgid, emoji, me);
      }
      buffer.update(msgid, (l) => (mine ? withoutReaction(l, emoji, me, fold) : withReaction(l, emoji, me, fold)));
    };
    if (this.client.has('labeled-response')) {
      // Its labelled answer: an ACK, or the error that refused it (a ban,
      // say). No answer at all (not connected, timed out) changes nothing.
      expect();
      void this.client.request('TAGMSG', params, tags).then((replies) => {
        settle();
        if (replies.length && !replies.some((m) => m.command === 'FAIL' || /^[45]\d\d$/.test(m.command))) apply();
      });
      return;
    }
    // Not sent (no connection): leave the line as it is.
    if (this.client.send('TAGMSG', params, tags)) apply();
  }

  redact(buffer: Buffer, msgid: string): void {
    this.client.send('REDACT', [buffer.name.peek(), msgid]);
  }

  private lastTyping = 0;
  typing(buffer: Buffer): void {
    if (!this.client.has('message-tags') || buffer.kind === 'server') return;
    const now = Date.now();
    if (now - this.lastTyping < 3000) return;
    this.lastTyping = now;
    this.client.send('TAGMSG', [buffer.name.peek()], { '+typing': 'active' });
  }

  // ----- persistence of joined channels -----------------------------------

  private saveChannels(): void {
    try {
      localStorage.setItem('ferrix.channels', JSON.stringify(this.joinedChannels()));
    } catch {
      /* storage unavailable: nothing to remember */
    }
  }

  private rejoin(): void {
    let saved: string[] = [];
    try {
      saved = JSON.parse(localStorage.getItem('ferrix.channels') ?? '[]') as string[];
    } catch {
      saved = [];
    }
    const channels = new Set([...this.joinedChannels(), ...saved]);
    // Comma-separated JOINs: one line per ~400 bytes instead of one per
    // channel, so reconnecting with many channels is not slowed by pacing.
    const utf8 = new TextEncoder();
    let batch: string[] = [];
    for (const channel of channels) {
      // Bytes, not characters: channel names may be non-ASCII.
      if (batch.length && utf8.encode(`JOIN ${[...batch, channel].join(',')}`).length > 400) {
        this.client.send('JOIN', [batch.join(',')]);
        batch = [];
      }
      batch.push(channel);
    }
    if (batch.length) this.client.send('JOIN', [batch.join(',')]);
  }
}

function sortBuffers(buffers: Buffer[]): Buffer[] {
  const rank = { server: 0, channel: 1, query: 2 } as const;
  return buffers.sort(
    (a, b) => rank[a.kind] - rank[b.kind] || a.name.peek().localeCompare(b.name.peek(), undefined, { sensitivity: 'base' }),
  );
}

/** `line` with `nick`'s `emoji` reaction (`+draft/react`), once. */
export function withReaction<T extends { reactions: Record<string, string[]> }>(
  line: T,
  emoji: string,
  nick: string,
  fold: (name: string) => string = (name) => name.toLowerCase(),
): T {
  // Own keys only: an "emoji" such as `constructor` or `__proto__` must not
  // resolve to something inherited.
  const who = Object.hasOwn(line.reactions, emoji) ? (line.reactions[emoji] ?? []) : [];
  if (who.some((n) => fold(n) === fold(nick))) return line;
  // In place, so the reactions keep their order.
  return { ...line, reactions: { ...line.reactions, [emoji]: [...who, nick] } };
}

/** `line` without `nick`'s `emoji` reaction (`+draft/unreact`). */
export function withoutReaction<T extends { reactions: Record<string, string[]> }>(
  line: T,
  emoji: string,
  nick: string,
  fold: (name: string) => string = (name) => name.toLowerCase(),
): T {
  const who = Object.hasOwn(line.reactions, emoji) ? line.reactions[emoji] : undefined;
  if (!who) return line;
  // The server's case mapping: `[me]` and `{me}` are one nick under rfc1459.
  const rest = who.filter((n) => fold(n) !== fold(nick));
  // Rebuilt rather than assigned: `reactions['__proto__'] = …` would set
  // the object's prototype instead of a key.
  const reactions = Object.fromEntries(Object.entries(line.reactions).filter(([e]) => e !== emoji));
  return { ...line, reactions: rest.length ? { ...reactions, [emoji]: rest } : reactions };
}

/** The message a line replies to: the ratified `+reply`, or the draft name
 * older clients still send. */
export function replyTag(tags: Record<string, string>): string | undefined {
  return tags['+reply'] || tags['+draft/reply'] || undefined;
}

/** Reply tags to send: the ratified `+reply` plus `+draft/reply` for clients
 * that only know the draft. */
export function replyTags(msgid: string): Record<string, string> {
  return { '+reply': msgid, '+draft/reply': msgid };
}

const lineBytes = new TextEncoder();

/**
 * Split multiline text into runs that fit one batch each: at most
 * `maxLines` lines, and at most `maxBytes` bytes of text, counting a line
 * break between lines that are not `draft/multiline-concat` pieces. A line
 * longer than `maxBytes` on its own is a run of its own. A run never starts
 * with a concat piece (there is nothing in it to join to): one that would
 * starts a new message instead.
 */
export function multilineChunks<T extends string | MultilinePiece>(lines: readonly T[], { maxBytes, maxLines }: { maxBytes: number; maxLines: number }): T[][] {
  const chunks: T[][] = [];
  let chunk: T[] = [];
  let bytes = 0;
  for (const line of lines) {
    const text = typeof line === 'string' ? line : line.text;
    const concat = typeof line !== 'string' && line.concat;
    const size = lineBytes.encode(text).length;
    const joiner = concat ? 0 : 1;
    if (chunk.length && (chunk.length >= maxLines || bytes + joiner + size > maxBytes)) {
      chunks.push(chunk);
      chunk = [];
    }
    if (chunk.length) {
      bytes += joiner + size;
      chunk.push(line);
    } else if (typeof line !== 'string' && (concat || (line as MultilinePiece).restore)) {
      // Starting a message of its own: with the formatting the text had
      // there (room for it was left).
      const piece = line as MultilinePiece;
      const restored = (piece.restore ?? '') + piece.text;
      bytes = lineBytes.encode(restored).length;
      chunk.push({ text: restored, concat: false } as T);
    } else {
      bytes = size;
      chunk.push(line);
    }
  }
  if (chunk.length) chunks.push(chunk);
  return chunks;
}
