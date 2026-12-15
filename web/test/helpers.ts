import { type CallDeps, CallManager } from '../src/calls/manager';
import type { PeerLink } from '../src/calls/peer';
import type { SfuSession } from '../src/calls/sfu';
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
    ws: { readyState: number; send(s: string): void; close(): void } | null;
  };
  raw.ws = {
    readyState: 1,
    send: (s: string) => sent.push(s),
    close() {
      this.readyState = 3;
    },
  };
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

/** A media track stand-in. */
export function fakeTrack(kind: 'audio' | 'video'): MediaStreamTrack {
  return {
    kind,
    enabled: true,
    readyState: 'live',
    addEventListener: () => undefined,
    stop() {
      (this as { readyState: string }).readyState = 'ended';
    },
  } as unknown as MediaStreamTrack;
}

/** A media stream stand-in. */
export function fakeStream(audio: boolean, video: boolean): MediaStream {
  const tracks: MediaStreamTrack[] = [];
  if (audio) tracks.push(fakeTrack('audio'));
  if (video) tracks.push(fakeTrack('video'));
  return {
    getTracks: () => [...tracks],
    getAudioTracks: () => tracks.filter((t) => t.kind === 'audio'),
    getVideoTracks: () => tracks.filter((t) => t.kind === 'video'),
    addTrack: (t: MediaStreamTrack) => tracks.push(t),
    removeTrack: (t: MediaStreamTrack) => tracks.splice(tracks.indexOf(t), 1),
  } as unknown as MediaStream;
}

export interface FakePeer {
  polite: boolean;
  started: boolean;
  accepted: unknown;
  handled: [string, unknown][];
  closed: boolean;
  screen?: MediaStreamTrack | null;
  screenAudio?: MediaStreamTrack | null;
  crypto: boolean;
  /** While set, `setTrack` waits for it (a slow renegotiation). */
  gate?: Promise<void>;
  signal: (kind: 'offer' | 'answer' | 'candidate', payload: unknown) => void;
}

/** A chat plus a call manager with stand-in media and peers. */
export function fakeCalls(nick = 'me', overrides: Partial<CallDeps> = {}) {
  const base = fakeChat(nick);
  const raw = base.chat.client as unknown as { caps: Set<string> };
  raw.caps.add('ferrix.chat/calls');
  raw.caps.add('labeled-response');
  const peers: FakePeer[] = [];
  const deps: CallDeps = {
    capture: async (audio, video) => fakeStream(audio, video),
    peer: (options) => {
      const peer: FakePeer = { polite: options.polite, started: false, accepted: null, handled: [], closed: false, crypto: !!options.crypto, signal: options.signal };
      peers.push(peer);
      return {
        pc: { remoteDescription: null, localDescription: null, signalingState: 'stable' },
        start: () => {
          peer.started = true;
          options.signal('offer', { type: 'offer', sdp: 'v=0 fake' });
        },
        accept: async (offer: unknown) => {
          peer.accepted = offer;
          options.signal('answer', { type: 'answer', sdp: 'v=0 answer' });
        },
        handle: async (kind: string, payload: unknown) => {
          peer.handled.push([kind, payload]);
        },
        setTrack: async () => {
          await peer.gate;
        },
        setScreen: async (track: MediaStreamTrack | null) => {
          peer.screen = track;
        },
        setScreenAudio: async (track: MediaStreamTrack | null) => {
          peer.screenAudio = track;
        },
        restart: () => undefined,
        close: () => {
          peer.closed = true;
        },
      } as unknown as PeerLink;
    },
    sfu: () =>
      ({
        connect: async () => undefined,
        disconnect: () => undefined,
        setTrack: async () => undefined,
        setScreen: async () => undefined,
        setScreenAudio: async () => undefined,
        setKey: async () => undefined,
        setOutput: async () => undefined,
      }) as unknown as SfuSession,
    display: async () => fakeStream(false, true),
    e2eeSupported: () => false,
    frameCrypto: async () => null,
    ...overrides,
  };
  const calls = new CallManager(base.chat.client, deps);
  return { ...base, calls, peers };
}
