/**
 * The call model: every call this client takes part in (1:1 or channel),
 * incoming calls and invitations, the channels' running calls, local media
 * and the remote participants — in bQuery signals, driven by an
 * {@link IrcClient} speaking `ferrix.chat/calls`.
 *
 * Media never touches IRC: 1:1 calls and mesh channel calls are WebRTC
 * peer connections ({@link PeerLink}), SFU channel calls go through the
 * media server ({@link SfuSession}). IRC only carries the signalling.
 *
 * Media is end-to-end encrypted when both ends can (see `e2ee.ts`): the
 * participants agree on keys through the signalling, which the server only
 * relays. Screen sharing adds a stream of its own to every connection.
 */

import { batch, persistedSignal, signal } from '@bquery/bquery/reactive';

import type { IrcClient } from '../irc/client';
import { CALL_FAIL_CODES } from './codes';
import type { Message, Tags } from '../irc/message';
import { CALL_TAG, MEDIA_TAG, REASON_TAG, type Frame, Reassembler, frameTags, newCallId, parseFlags, readFrame } from './frames';
import { type DeviceChoice, MediaError, SpeakingDetector, capture, stopStream } from './media';
import { CallKeys, FrameCrypto, type KemMessage, isKemMessage, isWrappedKey, mediaE2eeSupported, newMediaKey, safetyCode, validPublicKey } from './e2ee';
import { type IceConfig, type LinkCrypto, PeerLink, type PeerOptions, type PeerState, type SessionDescription } from './peer';
import { SFU_KEYRING, type SfuEvents, SfuSession } from './sfu';

export const CALLS_CAP = 'ferrix.chat/calls';

/** Keys from participants not known yet, kept at most. */
const MAX_PENDING_KEYS = 32;
/** Key messages kept per unknown sender (ML-KEM key, ciphertext, media key). */
const MAX_PENDING_PER_SENDER = 4;

/** An ML-KEM message between two participants of a channel call. */
interface KemFrame {
  from: string;
  to: string;
  kem: KemMessage;
}

function isKemFrame(value: unknown): value is KemFrame {
  const v = value as KemFrame | null;
  return typeof v === 'object' && v !== null && typeof v.from === 'string' && typeof v.to === 'string' && isKemMessage(v.kem);
}

export type CallStatus = 'outgoing' | 'connecting' | 'connected' | 'reconnecting';
export type Privacy = 'all' | 'accounts' | 'channels' | 'none';

export interface ActiveCall {
  kind: 'direct' | 'group';
  id: string;
  /** The other party (direct) or the channel (group). */
  peer: string;
  /** How media flows. */
  mode: 'p2p' | 'mesh' | 'sfu';
  status: CallStatus;
  /** Started as a video call. */
  video: boolean;
  /** When it connected (ms), 0 before. */
  since: number;
  /** Media is end-to-end encrypted. */
  e2ee: boolean;
}

export interface Ringing {
  id: string;
  kind: 'direct' | 'group';
  from: string;
  channel?: string;
  video: boolean;
  at: number;
}

export interface Tile {
  /** SFU identity, or the nick for 1:1 and mesh peers. */
  sid: string;
  nick: string;
  self: boolean;
  audio: boolean;
  video: boolean;
  muted: boolean;
  conn: string;
  speaking: boolean;
  stream: MediaStream | null;
  /** The participant's screen share, while they share. */
  screen: MediaStream | null;
}

export interface ChannelCall {
  id: string;
  channel: string;
  media: 'audio' | 'video';
  count: number;
  startedBy: string;
}

export interface LocalMedia {
  stream: MediaStream | null;
  audio: boolean;
  video: boolean;
  /** Audio withheld by a moderator. */
  muted: boolean;
  /** Sharing the screen. */
  screen: boolean;
  /** The screen share carries sound (tab, window or system audio). */
  screenAudio?: boolean;
}

export interface CallInfo {
  version: number;
  group: boolean;
  groupMode: 'sfu' | 'mesh' | null;
  maxParticipants: number;
  ringTimeout: number;
  reconnectGrace: number;
  requireAccount: boolean;
  moderateLevel: 'member' | 'voice' | 'op';
  /** Screen sharing allowed (absent: older servers, allowed). */
  screenShare?: boolean;
  /** The server's end-to-end encryption policy. */
  e2ee?: 'off' | 'optional' | 'required';
}

/** Why a call ended (or could not start), for the user. */
export interface Ended {
  peer: string;
  reason: string;
  at: number;
}

/** Media/WebRTC factories (replaced in tests). */
export interface CallDeps {
  capture: (audio: boolean, video: boolean, choice: DeviceChoice) => Promise<MediaStream>;
  peer: (options: PeerOptions) => PeerLink;
  sfu: (events: SfuEvents) => SfuSession;
  /** Capture a screen (or window, or tab), if the browser can. */
  display: (() => Promise<MediaStream>) | null;
  /** Whether this browser can encrypt media end to end. */
  e2eeSupported: () => boolean;
  frameCrypto: () => Promise<FrameCrypto | null>;
}

/**
 * Screen capture with the sound of what is shared: a tab's audio, a
 * window's (where the browser can isolate it) or the whole system's for a
 * full screen. Sound stays unprocessed (no echo cancellation or noise
 * suppression, which would mangle music and video) and keeps playing
 * locally. Unknown members are ignored by browsers that lack them.
 */
export function displayConstraints(): DisplayMediaStreamOptions {
  return {
    video: { frameRate: { ideal: 30, max: 30 } },
    audio: {
      echoCancellation: false,
      noiseSuppression: false,
      autoGainControl: false,
      suppressLocalAudioPlayback: false,
      // Chrome: 48 kHz stereo keeps music intact.
      channelCount: { ideal: 2 },
      sampleRate: { ideal: 48_000 },
    } as MediaTrackConstraints,
    // Offer "share audio" for screens and windows too, not only tabs.
    systemAudio: 'include',
    windowAudio: 'window',
    surfaceSwitching: 'include',
    selfBrowserSurface: 'exclude',
    preferCurrentTab: false,
  } as DisplayMediaStreamOptions;
}

const defaultDeps: CallDeps = {
  capture,
  peer: (options) => new PeerLink(options),
  sfu: (events) => new SfuSession(events),
  display:
    typeof navigator !== 'undefined' && typeof navigator.mediaDevices?.getDisplayMedia === 'function'
      ? () => navigator.mediaDevices.getDisplayMedia(displayConstraints())
      : null,
  e2eeSupported: mediaE2eeSupported,
  frameCrypto: () => FrameCrypto.create(),
};


export class CallManager {
  readonly call = signal<ActiveCall | null>(null);
  readonly ringing = signal<Ringing[]>([]);
  readonly tiles = signal<Map<string, Tile>>(new Map());
  readonly local = signal<LocalMedia>({ stream: null, audio: false, video: false, muted: false, screen: false });
  readonly localSpeaking = signal(false);
  readonly channelCalls = signal<Map<string, ChannelCall>>(new Map());
  readonly ended = signal<Ended | null>(null);
  /** The last media/call problem, as an i18n key under `call.errors`. */
  readonly problem = signal<string | null>(null);
  readonly info = signal<CallInfo | null>(null);
  readonly devices = persistedSignal<DeviceChoice>('ferrix.callDevices', {});
  readonly privacy = persistedSignal<Privacy>('ferrix.callPrivacy', 'all');
  /** Start channel calls end-to-end encrypted (when the server allows). */
  readonly preferE2ee = persistedSignal<boolean>('ferrix.callE2ee', true);
  /** The current call's safety code, while it is end-to-end encrypted. */
  readonly safety = signal<string | null>(null);

  private readonly frames = new Reassembler();
  private readonly peers = new Map<string, PeerLink>();
  private readonly detectors = new Map<string, SpeakingDetector>();
  private sfu: SfuSession | null = null;
  /** The server's mute of this seat when the SFU session was opened: its token carries it. */
  private sfuMuted: boolean | null = null;
  private ice: { config: IceConfig; until: number } | null = null;
  private readonly iceWaiters: ((ice: IceConfig) => void)[] = [];
  /** Offers waiting for the user to accept (by call id). */
  private readonly offers = new Map<string, SessionDescription>();
  /** Candidates that arrived before their peer connection existed. */
  private readonly early = new Map<string, unknown[]>();
  private ringTimer: ReturnType<typeof setTimeout> | undefined;
  private endedTimer: ReturnType<typeof setTimeout> | undefined;
  private localDetector: SpeakingDetector | null = null;

  // End-to-end encryption of the current call.
  private keys: CallKeys | null = null;
  private frameCrypto: FrameCrypto | null = null;
  /** Public keys of the other participants (by sid; the nick in 1:1). */
  private readonly pubkeys = new Map<string, string>();
  /** Our media key in SFU calls. */
  private mediaKey: { raw: Uint8Array<ArrayBuffer>; idx: number } | null = null;
  /** Key messages handed to us before we knew their sender. */
  private readonly pendingKeys = new Map<string, { nick: string; payload: unknown }[]>();
  /** The media keys installed for each participant (the last few indices):
   * a replacement SFU session gets them again, as nobody resends a key to a
   * seat whose id and public key did not change. */
  private readonly remoteKeys = new Map<string, { raw: Uint8Array<ArrayBuffer>; idx: number }[]>();
  /** The ML-KEM reply that rides along in our 1:1 answer (by call id). */
  private readonly kemReplies = new Map<string, KemMessage>();
  private rotateTimer: ReturnType<typeof setTimeout> | undefined;
  private safetySeq = 0;
  /** 1:1 offers and answers, applied one after the other (each may first
   * wait for its key). */
  private directChain: Promise<void> = Promise.resolve();
  /** Bumped whenever a call ends: async work of an ended call checks it
   * before touching the state of the next. */
  private epoch = 0;
  /** What the pending `CALL START`/`JOIN` asked for (a channel or a call
   * id), so a late answer to an abandoned attempt is told apart. */
  private pendingTarget: string | null = null;
  /** `CALL START`/`JOIN` requests of abandoned attempts whose answer has
   * not come yet (oldest first). The server answers in order, so the first
   * answer for such a target belongs to the abandoned request, even when a
   * new attempt asked for the same channel. */
  private abandoned: { target: string; id: string }[] = [];
  /** Mesh peers whose frames go through the E2EE transforms. */
  private readonly cryptoPeers = new Set<string>();
  /** Mesh signalling that arrived before frame encryption was ready. */
  private heldMesh: { frame: Frame; payload: unknown }[] = [];
  /** What a preview without a stream left switched on, for the next call. */
  private wanted: { audio: boolean; video: boolean } | null = null;

  // Screen sharing.
  private screenTrack: MediaStreamTrack | null = null;
  /** The shared screen's sound, when the picked surface has any. */
  private screenAudio: MediaStreamTrack | null = null;
  /** The stream our screen share travels in, one per call. */
  private screenStream: MediaStream | null = null;
  /** Remote streams per participant, by stream id. */
  private readonly remoteStreams = new Map<string, Map<string, MediaStream>>();
  /** The stream id each participant shares its screen in. */
  private readonly remoteScreenIds = new Map<string, string>();

  constructor(
    readonly client: IrcClient,
    private readonly deps: CallDeps = defaultDeps,
  ) {
    client.onMessage((msg) => this.handle(msg));
    client.onBatch((b) => {
      for (const m of b.messages) if (m.command === 'CALL') this.handle(m);
    });
  }

  /** Whether the server offers calls on this connection. */
  available(): boolean {
    return this.client.has(CALLS_CAP);
  }

  /** Whether channel calls can be started here. */
  groupAvailable(): boolean {
    return this.available() && this.info.value?.group !== false;
  }

  private me(nick: string | undefined): boolean {
    return nick !== undefined && this.client.fold(nick) === this.client.fold(this.client.nick.peek());
  }

  // ----- IRC input ----------------------------------------------------------

  private handle(msg: Message): void {
    switch (msg.command) {
      case 'TAGMSG': {
        if (!(CALL_TAG in msg.tags)) return;
        const frame = readFrame(msg.tags, msg.source?.name ?? '');
        if (!frame) return;
        // Server-generated frames (no user part) are authoritative.
        if (!msg.source?.user) this.serverFrame(frame);
        else this.peerFrame(frame);
        return;
      }
      case 'CALL':
        this.callLine(msg);
        return;
      case 'FAIL':
        if (msg.params[0] === 'CALL' || (msg.params[0] === 'TAGMSG' && CALL_FAIL_CODES.has(msg.params[1] ?? ''))) {
          this.failed(msg);
        }
        return;
      case 'JOIN':
        if (this.me(msg.source?.name) && this.available()) this.client.send('CALL', ['LIST', msg.params[0] ?? '']);
        return;
      case 'PART':
      case 'KICK': {
        const gone = msg.command === 'KICK' ? msg.params[1] : msg.source?.name;
        if (this.me(gone)) this.forgetChannel(msg.params[0] ?? '');
        return;
      }
      case '001':
        this.welcomed();
        return;
    }
  }

  /** (Re)connected: refresh what the server supports and resume calls. */
  private welcomed(): void {
    this.ice = null;
    // Requests on the old connection are never answered.
    this.abandoned = [];
    if (!this.available()) return;
    this.client.send('CALL', ['INFO']);
    if (this.privacy.peek() !== 'all') this.client.send('CALL', ['PRIVACY', this.privacy.peek()]);
    const call = this.call.peek();
    if (!call) return;
    if (call.kind === 'group') {
      // The server kept our place for the reconnect grace period.
      this.client.send('CALL', ['JOIN', call.id, this.local.peek().video ? 'video' : 'audio', ...this.keyOption()]);
    } else {
      // Rebind the call to this connection.
      this.sendMedia();
    }
  }

  private failed(msg: Message): void {
    const [command, code = '', ...context] = msg.params;
    const text = msg.params.at(-1) ?? '';
    const call = this.call.peek();
    const callId = context.find((c) => c === call?.id) ?? context[1];
    const known: Record<string, string> = {
      ACCOUNT_REQUIRED: 'accountRequired',
      NOT_PERMITTED: 'notPermitted',
      CALL_FULL: 'full',
      BANNED_FROM_CALL: 'banned',
      SFU_UNAVAILABLE: 'sfuUnavailable',
      RATE_LIMITED: 'rateLimited',
      NO_SUCH_CALL: 'noSuchCall',
      NOT_ON_CHANNEL: 'notOnChannel',
      ALREADY_ACTIVE: 'alreadyActive',
      CALL_UNAVAILABLE: 'unavailable',
      USER_NOT_ON_CHANNEL: 'userNotOnChannel',
      MUTED: 'mutedByModerator',
      CALL_LIMIT: 'limit',
      E2EE_REQUIRED: 'e2eeUnsupported',
      CALL_NOT_ALLOWED: 'notAllowed',
      RELAY_UNAVAILABLE: 'relayUnavailable',
    };
    if (command === 'TAGMSG') {
      if (call && call.status === 'outgoing' && callId === call.id) {
        this.finish(code === 'CALL_UNAVAILABLE' ? 'unavailable' : code === 'RATE_LIMITED' ? 'rateLimited' : 'error');
      } else if (!call || callId !== call.id) {
        // Not about the running call (or no call id at all): still tell the
        // user — the chat view leaves call failures to us.
        this.problem.value = known[code] ?? 'failed';
      }
      return;
    }
    const sub = context[0] ?? '';
    if (sub === 'START' || sub === 'JOIN') {
      const about = context[1] ?? '';
      // The answer to an abandoned attempt (the oldest one that asked for
      // this, or else the oldest one: answers come in order) is not about
      // the current attempt, even when both asked for the same channel.
      if (this.takeAbandoned(about, call?.id ?? '') || this.abandoned.shift()) return;
      const current = this.pendingTarget !== null;
      if (call?.kind === 'group' && call.status === 'connecting' && !current) return;
      this.pendingTarget = null;
    }
    if (code === 'ALREADY_ACTIVE' && sub === 'START' && context[2] && call?.kind === 'group' && call.status === 'connecting') {
      // Someone was faster: join theirs (the attempt stays "connecting").
      this.pendingTarget = context[2];
      this.client.send('CALL', ['JOIN', context[2], this.local.peek().video ? 'video' : 'audio', ...this.keyOption()]);
      return;
    }
    // A join that failed leaves the "connecting" state.
    if (call?.kind === 'group' && call.status === 'connecting' && (sub === 'JOIN' || sub === 'START')) {
      this.finish(known[code] ?? 'error');
      return;
    }
    this.problem.value = known[code] ?? text;
  }

  /** Drop the oldest abandoned request for `about` (a channel or call id;
   * `id` is the current call's id, ignored when empty), if any. */
  private takeAbandoned(about: string, id = ''): boolean {
    const folded = this.client.fold(about);
    const i = this.abandoned.findIndex((a) => this.client.fold(a.target) === folded || (!!a.id && a.id === about) || (!!id && a.id === id && id === about));
    if (i < 0) return false;
    this.abandoned.splice(i, 1);
    return true;
  }

  private serverFrame(frame: Frame): void {
    if (frame.kind !== 'hangup') return;
    const reason = frame.tags[REASON_TAG] ?? 'ended';
    this.dismiss(frame.callId);
    const call = this.call.peek();
    if (call?.kind === 'direct' && call.id === frame.callId) this.finish(reason);
  }

  private peerFrame(raw: Frame): void {
    const done = this.frames.push(raw);
    if (!done) return;
    const { frame, payload } = done;
    const call = this.call.peek();
    // Mesh signalling of the channel call we are in.
    if (call?.kind === 'group' && call.id === frame.callId) {
      this.meshFrame(frame, payload);
      return;
    }
    const ours = call?.kind === 'direct' && call.id === frame.callId && this.client.fold(call.peer) === this.client.fold(frame.from);
    switch (frame.kind) {
      case 'offer':
        if (ours) {
          void this.directDescription(frame.callId, 'offer', payload);
        } else if (isOffer(payload)) {
          // Types are erased at runtime: only a real SDP offer may ring.
          this.incomingOffer(frame, payload);
        }
        break;
      case 'answer':
        if (ours) void this.directDescription(frame.callId, 'answer', payload);
        break;
      case 'candidate':
        if (ours && this.peers.has(frame.callId)) void this.peers.get(frame.callId)?.handle('candidate', payload);
        else if (this.offers.has(frame.callId) || ours) this.early.set(frame.callId, [...(this.early.get(frame.callId) ?? []), payload]);
        break;
      case 'media':
        if (ours) this.remoteMedia(frame.from, frame.tags[MEDIA_TAG] ?? '');
        break;
      case 'reject':
        this.dismiss(frame.callId);
        if (ours) {
          const reason = frame.tags[REASON_TAG];
          this.finish(reason === 'busy' || reason === 'unavailable' || reason === 'e2ee' ? reason : 'rejected');
        }
        break;
      case 'hangup':
        this.dismiss(frame.callId);
        if (ours) this.finish(frame.tags[REASON_TAG] === 'e2ee' ? 'e2ee' : call?.status === 'outgoing' ? 'cancelled' : 'hangup');
        break;
      case 'key':
        if (ours) void this.directKem(frame.callId, payload);
        break;
      case 'ringing':
        break;
    }
  }

  private incomingOffer(frame: Frame, offer: SessionDescription): void {
    if (this.ringing.peek().some((r) => r.id === frame.callId)) return;
    if (this.call.peek()) {
      // Busy: decline right away.
      this.sendFrames(frame.from, frameTags('reject', frame.callId, undefined, { [REASON_TAG]: 'busy' }));
      return;
    }
    this.offers.set(frame.callId, offer);
    this.ringing.value = [
      ...this.ringing.peek(),
      { id: frame.callId, kind: 'direct', from: frame.from, video: frame.tags[MEDIA_TAG] === 'video', at: Date.now() },
    ];
    this.sendFrames(frame.from, frameTags('ringing', frame.callId));
  }

  private callLine(msg: Message): void {
    const [sub = '', ...p] = msg.params;
    switch (sub) {
      case 'ICE': {
        const ice = parseJson<IceConfig & { ttl?: number }>(p[0]) ?? {};
        this.ice = { config: ice, until: Date.now() + Math.max(60, (ice.ttl ?? 600) - 60) * 1000 };
        for (const resolve of this.iceWaiters.splice(0)) resolve(ice);
        break;
      }
      case 'INFO':
        this.info.value = parseJson<CallInfo>(p[0]);
        break;
      case 'PRIVACY':
        if (p[0]) this.privacy.value = p[0] as Privacy;
        break;
      case 'STARTED': {
        const [channel = '', id = '', media = 'audio', by = ''] = p;
        this.setChannelCall({ id, channel, media: media === 'video' ? 'video' : 'audio', count: 0, startedBy: by });
        break;
      }
      case 'ACTIVE': {
        const [channel = '', id = '', media = 'audio', count = '0', by = ''] = p;
        this.setChannelCall({ id, channel, media: media === 'video' ? 'video' : 'audio', count: Number(count) || 0, startedBy: by });
        break;
      }
      case 'ENDED': {
        const [channel = '', id = '', reason = 'ended'] = p;
        this.forgetChannelCall(channel, id);
        this.dismiss(id);
        const call = this.call.peek();
        if (call?.kind === 'group' && call.id === id) this.finish(reason);
        break;
      }
      case 'JOINED':
        void this.joined(p[0] ?? '', p[1] ?? '', parseJson<JoinedInfo>(p[2]));
        break;
      case 'PARTICIPANT':
        this.participant(p[0] ?? '', p[1] ?? '', p[2] ?? '', p[3] ?? '');
        break;
      case 'INVITE': {
        const [id = '', channel = '', media = 'audio'] = p;
        const from = msg.source?.name ?? '';
        if (this.call.peek()?.id === id || this.ringing.peek().some((r) => r.id === id)) break;
        this.ringing.value = [...this.ringing.peek(), { id, kind: 'group', from, channel, video: media === 'video', at: Date.now() }];
        break;
      }
      case 'MUTED':
        this.mutedByModerator(true);
        break;
      case 'UNMUTED':
        this.mutedByModerator(false);
        break;
      case 'KICKED':
        this.problem.value = 'kicked';
        break;
      case 'LEFT': {
        const [id = '', reason = 'left'] = p;
        const call = this.call.peek();
        if (call?.kind === 'group' && call.id === id && reason !== 'left') this.finish(reason);
        break;
      }
    }
  }

  private setChannelCall(c: ChannelCall): void {
    const next = new Map(this.channelCalls.peek());
    next.set(this.client.fold(c.channel), c);
    this.channelCalls.value = next;
  }

  private forgetChannelCall(channel: string, id: string): void {
    const key = this.client.fold(channel);
    if (this.channelCalls.peek().get(key)?.id !== id) return;
    const next = new Map(this.channelCalls.peek());
    next.delete(key);
    this.channelCalls.value = next;
  }

  private forgetChannel(channel: string): void {
    const next = new Map(this.channelCalls.peek());
    next.delete(this.client.fold(channel));
    this.channelCalls.value = next;
  }

  // ----- tiles --------------------------------------------------------------

  private setTile(sid: string, fn: (tile: Tile | undefined) => Tile | undefined): void {
    const next = new Map(this.tiles.peek());
    const tile = fn(next.get(sid));
    if (tile) next.set(sid, tile);
    else next.delete(sid);
    this.tiles.value = next;
  }

  private tileByNick(nick: string): Tile | undefined {
    const folded = this.client.fold(nick);
    return [...this.tiles.peek().values()].find((t) => !t.self && this.client.fold(t.nick) === folded);
  }

  private remoteStream(sid: string, stream: MediaStream | null): void {
    this.setTile(sid, (t) => (t ? { ...t, stream } : t));
    this.detectors.get(sid)?.stop();
    this.detectors.delete(sid);
    if (stream && this.call.peek()?.mode !== 'sfu' && stream.getAudioTracks().length) {
      this.detectors.set(sid, new SpeakingDetector(stream, (speaking) => this.setTile(sid, (t) => (t ? { ...t, speaking } : t))));
    }
  }

  private participant(id: string, nick: string, event: string, flags: string): void {
    const call = this.call.peek();
    if (call?.kind === 'group' && call.id === id) {
      const f = parseFlags(flags);
      const sid = f.sid ?? nick;
      if (event === 'LEAVE') {
        if (this.dropParticipant(sid)) {
          // Whoever left must not follow the rest of the call.
          if (call.mode === 'sfu' && call.e2ee) this.rotateMediaKey();
          void this.updateSafety();
        }
      } else if (!this.me(nick) || f.sid !== this.selfSid) {
        this.setTile(sid, (t) => ({
          sid,
          nick,
          self: false,
          audio: f.audio === 'on',
          video: f.video === 'on',
          muted: f.muted === 'yes',
          conn: f.conn ?? 'ok',
          speaking: t?.speaking ?? false,
          stream: t?.stream ?? null,
          screen: f.screen === 'off' ? null : (t?.screen ?? null),
        }));
        if (f.screen === 'off') this.remoteScreenIds.delete(sid);
        if (call.e2ee && validPublicKey(f.key) && this.pubkeys.get(sid) !== f.key) this.peerKeyChanged(sid, nick, f.key);
      }
    }
    // Keep the channel badge's participant count current.
    for (const c of this.channelCalls.peek().values()) {
      if (c.id !== id) continue;
      const delta = event === 'JOIN' ? 1 : event === 'LEAVE' ? -1 : 0;
      if (delta) this.setChannelCall({ ...c, count: Math.max(0, c.count + delta) });
    }
  }

  private selfSid = '';

  /** Forget a participant of the channel call; `true` if it had a key. */
  private dropParticipant(sid: string): boolean {
    this.remoteKeys.delete(sid);
    this.peers.get(sid)?.close();
    this.peers.delete(sid);
    this.cryptoPeers.delete(sid);
    this.remoteStream(sid, null);
    this.setTile(sid, () => undefined);
    this.remoteStreams.delete(sid);
    this.remoteScreenIds.delete(sid);
    this.pendingKeys.delete(sid);
    this.frameCrypto?.drop(sid);
    return this.pubkeys.delete(sid);
  }

  // ----- actions: 1:1 --------------------------------------------------------

  /** Use the stream a preview already opened (so the browser does not ask
   * twice). Ignored, and stopped, while another call is running. */
  adoptStream(stream: MediaStream | null, audio = true, video = true): void {
    if (!stream) {
      // No preview stream (both switched off, or capture failed or still
      // pending): the next call opens only what the user left switched on,
      // never the microphone behind their back.
      this.wanted = this.call.peek() ? null : { audio, video };
      return;
    }
    if (this.call.peek()) {
      stopStream(stream);
      return;
    }
    stopStream(this.local.peek().stream);
    for (const track of stream.getAudioTracks()) track.enabled = audio;
    this.setLocal(stream);
  }

  /** Start `call`, one we place: shown at once, then its media and its
   * keys (`frames`: sent in call frames, as a direct call's are). Without
   * media (access denied, no device) the call still goes ahead: we can
   * listen and watch, and switch the microphone on once allowed. Whether
   * it is encrypted; undefined once it was cancelled meanwhile, or ended
   * because it could not be encrypted as required. */
  private async beginOwnCall(call: ActiveCall, frames: boolean): Promise<boolean | undefined> {
    this.clearEnded();
    this.call.value = call;
    const epoch = this.epoch;
    await this.openMedia(true, call.video);
    if (epoch !== this.epoch) return undefined; // cancelled meanwhile
    const secure = await this.prepareE2ee(call.id, frames);
    if (epoch !== this.epoch) return undefined;
    if (secure === null) {
      this.finish('e2ee', false);
      return undefined;
    }
    return secure;
  }

  /** Call `nick`. */
  async startDirect(nick: string, video: boolean): Promise<void> {
    if (!this.available() || this.call.peek()) return;
    const id = newCallId();
    const secure = await this.beginOwnCall({ kind: 'direct', id, peer: nick, mode: 'p2p', status: 'outgoing', video, since: 0, e2ee: false }, true);
    if (secure === undefined) return;
    const epoch = this.epoch;
    const ice = await this.fetchIce();
    if (epoch !== this.epoch) return;
    this.setSelfTile();
    this.setTile(nick, () => ({ sid: nick, nick, self: false, audio: true, video, muted: false, conn: 'ok', speaking: false, stream: null, screen: null }));
    let first = true;
    const peer = this.createPeer(id, nick, false, ice, (kind, payload) => {
      const body = this.withKey(id, kind, payload);
      const tags = first && kind === 'offer' ? frameTags('offer', id, body, { [MEDIA_TAG]: video ? 'video' : 'audio' }) : frameTags(kind, id, body);
      if (kind === 'offer') first = false;
      this.sendFrames(nick, tags);
    }, secure ? this.linkCrypto(id) : undefined);
    peer.start(this.local.peek().stream);
    const ring = (this.info.peek()?.ringTimeout ?? 45) + 5;
    this.ringTimer = setTimeout(() => {
      if (this.call.peek()?.id === id && this.call.peek()?.status === 'outgoing') this.hangup('unanswered');
    }, ring * 1000);
  }

  /** Accept a ringing 1:1 call or channel-call invitation. */
  async accept(id: string, video: boolean): Promise<void> {
    const ring = this.ringing.peek().find((r) => r.id === id);
    if (!ring) return;
    const offer = this.offers.get(id);
    const early = this.early.get(id) ?? [];
    this.dismiss(id);
    if (ring.kind === 'group') {
      await this.joinGroup(id, video);
      return;
    }
    if (this.call.peek() || !offer) return;
    this.clearEnded();
    this.call.value = { kind: 'direct', id, peer: ring.from, mode: 'p2p', status: 'connecting', video: ring.video, since: 0, e2ee: false };
    const epoch = this.epoch;
    // Without media we still connect (and can listen); the user may retry.
    await this.openMedia(true, video);
    if (epoch !== this.epoch) return;
    const { key: offerKey, kem: offerKem, ...description } = offer as SessionDescription & { key?: unknown; kem?: unknown };
    // Encrypt when the caller does (and we can); the server may insist.
    const secure = validPublicKey(offerKey) || this.e2eePolicy() === 'required' ? await this.prepareE2ee(id, true) : false;
    if (epoch !== this.epoch) return;
    if (secure === null || (!validPublicKey(offerKey) && this.e2eePolicy() === 'required')) {
      if (secure !== null) this.problem.value = 'e2eePeerUnsupported';
      this.hangup('e2ee');
      return;
    }
    const ice = await this.fetchIce();
    if (epoch !== this.epoch) return;
    this.setSelfTile();
    this.setTile(ring.from, () => ({ sid: ring.from, nick: ring.from, self: false, audio: true, video: ring.video, muted: false, conn: 'ok', speaking: false, stream: null, screen: null }));
    if (secure && (!(await this.directKey(id, ring.from, offerKey, offerKem, 'offer')) || epoch !== this.epoch)) return;
    const peer = this.createPeer(
      id,
      ring.from,
      true,
      ice,
      (kind, payload) => this.sendFrames(ring.from, frameTags(kind, id, this.withKey(id, kind, payload))),
      secure ? this.linkCrypto(id) : undefined,
    );
    // Each step re-checks that this call (and this peer) is still current:
    // a late result of an ended call must not touch the next one.
    const current = () => epoch === this.epoch && this.peers.get(id) === peer;
    try {
      await peer.accept(description, this.local.peek().stream);
      if (!current()) return;
      for (const candidate of [...early, ...(this.early.get(id) ?? [])]) {
        await peer.handle('candidate', candidate);
        if (!current()) return;
      }
      this.early.delete(id);
      this.sendMedia();
    } catch {
      if (current()) this.hangup('error');
    }
  }

  /** Decline a ringing call (or ignore an invitation). */
  reject(id: string): void {
    const ring = this.ringing.peek().find((r) => r.id === id);
    if (!ring) return;
    this.dismiss(id);
    if (ring.kind === 'direct') this.sendFrames(ring.from, frameTags('reject', id));
  }

  /** Remove a ringing entry (answered/declined elsewhere, cancelled). */
  private dismiss(id: string): void {
    this.offers.delete(id);
    this.early.delete(id);
    this.frames.forget(id);
    if (this.ringing.peek().some((r) => r.id === id)) this.ringing.value = this.ringing.peek().filter((r) => r.id !== id);
  }

  // ----- actions: channel calls ---------------------------------------------

  /** Start a call in `channel` (joining it). */
  async startGroup(channel: string, video: boolean): Promise<void> {
    if (!this.groupAvailable() || this.call.peek()) return;
    const secure = await this.beginOwnCall({ kind: 'group', id: '', peer: channel, mode: 'mesh', status: 'connecting', video, since: 0, e2ee: false }, false);
    if (secure === undefined) return;
    const encrypt = secure && (this.preferE2ee.peek() || this.e2eePolicy() === 'required');
    this.pendingTarget = channel;
    this.client.send('CALL', ['START', channel, video ? 'video' : 'audio', ...(encrypt ? ['e2ee'] : []), ...this.keyOption()]);
  }

  /** Join a channel call by id or by channel. */
  async joinGroup(idOrChannel: string, video: boolean): Promise<void> {
    if (!this.available()) return;
    const current = this.call.peek();
    if (current && current.id !== idOrChannel) this.hangup();
    this.clearEnded();
    const known = [...this.channelCalls.peek().values()].find((c) => c.id === idOrChannel || this.client.fold(c.channel) === this.client.fold(idOrChannel));
    this.call.value = { kind: 'group', id: known?.id ?? '', peer: known?.channel ?? idOrChannel, mode: 'mesh', status: 'connecting', video, since: 0, e2ee: false };
    const epoch = this.epoch;
    await this.openMedia(true, video);
    if (epoch !== this.epoch) return; // cancelled meanwhile
    // Without keys we can still join calls that are not encrypted.
    await this.prepareE2ee('', false);
    if (epoch !== this.epoch) return;
    this.pendingTarget = idOrChannel;
    this.client.send('CALL', ['JOIN', idOrChannel, video ? 'video' : 'audio', ...this.keyOption()]);
  }

  private async joined(id: string, channel: string, info: JoinedInfo | null): Promise<void> {
    const call = this.call.peek();
    // The answer to an abandoned request for this call (accepted below all
    // the same when the current attempt asked for the same call).
    if (!this.takeAbandoned(id)) this.takeAbandoned(channel);
    // Before the first JOINED the attempt has no id yet: it must answer
    // what we asked for (a channel or an id), not an attempt we abandoned.
    const target = this.pendingTarget;
    const answersPending =
      !!call?.id || (target !== null && (target === id || this.client.fold(target) === this.client.fold(channel)));
    if (!info || !call || call.kind !== 'group' || (call.id && call.id !== id) || !answersPending) {
      // Joined from another tab of ours, or after we gave up: leave again
      // (without disturbing the attempt that is current).
      if (info && (!call || !answersPending)) this.client.send('CALL', ['LEAVE', id]);
      return;
    }
    this.pendingTarget = null;
    const resumed = call.id === id && call.status !== 'connecting';
    const sidChanged = this.selfSid !== info.self.sid;
    const e2ee = info.e2ee === true;
    if (e2ee && !this.keys) {
      // The server lets nobody in without a key; this is a stale answer.
      this.problem.value = 'e2eeUnsupported';
      this.hangup('e2ee');
      return;
    }
    if (this.keys) this.keys.callId = id;
    this.selfSid = info.self.sid;
    this.call.value = { ...call, id, peer: channel, mode: info.mode, video: info.media === 'video', status: resumed ? call.status : 'connecting', e2ee };
    // The server's word at each (re)join, both ways: a restriction that has
    // ended (voice granted meanwhile) lifts the forced mute, while the
    // user's own microphone choice stays as it was.
    if (info.self.muted) this.mutedByModerator(true, false);
    else if (this.local.peek().muted) this.mutedByModerator(false, false);
    const local = this.local.peek();
    this.setSelfTile();
    // Whoever left while we were away (a resume) is gone.
    const present = new Set(info.participants.map((p) => p.sid));
    let dropped = false;
    for (const sid of new Set([...this.tiles.peek().keys(), ...this.pubkeys.keys(), ...this.peers.keys()])) {
      if (!this.tiles.peek().get(sid)?.self && sid !== this.selfSid && !present.has(sid)) dropped = this.dropParticipant(sid) || dropped;
    }
    for (const p of info.participants) {
      const { key, screen, ...rest } = p;
      this.setTile(p.sid, (t) => ({ ...rest, self: false, speaking: t?.speaking ?? false, stream: t?.stream ?? null, screen: screen ? (t?.screen ?? null) : null }));
      if (e2ee && validPublicKey(key)) {
        this.pubkeys.set(p.sid, key);
        this.sendKem(p.sid, p.nick);
      }
    }
    void this.updateSafety();
    this.ice = { config: info.ice, until: Date.now() + 5 * 60 * 1000 };
    if (info.mode === 'sfu' && info.sfu) {
      // Same seat and same permissions: the open SFU session carries on. A
      // mute lifted (or imposed) meanwhile needs the new token's rights.
      if (resumed && !sidChanged && this.sfuMuted === info.self.muted) {
        if (dropped && e2ee) this.rotateMediaKey();
        return;
      }
      this.sfuMuted = info.self.muted;
      // Replaced, not hung up: the local tracks are published again below.
      this.sfu?.disconnect({ keepTracks: true });
      const sfu = this.deps.sfu({
        onStream: (sid, stream) => this.remoteStream(sid, stream),
        onScreen: (sid, stream) => this.setTile(sid, (t) => (t ? { ...t, screen: stream } : t)),
        onEncryptionError: () => {
          this.problem.value = 'e2eeFailed';
        },
        onSpeakers: (sids) => {
          const set = new Set(sids);
          this.localSpeaking.value = set.has(this.selfSid);
          const next = new Map(this.tiles.peek());
          for (const [k, tile] of next) next.set(k, { ...tile, speaking: set.has(k) });
          this.tiles.value = next;
        },
        onState: (state) => this.mediaState(state === 'disconnected' ? 'failed' : state),
      });
      this.sfu = sfu;
      if (e2ee) {
        // Our media key, handed to everyone (and to whoever joins later).
        this.mediaKey = { raw: newMediaKey(), idx: 0 };
        void sfu.setKey(this.selfSid, this.mediaKey.raw, 0);
        // The others' keys, which they will not send again to this seat.
        if (!sidChanged) {
          for (const [sid, keys] of this.remoteKeys) for (const { raw, idx } of keys) void sfu.setKey(sid, raw, idx);
        } else {
          this.remoteKeys.clear();
        }
        for (const p of info.participants) void this.sendMediaKey(p.sid, p.nick);
      }
      try {
        await sfu.connect(info.sfu.url, info.sfu.token, local.stream, {
          ...(info.ice.maxBitrateKbps ? { maxBitrateKbps: info.ice.maxBitrateKbps } : {}),
          e2ee,
          // Muted by a moderator: listen only, until the grant comes back.
          microphone: !this.local.peek().muted,
        });
        if (this.screenTrack && this.sfu === sfu) await sfu.setScreen(this.screenTrack);
        // Not while muted (also on a rejoin of the same seat): the unmute
        // publishes it again.
        if (this.screenAudio && this.sfu === sfu && !this.local.peek().muted) await sfu.setScreenAudio(this.screenAudio);
      } catch {
        if (this.sfu !== sfu) return; // left (or reconnected) meanwhile
        this.problem.value = e2ee && !this.deps.e2eeSupported() ? 'e2eeUnsupported' : 'sfuUnavailable';
        this.hangup('error');
      }
      return;
    }
    const epoch = this.epoch;
    const ready = !e2ee || !!(await this.frameCryptoReady());
    if (epoch !== this.epoch) return;
    if (!ready) {
      this.problem.value = 'e2eeUnsupported';
      this.hangup('e2ee');
      return;
    }
    // Signalling that waited for frame encryption can go ahead now.
    const held = this.heldMesh;
    this.heldMesh = [];
    for (const h of held) this.meshFrame(h.frame, h.payload);
    // Mesh: the newcomer offers to everyone already there.
    if (resumed && !sidChanged) {
      for (const peer of this.peers.values()) peer.restart();
      return;
    }
    if (resumed) {
      // Back on a new connection: the others dropped our old seat (and
      // their connections to it), so we connect afresh, as a newcomer.
      for (const [sid, peer] of this.peers) {
        peer.close();
        this.frameCrypto?.drop(sid);
        this.remoteStreams.delete(sid);
      }
      this.peers.clear();
      this.cryptoPeers.clear();
    }
    for (const p of info.participants) {
      const peer = this.meshPeer(p.sid, p.nick, false);
      if (!peer) continue;
      peer.start(local.stream);
      this.shareWith(peer, p.nick);
    }
    if (!info.participants.length) this.mediaState('connected');
  }

  private meshPeer(sid: string, nick: string, polite: boolean): PeerLink | null {
    const call = this.call.peek();
    const existing = this.peers.get(sid);
    // An encrypted call never reuses a link made without the transforms.
    if (existing && (!call?.e2ee || this.cryptoPeers.has(sid))) return existing;
    if (call?.e2ee && !this.frameCrypto) return null; // not ready: see heldMesh
    if (existing) {
      existing.close();
      this.peers.delete(sid);
    }
    if (call?.e2ee) this.cryptoPeers.add(sid);
    const peer = this.createPeer(
      sid,
      sid,
      polite,
      this.ice?.config ?? {},
      (kind, payload) => {
        if (call) this.sendFrames(nick, frameTags(kind, call.id, payload));
      },
      call?.e2ee ? this.linkCrypto(sid) : undefined,
    );
    const key = this.pubkeys.get(sid);
    if (call?.e2ee && key) this.meshLink(sid, key);
    return peer;
  }

  private meshFrame(frame: Frame, payload: unknown): void {
    const call = this.call.peek();
    if (frame.kind === 'key') {
      void this.receivedKey(frame.from, payload);
      return;
    }
    if (frame.kind === 'media') {
      this.remoteMedia(frame.from, frame.tags[MEDIA_TAG] ?? '');
      return;
    }
    if (call?.mode !== 'mesh') return;
    if (call.e2ee && !this.frameCrypto) {
      // Frame encryption is still starting: no link may exist without it,
      // so hold the signalling (a few frames per newcomer) until it can.
      if (this.heldMesh.length < 64) this.heldMesh.push({ frame, payload });
      return;
    }
    const sid = this.tileByNick(frame.from)?.sid ?? frame.from;
    const existing = this.peers.get(sid);
    if (frame.kind === 'offer' && !existing) {
      // A newcomer's first offer: answer it with our media.
      const peer = this.meshPeer(sid, frame.from, true);
      if (!peer) return;
      const epoch = this.epoch;
      void peer
        .accept(payload as SessionDescription, this.local.peek().stream)
        .then(() => {
          if (epoch === this.epoch && this.peers.get(sid) === peer) this.shareWith(peer, frame.from);
        })
        .catch(() => undefined);
    } else if (frame.kind === 'offer' || frame.kind === 'answer' || frame.kind === 'candidate') {
      void existing?.handle(frame.kind, payload);
    }
  }

  // ----- end-to-end encryption -------------------------------------------------

  /** The server's policy (older servers say nothing: optional). */
  private e2eePolicy(): 'off' | 'optional' | 'required' {
    return this.info.peek()?.e2ee ?? 'optional';
  }

  /** Whether calls from here can be end-to-end encrypted. */
  e2eeAvailable(): boolean {
    return this.e2eePolicy() !== 'off' && this.deps.e2eeSupported();
  }

  /**
   * Make the keys of call `id` (and, with `frames`, the frame encryption of
   * peer connections). `true` when ready, `false` when the call goes ahead
   * unencrypted, `null` when it cannot: the server requires encryption this
   * browser lacks.
   */
  private async prepareE2ee(id: string, frames: boolean): Promise<boolean | null> {
    const epoch = this.epoch;
    let ready = false;
    if (this.e2eeAvailable()) {
      try {
        const keys = this.keys ?? (await CallKeys.create(id));
        if (epoch !== this.epoch) return false; // the call ended meanwhile
        this.keys = keys;
        ready = !frames || !!(await this.frameCryptoReady());
      } catch {
        ready = false;
      }
    }
    if (epoch !== this.epoch) return false;
    if (ready) return true;
    this.keys = null;
    if (this.e2eePolicy() === 'required') {
      this.problem.value = 'e2eeUnsupported';
      return null;
    }
    return false;
  }

  private async frameCryptoReady(): Promise<FrameCrypto | null> {
    if (this.frameCrypto) return this.frameCrypto;
    const epoch = this.epoch;
    const made = await this.deps.frameCrypto().catch(() => null);
    if (epoch !== this.epoch || (this.frameCrypto && this.frameCrypto !== made)) {
      // The call ended meanwhile (or another caller was faster).
      made?.close();
      return epoch === this.epoch ? this.frameCrypto : null;
    }
    this.frameCrypto = made;
    return made;
  }

  /** `key=<our public key>` for `CALL START`/`JOIN`, if we have keys. */
  private keyOption(): string[] {
    return this.keys ? [`key=${this.keys.pub}`] : [];
  }

  /** Our public key rides along in 1:1 offers and answers; offers carry our
   * ML-KEM key, the first answer what we encapsulated for the caller. */
  private withKey(id: string, kind: 'offer' | 'answer' | 'candidate', payload: unknown): unknown {
    if (!this.keys || kind === 'candidate') return payload;
    const body: Record<string, unknown> = { ...(payload as object), key: this.keys.pub };
    if (kind === 'offer') body.kem = { ek: this.keys.ek };
    const reply = kind === 'answer' ? this.kemReplies.get(id) : undefined;
    if (reply) {
      body.kem = reply;
      this.kemReplies.delete(id);
    }
    return body;
  }

  private linkCrypto(link: string): LinkCrypto | undefined {
    const frames = this.frameCrypto;
    if (!frames) return undefined;
    return { config: frames.peerConfig(), attach: (endpoint, dir) => frames.attach(link, endpoint, dir) };
  }

  /** Key the frames of peer connection `link` for the holder of `key`. */
  private async keyLink(link: string, key: string): Promise<boolean> {
    const frames = this.frameCrypto;
    const keys = this.keys;
    if (!frames || !keys) return false;
    try {
      const { send, recv } = await keys.linkKeys(key);
      if (this.frameCrypto === frames) frames.setKeys(link, send, recv);
      return true;
    } catch {
      return false;
    }
  }

  /** A 1:1 offer or answer: learn the other side's key, then apply it
   * (in the order they arrived). */
  private directDescription(id: string, kind: 'offer' | 'answer', payload: unknown): Promise<void> {
    const run = this.directChain.then(async () => {
      const { key, kem, ...description } = (payload ?? {}) as SessionDescription & { key?: unknown; kem?: unknown };
      const call = this.call.peek();
      if (call?.id !== id) return;
      if (this.frameCrypto && !(await this.directKey(id, call.peer, key, kem, kind))) return;
      await this.peers.get(id)?.handle(kind, description);
    });
    this.directChain = run.catch((err) => console.warn('call signalling failed', err));
    return this.directChain;
  }

  /** The other side of 1:1 call `id` announced `key` (or none) and its
   * ML-KEM message `kem` in an offer or answer; `false` when the call cannot
   * go on. */
  private async directKey(id: string, peer: string, key: unknown, kem: unknown, kind: 'offer' | 'answer'): Promise<boolean> {
    const known = this.pubkeys.get(peer);
    if (!validPublicKey(key)) {
      // Once encrypted, a call never falls back to plain media.
      if (known) return true;
      if (this.e2eePolicy() === 'required') {
        this.problem.value = 'e2eePeerUnsupported';
        this.hangup('e2ee');
        return false;
      }
      this.frameCrypto?.setPlain(id);
      return true;
    }
    if (known === key) return true; // a renegotiation: nothing new
    const keys = this.keys;
    if (known || !keys) {
      // A key that changes mid-call is an attack.
      this.problem.value = 'e2eeFailed';
      this.hangup('e2ee');
      return false;
    }
    if (!isKemMessage(kem)) {
      // A client from before hybrid keys: it cannot agree on one with us.
      this.problem.value = 'e2eePeerUnsupported';
      this.hangup('e2ee');
      return false;
    }
    const epoch = this.epoch;
    let reply: KemMessage | null;
    try {
      // An answer means the caller's offer (with our ML-KEM key) arrived.
      if (kind === 'answer') keys.kemSentKey(key);
      reply = await keys.kemReceive(key, kem);
    } catch {
      if (epoch === this.epoch && this.call.peek()?.id === id) {
        this.problem.value = 'e2eeFailed';
        this.hangup('e2ee');
      }
      return false;
    }
    // The call may have ended meanwhile: its key belongs to no other call.
    if (epoch !== this.epoch || this.call.peek()?.id !== id) return false;
    this.pubkeys.set(peer, key);
    const call = this.call.peek();
    if (call?.id === id) this.call.value = { ...call, e2ee: true };
    void this.updateSafety();
    if (reply) {
      // Our answer carries it; after an answer it goes on its own.
      if (kind === 'offer') this.kemReplies.set(id, reply);
      else this.sendFrames(peer, frameTags('key', id, { kem: reply }));
    }
    // The link keys need the other half of the exchange: wait for it in
    // the background (media stays dropped, never plain, until then).
    void this.keyLink(id, key).then((linked) => {
      if (linked || epoch !== this.epoch || this.call.peek()?.id !== id) return;
      this.problem.value = 'e2eeFailed';
      this.hangup('e2ee');
    });
    return true;
  }

  /** An ML-KEM message from the other side of 1:1 call `id`. */
  private async directKem(id: string, payload: unknown): Promise<void> {
    const call = this.call.peek();
    const keys = this.keys;
    const kem = (payload as { kem?: unknown } | null)?.kem;
    if (call?.id !== id || !keys || !isKemMessage(kem)) return;
    const pub = this.pubkeys.get(call.peer);
    if (!pub) return;
    const epoch = this.epoch;
    try {
      const reply = await keys.kemReceive(pub, kem);
      if (reply && epoch === this.epoch) this.sendFrames(call.peer, frameTags('key', id, { kem: reply }));
    } catch {
      if (epoch !== this.epoch || this.call.peek()?.id !== id) return;
      this.problem.value = 'e2eeFailed';
      this.hangup('e2ee');
    }
  }

  /** Send participant `sid` of the channel call what we owe them of the
   * ML-KEM exchange (our key; later the ciphertext). */
  private sendKem(sid: string, nick: string): void {
    const keys = this.keys;
    const call = this.call.peek();
    const pub = this.pubkeys.get(sid);
    if (!keys || !call?.e2ee || !pub) return;
    const kem = keys.kemOutbox(pub);
    if (kem) this.sendFrames(nick, frameTags('key', call.id, { from: this.selfSid, to: sid, kem }));
  }

  /** Key mesh link `sid` once the exchange with `key` completes. */
  private meshLink(sid: string, key: string): void {
    const epoch = this.epoch;
    void this.keyLink(sid, key).then((linked) => {
      if (!linked && epoch === this.epoch && this.pubkeys.get(sid) === key) this.problem.value = 'e2eeFailed';
    });
  }

  /** A participant of the channel call announced a (new) public key. */
  private peerKeyChanged(sid: string, nick: string, key: string): void {
    this.pubkeys.set(sid, key);
    void this.updateSafety();
    this.sendKem(sid, nick);
    const call = this.call.peek();
    if (call?.mode === 'sfu') void this.sendMediaKey(sid, nick);
    else if (this.peers.has(sid)) this.meshLink(sid, key);
    const pending = this.pendingKeys.get(sid);
    this.pendingKeys.delete(sid);
    for (const p of pending ?? []) void this.receivedKey(p.nick, p.payload);
  }

  /** Hand our SFU media key to participant `sid`. */
  private async sendMediaKey(sid: string, nick: string): Promise<void> {
    const keys = this.keys;
    const media = this.mediaKey;
    const call = this.call.peek();
    const pub = this.pubkeys.get(sid);
    if (!keys || !media || !call?.id || !pub) return;
    try {
      const wrapped = await keys.wrap(pub, this.selfSid, sid, media.idx, media.raw);
      if (this.call.peek()?.id === call.id) this.sendFrames(nick, frameTags('key', call.id, wrapped));
    } catch {
      /* a bad public key: they cannot decrypt us */
    }
  }

  /** A new SFU media key (someone left): hand it out, switch a moment later
   * (once the others have it). */
  private rotateMediaKey(): void {
    if (!this.mediaKey) return;
    const media = { raw: newMediaKey(), idx: (this.mediaKey.idx + 1) % SFU_KEYRING };
    this.mediaKey = media;
    for (const tile of this.tiles.peek().values()) if (!tile.self) void this.sendMediaKey(tile.sid, tile.nick);
    clearTimeout(this.rotateTimer);
    this.rotateTimer = setTimeout(() => {
      if (this.mediaKey === media) void this.sfu?.setKey(this.selfSid, media.raw, media.idx);
    }, 1500);
  }

  /** Another participant's ML-KEM message or SFU media key, for us. */
  private async receivedKey(from: string, payload: unknown): Promise<void> {
    const kem = isKemFrame(payload);
    if ((!kem && !isWrappedKey(payload)) || payload.to !== this.selfSid || !this.keys) return;
    const tile = this.tiles.peek().get(payload.from);
    const pub = this.pubkeys.get(payload.from);
    if (!tile || !pub) {
      // Their PARTICIPANT line has not arrived yet (keep a few, not a flood).
      const list = this.pendingKeys.get(payload.from) ?? [];
      if ((this.pendingKeys.size < MAX_PENDING_KEYS || list.length) && list.length < MAX_PENDING_PER_SENDER) {
        this.pendingKeys.set(payload.from, [...list, { nick: from, payload }]);
      }
      return;
    }
    if (tile.self || this.client.fold(tile.nick) !== this.client.fold(from)) return;
    if (kem) {
      await this.groupKem(payload.from, tile.nick, pub, payload.kem);
      return;
    }
    // The unwrap is asynchronous: remember which call asked, and drop the
    // result if the user moved on or the sender (seat, key) changed. An
    // SFU session replaced meanwhile on the same seat still needs the key:
    // it goes into the cache and the session open now.
    const epoch = this.epoch;
    const raw = await this.keys.unwrap(pub, payload);
    const still = this.tiles.peek().get(payload.from);
    // The seat and its public key identify the sender: a nick change
    // during the unwrap (checked on entry) does not discard a valid key.
    if (epoch !== this.epoch || this.pubkeys.get(payload.from) !== pub || !still || still.self) return;
    if (raw) {
      const kept = (this.remoteKeys.get(payload.from) ?? []).filter((k) => k.idx !== payload.idx);
      this.remoteKeys.set(payload.from, [...kept, { raw, idx: payload.idx }].slice(-4));
      await this.sfu?.setKey(payload.from, raw, payload.idx);
    } else this.problem.value = 'e2eeFailed';
  }

  /** Participant `sid`'s ML-KEM message: answer it, if anything is due. */
  private async groupKem(sid: string, nick: string, pub: string, kem: KemMessage): Promise<void> {
    const keys = this.keys;
    const epoch = this.epoch;
    if (!keys) return;
    try {
      const reply = await keys.kemReceive(pub, kem);
      const call = this.call.peek();
      if (!reply || epoch !== this.epoch || this.keys !== keys || this.pubkeys.get(sid) !== pub || !call) return;
      this.sendFrames(nick, frameTags('key', call.id, { from: this.selfSid, to: sid, kem: reply }));
    } catch {
      // Their ML-KEM key does not match the key they announced.
      if (epoch === this.epoch && this.pubkeys.get(sid) === pub) this.problem.value = 'e2eeFailed';
    }
  }

  /** Recompute the safety code over every public key in the call. */
  private async updateSafety(): Promise<void> {
    const seq = ++this.safetySeq;
    const keys = this.keys;
    const call = this.call.peek();
    const code = keys && call?.e2ee ? await safetyCode([keys.pub, ...this.pubkeys.values()]) : null;
    if (seq === this.safetySeq) this.safety.value = code;
  }

  // ----- screen sharing ---------------------------------------------------------

  /** Whether this browser (and server) can share screens. */
  screenAvailable(): boolean {
    return !!this.deps.display && this.info.peek()?.screenShare !== false;
  }

  /** Start or stop sharing the screen in the current call. */
  async toggleScreen(): Promise<void> {
    if (this.screenTrack) {
      await this.stopScreen();
      return;
    }
    const call = this.call.peek();
    const capture = this.deps.display;
    if (!call || !capture || !this.screenAvailable()) return;
    let display: MediaStream;
    try {
      display = await capture();
    } catch (err) {
      // Cancelling the picker is no problem worth a toast.
      if (!(err instanceof DOMException && err.name === 'NotAllowedError')) this.problem.value = 'screen';
      return;
    }
    const track = display.getVideoTracks()[0];
    if (!track || this.call.peek()?.id !== call.id || this.screenTrack) {
      stopStream(display);
      return;
    }
    const audio = display.getAudioTracks()[0] ?? null;
    // Motion for video and games, detail for documents and code: a
    // shared tab or screen with sound is most likely playing something.
    track.contentHint = audio ? 'motion' : 'detail';
    if (audio) audio.contentHint = 'music';
    track.addEventListener('ended', () => {
      if (this.screenTrack === track) void this.stopScreen();
    });
    audio?.addEventListener('ended', () => {
      if (this.screenAudio === audio) void this.dropScreenAudio();
    });
    const stream = (this.screenStream ??= new MediaStream());
    for (const old of stream.getTracks()) stream.removeTrack(old);
    stream.addTrack(track);
    if (audio) stream.addTrack(audio);
    this.screenTrack = track;
    this.screenAudio = audio;
    this.local.value = { ...this.local.peek(), screen: true, screenAudio: !!audio };
    this.setSelfTile();
    for (const peer of this.peers.values()) {
      await peer.setScreen(track, stream);
      await peer.setScreenAudio(audio, stream);
    }
    await this.sfu?.setScreen(track);
    await this.sfu?.setScreenAudio(audio);
    this.sendMedia();
  }

  /** The shared surface stopped producing sound (e.g. its tab closed). */
  private async dropScreenAudio(): Promise<void> {
    const audio = this.screenAudio;
    if (!audio) return;
    this.screenAudio = null;
    this.screenStream?.removeTrack(audio);
    this.local.value = { ...this.local.peek(), screenAudio: false };
    for (const peer of this.peers.values()) if (this.screenStream) await peer.setScreenAudio(null, this.screenStream);
    await this.sfu?.setScreenAudio(null);
  }

  private async stopScreen(): Promise<void> {
    const track = this.screenTrack;
    if (!track) return;
    this.screenTrack = null;
    track.stop();
    this.screenStream?.removeTrack(track);
    const audio = this.screenAudio;
    this.screenAudio = null;
    if (audio) {
      audio.stop();
      this.screenStream?.removeTrack(audio);
    }
    this.local.value = { ...this.local.peek(), screen: false, screenAudio: false };
    this.setSelfTile();
    for (const peer of this.peers.values()) {
      if (!this.screenStream) continue;
      await peer.setScreen(null, this.screenStream);
      await peer.setScreenAudio(null, this.screenStream);
    }
    await this.sfu?.setScreen(null);
    await this.sfu?.setScreenAudio(null);
    this.sendMedia();
  }

  /** A new mesh peer: share our screen with it too, if we do. */
  private shareWith(peer: PeerLink, nick: string): void {
    const call = this.call.peek();
    if (!this.screenTrack || !this.screenStream || !call) return;
    void peer.setScreen(this.screenTrack, this.screenStream);
    if (this.screenAudio) void peer.setScreenAudio(this.screenAudio, this.screenStream);
    this.sendFrames(nick, frameTags('media', call.id, undefined, { [MEDIA_TAG]: this.mediaFlags(true) }));
  }

  /** A remote stream of a 1:1 or mesh peer: its camera/microphone, or its
   * screen share (the stream id it announced). */
  private peerStream(sid: string, stream: MediaStream): void {
    const streams = this.remoteStreams.get(sid) ?? new Map<string, MediaStream>();
    streams.set(stream.id, stream);
    this.remoteStreams.set(sid, streams);
    this.classify(sid);
  }

  private classify(sid: string): void {
    const streams = this.remoteStreams.get(sid);
    if (!streams) return;
    const screenId = this.remoteScreenIds.get(sid);
    const screen = screenId ? (streams.get(screenId) ?? null) : null;
    const main = [...streams.values()].find((s) => s.id !== screenId) ?? null;
    if (this.tiles.peek().get(sid)?.stream !== main) this.remoteStream(sid, main);
    this.setTile(sid, (t) => (t && t.screen !== screen ? { ...t, screen } : t));
  }

  // ----- media ----------------------------------------------------------------

  private createPeer(
    key: string,
    sid: string,
    polite: boolean,
    ice: IceConfig,
    signal: (kind: 'offer' | 'answer' | 'candidate', payload: unknown) => void,
    crypto?: LinkCrypto,
  ): PeerLink {
    const peer = this.deps.peer({
      polite,
      ice,
      signal,
      ...(crypto ? { crypto } : {}),
      onStream: (stream) => this.peerStream(sid, stream),
      onState: (state) => {
        this.setTile(sid, (t) => (t ? { ...t, conn: state === 'connected' ? 'ok' : state } : t));
        this.mediaState(state);
      },
    });
    this.peers.set(key, peer);
    return peer;
  }

  /** Track the media path's state in the call status. */
  private mediaState(state: PeerState | 'connected' | 'reconnecting'): void {
    const call = this.call.peek();
    if (!call) return;
    if (state === 'connected') {
      clearTimeout(this.ringTimer);
      if (call.status !== 'connected') {
        this.call.value = { ...call, status: 'connected', since: call.since || Date.now() };
        if (call.kind === 'group') this.client.send('CALL', ['STATE', call.id, 'conn=ok']);
      }
    } else if (state === 'reconnecting' && call.status === 'connected') {
      this.call.value = { ...call, status: 'reconnecting' };
      if (call.kind === 'group') this.client.send('CALL', ['STATE', call.id, 'conn=reconnecting']);
    } else if (state === 'failed' && call.kind === 'group' && call.mode === 'sfu') {
      this.problem.value = 'connectionLost';
      this.hangup('lost');
    }
  }

  /** Open the microphone (and camera); `false` on failure (with a problem
   * set). An already open stream is reused. A failure does not end the call:
   * it goes on without our media. */
  private async openMedia(audio: boolean, video: boolean): Promise<boolean> {
    const current = this.local.peek();
    if (current.stream) return true;
    if (this.wanted) {
      audio &&= this.wanted.audio;
      video &&= this.wanted.video;
      this.wanted = null;
      if (!audio && !video) return true; // listening only
    }
    const epoch = this.epoch;
    // A capture that resolves after its call ended is stopped, never
    // installed: the microphone must not stay open after a hang-up.
    const install = (stream: MediaStream): boolean => {
      if (epoch !== this.epoch) {
        stopStream(stream);
        return false;
      }
      this.setLocal(stream);
      return true;
    };
    try {
      return install(await this.deps.capture(audio, video, this.devices.peek()));
    } catch (err) {
      if (epoch !== this.epoch) return false;
      this.problem.value = err instanceof MediaError ? err.kind : 'media';
      // A problem with one device should not cost the other: try the
      // microphone alone, then the camera alone.
      if (audio && video) {
        for (const [a, v] of [[true, false], [false, true]] as const) {
          try {
            return install(await this.deps.capture(a, v, this.devices.peek()));
          } catch {
            if (epoch !== this.epoch) return false;
          }
        }
      }
      return false;
    }
  }

  private setLocal(stream: MediaStream | null): void {
    const muted = this.local.peek().muted;
    if (muted) for (const t of stream?.getAudioTracks() ?? []) t.enabled = false;
    this.local.value = {
      stream,
      audio: !muted && (stream?.getAudioTracks().some((t) => t.enabled) ?? false),
      video: stream?.getVideoTracks().some((t) => t.readyState === 'live') ?? false,
      muted,
      screen: !!this.screenTrack,
    };
    this.localDetector?.stop();
    this.localDetector = stream ? new SpeakingDetector(stream, (s) => (this.localSpeaking.value = s)) : null;
    this.setSelfTile();
  }

  private setSelfTile(): void {
    const call = this.call.peek();
    if (!call) return;
    const local = this.local.peek();
    const sid = call.kind === 'group' && this.selfSid ? this.selfSid : '\u0000self';
    const next = new Map([...this.tiles.peek()].filter(([, t]) => !t.self));
    next.set(sid, {
      sid,
      nick: this.client.nick.peek(),
      self: true,
      audio: local.audio,
      video: local.video,
      muted: local.muted,
      conn: 'ok',
      speaking: false,
      stream: local.stream,
      screen: this.screenTrack ? this.screenStream : null,
    });
    this.tiles.value = next;
  }

  /** Mute/unmute the microphone (never past a moderator's mute). */
  async toggleAudio(): Promise<void> {
    const local = this.local.peek();
    if (local.muted) {
      this.problem.value = 'mutedByModerator';
      return;
    }
    const track = local.stream?.getAudioTracks()[0];
    if (track) {
      track.enabled = !track.enabled;
      this.local.value = { ...local, audio: track.enabled };
    } else {
      await this.addTrack('audio');
    }
    this.setSelfTile();
    this.sendMedia();
  }

  /** Turn the camera on (adding video to an audio call) or off. */
  async toggleVideo(): Promise<void> {
    const local = this.local.peek();
    const track = local.stream?.getVideoTracks().find((t) => t.readyState === 'live');
    if (track) {
      const epoch = this.epoch;
      track.stop();
      local.stream?.removeTrack(track);
      for (const peer of this.peers.values()) await peer.setTrack('video', null, local.stream!);
      await this.sfu?.setTrack('video', null);
      // A hangup while the SFU was still connecting settles that wish and
      // clears local media: do not bring the old call's state back.
      if (epoch !== this.epoch) return;
      this.local.value = { ...this.local.peek(), video: false };
    } else {
      await this.addTrack('video');
    }
    this.setSelfTile();
    this.sendMedia();
  }

  /** Capture a track of `kind` and send it on every connection. A new
   * microphone follows `enabled` (read when it is published, so a mute or
   * unmute during the capture counts) and a moderator's mute, before
   * anyone can hear it. */
  private async addTrack(kind: 'audio' | 'video', enabled: () => boolean = () => true): Promise<void> {
    const epoch = this.epoch;
    const call = this.call.peek();
    let fresh: MediaStream;
    try {
      fresh = await this.deps.capture(kind === 'audio', kind === 'video', this.devices.peek());
    } catch (err) {
      if (epoch === this.epoch) this.problem.value = err instanceof MediaError ? err.kind : 'media';
      return;
    }
    // Captured for a call that is over (or another one): never publish it.
    const stale = () => epoch !== this.epoch || this.call.peek()?.id !== call?.id;
    if (stale()) {
      stopStream(fresh);
      return;
    }
    const track = kind === 'audio' ? fresh.getAudioTracks()[0] : fresh.getVideoTracks()[0];
    if (!track) {
      stopStream(fresh);
      return;
    }
    const wanted = () => kind !== 'audio' || (enabled() && !this.local.peek().muted);
    track.enabled = wanted();
    const local = this.local.peek();
    const stream = local.stream ?? new MediaStream();
    for (const old of stream.getTracks().filter((t) => t.kind === kind)) {
      old.stop();
      stream.removeTrack(old);
    }
    stream.addTrack(track);
    // Owned by the call from here on: a hangup during publication stops it.
    if (!local.stream) this.setLocal(stream);
    // Not (or no longer) the call's: nobody else would stop it.
    const abandon = () => {
      if (this.local.peek().stream?.getTracks().includes(track)) return;
      track.stop();
    };
    try {
      for (const peer of this.peers.values()) {
        await peer.setTrack(kind, track, stream);
        if (stale()) return abandon();
      }
      // While a moderator has us muted the SFU refuses a microphone; it is
      // published on unmute.
      if (kind !== 'audio' || !this.local.peek().muted) await this.sfu?.setTrack(kind, track);
    } catch {
      if (stale()) return abandon();
      track.stop();
      stream.removeTrack(track);
      this.problem.value = 'media';
      this.local.value = { ...this.local.peek(), [kind]: false };
      return;
    }
    if (stale()) return abandon();
    // The user (or a moderator) may have muted or unmuted meanwhile — on
    // this track, which is in the stream already: keep a mute, never undo it.
    track.enabled &&= wanted();
    this.local.value = { ...this.local.peek(), [kind]: kind === 'audio' ? track.enabled : true };
  }

  /** Switch the microphone, camera or speaker during a call (or before). */
  async useDevice(kind: 'audioInput' | 'videoInput' | 'audioOutput', deviceId: string): Promise<void> {
    this.devices.value = { ...this.devices.peek(), [kind]: deviceId };
    if (kind === 'audioOutput') {
      await this.sfu?.setOutput(deviceId);
      return;
    }
    const local = this.local.peek();
    const media = kind === 'audioInput' ? 'audio' : 'video';
    const live = local.stream?.getTracks().some((t) => t.kind === media && t.readyState === 'live');
    if (this.call.peek() && live) {
      // A replacement microphone keeps the mute state from the first frame.
      await this.addTrack(media, () => media !== 'audio' || this.local.peek().audio);
      this.setSelfTile();
    }
  }

  private mutedByModerator(muted: boolean, announce = true): void {
    const local = this.local.peek();
    if (muted) for (const t of local.stream?.getAudioTracks() ?? []) t.enabled = false;
    this.local.value = { ...local, muted, audio: muted ? false : local.audio };
    this.setSelfTile();
    if (announce) this.problem.value = muted ? 'mutedByModerator' : 'unmutedByModerator';
    if (!muted) void this.republishMicrophone();
  }

  /** After a moderator's unmute, send the microphone (and a shared screen's
   * sound) to the SFU again: the server revoked the audio grant, and with it
   * those publications. The new grant may reach the SFU a moment after the
   * unmute: retry a few times. */
  private async republishMicrophone(): Promise<void> {
    const sfu = this.sfu;
    let microphoneDone = false;
    for (let attempt = 0; attempt < 5 && sfu && this.sfu === sfu; attempt++) {
      if (this.local.peek().muted) return;
      try {
        if (!microphoneDone) {
          const track = this.local.peek().stream?.getAudioTracks().find((t) => t.readyState === 'live');
          if (track) await sfu.setTrack('audio', track);
          microphoneDone = true;
        }
        const screenAudio = this.screenAudio;
        if (screenAudio?.readyState === 'live') await sfu.setScreenAudio(screenAudio);
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
      }
    }
  }

  /** What we send, as flags; `streamIds` names the screen share's stream
   * (for peers, which need to tell it from the camera). */
  private mediaFlags(streamIds: boolean): string {
    const local = this.local.peek();
    const screen = this.screenTrack && this.screenStream ? (streamIds ? this.screenStream.id : 'on') : 'off';
    return `audio=${local.audio ? 'on' : 'off'},video=${local.video ? 'on' : 'off'},screen=${screen}`;
  }

  /** Tell the other side(s) what we send. */
  private sendMedia(): void {
    const call = this.call.peek();
    if (!call) return;
    if (call.kind === 'direct') {
      if (call.status !== 'outgoing') this.sendFrames(call.peer, frameTags('media', call.id, undefined, { [MEDIA_TAG]: this.mediaFlags(true) }));
    } else if (call.id) {
      this.client.send('CALL', ['STATE', call.id, this.mediaFlags(false)]);
      // Mesh peers learn which of our streams is the screen.
      if (call.mode === 'mesh') {
        const flags = this.mediaFlags(true);
        for (const tile of this.tiles.peek().values()) {
          if (!tile.self) this.sendFrames(tile.nick, frameTags('media', call.id, undefined, { [MEDIA_TAG]: flags }));
        }
      }
    }
  }

  private remoteMedia(from: string, flags: string): void {
    const f = parseFlags(flags);
    const tile = this.tileByNick(from);
    if (!tile) return;
    if (f.screen === 'off') this.remoteScreenIds.delete(tile.sid);
    else if (f.screen && f.screen !== 'on') this.remoteScreenIds.set(tile.sid, f.screen);
    this.setTile(tile.sid, (t) => (t ? { ...t, audio: f.audio !== 'off', video: f.video === 'on' } : t));
    this.classify(tile.sid);
  }

  /** Invite a channel member into the current channel call. */
  invite(nick: string): void {
    const call = this.call.peek();
    if (call?.kind === 'group' && call.id) this.client.send('CALL', ['INVITE', call.id, nick]);
  }

  /** Moderation (the server checks the caller's rights). */
  moderate(action: 'KICK' | 'BAN' | 'MUTE' | 'UNMUTE' | 'END', nick?: string): void {
    const call = this.call.peek();
    if (call?.kind !== 'group' || !call.id) return;
    this.client.send('CALL', nick ? [action, call.id, nick] : [action, call.id]);
  }

  setPrivacy(value: Privacy): void {
    this.privacy.value = value;
    if (this.available()) this.client.send('CALL', ['PRIVACY', value]);
  }

  /** Hang up / leave the current call. */
  hangup(reason = 'hangup'): void {
    const call = this.call.peek();
    if (!call) return;
    if (call.kind === 'direct') {
      this.sendFrames(call.peer, frameTags('hangup', call.id, undefined, reason === 'hangup' ? {} : { [REASON_TAG]: reason }));
    } else if (call.id) {
      this.client.send('CALL', ['LEAVE', call.id]);
    }
    this.finish(reason);
  }

  /** Tear everything down and record why. */
  private finish(reason: string, record = true): void {
    const call = this.call.peek();
    clearTimeout(this.ringTimer);
    for (const peer of this.peers.values()) peer.close();
    this.peers.clear();
    this.cryptoPeers.clear();
    this.heldMesh = [];
    this.wanted = null;
    if (this.pendingTarget !== null) {
      this.abandoned.push({ target: this.pendingTarget, id: call?.id ?? '' });
      if (this.abandoned.length > 16) this.abandoned.shift();
    }
    this.pendingTarget = null;
    for (const d of this.detectors.values()) d.stop();
    this.detectors.clear();
    this.localDetector?.stop();
    this.localDetector = null;
    this.sfu?.disconnect();
    this.sfu = null;
    this.remoteKeys.clear();
    stopStream(this.local.peek().stream);
    if (call) this.frames.forget(call.id);
    this.selfSid = '';
    this.screenTrack?.stop();
    this.screenTrack = null;
    this.screenAudio?.stop();
    this.screenAudio = null;
    this.screenStream = null;
    this.remoteStreams.clear();
    this.remoteScreenIds.clear();
    this.keys = null;
    this.frameCrypto?.close();
    this.frameCrypto = null;
    this.pubkeys.clear();
    this.pendingKeys.clear();
    this.kemReplies.clear();
    this.mediaKey = null;
    clearTimeout(this.rotateTimer);
    this.safetySeq++;
    this.epoch++;
    this.directChain = Promise.resolve();
    batch(() => {
      this.call.value = null;
      this.tiles.value = new Map();
      this.local.value = { stream: null, audio: false, video: false, muted: false, screen: false };
      this.localSpeaking.value = false;
      this.safety.value = null;
      if (call && record) this.ended.value = { peer: call.peer, reason, at: Date.now() };
    });
    clearTimeout(this.endedTimer);
    this.endedTimer = setTimeout(() => (this.ended.value = null), 6000);
  }

  private clearEnded(): void {
    clearTimeout(this.endedTimer);
    this.ended.value = null;
    this.problem.value = null;
  }

  // ----- plumbing -------------------------------------------------------------

  private sendFrames(nick: string, frames: Tags[]): void {
    if (!frames.length) {
      // The payload is larger than any receiver accepts: say so, and do not
      // leave a 1:1 call waiting for an answer that cannot come.
      this.problem.value = 'tooLarge';
      const call = this.call.peek();
      if (call?.kind === 'direct' && call.status !== 'connected' && call.status !== 'reconnecting') this.hangup('error');
      return;
    }
    for (const tags of frames) this.client.send('TAGMSG', [nick], tags);
  }

  private fetchIce(): Promise<IceConfig> {
    if (this.ice && this.ice.until > Date.now()) return Promise.resolve(this.ice.config);
    return new Promise((resolve) => {
      const waiter = (ice: IceConfig): void => {
        clearTimeout(timer);
        resolve(ice);
      };
      // On timeout, drop the waiter too: repeated attempts without a reply
      // must not pile up callbacks.
      let timer: ReturnType<typeof setTimeout> | undefined;
      const giveUp = () => {
        const at = this.iceWaiters.indexOf(waiter);
        if (at >= 0) this.iceWaiters.splice(at, 1);
        resolve({});
      };
      this.iceWaiters.push(waiter);
      // Ahead of lines waiting for the send bucket (a call right after
      // rejoining many channels); the 5 s for the answer count from when
      // the request went out.
      void this.client.sendFirst('CALL', ['ICE']).then((sent) => {
        if (!sent) giveUp();
        else if (this.iceWaiters.includes(waiter)) timer = setTimeout(giveUp, 5000);
      }, giveUp);
    });
  }
}

/** Whether an untrusted payload is an SDP offer (`{type: 'offer', sdp}`). */
function isOffer(payload: unknown): payload is SessionDescription {
  if (typeof payload !== 'object' || payload === null) return false;
  const { type, sdp } = payload as { type?: unknown; sdp?: unknown };
  return type === 'offer' && typeof sdp === 'string' && sdp.length > 0;
}

type ParticipantInfo = Omit<Tile, 'self' | 'speaking' | 'stream' | 'screen'> & { screen?: boolean; key?: string };

interface JoinedInfo {
  channel: string;
  media: 'audio' | 'video';
  mode: 'sfu' | 'mesh';
  e2ee?: boolean;
  self: ParticipantInfo;
  participants: ParticipantInfo[];
  ice: IceConfig;
  sfu?: { url: string; token: string };
}

function parseJson<T>(text: string | undefined): T | null {
  try {
    return text ? (JSON.parse(text) as T) : null;
  } catch {
    return null;
  }
}
