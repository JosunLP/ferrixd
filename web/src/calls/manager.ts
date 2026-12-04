/**
 * The call model: every call this client takes part in (1:1 or channel),
 * incoming calls and invitations, the channels' running calls, local media
 * and the remote participants — in bQuery signals, driven by an
 * {@link IrcClient} speaking `ferrix.chat/calls`.
 *
 * Media never touches IRC: 1:1 calls and mesh channel calls are WebRTC
 * peer connections ({@link PeerLink}), SFU channel calls go through the
 * media server ({@link SfuSession}). IRC only carries the signalling.
 */

import { batch, persistedSignal, signal } from '@bquery/bquery/reactive';

import type { IrcClient } from '../irc/client';
import { CALL_FAIL_CODES } from './codes';
import type { Message, Tags } from '../irc/message';
import { CALL_TAG, MEDIA_TAG, REASON_TAG, type Frame, Reassembler, frameTags, newCallId, parseFlags, readFrame } from './frames';
import { type DeviceChoice, MediaError, SpeakingDetector, capture, stopStream } from './media';
import { type IceConfig, PeerLink, type PeerOptions, type PeerState, type SessionDescription } from './peer';
import { type SfuEvents, SfuSession } from './sfu';

export const CALLS_CAP = 'ferrix.chat/calls';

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
}

const defaultDeps: CallDeps = {
  capture,
  peer: (options) => new PeerLink(options),
  sfu: (events) => new SfuSession(events),
};


export class CallManager {
  readonly call = signal<ActiveCall | null>(null);
  readonly ringing = signal<Ringing[]>([]);
  readonly tiles = signal<Map<string, Tile>>(new Map());
  readonly local = signal<LocalMedia>({ stream: null, audio: false, video: false, muted: false });
  readonly localSpeaking = signal(false);
  readonly channelCalls = signal<Map<string, ChannelCall>>(new Map());
  readonly ended = signal<Ended | null>(null);
  /** The last media/call problem, as an i18n key under `call.errors`. */
  readonly problem = signal<string | null>(null);
  readonly info = signal<CallInfo | null>(null);
  readonly devices = persistedSignal<DeviceChoice>('ferrix.callDevices', {});
  readonly privacy = persistedSignal<Privacy>('ferrix.callPrivacy', 'all');

  private readonly frames = new Reassembler();
  private readonly peers = new Map<string, PeerLink>();
  private readonly detectors = new Map<string, SpeakingDetector>();
  private sfu: SfuSession | null = null;
  private ice: { config: IceConfig; until: number } | null = null;
  private readonly iceWaiters: ((ice: IceConfig) => void)[] = [];
  /** Offers waiting for the user to accept (by call id). */
  private readonly offers = new Map<string, SessionDescription>();
  /** Candidates that arrived before their peer connection existed. */
  private readonly early = new Map<string, unknown[]>();
  private ringTimer: ReturnType<typeof setTimeout> | undefined;
  private endedTimer: ReturnType<typeof setTimeout> | undefined;
  private localDetector: SpeakingDetector | null = null;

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
    if (!this.available()) return;
    this.client.send('CALL', ['INFO']);
    if (this.privacy.peek() !== 'all') this.client.send('CALL', ['PRIVACY', this.privacy.peek()]);
    const call = this.call.peek();
    if (!call) return;
    if (call.kind === 'group') {
      // The server kept our place for the reconnect grace period.
      this.client.send('CALL', ['JOIN', call.id, this.local.peek().video ? 'video' : 'audio']);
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
    if (command === 'TAGMSG') {
      if (call && call.status === 'outgoing' && callId === call.id) {
        this.finish(code === 'CALL_UNAVAILABLE' ? 'unavailable' : code === 'RATE_LIMITED' ? 'rateLimited' : 'error');
      }
      return;
    }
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
    };
    const sub = context[0] ?? '';
    // A join that failed leaves the "connecting" state.
    if (call?.kind === 'group' && call.status === 'connecting' && (sub === 'JOIN' || sub === 'START')) {
      this.finish(known[code] ?? 'error');
      return;
    }
    if (code === 'ALREADY_ACTIVE' && sub === 'START' && context[2]) {
      // Someone was faster: join theirs.
      this.client.send('CALL', ['JOIN', context[2], this.local.peek().video ? 'video' : 'audio']);
      return;
    }
    this.problem.value = known[code] ?? text;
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
          void this.peers.get(frame.callId)?.handle('offer', payload);
        } else {
          this.incomingOffer(frame, payload as SessionDescription);
        }
        break;
      case 'answer':
        if (ours) void this.peers.get(frame.callId)?.handle('answer', payload);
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
        if (ours) this.finish(frame.tags[REASON_TAG] === 'busy' ? 'busy' : 'rejected');
        break;
      case 'hangup':
        this.dismiss(frame.callId);
        if (ours) this.finish(call?.status === 'outgoing' ? 'cancelled' : 'hangup');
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
        this.peers.get(sid)?.close();
        this.peers.delete(sid);
        this.remoteStream(sid, null);
        this.setTile(sid, () => undefined);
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
        }));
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

  // ----- actions: 1:1 --------------------------------------------------------

  /** Use the stream a preview already opened (so the browser does not ask
   * twice). Ignored, and stopped, while another call is running. */
  adoptStream(stream: MediaStream | null, audio = true): void {
    if (!stream) return;
    if (this.call.peek()) {
      stopStream(stream);
      return;
    }
    stopStream(this.local.peek().stream);
    for (const track of stream.getAudioTracks()) track.enabled = audio;
    this.setLocal(stream);
  }

  /** Call `nick`. */
  async startDirect(nick: string, video: boolean): Promise<void> {
    if (!this.available() || this.call.peek()) return;
    const id = newCallId();
    this.clearEnded();
    this.call.value = { kind: 'direct', id, peer: nick, mode: 'p2p', status: 'outgoing', video, since: 0 };
    if (!(await this.openMedia(true, video))) {
      this.finish('media', false);
      return;
    }
    const ice = await this.fetchIce();
    if (this.call.peek()?.id !== id) return; // cancelled meanwhile
    this.setSelfTile();
    this.setTile(nick, () => ({ sid: nick, nick, self: false, audio: true, video, muted: false, conn: 'ok', speaking: false, stream: null }));
    let first = true;
    const peer = this.createPeer(id, nick, false, ice, (kind, payload) => {
      const tags = first && kind === 'offer' ? frameTags('offer', id, payload, { [MEDIA_TAG]: video ? 'video' : 'audio' }) : frameTags(kind, id, payload);
      if (kind === 'offer') first = false;
      this.sendFrames(nick, tags);
    });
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
    this.call.value = { kind: 'direct', id, peer: ring.from, mode: 'p2p', status: 'connecting', video: ring.video, since: 0 };
    // Without media we still connect (and can listen); the user may retry.
    await this.openMedia(true, video);
    const ice = await this.fetchIce();
    if (this.call.peek()?.id !== id) return;
    this.setSelfTile();
    this.setTile(ring.from, () => ({ sid: ring.from, nick: ring.from, self: false, audio: true, video: ring.video, muted: false, conn: 'ok', speaking: false, stream: null }));
    const peer = this.createPeer(id, ring.from, true, ice, (kind, payload) => this.sendFrames(ring.from, frameTags(kind, id, payload)));
    try {
      await peer.accept(offer, this.local.peek().stream);
      for (const candidate of [...early, ...(this.early.get(id) ?? [])]) await peer.handle('candidate', candidate);
      this.early.delete(id);
      this.sendMedia();
    } catch {
      this.hangup('error');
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
    this.clearEnded();
    this.call.value = { kind: 'group', id: '', peer: channel, mode: 'mesh', status: 'connecting', video, since: 0 };
    if (!(await this.openMedia(true, video))) {
      this.finish('media', false);
      return;
    }
    this.client.send('CALL', ['START', channel, video ? 'video' : 'audio']);
  }

  /** Join a channel call by id or by channel. */
  async joinGroup(idOrChannel: string, video: boolean): Promise<void> {
    if (!this.available()) return;
    const current = this.call.peek();
    if (current && current.id !== idOrChannel) this.hangup();
    this.clearEnded();
    const known = [...this.channelCalls.peek().values()].find((c) => c.id === idOrChannel || this.client.fold(c.channel) === this.client.fold(idOrChannel));
    this.call.value = { kind: 'group', id: known?.id ?? '', peer: known?.channel ?? idOrChannel, mode: 'mesh', status: 'connecting', video, since: 0 };
    await this.openMedia(true, video);
    this.client.send('CALL', ['JOIN', idOrChannel, video ? 'video' : 'audio']);
  }

  private async joined(id: string, channel: string, info: JoinedInfo | null): Promise<void> {
    const call = this.call.peek();
    if (!info || !call || call.kind !== 'group' || (call.id && call.id !== id)) {
      // Joined from another tab of ours, or after we gave up: leave again.
      if (info && !call) this.client.send('CALL', ['LEAVE', id]);
      return;
    }
    const resumed = call.id === id && call.status !== 'connecting';
    const sidChanged = this.selfSid !== info.self.sid;
    this.selfSid = info.self.sid;
    this.call.value = { ...call, id, peer: channel, mode: info.mode, video: info.media === 'video', status: resumed ? call.status : 'connecting' };
    if (info.self.muted) this.mutedByModerator(true, false);
    const local = this.local.peek();
    this.setSelfTile();
    for (const p of info.participants) {
      this.setTile(p.sid, (t) => ({ ...p, self: false, speaking: t?.speaking ?? false, stream: t?.stream ?? null }));
    }
    this.ice = { config: info.ice, until: Date.now() + 5 * 60 * 1000 };
    if (info.mode === 'sfu' && info.sfu) {
      if (resumed && !sidChanged) return;
      this.sfu?.disconnect();
      const sfu = this.deps.sfu({
        onStream: (sid, stream) => this.remoteStream(sid, stream),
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
      try {
        await sfu.connect(info.sfu.url, info.sfu.token, local.stream, info.ice.maxBitrateKbps);
      } catch {
        this.problem.value = 'sfuUnavailable';
        this.hangup('error');
      }
      return;
    }
    // Mesh: the newcomer offers to everyone already there.
    if (resumed) {
      for (const peer of this.peers.values()) peer.restart();
      return;
    }
    for (const p of info.participants) this.meshPeer(p.sid, p.nick, false).start(local.stream);
    if (!info.participants.length) this.mediaState('connected');
  }

  private meshPeer(sid: string, nick: string, polite: boolean): PeerLink {
    const call = this.call.peek();
    const existing = this.peers.get(sid);
    if (existing) return existing;
    return this.createPeer(sid, sid, polite, this.ice?.config ?? {}, (kind, payload) => {
      if (call) this.sendFrames(nick, frameTags(kind, call.id, payload));
    });
  }

  private meshFrame(frame: Frame, payload: unknown): void {
    if (this.call.peek()?.mode !== 'mesh') return;
    const sid = this.tileByNick(frame.from)?.sid ?? frame.from;
    const existing = this.peers.get(sid);
    if (frame.kind === 'offer' && !existing) {
      // A newcomer's first offer: answer it with our media.
      void this.meshPeer(sid, frame.from, true).accept(payload as SessionDescription, this.local.peek().stream);
    } else if (frame.kind === 'offer' || frame.kind === 'answer' || frame.kind === 'candidate') {
      void existing?.handle(frame.kind, payload);
    }
  }

  // ----- media ----------------------------------------------------------------

  private createPeer(
    key: string,
    sid: string,
    polite: boolean,
    ice: IceConfig,
    signal: (kind: 'offer' | 'answer' | 'candidate', payload: unknown) => void,
  ): PeerLink {
    const peer = this.deps.peer({
      polite,
      ice,
      signal,
      onStream: (stream) => this.remoteStream(sid, stream),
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
   * set). An already open stream is reused. */
  private async openMedia(audio: boolean, video: boolean): Promise<boolean> {
    const current = this.local.peek();
    if (current.stream) return true;
    try {
      const stream = await this.deps.capture(audio, video, this.devices.peek());
      this.setLocal(stream);
      return true;
    } catch (err) {
      this.problem.value = err instanceof MediaError ? err.kind : 'media';
      // A camera problem should not cost the call: try audio alone.
      if (video) {
        try {
          const stream = await this.deps.capture(audio, false, this.devices.peek());
          this.setLocal(stream);
          return true;
        } catch {
          /* fall through */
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
    next.set(sid, { sid, nick: this.client.nick.peek(), self: true, audio: local.audio, video: local.video, muted: local.muted, conn: 'ok', speaking: false, stream: local.stream });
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
      track.stop();
      local.stream?.removeTrack(track);
      for (const peer of this.peers.values()) await peer.setTrack('video', null, local.stream!);
      await this.sfu?.setTrack('video', null);
      this.local.value = { ...local, video: false };
    } else {
      await this.addTrack('video');
    }
    this.setSelfTile();
    this.sendMedia();
  }

  /** Capture a track of `kind` and send it on every connection. */
  private async addTrack(kind: 'audio' | 'video'): Promise<void> {
    let fresh: MediaStream;
    try {
      fresh = await this.deps.capture(kind === 'audio', kind === 'video', this.devices.peek());
    } catch (err) {
      this.problem.value = err instanceof MediaError ? err.kind : 'media';
      return;
    }
    const track = kind === 'audio' ? fresh.getAudioTracks()[0] : fresh.getVideoTracks()[0];
    if (!track) return;
    const local = this.local.peek();
    const stream = local.stream ?? new MediaStream();
    for (const old of stream.getTracks().filter((t) => t.kind === kind)) {
      old.stop();
      stream.removeTrack(old);
    }
    stream.addTrack(track);
    for (const peer of this.peers.values()) await peer.setTrack(kind, track, stream);
    await this.sfu?.setTrack(kind, track, this.ice?.config.maxBitrateKbps);
    if (!local.stream) this.setLocal(stream);
    else this.local.value = { ...local, [kind]: true };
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
      const enabled = media === 'audio' ? local.audio : true;
      await this.addTrack(media);
      if (media === 'audio' && !enabled) for (const t of this.local.peek().stream?.getAudioTracks() ?? []) t.enabled = false;
      this.setSelfTile();
    }
  }

  private mutedByModerator(muted: boolean, announce = true): void {
    const local = this.local.peek();
    if (muted) for (const t of local.stream?.getAudioTracks() ?? []) t.enabled = false;
    this.local.value = { ...local, muted, audio: muted ? false : local.audio };
    this.setSelfTile();
    if (announce) this.problem.value = muted ? 'mutedByModerator' : 'unmutedByModerator';
  }

  /** Tell the other side(s) what we send. */
  private sendMedia(): void {
    const call = this.call.peek();
    if (!call) return;
    const local = this.local.peek();
    const flags = `audio=${local.audio ? 'on' : 'off'},video=${local.video ? 'on' : 'off'}`;
    if (call.kind === 'direct') {
      if (call.status !== 'outgoing') this.sendFrames(call.peer, frameTags('media', call.id, undefined, { [MEDIA_TAG]: flags }));
    } else if (call.id) {
      this.client.send('CALL', ['STATE', call.id, flags]);
    }
  }

  private remoteMedia(from: string, flags: string): void {
    const f = parseFlags(flags);
    const tile = this.tileByNick(from);
    if (tile) this.setTile(tile.sid, (t) => (t ? { ...t, audio: f.audio !== 'off', video: f.video === 'on' } : t));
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
    for (const d of this.detectors.values()) d.stop();
    this.detectors.clear();
    this.localDetector?.stop();
    this.localDetector = null;
    this.sfu?.disconnect();
    this.sfu = null;
    stopStream(this.local.peek().stream);
    if (call) this.frames.forget(call.id);
    this.selfSid = '';
    batch(() => {
      this.call.value = null;
      this.tiles.value = new Map();
      this.local.value = { stream: null, audio: false, video: false, muted: false };
      this.localSpeaking.value = false;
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
    for (const tags of frames) this.client.send('TAGMSG', [nick], tags);
  }

  private fetchIce(): Promise<IceConfig> {
    if (this.ice && this.ice.until > Date.now()) return Promise.resolve(this.ice.config);
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve({}), 5000);
      this.iceWaiters.push((ice) => {
        clearTimeout(timer);
        resolve(ice);
      });
      this.client.send('CALL', ['ICE']);
    });
  }
}

interface JoinedInfo {
  channel: string;
  media: 'audio' | 'video';
  mode: 'sfu' | 'mesh';
  self: Omit<Tile, 'self' | 'speaking' | 'stream'>;
  participants: Omit<Tile, 'self' | 'speaking' | 'stream'>[];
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
