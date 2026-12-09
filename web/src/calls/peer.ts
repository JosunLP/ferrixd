/**
 * One WebRTC connection to one remote party (a 1:1 call, or one pair of a
 * mesh channel call), with "perfect negotiation" so either side may
 * renegotiate (adding video mid-call, ICE restarts) without glare, ICE
 * restarts after a network change, and an optional bitrate cap.
 *
 * With {@link PeerOptions.crypto} every sender and receiver is routed through
 * the end-to-end frame encryption (and VP8 is preferred, whose frame header
 * the encryption knows to leave readable). A screen share is a separate
 * video track in a stream of its own; remote streams are reported apart, by
 * stream id.
 */

export type PeerState = 'connecting' | 'connected' | 'reconnecting' | 'failed' | 'closed';

export interface IceConfig {
  iceServers?: RTCIceServer[];
  iceTransportPolicy?: RTCIceTransportPolicy;
  maxBitrateKbps?: number;
}

export interface PeerOptions {
  /** The polite side yields on glare (the callee, or the later joiner). */
  polite: boolean;
  ice: IceConfig;
  signal: (kind: 'offer' | 'answer' | 'candidate', payload: unknown) => void;
  /** A remote stream (by its id: the camera/microphone one, or a screen
   * share) changed. */
  onStream: (stream: MediaStream) => void;
  onState: (state: PeerState) => void;
  /** End-to-end encryption of the frames, if the call uses it. */
  crypto?: LinkCrypto;
}

export interface LinkCrypto {
  /** Extra peer connection configuration the transforms need. */
  config: Record<string, unknown>;
  attach: (endpoint: RTCRtpSender | RTCRtpReceiver, dir: 'send' | 'recv') => void;
}

export interface SessionDescription {
  type: RTCSdpType;
  sdp?: string;
}

export class PeerLink {
  readonly pc: RTCPeerConnection;
  private makingOffer = false;
  /** An answer is being applied (see `handle`). */
  private settingRemoteAnswer = false;
  private ignoreOffer = false;
  private queued: RTCIceCandidateInit[] = [];
  private restartTimer: ReturnType<typeof setTimeout> | undefined;
  private closed = false;
  private readonly remote = new Map<string, MediaStream>();
  private screen: RTCRtpSender | null = null;
  /** The screen share's sound: its own sender, in the screen's stream. */
  private screenAudio: RTCRtpSender | null = null;
  private readonly vp8 = new WeakSet<RTCRtpTransceiver>();

  constructor(private readonly options: PeerOptions) {
    const config: RTCConfiguration = { iceServers: options.ice.iceServers ?? [], ...(options.crypto?.config ?? {}) };
    if (options.ice.iceTransportPolicy) config.iceTransportPolicy = options.ice.iceTransportPolicy;
    this.pc = new RTCPeerConnection(config);
    this.pc.onicecandidate = ({ candidate }) => {
      if (candidate) options.signal('candidate', candidate.toJSON());
    };
    this.pc.ontrack = (event) => {
      this.secure();
      const id = event.streams[0]?.id ?? '';
      let stream = this.remote.get(id);
      if (!stream) {
        stream = event.streams[0] ?? new MediaStream();
        this.remote.set(id, stream);
      }
      for (const old of stream.getTracks().filter((t) => t.kind === event.track.kind && t !== event.track)) stream.removeTrack(old);
      if (!stream.getTracks().includes(event.track)) stream.addTrack(event.track);
      options.onStream(stream);
    };
    this.pc.onnegotiationneeded = () => void this.negotiate();
    this.pc.onconnectionstatechange = () => this.stateChanged();
  }

  /** Start as the offering side with these local tracks. */
  start(stream: MediaStream | null): void {
    for (const track of stream?.getTracks() ?? []) this.pc.addTrack(track, stream!);
    // Always be ready to receive both kinds, so the other side can add
    // video later without us having to send any.
    for (const kind of ['audio', 'video'] as const) {
      if (!this.pc.getTransceivers().some((t) => t.receiver.track.kind === kind)) {
        this.pc.addTransceiver(kind, { direction: 'recvonly' });
      }
    }
    this.secure();
  }

  /** Route every sender and receiver through the frame encryption, and
   * limit video to VP8 (whose header the encryption leaves readable). */
  private secure(): void {
    const crypto = this.options.crypto;
    if (!crypto) return;
    for (const t of this.pc.getTransceivers()) {
      if (t.currentDirection === 'stopped') continue;
      crypto.attach(t.sender, 'send');
      crypto.attach(t.receiver, 'recv');
      if (t.receiver.track.kind === 'video' && !this.vp8.has(t)) {
        this.vp8.add(t);
        preferVp8(t);
      }
    }
  }

  /** Answer an initial offer with these local tracks. */
  async accept(offer: SessionDescription, stream: MediaStream | null): Promise<void> {
    await this.pc.setRemoteDescription(offer as RTCSessionDescriptionInit);
    this.secure();
    for (const track of stream?.getTracks() ?? []) this.attachTrack(track, stream!);
    await this.flushCandidates();
    await this.pc.setLocalDescription();
    this.options.signal('answer', describe(this.pc.localDescription));
  }

  private attachTrack(track: MediaStreamTrack, stream: MediaStream): void {
    const free = this.pc
      .getTransceivers()
      .find((t) => t.receiver.track.kind === track.kind && !t.sender.track && !this.isScreenSender(t.sender) && t.currentDirection !== 'stopped');
    if (free) {
      void free.sender.replaceTrack(track);
      free.direction = free.direction === 'recvonly' ? 'sendrecv' : free.direction === 'inactive' ? 'sendonly' : free.direction;
      free.sender.setStreams?.(stream);
    } else {
      this.pc.addTrack(track, stream);
    }
    this.secure();
    void this.limitBitrate();
  }

  private async negotiate(): Promise<void> {
    if (this.closed) return;
    try {
      this.makingOffer = true;
      await this.pc.setLocalDescription();
      this.options.signal('offer', describe(this.pc.localDescription));
    } catch (err) {
      console.warn('negotiation failed', err);
    } finally {
      this.makingOffer = false;
    }
  }

  /** Apply a remote description or candidate. */
  async handle(kind: 'offer' | 'answer' | 'candidate', payload: unknown): Promise<void> {
    if (this.closed) return;
    if (kind === 'candidate') {
      const candidate = payload as RTCIceCandidateInit;
      if (!this.pc.remoteDescription) {
        this.queued.push(candidate);
        return;
      }
      try {
        await this.pc.addIceCandidate(candidate);
      } catch (err) {
        if (!this.ignoreOffer) console.warn('bad candidate', err);
      }
      return;
    }
    const description = payload as SessionDescription;
    // "Perfect negotiation": while an answer is still being applied the
    // state reads have-local-offer, but an offer arriving then is no glare.
    const readyForOffer = !this.makingOffer && (this.pc.signalingState === 'stable' || this.settingRemoteAnswer);
    const collision = description.type === 'offer' && !readyForOffer;
    this.ignoreOffer = !this.options.polite && collision;
    if (this.ignoreOffer) return;
    this.settingRemoteAnswer = description.type === 'answer';
    try {
      await this.pc.setRemoteDescription(description as RTCSessionDescriptionInit);
    } finally {
      this.settingRemoteAnswer = false;
    }
    this.secure();
    await this.flushCandidates();
    if (description.type === 'offer') {
      await this.pc.setLocalDescription();
      this.options.signal('answer', describe(this.pc.localDescription));
    }
  }

  private async flushCandidates(): Promise<void> {
    for (const candidate of this.queued.splice(0)) {
      try {
        await this.pc.addIceCandidate(candidate);
      } catch {
        /* stale candidate */
      }
    }
  }

  /** Swap (or add, or with `null` stop sending) the track of a kind. */
  async setTrack(kind: 'audio' | 'video', track: MediaStreamTrack | null, stream: MediaStream): Promise<void> {
    const sender =
      this.pc.getSenders().find((s) => s.track?.kind === kind && !this.isScreenSender(s)) ??
      this.pc
        .getTransceivers()
        .find((t) => t.receiver.track.kind === kind && !this.isScreenSender(t.sender) && (t.direction === 'sendrecv' || t.direction === 'sendonly'))?.sender;
    if (sender) {
      await sender.replaceTrack(track);
      return;
    }
    if (track) this.attachTrack(track, stream);
  }

  /** Share (or with `null` stop sharing) a screen, in `stream` — kept for
   * the whole call, so the other side knows it by its id. */
  async setScreen(track: MediaStreamTrack | null, stream: MediaStream): Promise<void> {
    if (this.screen) {
      await this.screen.replaceTrack(track);
      return;
    }
    if (!track) return;
    this.screen = this.pc.addTransceiver(track, { direction: 'sendonly', streams: [stream] }).sender;
    this.secure();
    void this.limitBitrate();
  }

  /** Share (or with `null` stop sharing) the screen's sound, in the
   * screen's `stream`, so the other side plays it with the screen. */
  async setScreenAudio(track: MediaStreamTrack | null, stream: MediaStream): Promise<void> {
    if (this.screenAudio) {
      await this.screenAudio.replaceTrack(track);
      return;
    }
    if (!track) return;
    this.screenAudio = this.pc.addTransceiver(track, { direction: 'sendonly', streams: [stream] }).sender;
    // Music, not speech: allow stereo and a higher Opus bitrate.
    const params = this.screenAudio.getParameters();
    if (!params.encodings?.length) params.encodings = [{}];
    for (const e of params.encodings) e.maxBitrate = 128_000;
    void this.screenAudio.setParameters(params).catch(() => undefined);
    this.secure();
  }

  private isScreenSender(sender: RTCRtpSender): boolean {
    return sender === this.screen || sender === this.screenAudio;
  }

  /** Apply the configured per-track bitrate cap. */
  async limitBitrate(): Promise<void> {
    const kbps = this.options.ice.maxBitrateKbps;
    if (!kbps) return;
    for (const sender of this.pc.getSenders()) {
      if (!sender.track) continue;
      const params = sender.getParameters();
      if (!params.encodings?.length) params.encodings = [{}];
      for (const encoding of params.encodings) encoding.maxBitrate = kbps * 1000;
      try {
        await sender.setParameters(params);
      } catch {
        /* not negotiated yet: retried when connected */
      }
    }
  }

  private stateChanged(): void {
    const state = this.pc.connectionState;
    clearTimeout(this.restartTimer);
    switch (state) {
      case 'connected':
        this.options.onState('connected');
        void this.limitBitrate();
        break;
      case 'disconnected':
        // Often recovers by itself (network switch); else restart ICE.
        this.options.onState('reconnecting');
        this.restartTimer = setTimeout(() => this.restart(), 3000);
        break;
      case 'failed':
        this.options.onState('reconnecting');
        this.restart();
        break;
      case 'closed':
        this.options.onState('closed');
        break;
      default:
        this.options.onState('connecting');
    }
  }

  /** Restart ICE (after a network change or a reconnect). */
  restart(): void {
    if (this.closed) return;
    this.pc.restartIce();
  }

  close(): void {
    this.closed = true;
    clearTimeout(this.restartTimer);
    this.pc.onicecandidate = null;
    this.pc.ontrack = null;
    this.pc.onnegotiationneeded = null;
    this.pc.onconnectionstatechange = null;
    this.pc.close();
  }
}

function describe(desc: RTCSessionDescription | null): SessionDescription {
  return desc ? { type: desc.type, sdp: desc.sdp } : { type: 'rollback' };
}

/** Restrict an encrypted video transceiver to VP8 (plus the repair
 * formats). The frame encryption keeps a fixed VP8-sized header readable;
 * with H.264 that prefix would end inside the Annex B data, and ciphertext
 * that looks like a start code would break the packetizer. Merely putting
 * VP8 first would leave H.264 negotiable. */
function preferVp8(t: RTCRtpTransceiver): void {
  const codecs = typeof RTCRtpReceiver.getCapabilities === 'function' ? RTCRtpReceiver.getCapabilities('video')?.codecs : undefined;
  if (!codecs?.length || typeof t.setCodecPreferences !== 'function') return;
  const vp8 = codecs.filter((c) => c.mimeType.toLowerCase() === 'video/vp8');
  if (!vp8.length) return;
  const repair = codecs.filter((c) => ['video/rtx', 'video/red', 'video/ulpfec', 'video/flexfec-03'].includes(c.mimeType.toLowerCase()));
  try {
    t.setCodecPreferences([...vp8, ...repair]);
  } catch {
    /* keep the browser's order */
  }
}
