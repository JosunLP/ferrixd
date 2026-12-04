/**
 * One WebRTC connection to one remote party (a 1:1 call, or one pair of a
 * mesh channel call), with "perfect negotiation" so either side may
 * renegotiate (adding video mid-call, ICE restarts) without glare, ICE
 * restarts after a network change, and an optional bitrate cap.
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
  onStream: (stream: MediaStream) => void;
  onState: (state: PeerState) => void;
}

export interface SessionDescription {
  type: RTCSdpType;
  sdp?: string;
}

export class PeerLink {
  readonly pc: RTCPeerConnection;
  private makingOffer = false;
  private ignoreOffer = false;
  private queued: RTCIceCandidateInit[] = [];
  private restartTimer: ReturnType<typeof setTimeout> | undefined;
  private closed = false;
  private remote: MediaStream | null = null;

  constructor(private readonly options: PeerOptions) {
    const config: RTCConfiguration = { iceServers: options.ice.iceServers ?? [] };
    if (options.ice.iceTransportPolicy) config.iceTransportPolicy = options.ice.iceTransportPolicy;
    this.pc = new RTCPeerConnection(config);
    this.pc.onicecandidate = ({ candidate }) => {
      if (candidate) options.signal('candidate', candidate.toJSON());
    };
    this.pc.ontrack = (event) => {
      this.remote ??= event.streams[0] ?? new MediaStream();
      if (!this.remote.getTracks().includes(event.track)) this.remote.addTrack(event.track);
      options.onStream(this.remote);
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
  }

  /** Answer an initial offer with these local tracks. */
  async accept(offer: SessionDescription, stream: MediaStream | null): Promise<void> {
    await this.pc.setRemoteDescription(offer as RTCSessionDescriptionInit);
    for (const track of stream?.getTracks() ?? []) this.attachTrack(track, stream!);
    await this.flushCandidates();
    await this.pc.setLocalDescription();
    this.options.signal('answer', describe(this.pc.localDescription));
  }

  private attachTrack(track: MediaStreamTrack, stream: MediaStream): void {
    const free = this.pc
      .getTransceivers()
      .find((t) => t.receiver.track.kind === track.kind && !t.sender.track && t.currentDirection !== 'stopped');
    if (free) {
      void free.sender.replaceTrack(track);
      free.direction = free.direction === 'recvonly' ? 'sendrecv' : free.direction === 'inactive' ? 'sendonly' : free.direction;
      free.sender.setStreams?.(stream);
    } else {
      this.pc.addTrack(track, stream);
    }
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
    const collision = description.type === 'offer' && (this.makingOffer || this.pc.signalingState !== 'stable');
    this.ignoreOffer = !this.options.polite && collision;
    if (this.ignoreOffer) return;
    await this.pc.setRemoteDescription(description as RTCSessionDescriptionInit);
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
    const sender = this.pc.getSenders().find((s) => s.track?.kind === kind) ??
      this.pc.getTransceivers().find((t) => t.receiver.track.kind === kind && (t.direction === 'sendrecv' || t.direction === 'sendonly'))?.sender;
    if (sender) {
      await sender.replaceTrack(track);
      return;
    }
    if (track) this.attachTrack(track, stream);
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
