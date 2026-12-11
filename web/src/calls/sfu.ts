/**
 * The SFU media path of channel calls, on the LiveKit client SDK (loaded
 * only when a call needs it). The server mints the join token; moderation
 * (mute, removal) is enforced by the SFU itself.
 *
 * End-to-end encrypted calls use LiveKit's frame encryption with a key per
 * participant: {@link SfuSession.setKey} installs the keys the participants
 * hand each other (see `e2ee.ts`); the SFU only ever forwards ciphertext.
 */

import type { LocalTrackPublication, RemoteParticipant, RemoteTrack, RemoteTrackPublication, Room } from 'livekit-client';

export interface SfuEvents {
  /** A participant's (by SFU identity) camera/microphone media changed. */
  onStream: (sid: string, stream: MediaStream | null) => void;
  /** A participant's screen share started (or with `null` stopped). */
  onScreen: (sid: string, stream: MediaStream | null) => void;
  /** The identities currently speaking. */
  onSpeakers: (sids: string[]) => void;
  onState: (state: 'connected' | 'reconnecting' | 'disconnected') => void;
  /** Media of a participant (or ours) could not be decrypted/encrypted. */
  onEncryptionError?: (sid: string | null) => void;
}

export interface SfuOptions {
  maxBitrateKbps?: number;
  /** Encrypt media end to end (keys come through {@link SfuSession.setKey}). */
  e2ee?: boolean;
  /** Publish the microphone (default): false while a moderator has us
   * muted, as the token then does not let us publish it. */
  microphone?: boolean;
}

/** Key slots per participant: key indexes wrap around at this. */
export const SFU_KEYRING = 16;

interface KeySetter {
  set(key: CryptoKey, identity: string, index: number): void;
}

export class SfuSession {
  private room: Room | null = null;
  private readonly streams = new Map<string, MediaStream>();
  private readonly screens = new Map<string, MediaStream>();
  private lk: typeof import('livekit-client') | null = null;
  private keys: KeySetter | null = null;
  private maxBitrateKbps: number | undefined;
  /** Keys that arrived before the key provider existed. */
  private pendingKeys: [string, Uint8Array<ArrayBuffer>, number][] = [];
  /** Disconnected (possibly while still connecting). */
  private closed = false;
  /** Joined the room and published the initial tracks. */
  private connected = false;
  /** Tracks set (or cleared) before that, applied once connected: the
   * latest wish per source, and the callers waiting for its outcome. */
  private readonly deferred = new Map<
    'microphone' | 'camera' | 'screen' | 'screenAudio',
    { track: MediaStreamTrack | null; waiters: { resolve: () => void; reject: (err: unknown) => void }[] }
  >();

  constructor(private readonly events: SfuEvents) {}

  async connect(url: string, token: string, local: MediaStream | null, options: SfuOptions = {}): Promise<void> {
    try {
      await this.join(url, token, local, options);
    } catch (err) {
      // Never joined: wishes waiting for the room have nothing to apply to.
      for (const { waiters } of this.deferred.values()) for (const w of waiters) w.resolve();
      this.deferred.clear();
      throw err;
    }
  }

  private async join(url: string, token: string, local: MediaStream | null, options: SfuOptions): Promise<void> {
    const lk = (this.lk = await import('livekit-client'));
    this.maxBitrateKbps = options.maxBitrateKbps;
    let encryption: { keyProvider: InstanceType<typeof lk.BaseKeyProvider>; worker: Worker } | undefined;
    if (options.e2ee) {
      if (!lk.isE2EESupported()) throw new Error('e2ee unsupported');
      class Keys extends lk.BaseKeyProvider implements KeySetter {
        set(key: CryptoKey, identity: string, index: number): void {
          this.onSetEncryptionKey(key, identity, index);
        }
      }
      const keyProvider = new Keys({ sharedKey: false, ratchetWindowSize: 0, failureTolerance: -1, keyringSize: SFU_KEYRING, keySize: 256 });
      const { default: E2eeWorker } = await import('livekit-client/e2ee-worker?worker');
      encryption = { keyProvider, worker: new E2eeWorker() };
      this.keys = keyProvider;
      for (const [identity, raw, index] of this.pendingKeys.splice(0)) await this.setKey(identity, raw, index);
    }
    if (this.closed) {
      encryption?.worker.terminate();
      throw new Error('disconnected');
    }
    const room = new lk.Room({ adaptiveStream: false, dynacast: true, ...(encryption ? { encryption } : {}) });
    this.room = room;
    room
      .on(lk.RoomEvent.TrackSubscribed, (track: RemoteTrack, pub: RemoteTrackPublication, participant: RemoteParticipant) =>
        this.add(participant.identity, track.mediaStreamTrack, this.isScreen(pub)),
      )
      .on(lk.RoomEvent.TrackUnsubscribed, (track: RemoteTrack, pub: RemoteTrackPublication, participant: RemoteParticipant) =>
        this.remove(participant.identity, track.mediaStreamTrack, this.isScreen(pub)),
      )
      .on(lk.RoomEvent.ParticipantDisconnected, (participant: RemoteParticipant) => {
        this.streams.delete(participant.identity);
        this.events.onStream(participant.identity, null);
        if (this.screens.delete(participant.identity)) this.events.onScreen(participant.identity, null);
      })
      .on(lk.RoomEvent.ActiveSpeakersChanged, (speakers) => this.events.onSpeakers(speakers.map((s) => s.identity)))
      .on(lk.RoomEvent.EncryptionError, (_err, participant) => this.events.onEncryptionError?.(participant?.identity ?? null))
      .on(lk.RoomEvent.Reconnecting, () => this.events.onState('reconnecting'))
      .on(lk.RoomEvent.Reconnected, () => this.events.onState('connected'))
      .on(lk.RoomEvent.Disconnected, () => this.events.onState('disconnected'));
    // Disposing the room (not only disconnecting it) also ends its E2EE
    // worker, which would otherwise live until the page closes.
    const abandon = (): never => {
      room.removeAllListeners();
      void room.dispose();
      if (this.room === room) this.room = null;
      throw new Error('disconnected');
    };
    try {
      if (encryption) await (room as unknown as { setE2EEEnabled(on: boolean): Promise<void> }).setE2EEEnabled(true);
      // Hung up while encryption was set up: do not join at all.
      if (this.closed) abandon();
      await room.connect(url, token);
    } catch (err) {
      if (!this.closed) {
        room.removeAllListeners();
        void room.dispose();
        if (this.room === room) this.room = null;
      }
      throw err;
    }
    // Hung up while connecting: do not stay in the room.
    if (this.closed) abandon();
    this.events.onState('connected');
    for (const track of local?.getTracks() ?? []) {
      if (track.kind === 'audio' && options.microphone === false) continue;
      await this.publish(track, track.kind === 'video' ? 'camera' : 'microphone');
    }
    this.connected = true;
    // What was asked for while connecting (a microphone after a moderator's
    // unmute, a camera switched on): never lost, and never failing the join
    // (a grant revoked again meanwhile refuses the microphone).
    while (this.deferred.size && !this.closed) {
      const [kind, { track, waiters }] = this.deferred.entries().next().value!;
      this.deferred.delete(kind);
      // Its callers learn the outcome (and may retry, e.g. a microphone
      // whose grant reaches the SFU only after the unmute).
      try {
        await this.put(kind, track);
        for (const w of waiters) w.resolve();
      } catch (err) {
        for (const w of waiters) w.reject(err);
      }
    }
  }

  /** Install the media key `raw` (index `index`) of participant `identity`
   * (ours too: setting a new index of our own switches encryption to it). */
  async setKey(identity: string, raw: Uint8Array<ArrayBuffer>, index: number): Promise<void> {
    if (this.closed) return;
    const lk = this.lk ?? (this.lk = await import('livekit-client'));
    if (this.closed) return;
    const keys = this.keys;
    if (!keys) {
      this.pendingKeys.push([identity, raw, index]);
      return;
    }
    const material = await lk.createKeyMaterialFromBuffer(raw.slice().buffer);
    // The session may have ended (or been replaced) during the conversion.
    if (this.closed || this.keys !== keys) return;
    keys.set(material, identity, index);
  }

  private isScreen(pub: RemoteTrackPublication): boolean {
    const lk = this.lk;
    return !!lk && (pub.source === lk.Track.Source.ScreenShare || pub.source === lk.Track.Source.ScreenShareAudio);
  }

  private add(sid: string, track: MediaStreamTrack, screen: boolean): void {
    const map = screen ? this.screens : this.streams;
    let stream = map.get(sid);
    if (!stream) {
      stream = new MediaStream();
      map.set(sid, stream);
    }
    for (const old of stream.getTracks().filter((t) => t.kind === track.kind)) stream.removeTrack(old);
    stream.addTrack(track);
    if (screen) this.events.onScreen(sid, stream);
    else this.events.onStream(sid, stream);
  }

  private remove(sid: string, track: MediaStreamTrack, screen: boolean): void {
    const map = screen ? this.screens : this.streams;
    const stream = map.get(sid);
    if (!stream) return;
    stream.removeTrack(track);
    if (screen) {
      if (!stream.getVideoTracks().length) {
        map.delete(sid);
        this.events.onScreen(sid, null);
      } else {
        // The share goes on without its sound: tell the player.
        this.events.onScreen(sid, stream);
      }
      return;
    }
    this.events.onStream(sid, stream);
  }

  private source(kind: 'microphone' | 'camera' | 'screen' | 'screenAudio'): import('livekit-client').Track.Source | undefined {
    const lk = this.lk;
    if (!lk) return undefined;
    switch (kind) {
      case 'microphone':
        return lk.Track.Source.Microphone;
      case 'camera':
        return lk.Track.Source.Camera;
      case 'screen':
        return lk.Track.Source.ScreenShare;
      case 'screenAudio':
        return lk.Track.Source.ScreenShareAudio;
    }
  }

  private publication(kind: 'microphone' | 'camera' | 'screen' | 'screenAudio'): LocalTrackPublication | undefined {
    const source = this.source(kind);
    if (source === undefined || !this.room) return undefined;
    return this.room.localParticipant.getTrackPublication(source);
  }

  private async publish(track: MediaStreamTrack, kind: 'microphone' | 'camera' | 'screen' | 'screenAudio'): Promise<void> {
    const source = this.source(kind);
    if (source === undefined || !this.room) return;
    const kbps = this.maxBitrateKbps;
    await this.room.localParticipant.publishTrack(track, {
      source,
      ...(kind === 'screenAudio' ? { dtx: false, red: false, audioPreset: { maxBitrate: 128_000 } } : {}),
      ...(kbps && kind !== 'microphone' && kind !== 'screenAudio' ? { videoEncoding: { maxBitrate: kbps * 1000, maxFramerate: kind === 'screen' ? 15 : 30 } } : {}),
      ...(kind === 'screen' ? { simulcast: false } : {}),
    });
  }

  private async put(kind: 'microphone' | 'camera' | 'screen' | 'screenAudio', track: MediaStreamTrack | null): Promise<void> {
    if (!this.connected) {
      if (this.closed) return;
      // Not in the room yet: `connect` applies the latest wish when it is,
      // and settles this promise (and those of wishes it replaced) then.
      const waiters = this.deferred.get(kind)?.waiters ?? [];
      return new Promise<void>((resolve, reject) => {
        waiters.push({ resolve, reject });
        this.deferred.set(kind, { track, waiters });
      });
    }
    const pub = this.publication(kind);
    if (!track) {
      if (pub?.track) await this.room?.localParticipant.unpublishTrack(pub.track, false);
      return;
    }
    if (pub?.track) await pub.track.replaceTrack(track);
    else await this.publish(track, kind);
  }

  /** Send this track for its kind (replacing the current one), or stop
   * sending that kind with `null`. */
  async setTrack(kind: 'audio' | 'video', track: MediaStreamTrack | null): Promise<void> {
    await this.put(kind === 'audio' ? 'microphone' : 'camera', track);
  }

  /** Share a screen (or with `null` stop sharing). */
  async setScreen(track: MediaStreamTrack | null): Promise<void> {
    await this.put('screen', track);
  }

  /** Share the screen's sound (or with `null` stop). */
  async setScreenAudio(track: MediaStreamTrack | null): Promise<void> {
    await this.put('screenAudio', track);
  }

  /** Route remote audio to an output device. */
  async setOutput(deviceId: string): Promise<void> {
    await this.room?.switchActiveDevice('audiooutput', deviceId).catch(() => undefined);
  }

  /** Leave the room. With `keepTracks` (a replacement session follows) the
   * local camera and microphone tracks stay live, to be published again. */
  disconnect(options: { keepTracks?: boolean } = {}): void {
    this.closed = true;
    // Its late events (`Disconnected` above all) are no news to anyone.
    const room = this.room;
    room?.removeAllListeners();
    if (room && options.keepTracks) {
      // Disposing alone would disconnect with stopTracks: leave first
      // without stopping them.
      void room
        .disconnect(false)
        .catch(() => undefined)
        .finally(() => void room.dispose());
    } else {
      void room?.dispose();
    }
    this.room = null;
    this.keys = null;
    this.pendingKeys = [];
    // Hung up: nothing is left to publish.
    for (const { waiters } of this.deferred.values()) for (const w of waiters) w.resolve();
    this.deferred.clear();
    this.streams.clear();
    this.screens.clear();
  }
}
