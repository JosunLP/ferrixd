/**
 * The SFU media path of channel calls, on the LiveKit client SDK (loaded
 * only when a call needs it). The server mints the join token; moderation
 * (mute, removal) is enforced by the SFU itself.
 */

import type { LocalTrackPublication, RemoteParticipant, RemoteTrack, Room } from 'livekit-client';

export interface SfuEvents {
  /** A participant's (by SFU identity) media changed. */
  onStream: (sid: string, stream: MediaStream | null) => void;
  /** The identities currently speaking. */
  onSpeakers: (sids: string[]) => void;
  onState: (state: 'connected' | 'reconnecting' | 'disconnected') => void;
}

export class SfuSession {
  private room: Room | null = null;
  private readonly streams = new Map<string, MediaStream>();
  private lk: typeof import('livekit-client') | null = null;

  constructor(private readonly events: SfuEvents) {}

  async connect(url: string, token: string, local: MediaStream | null, maxBitrateKbps?: number): Promise<void> {
    const lk = (this.lk = await import('livekit-client'));
    const room = new lk.Room({ adaptiveStream: true, dynacast: true });
    this.room = room;
    room
      .on(lk.RoomEvent.TrackSubscribed, (track: RemoteTrack, _pub, participant: RemoteParticipant) => this.add(participant.identity, track.mediaStreamTrack))
      .on(lk.RoomEvent.TrackUnsubscribed, (track: RemoteTrack, _pub, participant: RemoteParticipant) => this.remove(participant.identity, track.mediaStreamTrack))
      .on(lk.RoomEvent.ParticipantDisconnected, (participant: RemoteParticipant) => {
        this.streams.delete(participant.identity);
        this.events.onStream(participant.identity, null);
      })
      .on(lk.RoomEvent.ActiveSpeakersChanged, (speakers) => this.events.onSpeakers(speakers.map((s) => s.identity)))
      .on(lk.RoomEvent.Reconnecting, () => this.events.onState('reconnecting'))
      .on(lk.RoomEvent.Reconnected, () => this.events.onState('connected'))
      .on(lk.RoomEvent.Disconnected, () => this.events.onState('disconnected'));
    await room.connect(url, token);
    this.events.onState('connected');
    for (const track of local?.getTracks() ?? []) await this.publish(track, maxBitrateKbps);
  }

  private add(sid: string, track: MediaStreamTrack): void {
    let stream = this.streams.get(sid);
    if (!stream) {
      stream = new MediaStream();
      this.streams.set(sid, stream);
    }
    for (const old of stream.getTracks().filter((t) => t.kind === track.kind)) stream.removeTrack(old);
    stream.addTrack(track);
    this.events.onStream(sid, stream);
  }

  private remove(sid: string, track: MediaStreamTrack): void {
    const stream = this.streams.get(sid);
    if (!stream) return;
    stream.removeTrack(track);
    this.events.onStream(sid, stream);
  }

  private publication(kind: 'audio' | 'video'): LocalTrackPublication | undefined {
    const lk = this.lk;
    if (!lk || !this.room) return undefined;
    return this.room.localParticipant.getTrackPublication(kind === 'audio' ? lk.Track.Source.Microphone : lk.Track.Source.Camera);
  }

  private async publish(track: MediaStreamTrack, maxBitrateKbps?: number): Promise<void> {
    const lk = this.lk;
    if (!lk || !this.room) return;
    const video = track.kind === 'video';
    await this.room.localParticipant.publishTrack(track, {
      source: video ? lk.Track.Source.Camera : lk.Track.Source.Microphone,
      ...(maxBitrateKbps && video ? { videoEncoding: { maxBitrate: maxBitrateKbps * 1000, maxFramerate: 30 } } : {}),
    });
  }

  /** Send this track for its kind (replacing the current one), or stop
   * sending that kind with `null`. */
  async setTrack(kind: 'audio' | 'video', track: MediaStreamTrack | null, maxBitrateKbps?: number): Promise<void> {
    const pub = this.publication(kind);
    if (!track) {
      if (pub?.track) await this.room?.localParticipant.unpublishTrack(pub.track, false);
      return;
    }
    if (pub?.track) await pub.track.replaceTrack(track);
    else await this.publish(track, maxBitrateKbps);
  }

  /** Route remote audio to an output device. */
  async setOutput(deviceId: string): Promise<void> {
    await this.room?.switchActiveDevice('audiooutput', deviceId).catch(() => undefined);
  }

  disconnect(): void {
    void this.room?.disconnect();
    this.room = null;
    this.streams.clear();
  }
}
