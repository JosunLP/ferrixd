import { describe, expect, it, vi } from 'vitest';

/** A minimal LiveKit stand-in: a room whose `connect` waits until the test
 * lets it finish, and whose microphone publication fails until the grant
 * "arrives". */
const state = vi.hoisted(() => ({
  release: null as null | (() => void),
  granted: false,
  published: [] as string[],
}));

vi.mock('livekit-client', () => {
  const Source = { Microphone: 'microphone', Camera: 'camera', ScreenShare: 'screen_share', ScreenShareAudio: 'screen_share_audio' };
  class Room {
    localParticipant = {
      getTrackPublication: () => undefined,
      publishTrack: async (_track: unknown, opts: { source: string }) => {
        if (opts.source === Source.Microphone && !state.granted) throw new Error('not allowed to publish');
        state.published.push(opts.source);
      },
      unpublishTrack: async () => undefined,
    };
    on() {
      return this;
    }
    connect() {
      return new Promise<void>((resolve) => (state.release = resolve));
    }
    removeAllListeners() {}
    async dispose() {}
  }
  return { Room, RoomEvent: {}, Track: { Source }, isE2EESupported: () => false, BaseKeyProvider: class {} };
});

import { SfuSession } from '../src/calls/sfu';

const events = { onStream() {}, onScreen() {}, onSpeakers() {}, onState() {} };
const mic = { kind: 'audio' } as unknown as MediaStreamTrack;

describe('SFU session', () => {
  it('lets a microphone wished for while connecting retry until its grant arrives', async () => {
    const sfu = new SfuSession(events as never);
    // Admitted muted by a moderator: no microphone at first.
    const connecting = sfu.connect('wss://sfu.test', 'token', null, { microphone: false });
    await vi.waitFor(() => expect(state.release).not.toBeNull());
    // UNMUTED arrives mid-connect; the SFU learns of the grant later.
    const first = sfu.setTrack('audio', mic);
    state.release!();
    await connecting;
    // The deferred attempt reports its failure instead of passing as done…
    await expect(first).rejects.toThrow('not allowed');
    expect(state.published).toEqual([]);
    // …so the caller's retry publishes it once the grant is there.
    state.granted = true;
    await sfu.setTrack('audio', mic);
    expect(state.published).toEqual(['microphone']);
  });

  it('settles a wish left waiting when the call hangs up', async () => {
    state.release = null;
    const sfu = new SfuSession(events as never);
    const connecting = sfu.connect('wss://sfu.test', 'token', null).catch(() => undefined);
    await vi.waitFor(() => expect(state.release).not.toBeNull());
    const wish = sfu.setTrack('video', null);
    sfu.disconnect();
    await expect(wish).resolves.toBeUndefined();
    state.release!();
    await connecting;
  });
});
