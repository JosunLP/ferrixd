import { afterEach, describe, expect, it, vi } from 'vitest';

import { MediaError } from '../src/calls/media';
import { parse } from '../src/irc/message';
import { previewDialog } from '../src/ui/call';
import { fakeCalls, fakeStream } from './helpers';

const denied = () => Promise.reject(new MediaError('permission', 'denied'));
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

describe('calls without media permission', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('still places a 1:1 call, listening only, and can unmute once allowed', async () => {
    let allow = false;
    const { calls, feed, sent, peers } = fakeCalls('me', { capture: (audio, video) => (allow ? Promise.resolve(fakeStream(audio, video)) : denied()) });
    feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    await calls.startDirect('bob', true);
    expect(calls.call.peek()?.status).toBe('outgoing');
    expect(calls.problem.peek()).toBe('permission');
    expect(calls.local.peek().stream).toBeNull();
    // The offer still goes out: the peer can be heard and seen.
    expect(peers).toHaveLength(1);
    expect(sent.some((l) => l.includes(' TAGMSG ') && parse(l)!.tags['+ferrix.chat/call'] === 'offer')).toBe(true);

    // Allowed later: the microphone comes on in the running call.
    allow = true;
    vi.stubGlobal('MediaStream', function () {
      return fakeStream(false, false);
    });
    await calls.toggleAudio();
    expect(calls.local.peek().audio).toBe(true);
    expect(calls.call.peek()?.status).toBe('outgoing');
  });

  it('still starts a channel call', async () => {
    const { calls, feed, sent } = fakeCalls('me', { capture: denied });
    feed(':me!u@h JOIN #c');
    await calls.startGroup('#c', false);
    expect(calls.call.peek()?.kind).toBe('group');
    expect(calls.problem.peek()).toBe('permission');
    expect(sent.some((l) => l.startsWith('CALL START #c audio'))).toBe(true);
  });

  it('keeps the camera when only the microphone is refused', async () => {
    const capture = vi.fn((audio: boolean, video: boolean) => (audio ? denied() : Promise.resolve(fakeStream(false, video))));
    const { calls, feed } = fakeCalls('me', { capture });
    feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    await calls.startDirect('bob', true);
    expect(capture.mock.calls.map(([a, v]) => [a, v])).toEqual([[true, true], [true, false], [false, true]]);
    expect(calls.local.peek()).toMatchObject({ audio: false, video: true });
    expect(calls.problem.peek()).toBe('permission');
  });

  it('does not ask again when the preview was refused', async () => {
    const capture = vi.fn(denied);
    const { calls, feed } = fakeCalls('me', { capture });
    feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    calls.adoptStream(null, false, false);
    await calls.startDirect('bob', false);
    expect(capture).not.toHaveBeenCalled();
    expect(calls.call.peek()?.status).toBe('outgoing');
  });
});

describe('call preview without media permission', () => {
  const realDevices = Object.getOwnPropertyDescriptor(navigator, 'mediaDevices');
  afterEach(() => {
    if (realDevices) Object.defineProperty(navigator, 'mediaDevices', realDevices);
    else delete (navigator as { mediaDevices?: unknown }).mediaDevices;
    vi.unstubAllGlobals();
    document.body.replaceChildren();
  });

  it('switches the refused devices off, explains, and starts listening only', async () => {
    vi.stubGlobal('isSecureContext', true);
    vi.stubGlobal('RTCPeerConnection', class {});
    const getUserMedia = vi.fn(() => Promise.reject(new DOMException('denied', 'NotAllowedError')));
    Object.defineProperty(navigator, 'mediaDevices', { configurable: true, value: { getUserMedia, enumerateDevices: async () => [] } });
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
      this.open = true;
    };

    const { calls, feed } = fakeCalls();
    feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    const start = vi.spyOn(calls, 'startDirect');
    previewDialog(calls, { kind: 'direct', target: 'bob', video: true });
    for (let i = 0; i < 10; i++) await flush();

    // Both, then each alone, then left off.
    expect(getUserMedia).toHaveBeenCalledTimes(3);
    const mic = document.getElementById('pv-mic') as HTMLInputElement;
    const cam = document.getElementById('pv-cam') as HTMLInputElement;
    expect([mic.checked, cam.checked]).toEqual([false, false]);
    expect(document.querySelector('.call-preview [role="alert"]')?.textContent).toMatch(/denied.*listen/);

    (document.querySelector('.call-preview form') as HTMLFormElement).requestSubmit();
    await flush();
    expect(start).toHaveBeenCalledWith('bob', false);
    expect(getUserMedia).toHaveBeenCalledTimes(3);
    expect(calls.call.peek()?.status).toBe('outgoing');
  });

  it('keeps the camera on when only the microphone is refused', async () => {
    vi.stubGlobal('isSecureContext', true);
    vi.stubGlobal('RTCPeerConnection', class {});
    // A MediaStream (the preview's video takes no other) with a camera track.
    const camera = () => Object.assign(new MediaStream(), fakeStream(false, true));
    const getUserMedia = vi.fn((c: MediaStreamConstraints) => (c.audio ? Promise.reject(new DOMException('denied', 'NotAllowedError')) : Promise.resolve(camera())));
    Object.defineProperty(navigator, 'mediaDevices', { configurable: true, value: { getUserMedia, enumerateDevices: async () => [] } });
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
      this.open = true;
    };

    const { calls, feed } = fakeCalls();
    feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    const start = vi.spyOn(calls, 'startDirect');
    previewDialog(calls, { kind: 'direct', target: 'bob', video: true });
    for (let i = 0; i < 10; i++) await flush();

    expect(getUserMedia).toHaveBeenCalledTimes(3);
    const mic = document.getElementById('pv-mic') as HTMLInputElement;
    const cam = document.getElementById('pv-cam') as HTMLInputElement;
    expect([mic.checked, cam.checked]).toEqual([false, true]);
    const alert = document.querySelector('.call-preview [role="alert"]')?.textContent ?? '';
    expect(alert).toMatch(/denied/);
    expect(alert).not.toMatch(/listen/);

    (document.querySelector('.call-preview form') as HTMLFormElement).requestSubmit();
    await flush();
    expect(start).toHaveBeenCalledWith('bob', true);
    expect(getUserMedia).toHaveBeenCalledTimes(3);
    expect(calls.local.peek()).toMatchObject({ audio: false, video: true });
  });
});
