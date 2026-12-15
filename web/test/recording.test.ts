import { afterEach, describe, expect, it, vi } from 'vitest';

import { startRecording } from '../src/ui/voice';
import { VoiceRecorder } from '../src/voice';

/** A recorder that records nothing, for the bar's keys. */
function fakeRecorder(duration = 2_000) {
  const recorder = {
    level: 0,
    elapsed: () => 0,
    waveform: (n: number) => new Array<number>(n).fill(0),
    cancel: vi.fn(),
    stop: vi.fn(async () => ({ blob: new Blob(), meta: { duration, waveform: [] } })),
  };
  vi.spyOn(VoiceRecorder, 'start').mockResolvedValue(recorder as unknown as VoiceRecorder);
  return recorder;
}

const press = (target: HTMLElement, key: string) => target.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));

describe('recording bar', () => {
  afterEach(() => vi.restoreAllMocks());

  it('sends the recording with Enter', async () => {
    const recorder = fakeRecorder();
    const handlers = { send: vi.fn(), done: vi.fn(), error: vi.fn() };
    const bar = (await startRecording(handlers))!;
    press(bar.el, 'Enter');
    await vi.waitFor(() => expect(handlers.send).toHaveBeenCalledOnce());
    expect(recorder.stop).toHaveBeenCalledOnce();
    expect(recorder.cancel).not.toHaveBeenCalled();
    expect(handlers.done).toHaveBeenCalledOnce();
  });

  it('discards the recording with Escape', async () => {
    const recorder = fakeRecorder();
    const handlers = { send: vi.fn(), done: vi.fn(), error: vi.fn() };
    const bar = (await startRecording(handlers))!;
    press(bar.el, 'Escape');
    expect(recorder.cancel).toHaveBeenCalledOnce();
    expect(handlers.done).toHaveBeenCalledOnce();
    // Nothing more once it is over, not even Enter.
    press(bar.el, 'Enter');
    await Promise.resolve();
    expect(recorder.stop).not.toHaveBeenCalled();
    expect(handlers.send).not.toHaveBeenCalled();
  });

  it('lets Enter on the discard button discard, not send', async () => {
    const recorder = fakeRecorder();
    const handlers = { send: vi.fn(), done: vi.fn(), error: vi.fn() };
    const bar = (await startRecording(handlers))!;
    const discard = bar.el.querySelector<HTMLButtonElement>('button')!;
    press(discard, 'Enter');
    discard.click();
    expect(recorder.cancel).toHaveBeenCalledOnce();
    expect(recorder.stop).not.toHaveBeenCalled();
  });
});
