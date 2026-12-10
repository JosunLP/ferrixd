import { describe, expect, it, vi } from 'vitest';

import { voicePlayer } from '../src/ui/voice';

describe('encrypted voice player', () => {
  it('decrypts again when its source was revoked, for a seek as for play', async () => {
    let n = 0;
    const source = vi.fn(async () => `blob:https://chat.example.org/voice-${++n}`);
    const player = voicePlayer('https://chat.example.org/files/v/encrypted', { duration: 4000, peaks: [0.5, 1] }, source);
    document.body.replaceChildren(player);
    const audio = player.querySelector('audio')!;
    const bars = player.querySelector<HTMLElement>('.voice-wave')!;
    const seekRight = () => bars.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight' }));

    seekRight();
    await vi.waitFor(() => expect(audio.src).toBe('blob:https://chat.example.org/voice-1'));
    expect(source).toHaveBeenCalledTimes(1);

    // The object URL was revoked while the player was off screen.
    audio.dispatchEvent(new Event('error'));
    expect(audio.getAttribute('src')).toBeNull();
    seekRight();
    await vi.waitFor(() => expect(audio.src).toBe('blob:https://chat.example.org/voice-2'));
    expect(source).toHaveBeenCalledTimes(2);
    player.remove();
  });
});

describe('voice playback order', () => {
  it('a play request that finishes decrypting late does not interrupt a newer one', async () => {
    let releaseA!: (url: string) => void;
    const a = voicePlayer('https://chat.example.org/files/a/encrypted', null, () => new Promise((r) => (releaseA = r)));
    const b = voicePlayer('https://chat.example.org/files/b/encrypted', null, async () => 'blob:https://chat.example.org/b');
    document.body.replaceChildren(a, b);
    const audioA = a.querySelector('audio')!;
    const audioB = b.querySelector('audio')!;
    const play = vi.spyOn(HTMLMediaElement.prototype, 'play').mockImplementation(async function (this: HTMLMediaElement) {
      Object.defineProperty(this, 'paused', { configurable: true, value: false });
    });
    const pause = vi.spyOn(HTMLMediaElement.prototype, 'pause').mockImplementation(() => undefined);
    try {
      a.querySelector<HTMLButtonElement>('.voice-play')!.click();
      b.querySelector<HTMLButtonElement>('.voice-play')!.click();
      await vi.waitFor(() => expect(play).toHaveBeenCalledTimes(1));
      expect(play.mock.contexts[0]).toBe(audioB);
      releaseA('blob:https://chat.example.org/a');
      await vi.waitFor(() => expect(audioA.src).toBe('blob:https://chat.example.org/a'));
      await new Promise((r) => setTimeout(r, 0));
      // A's late result neither pauses B nor starts A.
      expect(play).toHaveBeenCalledTimes(1);
      expect(pause).not.toHaveBeenCalled();
    } finally {
      play.mockRestore();
      pause.mockRestore();
      document.body.replaceChildren();
    }
  });
});
