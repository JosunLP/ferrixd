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
