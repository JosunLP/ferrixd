/**
 * Voice message UI: the inline player (play/pause, seekable waveform,
 * elapsed/total time, playback speed) and the recording bar (timer, live
 * waveform, cancel, send).
 */

import { t } from '../i18n';
import { MAX_VOICE_MS, type Recording, type VoiceMeta, VoiceRecorder, WAVEFORM_BARS, formatDuration, placeholderPeaks } from '../voice';
import { h, icon } from './dom';

const SPEEDS = [1, 1.5, 2];
/** The player that is playing now: starting another pauses it. */
let playing: HTMLAudioElement | null = null;
/** The latest play request (any player): one still decrypting when a newer
 * one was made does not start or pause anything once it is ready. */
let playRequest = 0;

/** An inline voice message player. `source`, for an end-to-end encrypted
 * file, fetches and decrypts it on first play and gives its object URL. */
export function voicePlayer(url: string, meta: VoiceMeta | null, source?: () => Promise<string>): HTMLElement {
  const audio = h('audio', source ? { preload: 'none' } : { src: url, preload: 'none' });
  let loading: Promise<boolean> | null = null;
  /** A (re)load of the decrypted source is under way. */
  let pending = false;
  /** Make sure the audio has its (decrypted) source; false if it failed. */
  const ready = (): Promise<boolean> => {
    if (!source) return Promise.resolve(true);
    if (loading) return loading;
    pending = true;
    loading = source().then(
      (objectUrl) => {
        pending = false;
        audio.src = objectUrl;
        root.classList.remove('failed');
        playButton.removeAttribute('title');
        return true;
      },
      () => {
        // Possibly temporary (offline): the next play or seek tries again.
        pending = false;
        loading = null;
        root.classList.add('failed');
        playButton.title = t('media.decryptFailed');
        return false;
      },
    );
    return loading;
  };
  // The decrypted source went away (its object URL was revoked while this
  // player was off screen): forget it, so the next play or seek decrypts it
  // again. Not while a replacement is still being fetched.
  if (source) {
    audio.addEventListener('error', () => {
      if (pending || !audio.src) return;
      loading = null;
      audio.removeAttribute('src');
    });
  }
  const peaks = meta?.peaks.length ? meta.peaks : placeholderPeaks(url);
  let duration = meta?.duration ? meta.duration / 1000 : 0;

  const playButton = h('button', { type: 'button', class: 'voice-play', 'aria-label': t('voice.play') }, icon('play'));
  const bars = h('div', { class: 'voice-wave', role: 'slider', tabindex: '0', 'aria-label': t('voice.position'), 'aria-valuemin': '0' });
  for (const peak of peaks) {
    const bar = h('span', {});
    bar.style.setProperty('--h', String(Math.max(0.12, peak)));
    bars.append(bar);
  }
  const clock = h('span', { class: 'voice-time' }, duration ? formatDuration(duration * 1000) : '0:00');
  const speed = h('button', { type: 'button', class: 'voice-speed', title: t('voice.speed') }, '1×');
  const download = h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'icon-button voice-open', title: t('voice.open'), 'aria-label': t('voice.open') }, icon('link'));

  const render = () => {
    const total = duration || audio.duration || 0;
    const pos = audio.currentTime;
    const ratio = total ? Math.min(1, pos / total) : 0;
    const lit = Math.round(ratio * bars.childElementCount);
    [...bars.children].forEach((bar, i) => bar.classList.toggle('played', i < lit));
    bars.setAttribute('aria-valuemax', String(Math.round(total)));
    bars.setAttribute('aria-valuenow', String(Math.round(pos)));
    bars.setAttribute('aria-valuetext', `${formatDuration(pos * 1000)} / ${formatDuration(total * 1000)}`);
    clock.textContent = audio.paused && pos === 0 ? formatDuration(total * 1000) : formatDuration(pos * 1000);
  };
  const setPlaying = (on: boolean) => {
    playButton.replaceChildren(icon(on ? 'pause' : 'play'));
    playButton.setAttribute('aria-label', on ? t('voice.pause') : t('voice.play'));
    root.classList.toggle('is-playing', on);
  };

  playButton.addEventListener('click', async () => {
    if (audio.paused) {
      const request = ++playRequest;
      if (!(await ready()) || request !== playRequest) return;
      if (playing && playing !== audio) playing.pause();
      playing = audio;
      void audio.play().catch(() => setPlaying(false));
    } else {
      audio.pause();
    }
  });
  audio.addEventListener('play', () => setPlaying(true));
  audio.addEventListener('pause', () => setPlaying(false));
  audio.addEventListener('ended', () => {
    setPlaying(false);
    audio.currentTime = 0;
    render();
  });
  audio.addEventListener('timeupdate', render);
  audio.addEventListener('loadedmetadata', () => {
    // WebM from MediaRecorder reports Infinity until fully read.
    if (Number.isFinite(audio.duration) && audio.duration > 0) duration = audio.duration;
    render();
  });

  const seek = (ratio: number) => {
    if (source && !audio.src) {
      void ready().then((ok) => ok && seek(ratio));
      return;
    }
    const total = duration || audio.duration;
    if (!total || !Number.isFinite(total)) return;
    if (audio.preload === 'none') audio.preload = 'auto';
    audio.currentTime = Math.max(0, Math.min(total, ratio * total));
    render();
  };
  bars.addEventListener('click', (e) => {
    const rect = bars.getBoundingClientRect();
    if (rect.width) seek((e.clientX - rect.left) / rect.width);
  });
  bars.addEventListener('keydown', (e) => {
    const total = duration || audio.duration || 0;
    if (!total) return;
    const step = e.key === 'ArrowRight' ? 5 : e.key === 'ArrowLeft' ? -5 : 0;
    if (step) {
      e.preventDefault();
      seek((audio.currentTime + step) / total);
    } else if (e.key === ' ' || e.key === 'Enter') {
      e.preventDefault();
      playButton.click();
    }
  });
  let speedIndex = 0;
  speed.addEventListener('click', () => {
    speedIndex = (speedIndex + 1) % SPEEDS.length;
    const rate = SPEEDS[speedIndex] ?? 1;
    audio.playbackRate = rate;
    speed.textContent = `${rate}×`;
  });

  const root = h('div', { class: 'voice-player' }, playButton, bars, clock, speed, download, audio);
  return root;
}

export interface RecordingBarHandlers {
  /** The finished recording, to upload and send. */
  send: (recording: Recording) => void;
  /** Recording ended without sending (cancel, error). */
  done: () => void;
  error: (message: string) => void;
}

/**
 * Start recording and return the bar that replaces the composer row while
 * it runs; null when the microphone could not be opened.
 */
export async function startRecording(handlers: RecordingBarHandlers): Promise<{ el: HTMLElement; cancel: () => void } | null> {
  let recorder: VoiceRecorder;
  try {
    recorder = await VoiceRecorder.start();
  } catch (err) {
    const name = (err as { name?: string }).name;
    handlers.error(name === 'NotAllowedError' ? t('voice.denied') : String((err as Error).message ?? err));
    return null;
  }
  let finished = false;
  const dot = h('span', { class: 'rec-dot', 'aria-hidden': 'true' });
  const timer = h('span', { class: 'rec-time', role: 'timer', 'aria-live': 'off' }, '0:00');
  const wave = h('div', { class: 'rec-wave', 'aria-hidden': 'true' });
  for (let i = 0; i < WAVEFORM_BARS; i++) wave.append(h('span', {}));
  const level = h('div', { class: 'rec-level', 'aria-hidden': 'true' });

  const stopLoop = () => cancelAnimationFrame(frame);
  const finish = () => {
    finished = true;
    stopLoop();
    handlers.done();
  };
  const cancel = () => {
    if (finished) return;
    recorder.cancel();
    finish();
  };
  const send = async () => {
    if (finished) return;
    finished = true;
    stopLoop();
    const recording = await recorder.stop();
    handlers.done();
    if (recording.meta.duration < 500) {
      handlers.error(t('voice.tooShort'));
      return;
    }
    handlers.send(recording);
  };

  let frame = 0;
  const tick = () => {
    const ms = recorder.elapsed();
    timer.textContent = formatDuration(ms);
    level.style.setProperty('--level', recorder.level.toFixed(3));
    const peaks = recorder.waveform(WAVEFORM_BARS);
    [...wave.children].forEach((bar, i) => (bar as HTMLElement).style.setProperty('--h', String(Math.max(0.08, peaks[i] ?? 0))));
    if (ms >= MAX_VOICE_MS) {
      void send();
      return;
    }
    frame = requestAnimationFrame(tick);
  };
  frame = requestAnimationFrame(tick);

  const cancelButton = h('button', { type: 'button', class: 'icon-button', title: t('voice.cancel'), 'aria-label': t('voice.cancel'), onclick: cancel }, icon('trash'));
  const sendButton = h('button', { type: 'button', class: 'icon-button primary', title: t('voice.send'), 'aria-label': t('voice.send'), onclick: () => void send() }, icon('send'));
  const el = h(
    'div',
    { class: 'recording-bar', role: 'group', 'aria-label': t('voice.recording') },
    cancelButton,
    h('div', { class: 'rec-meter' }, dot, timer, level),
    wave,
    sendButton,
  );
  el.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') cancel();
    // On a button, Enter activates that button (Discard must discard).
    if (e.key === 'Enter' && !(e.target instanceof HTMLButtonElement)) void send();
  });
  queueMicrotask(() => sendButton.focus());
  return { el, cancel };
}
