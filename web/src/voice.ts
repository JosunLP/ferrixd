/**
 * Voice messages: recording (Ogg/Opus where the browser can, else
 * WebM/Opus) with a live level meter and a waveform, and the metadata tag
 * that carries duration and waveform to other clients.
 *
 * A voice message is an uploaded audio file whose URL is sent as a normal
 * PRIVMSG, so any IRC client can play it. ferrix clients add the client tag
 * `+ferrix.chat/voice=<milliseconds>.<waveform>` and show a player.
 */

/** The client tag carrying a voice message's duration and waveform. */
export const VOICE_TAG = '+ferrix.chat/voice';
/** Bars in a waveform. */
export const WAVEFORM_BARS = 48;
/** Longest recording, in milliseconds. */
export const MAX_VOICE_MS = 10 * 60 * 1000;
const DIGITS = '0123456789abcdefghijklmnopqrstuv';

export interface VoiceMeta {
  /** Duration in milliseconds. */
  duration: number;
  /** Bar heights 0–1, {@link WAVEFORM_BARS} of them (may be empty). */
  peaks: number[];
}

/** Encode a voice tag value. */
export function encodeVoice(meta: VoiceMeta): string {
  const bars = resample(meta.peaks, WAVEFORM_BARS)
    .map((v) => DIGITS[Math.max(0, Math.min(31, Math.round(v * 31)))])
    .join('');
  return `${Math.max(0, Math.round(meta.duration))}.${bars}`;
}

/** Decode a voice tag value; null when malformed. */
export function decodeVoice(value: string | undefined): VoiceMeta | null {
  if (!value) return null;
  const m = /^(\d{1,9})(?:\.([0-9a-v]{0,128}))?$/.exec(value);
  if (!m) return null;
  return { duration: Number(m[1]), peaks: [...(m[2] ?? '')].map((c) => DIGITS.indexOf(c) / 31) };
}

/** Resample `values` to `n` buckets (max per bucket), normalised to 0–1. */
export function resample(values: number[], n: number): number[] {
  if (values.length === 0) return [];
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    const start = Math.floor((i * values.length) / n);
    const end = Math.max(start + 1, Math.floor(((i + 1) * values.length) / n));
    let max = 0;
    for (let j = start; j < end && j < values.length; j++) max = Math.max(max, values[j] ?? 0);
    out.push(max);
  }
  const top = Math.max(...out);
  return top > 0 ? out.map((v) => v / top) : out;
}

/** A stable placeholder waveform for a URL without one. */
export function placeholderPeaks(seed: string, n = WAVEFORM_BARS): number[] {
  let h = 2166136261;
  for (const c of seed) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    h = Math.imul(h ^ (h >>> 13), 1274126177) >>> 0;
    out.push(0.25 + ((h % 1000) / 1000) * 0.6);
  }
  return out;
}

/** "m:ss". */
export function formatDuration(ms: number): string {
  const total = Math.max(0, Math.round(ms / 1000));
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, '0')}`;
}

/** The best voice-message container this browser records. */
export function voiceMime(): string | null {
  if (typeof MediaRecorder === 'undefined') return null;
  for (const mime of ['audio/ogg;codecs=opus', 'audio/webm;codecs=opus', 'audio/webm']) {
    if (MediaRecorder.isTypeSupported(mime)) return mime;
  }
  return null;
}

export interface Recording {
  blob: Blob;
  name: string;
  meta: VoiceMeta;
}

/** A running voice recording with a live input level. */
export class VoiceRecorder {
  private chunks: Blob[] = [];
  private readonly samples: number[] = [];
  private readonly started = performance.now();
  private readonly context: AudioContext | null;
  private readonly analyser: AnalyserNode | null;
  private readonly buffer: Float32Array<ArrayBuffer> | null;
  private sampler: ReturnType<typeof setInterval> | undefined;
  /** The latest input level, 0–1. */
  level = 0;

  private constructor(
    private readonly recorder: MediaRecorder,
    private readonly stream: MediaStream,
    readonly mime: string,
  ) {
    recorder.ondataavailable = (e) => {
      if (e.data.size) this.chunks.push(e.data);
    };
    let context: AudioContext | null = null;
    let analyser: AnalyserNode | null = null;
    try {
      context = new AudioContext();
      analyser = context.createAnalyser();
      analyser.fftSize = 1024;
      context.createMediaStreamSource(stream).connect(analyser);
    } catch {
      context = null;
      analyser = null;
    }
    this.context = context;
    this.analyser = analyser;
    this.buffer = analyser ? new Float32Array(analyser.fftSize) : null;
    // ~20 level samples a second feed the meter and the waveform.
    this.sampler = setInterval(() => this.sample(), 50);
  }

  static async start(): Promise<VoiceRecorder> {
    const mime = voiceMime();
    if (!mime) throw new Error('Recording is not supported by this browser');
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
    });
    const recorder = new MediaRecorder(stream, { mimeType: mime, audioBitsPerSecond: 32_000 });
    const voice = new VoiceRecorder(recorder, stream, mime);
    recorder.start(1000);
    return voice;
  }

  /** Milliseconds recorded so far. */
  elapsed(): number {
    return performance.now() - this.started;
  }

  /** The waveform so far (for the live preview). */
  waveform(n = WAVEFORM_BARS): number[] {
    return resample(this.samples.slice(-n * 4), n);
  }

  private sample(): void {
    if (!this.analyser || !this.buffer) return;
    this.analyser.getFloatTimeDomainData(this.buffer);
    let sum = 0;
    for (const v of this.buffer) sum += v * v;
    const rms = Math.sqrt(sum / this.buffer.length);
    // Map roughly -50…0 dBFS onto 0…1.
    const db = 20 * Math.log10(rms || 1e-6);
    this.level = Math.max(0, Math.min(1, (db + 50) / 50));
    this.samples.push(this.level);
  }

  private release(): void {
    clearInterval(this.sampler);
    this.sampler = undefined;
    for (const track of this.stream.getTracks()) track.stop();
    void this.context?.close().catch(() => undefined);
  }

  /** Stop and return the recording, its file name and its metadata. */
  stop(): Promise<Recording> {
    const duration = this.elapsed();
    return new Promise((resolve) => {
      this.recorder.onstop = () => {
        this.release();
        const type = this.mime.split(';')[0] ?? 'audio/webm';
        const ext = type === 'audio/ogg' ? 'ogg' : 'webm';
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        resolve({
          blob: new Blob(this.chunks, { type }),
          name: `voice-${stamp}.${ext}`,
          meta: { duration, peaks: resample(this.samples, WAVEFORM_BARS) },
        });
      };
      this.recorder.stop();
    });
  }

  cancel(): void {
    this.recorder.onstop = () => this.release();
    if (this.recorder.state !== 'inactive') this.recorder.stop();
    else this.release();
  }
}
