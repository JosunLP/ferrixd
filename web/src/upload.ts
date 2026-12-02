/**
 * File uploads to the server's `soju.im/FILEHOST` endpoint, and voice
 * message recording (Ogg/Opus where the browser can, else WebM/Opus).
 */

import type { Credentials } from './irc/client';
import { toBase64 } from './irc/sasl';

export class UploadError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** Upload `file` and return its public URL. */
export async function upload(endpoint: string, credentials: Credentials, file: Blob, name: string): Promise<string> {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${toBase64(`${credentials.account}:${credentials.password}`)}`,
      'Content-Type': file.type || 'application/octet-stream',
      'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(name)}`,
    },
    body: file,
    credentials: 'omit',
  });
  if (response.status !== 201) {
    const text = (await response.text().catch(() => '')).trim();
    throw new UploadError(response.status, text || `Upload failed (${response.status})`);
  }
  const location = response.headers.get('Location') ?? (await response.text()).trim();
  return new URL(location, endpoint).toString();
}

/** The best voice-message container this browser records. */
export function voiceMime(): string | null {
  if (typeof MediaRecorder === 'undefined') return null;
  for (const mime of ['audio/ogg;codecs=opus', 'audio/webm;codecs=opus', 'audio/webm']) {
    if (MediaRecorder.isTypeSupported(mime)) return mime;
  }
  return null;
}

/** A running voice recording. */
export class VoiceRecorder {
  private chunks: Blob[] = [];
  private constructor(
    private readonly recorder: MediaRecorder,
    private readonly stream: MediaStream,
    readonly mime: string,
  ) {
    recorder.ondataavailable = (e) => {
      if (e.data.size) this.chunks.push(e.data);
    };
  }

  static async start(): Promise<VoiceRecorder> {
    const mime = voiceMime();
    if (!mime) throw new Error('Recording is not supported by this browser');
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const recorder = new MediaRecorder(stream, { mimeType: mime, audioBitsPerSecond: 32_000 });
    const voice = new VoiceRecorder(recorder, stream, mime);
    recorder.start(1000);
    return voice;
  }

  /** Stop and return the recording with a file name. */
  stop(): Promise<{ blob: Blob; name: string }> {
    return new Promise((resolve) => {
      this.recorder.onstop = () => {
        for (const track of this.stream.getTracks()) track.stop();
        const type = this.mime.split(';')[0] ?? 'audio/webm';
        const ext = type === 'audio/ogg' ? 'ogg' : 'webm';
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        resolve({ blob: new Blob(this.chunks, { type }), name: `voice-${stamp}.${ext}` });
      };
      this.recorder.stop();
    });
  }

  cancel(): void {
    this.recorder.onstop = () => {
      for (const track of this.stream.getTracks()) track.stop();
    };
    this.recorder.stop();
  }
}
