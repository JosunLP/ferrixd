/**
 * The `ferrix.chat/calls` signalling frames: `TAGMSG`s whose client tags
 * carry the frame kind, the call id and a payload (SDP or an ICE candidate
 * as JSON). Client tags are limited to ~4 KB, so a payload is base64url
 * encoded and split: the first chunk travels in the frame of its kind, the
 * rest in `part` frames that the receiver reassembles.
 */

import type { Tags } from '../irc/message';

export const CALL_TAG = '+ferrix.chat/call';
export const CALL_ID_TAG = '+ferrix.chat/call-id';
export const REASON_TAG = '+ferrix.chat/call-reason';
export const DATA_TAG = '+ferrix.chat/call-data';
export const SEQ_TAG = '+ferrix.chat/call-seq';
export const MEDIA_TAG = '+ferrix.chat/call-media';

export type FrameKind = 'offer' | 'ringing' | 'answer' | 'candidate' | 'reject' | 'hangup' | 'media' | 'key' | 'part';

export const FRAME_KINDS: readonly FrameKind[] = ['offer', 'ringing', 'answer', 'candidate', 'reject', 'hangup', 'media', 'key', 'part'];

/** Base64url characters per chunk (well inside the client-tag budget). */
export const CHUNK = 3000;

/** Upper bound on chunks per payload (a sanity limit against floods). */
export const MAX_CHUNKS = 16;

export interface Frame {
  kind: FrameKind;
  callId: string;
  /** Who sent it (nick). */
  from: string;
  tags: Tags;
}

/** A fresh client-chosen call id. */
export function newCallId(): string {
  const bytes = new Uint8Array(9);
  crypto.getRandomValues(bytes);
  return `c${base64url(bytes)}`;
}

function base64url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64url(text: string): Uint8Array {
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Encode a JSON payload into chunks. */
export function encodePayload(payload: unknown): string[] {
  const text = base64url(new TextEncoder().encode(JSON.stringify(payload)));
  const chunks: string[] = [];
  for (let i = 0; i < text.length; i += CHUNK) chunks.push(text.slice(i, i + CHUNK));
  return chunks.length ? chunks : [''];
}

/** Decode reassembled chunks. */
export function decodePayload(chunks: string[]): unknown {
  return JSON.parse(new TextDecoder().decode(fromBase64url(chunks.join(''))));
}

/** The tag sets (in order) for one frame with an optional payload. A
 * payload that would need more than {@link MAX_CHUNKS} chunks — more than a
 * receiver accepts — yields no frames at all (the caller reports it). */
export function frameTags(kind: Exclude<FrameKind, 'part'>, callId: string, payload?: unknown, extra: Tags = {}): Tags[] {
  const base: Tags = { [CALL_TAG]: kind, [CALL_ID_TAG]: callId, ...extra };
  if (payload === undefined) return [base];
  const chunks = encodePayload(payload);
  if (chunks.length > MAX_CHUNKS) return [];
  return chunks.map((chunk, i) => ({
    ...(i === 0 ? base : { [CALL_TAG]: 'part', [CALL_ID_TAG]: callId }),
    [DATA_TAG]: chunk,
    [SEQ_TAG]: `${i + 1}/${chunks.length}`,
  }));
}

/** The call frame a message carries, if any. */
export function readFrame(tags: Tags, from: string): Frame | null {
  const kind = tags[CALL_TAG] as FrameKind | undefined;
  const callId = tags[CALL_ID_TAG];
  if (!kind || !callId || !FRAME_KINDS.includes(kind)) return null;
  return { kind, callId, from, tags };
}

interface Pending {
  kind: FrameKind;
  tags: Tags;
  total: number;
  chunks: string[];
  at: number;
}

/**
 * Reassembles chunked frames per (sender, call). `push` returns the
 * complete frame with its decoded payload once every chunk arrived (frames
 * without a payload complete at once).
 */
export class Reassembler {
  private readonly pending = new Map<string, Pending>();

  push(frame: Frame): { frame: Frame; payload: unknown } | null {
    const key = `${frame.from.toLowerCase()}\u0000${frame.callId}`;
    const seq = /^(\d+)\/(\d+)$/.exec(frame.tags[SEQ_TAG] ?? '');
    const data = frame.tags[DATA_TAG];
    if (frame.kind !== 'part') {
      if (data === undefined || !seq) return { frame, payload: undefined };
      const total = Number(seq[2]);
      // A payload starts with chunk 1 of 1..MAX_CHUNKS.
      if (Number(seq[1]) !== 1 || total < 1 || total > MAX_CHUNKS) return null;
      const entry: Pending = { kind: frame.kind, tags: frame.tags, total, chunks: [data], at: Date.now() };
      this.pending.set(key, entry);
      return this.complete(key, entry, frame);
    }
    const entry = this.pending.get(key);
    // Each continuation is the next chunk of the same total.
    if (!entry || !seq || data === undefined || Number(seq[1]) !== entry.chunks.length + 1 || Number(seq[2]) !== entry.total) return null;
    entry.chunks.push(data);
    return this.complete(key, entry, frame);
  }

  private complete(key: string, entry: Pending, frame: Frame): { frame: Frame; payload: unknown } | null {
    if (entry.chunks.length < entry.total) return null;
    this.pending.delete(key);
    try {
      return { frame: { ...frame, kind: entry.kind, tags: entry.tags }, payload: decodePayload(entry.chunks) };
    } catch {
      return null;
    }
  }

  /** Forget everything about a call. */
  forget(callId: string): void {
    for (const key of [...this.pending.keys()]) if (key.endsWith(`\u0000${callId}`)) this.pending.delete(key);
  }
}

/** `audio=on,video=off,…` → a record. */
export function parseFlags(flags: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const pair of flags.split(',')) {
    const eq = pair.indexOf('=');
    if (eq > 0) out[pair.slice(0, eq)] = pair.slice(eq + 1);
  }
  return out;
}
