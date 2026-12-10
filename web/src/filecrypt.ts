/**
 * End-to-end encryption of uploaded files (zero knowledge).
 *
 * Every file the web client uploads — attachments, voice messages,
 * avatars — is encrypted in the browser before it leaves it:
 *
 * - a fresh random 256-bit AES-GCM key per file, from the browser's CSPRNG;
 * - the plaintext is `u32 header length ‖ header JSON ‖ content ‖ zero
 *   padding`, where the header carries the real file name, type and size,
 *   so the server sees none of them; the padding ("Padmé") rounds the
 *   length up so the stored size reveals only its order of magnitude;
 * - the upload is the container `"FXE1" ‖ IV (12) ‖ ciphertext ‖ tag`, with
 *   the magic as additional authenticated data, sent as
 *   `application/vnd.ferrix.encrypted`;
 * - the key travels only in the link's fragment —
 *   `https://host/files/<id>/encrypted#fxe1.<kind>.<key>` — which browsers
 *   never send to a server. `<kind>` (`i`mage, `a`udio, `v`ideo, `f`ile)
 *   lets clients lay out a preview before decrypting.
 *
 * The server stores and serves only ciphertext under a neutral name. Note
 * that the link itself is part of the chat message: whoever can read the
 * message can open the file.
 *
 * Decrypted content becomes a `blob:` URL, which shares this page's origin —
 * so it is only ever given a type that cannot run script (raster images,
 * audio, video); everything else is offered as a download.
 */

/** Content type of an encrypted upload. */
export const ENCRYPTED_MIME = 'application/vnd.ferrix.encrypted';
/** Container magic, also the AES-GCM additional data. */
const MAGIC = new Uint8Array([0x46, 0x58, 0x45, 0x31]); // "FXE1"
const IV_LEN = 12;
const TAG_LEN = 16;
const KEY_LEN = 32;
/** Largest decrypted header accepted. */
const MAX_HEADER = 4096;

/** What a link points at, for laying out its preview. */
export type FileKind = 'image' | 'audio' | 'video' | 'file';
const KIND_CODE: Record<FileKind, string> = { image: 'i', audio: 'a', video: 'v', file: 'f' };
const CODE_KIND: Record<string, FileKind> = { i: 'image', a: 'audio', v: 'video', f: 'file' };

const FRAGMENT_RE = /#fxe1\.([iavf])\.([A-Za-z0-9_-]{43})$/;

/** Raster image types safe to show from a same-origin `blob:` URL. */
const SAFE_IMAGES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif']);

/** An encrypted upload link, taken apart. */
export interface EncryptedLink {
  /** The file's URL without the fragment (what is fetched). */
  url: string;
  kind: FileKind;
  /** base64url key. */
  key: string;
}

/** A decrypted file. */
export interface DecryptedFile {
  name: string;
  /** The type the sender declared. */
  type: string;
  /** The content, typed so that it is safe to show (see {@link safeType}). */
  blob: Blob;
}

/** Whether this browser can encrypt and decrypt files. */
export function cryptoAvailable(): boolean {
  return typeof crypto !== 'undefined' && !!crypto.subtle && typeof crypto.getRandomValues === 'function';
}

/** The preview kind for a declared type. */
export function kindOf(type: string): FileKind {
  const base = baseType(type);
  if (SAFE_IMAGES.has(base)) return 'image';
  if (base.startsWith('audio/')) return 'audio';
  if (base.startsWith('video/')) return 'video';
  return 'file';
}

/** The type a decrypted blob may carry: raster images, audio and video
 * keep theirs; anything else (HTML, SVG, …) is an opaque download. */
export function safeType(type: string): string {
  const base = baseType(type);
  if (SAFE_IMAGES.has(base)) return base;
  if (/^(audio|video)\/[a-z0-9.+-]+$/.test(base)) return type.trim().toLowerCase();
  return 'application/octet-stream';
}

function baseType(type: string): string {
  return (type.split(';')[0] ?? '').trim().toLowerCase();
}

/** Parse an encrypted upload link; null for any other URL. */
export function parseEncryptedLink(link: string): EncryptedLink | null {
  const m = FRAGMENT_RE.exec(link);
  if (!m) return null;
  const url = link.slice(0, m.index);
  if (!/^https?:\/\//.test(url)) return null;
  return { url, kind: CODE_KIND[m[1] ?? ''] ?? 'file', key: m[2] ?? '' };
}

/** The shareable link for an uploaded ciphertext at `url`. */
export function encryptedLink(url: string, kind: FileKind, key: string): string {
  return `${url.split('#')[0]}#fxe1.${KIND_CODE[kind]}.${key}`;
}

/**
 * Padmé padding: round `len` up so that at most O(log log len) bits of it
 * remain, costing at most ~12 % (less for larger files).
 */
export function padme(len: number): number {
  if (len < 2) return len;
  const e = Math.floor(Math.log2(len));
  const s = Math.floor(Math.log2(e)) + 1;
  const lastBits = e - s;
  const mask = 2 ** lastBits - 1;
  return Math.ceil(len / (mask + 1)) * (mask + 1);
}

/** Encrypt `file` (named `name`, of type `type`). The key is returned to
 * the caller only; it must never be sent to the server. */
export async function encryptFile(file: Blob, name: string, type: string): Promise<{ body: Blob; key: string }> {
  const content = new Uint8Array(await file.arrayBuffer());
  const header = new TextEncoder().encode(JSON.stringify({ n: name, t: type, s: content.length }));
  const plainLen = 4 + header.length + content.length;
  const plain = new Uint8Array(padme(plainLen));
  new DataView(plain.buffer).setUint32(0, header.length);
  plain.set(header, 4);
  plain.set(content, 4 + header.length);

  const raw = crypto.getRandomValues(new Uint8Array(KEY_LEN));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: MAGIC, tagLength: TAG_LEN * 8 }, key, plain);
  const encoded = toBase64Url(raw);
  raw.fill(0);
  return { body: new Blob([MAGIC, iv, sealed], { type: ENCRYPTED_MIME }), key: encoded };
}

/** Decrypt a container with the base64url `key`.
 * @throws when the key is wrong or the data was tampered with. */
export async function decryptFile(data: ArrayBuffer, key: string): Promise<DecryptedFile> {
  const bytes = new Uint8Array(data);
  if (bytes.length < MAGIC.length + IV_LEN + TAG_LEN + 4 || !MAGIC.every((b, i) => bytes[i] === b)) {
    throw new Error('not an encrypted file');
  }
  const raw = fromBase64Url(key);
  if (raw.length !== KEY_LEN) throw new Error('bad key');
  const cryptoKey = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  raw.fill(0);
  const iv = bytes.subarray(MAGIC.length, MAGIC.length + IV_LEN);
  const plain = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: MAGIC, tagLength: TAG_LEN * 8 }, cryptoKey, bytes.subarray(MAGIC.length + IV_LEN)),
  );
  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const headerLen = view.getUint32(0);
  if (headerLen > MAX_HEADER || 4 + headerLen > plain.length) throw new Error('malformed encrypted file');
  const header = JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + headerLen))) as { n?: unknown; t?: unknown; s?: unknown };
  const size = typeof header.s === 'number' && Number.isInteger(header.s) ? header.s : -1;
  const start = 4 + headerLen;
  if (size < 0 || start + size > plain.length) throw new Error('malformed encrypted file');
  const type = typeof header.t === 'string' ? header.t.slice(0, 200) : 'application/octet-stream';
  const name = sanitizeName(typeof header.n === 'string' ? header.n : '');
  return { name, type, blob: new Blob([plain.subarray(start, start + size)], { type: safeType(type) }) };
}

/** A displayable file name: no paths or control characters. */
export function sanitizeName(name: string): string {
  // eslint-disable-next-line no-control-regex
  const clean = (name.split(/[/\\]/).pop() ?? '').replace(/[\u0000-\u001f\u007f"<>:|?*]/g, '').trim().slice(0, 128);
  return clean.replace(/^\.+/, '') || 'file';
}

/** The most an encrypted link may download (a link in a chat message is
 * fetched without a click, from any server the sender names). */
export const MAX_FETCH_BYTES = 128 * 1024 * 1024;

/** Read a response body, cancelling it once it passes `limit` bytes
 * (whatever `Content-Length` claims). */
export async function readLimited(response: Response, limit: number): Promise<ArrayBuffer> {
  const declared = Number(response.headers.get('content-length') ?? '');
  if (Number.isFinite(declared) && declared > limit) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error('file too large');
  }
  if (!response.body) {
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength > limit) throw new Error('file too large');
    return buffer;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      throw new Error('file too large');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out.buffer;
}

/** Fetch and decrypt the file behind an encrypted link. */
export async function fetchDecrypted(link: EncryptedLink, limit = MAX_FETCH_BYTES): Promise<DecryptedFile> {
  const response = await fetch(link.url, { credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'force-cache' });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return decryptFile(await readLimited(response, limit), link.key);
}

/** A decrypted file with its object URL. */
export interface OpenedFile extends DecryptedFile {
  objectUrl: string;
}

const CACHE_SIZE = 48;
const opened = new Map<string, Promise<OpenedFile>>();

/** Fetch, decrypt and cache an encrypted link as an object URL (the most
 * recent {@link CACHE_SIZE} stay open, so re-rendering costs nothing). */
export function openEncrypted(link: EncryptedLink): Promise<OpenedFile> {
  const cacheKey = `${link.url}#${link.key}`;
  const hit = opened.get(cacheKey);
  if (hit) {
    opened.delete(cacheKey);
    opened.set(cacheKey, hit);
    return hit;
  }
  const promise = fetchDecrypted(link).then((file) => ({ ...file, objectUrl: URL.createObjectURL(file.blob) }));
  promise.catch(() => {
    // Only if a newer attempt for the same link has not replaced it.
    if (opened.get(cacheKey) === promise) opened.delete(cacheKey);
  });
  opened.set(cacheKey, promise);
  while (opened.size > CACHE_SIZE) {
    const [oldest, entry] = opened.entries().next().value as [string, Promise<OpenedFile>];
    opened.delete(oldest);
    void entry.then((f) => retire(f.objectUrl)).catch(() => undefined);
  }
  return promise;
}

/** Object URLs evicted from the cache, and when: revoked once no media
 * element shows them (a playing voice message or video, an image still on
 * screen) and at least {@link RETIRE_GRACE_MS} have passed, so a consumer
 * still about to use one gets it intact. */
const retired = new Map<string, number>();
const RETIRE_GRACE_MS = 10_000;
let sweeper: ReturnType<typeof setTimeout> | null = null;

function retire(url: string): void {
  retired.set(url, Date.now());
  scheduleSweep();
}

function scheduleSweep(): void {
  if (sweeper === null && retired.size > 0) sweeper = setTimeout(sweep, RETIRE_GRACE_MS);
}

function sweep(): void {
  sweeper = null;
  const shown = new Set<string>();
  if (typeof document !== 'undefined') {
    for (const media of document.querySelectorAll<HTMLImageElement | HTMLMediaElement>('img, audio, video')) shown.add(media.src);
  }
  const now = Date.now();
  for (const [url, at] of retired) {
    if (!shown.has(url) && now - at >= RETIRE_GRACE_MS) {
      URL.revokeObjectURL(url);
      retired.delete(url);
    }
  }
  // Ones still shown are checked again later, and released once their
  // element is gone.
  scheduleSweep();
}

/** Save a decrypted file under its real name. */
export function saveFile(file: OpenedFile): void {
  const a = document.createElement('a');
  a.href = file.objectUrl;
  a.download = file.name;
  a.rel = 'noopener';
  document.body.append(a);
  a.click();
  a.remove();
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
