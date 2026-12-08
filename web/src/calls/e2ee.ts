/**
 * End-to-end encryption of call media (`ferrix.chat/calls`, `key`).
 *
 * Every participant makes fresh keys per call: an ECDH P-384 key pair and an
 * ML-KEM-1024 key pair (FIPS 203). It announces its public key through the
 * server (`key` in 1:1 offers and answers, `key=` on `CALL START`/`JOIN`):
 * the P-384 point followed by a 16-byte SHA-256 commitment to its ML-KEM
 * encapsulation key. The ML-KEM keys and ciphertexts themselves travel
 * pairwise (in 1:1 offers and answers and in `key` frames). Each pair of
 * participants derives a secret the server never sees from the ECDH secret
 * and two ML-KEM secrets, one encapsulated by each side — the hybrid
 * construction BSI TR-02102 recommends, which stays secret as long as
 * either ECDH or ML-KEM does:
 *
 * - 1:1 and mesh calls run one peer connection per pair, so the media keys
 *   of both directions come straight from that secret (HKDF-SHA-256).
 * - SFU calls send one stream to many: each participant picks a random media
 *   key and hands it to every other participant in a `key` frame, wrapped
 *   (AES-GCM) with the pair's secret. The key changes whenever someone
 *   leaves, so they cannot follow the rest of the call.
 *
 * The server could still swap public keys (a man in the middle); the safety
 * code — a shortened digest of the sorted set of public keys in the call —
 * reveals that: if everyone sees the same code, everyone saw the same set
 * of keys (barring a collision of the shortened digest). Since each public
 * key commits to its ML-KEM key, the code covers both halves of the
 * agreement. It does not say which participant owns which key; that binding
 * rests on the signalling.
 */

import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

/** A media key handed to another participant (the `key` frame payload). */
export interface WrappedKey {
  /** The sender's and the recipient's call identity (`sid`). */
  from: string;
  to: string;
  /** Key index (0–255): receivers keep the last few keys by index. */
  idx: number;
  iv: string;
  ct: string;
}

const enc = new TextEncoder();

export function toBase64url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64url(text: string): Uint8Array<ArrayBuffer> {
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Whether a public key looks like one (the server checks the same). */
export function validPublicKey(key: unknown): key is string {
  return typeof key === 'string' && /^[A-Za-z0-9_-]{1,200}$/.test(key);
}

/** How this browser can transform encoded media, if at all. */
export function frameCryptoMode(): 'script' | 'legacy' | null {
  if (typeof globalThis.crypto?.subtle === 'undefined' || typeof Worker === 'undefined') return null;
  if (typeof (globalThis as { RTCRtpScriptTransform?: unknown }).RTCRtpScriptTransform === 'function') return 'script';
  const sender = (globalThis as { RTCRtpSender?: { prototype: object } }).RTCRtpSender;
  if (sender && 'createEncodedStreams' in sender.prototype) return 'legacy';
  return null;
}

/** Whether this browser can take part in end-to-end encrypted calls. */
export function mediaE2eeSupported(): boolean {
  return frameCryptoMode() !== null && vp8Restrictable();
}

/** Whether encrypted video can be held to VP8 (see `preferVp8` in
 * peer.ts): without codec preferences, or without VP8, the browser could
 * negotiate H.264, which the frame encryption breaks. */
function vp8Restrictable(): boolean {
  const transceiver = (globalThis as { RTCRtpTransceiver?: { prototype: object } }).RTCRtpTransceiver;
  const receiver = (globalThis as { RTCRtpReceiver?: { getCapabilities?: (kind: string) => { codecs?: { mimeType: string }[] } | null } }).RTCRtpReceiver;
  if (!transceiver || !('setCodecPreferences' in transceiver.prototype)) return false;
  if (typeof receiver?.getCapabilities !== 'function') return false;
  try {
    return !!receiver.getCapabilities('video')?.codecs?.some((c) => c.mimeType.toLowerCase() === 'video/vp8');
  } catch {
    return false;
  }
}

/**
 * The safety code of a call: SHA-256 over its participants' public keys,
 * shown as six groups of five digits.
 */
export async function safetyCode(keys: Iterable<string>): Promise<string> {
  const sorted = [...new Set(keys)].sort();
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(sorted.join('\n'))));
  const groups: string[] = [];
  for (let g = 0; g < 6; g++) {
    let n = 0;
    for (let i = 0; i < 5; i++) n = n * 256 + (digest[g * 5 + i] ?? 0);
    groups.push(String(n % 100000).padStart(5, '0'));
  }
  return groups.join(' ');
}

/** ML-KEM-1024 sizes (FIPS 203). */
const KEM_PUBLIC = 1568;
const KEM_CIPHERTEXT = 1568;
/** ECDH P-384 uncompressed point. */
const EC_POINT = 97;
/** Truncated SHA-256 of the ML-KEM key, committed in the public key. */
const KEM_COMMIT = 16;
/** How long a pair waits for the other side's ML-KEM messages. */
export const KEM_TIMEOUT_MS = 20_000;

/**
 * The post-quantum half of the key agreement between two participants,
 * carried in `key` frames (or 1:1 offers and answers): each side sends its
 * ML-KEM encapsulation key and, once it has the other's, a ciphertext
 * encapsulated to it.
 */
export interface KemMessage {
  /** Our ML-KEM-1024 encapsulation key (base64url). */
  ek?: string;
  /** A ciphertext encapsulated to the recipient's key (base64url). */
  ct?: string;
}

/** Whether `value` is a well-formed {@link KemMessage}. */
export function isKemMessage(value: unknown): value is KemMessage {
  const v = value as KemMessage | null;
  if (!v || typeof v !== 'object') return false;
  const ok = (x: unknown, max: number) => x === undefined || (typeof x === 'string' && x.length <= max && /^[A-Za-z0-9_-]+$/.test(x));
  return (v.ek !== undefined || v.ct !== undefined) && ok(v.ek, 2200) && ok(v.ct, 2200);
}

interface KemPeer {
  /** The other side's encapsulation key, once received and checked. */
  ek?: Uint8Array;
  /** The secret we encapsulated to them, and its ciphertext until sent. */
  toThem?: Uint8Array;
  ct?: string;
  ctSent?: boolean;
  ekSent?: boolean;
  /** The secret they encapsulated to us. */
  toUs?: Uint8Array;
  done: Promise<void>;
  resolve: () => void;
}

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}

/**
 * The key pair of one call and what it shares with each other party.
 *
 * The agreement is hybrid, following BSI TR-02102: ECDH P-384 combined with
 * ML-KEM-1024, so a pair's secret holds as long as either does — including
 * against "harvest now, decrypt later" with a future quantum computer. Each
 * side encapsulates a secret to the other, so neither direction rests on
 * one party's ciphertext alone, and the public key a participant announces
 * commits to its ML-KEM key, so the safety code covers both halves.
 */
export class CallKeys {
  private readonly secrets = new Map<string, Promise<CryptoKey>>();
  private readonly kem = new Map<string, KemPeer>();

  private constructor(
    /** The call the keys belong to (bound into every derivation); a
     * channel call's id is only known once joined. */
    public callId: string,
    private readonly pair: CryptoKeyPair,
    private readonly kemKeys: { publicKey: Uint8Array; secretKey: Uint8Array },
    /** Our public key: the P-384 point and the ML-KEM commitment (base64url). */
    readonly pub: string,
  ) {}

  static async create(callId = ''): Promise<CallKeys> {
    const pair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits'])) as CryptoKeyPair;
    const point = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const kemKeys = ml_kem1024.keygen();
    const commit = (await sha256(kemKeys.publicKey as Uint8Array<ArrayBuffer>)).slice(0, KEM_COMMIT);
    const pub = new Uint8Array(EC_POINT + KEM_COMMIT);
    pub.set(point);
    pub.set(commit, EC_POINT);
    return new CallKeys(callId, pair, kemKeys, toBase64url(pub));
  }

  /** Our encapsulation key, as it goes into a 1:1 offer. */
  get ek(): string {
    return toBase64url(this.kemKeys.publicKey);
  }

  private kemPeer(peer: string): KemPeer {
    let state = this.kem.get(peer);
    if (!state) {
      let resolve = (): void => undefined;
      const done = new Promise<void>((r) => (resolve = r));
      state = { done, resolve };
      this.kem.set(peer, state);
    }
    return state;
  }

  /**
   * What we still owe the holder of `peer` in the ML-KEM exchange: our
   * encapsulation key until sent, then the ciphertext once we have theirs.
   * `null` when nothing is due. Marks what it returns as sent.
   */
  kemOutbox(peer: string): KemMessage | null {
    const state = this.kemPeer(peer);
    const out: KemMessage = {};
    if (!state.ekSent) {
      out.ek = this.ek;
      state.ekSent = true;
    }
    if (state.ct && !state.ctSent) {
      out.ct = state.ct;
      state.ctSent = true;
    }
    return out.ek || out.ct ? out : null;
  }

  /** Note that our encapsulation key already reached `peer` (a 1:1 offer). */
  kemSentKey(peer: string): void {
    this.kemPeer(peer).ekSent = true;
  }

  /**
   * Take the ML-KEM message `msg` from the holder of `peer`. Returns what to
   * send back, if anything; throws on a key that does not match the
   * commitment in `peer` or a malformed ciphertext.
   */
  async kemReceive(peer: string, msg: KemMessage): Promise<KemMessage | null> {
    const state = this.kemPeer(peer);
    if (msg.ek && !state.ek) {
      const ek = fromBase64url(msg.ek);
      const announced = fromBase64url(peer);
      const commit = (await sha256(ek)).slice(0, KEM_COMMIT);
      if (ek.length !== KEM_PUBLIC || announced.length !== EC_POINT + KEM_COMMIT || !commit.every((b, i) => b === announced[EC_POINT + i])) {
        throw new Error('ML-KEM key does not match the announced key');
      }
      const { cipherText, sharedSecret } = ml_kem1024.encapsulate(ek);
      state.ek = ek;
      state.toThem = sharedSecret;
      state.ct = toBase64url(cipherText);
    }
    if (msg.ct && !state.toUs) {
      const ct = fromBase64url(msg.ct);
      if (ct.length !== KEM_CIPHERTEXT) throw new Error('malformed ML-KEM ciphertext');
      state.toUs = ml_kem1024.decapsulate(ct, this.kemKeys.secretKey);
    }
    if (state.toThem && state.toUs) state.resolve();
    return this.kemOutbox(peer);
  }

  /** Whether the ML-KEM exchange with the holder of `peer` is complete. */
  kemDone(peer: string): boolean {
    const state = this.kem.get(peer);
    return !!state?.toThem && !!state.toUs;
  }

  /**
   * The HKDF base key shared with the holder of `peer`: ECDH and both
   * ML-KEM secrets. Waits for the ML-KEM exchange (rejects after
   * {@link KEM_TIMEOUT_MS}).
   */
  private secret(peer: string): Promise<CryptoKey> {
    let secret = this.secrets.get(peer);
    if (!secret) {
      secret = (async () => {
        const announced = fromBase64url(peer);
        if (announced.length !== EC_POINT + KEM_COMMIT) throw new Error('not a hybrid call key');
        const key = await crypto.subtle.importKey('raw', announced.slice(0, EC_POINT), { name: 'ECDH', namedCurve: 'P-384' }, false, []);
        const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: key }, this.pair.privateKey, 384));
        const state = this.kemPeer(peer);
        let timer: ReturnType<typeof setTimeout> | undefined;
        await Promise.race([
          state.done,
          new Promise((_, reject) => (timer = setTimeout(() => reject(new Error('ML-KEM exchange timed out')), KEM_TIMEOUT_MS))),
        ]).finally(() => clearTimeout(timer));
        // Both directions, in an order both sides agree on.
        const mineFirst = this.pub < peer;
        const first = mineFirst ? state.toUs! : state.toThem!;
        const second = mineFirst ? state.toThem! : state.toUs!;
        const ikm = new Uint8Array(ecdh.length + first.length + second.length);
        ikm.set(ecdh);
        ikm.set(first, ecdh.length);
        ikm.set(second, ecdh.length + first.length);
        return crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits', 'deriveKey']);
      })();
      // A bad key must not stay cached as a rejected promise forever.
      secret.catch(() => this.secrets.delete(peer));
      this.secrets.set(peer, secret);
    }
    return secret;
  }

  private params(peer: string, info: string): HkdfParams {
    const salt = enc.encode([this.pub, peer].sort().join('.'));
    return { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(`${info}|${this.callId}`) };
  }

  /**
   * The media keys of a direct link (1:1, mesh) with the holder of `peer`:
   * what we send with and what they send with. Both sides derive the same
   * two keys, mirrored.
   */
  async linkKeys(peer: string): Promise<{ send: Uint8Array<ArrayBuffer>; recv: Uint8Array<ArrayBuffer> }> {
    const base = await this.secret(peer);
    const [send, recv] = await Promise.all(
      [this.pub, peer].map(async (from) => new Uint8Array(await crypto.subtle.deriveBits(this.params(peer, `ferrix.chat/call-media|${from}`), base, 256))),
    );
    return { send: send!, recv: recv! };
  }

  private async wrapKey(peer: string): Promise<CryptoKey> {
    return crypto.subtle.deriveKey(this.params(peer, 'ferrix.chat/call-key'), await this.secret(peer), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  /** Hand `key` (index `idx`) from `from` to `to`, who holds `peer`. */
  async wrap(peer: string, from: string, to: string, idx: number, key: Uint8Array<ArrayBuffer>): Promise<WrappedKey> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const additionalData = enc.encode(`${this.callId}|${from}|${to}|${idx}`);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, await this.wrapKey(peer), key));
    return { from, to, idx, iv: toBase64url(iv), ct: toBase64url(ct) };
  }

  /** The media key in `wrapped`, from the holder of `peer`; `null` if it
   * was not made for us by them. */
  async unwrap(peer: string, wrapped: WrappedKey): Promise<Uint8Array<ArrayBuffer> | null> {
    try {
      const additionalData = enc.encode(`${this.callId}|${wrapped.from}|${wrapped.to}|${wrapped.idx}`);
      const key = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: fromBase64url(wrapped.iv), additionalData },
        await this.wrapKey(peer),
        fromBase64url(wrapped.ct),
      );
      return key.byteLength === 32 ? new Uint8Array(key) : null;
    } catch {
      return null;
    }
  }
}

/** A fresh random media key. */
export function newMediaKey(): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(32));
}

/** Whether a `key` frame payload has the right shape. */
export function isWrappedKey(value: unknown): value is WrappedKey {
  const v = value as Partial<WrappedKey> | null;
  return (
    !!v &&
    typeof v.from === 'string' &&
    typeof v.to === 'string' &&
    typeof v.iv === 'string' &&
    typeof v.ct === 'string' &&
    Number.isInteger(v.idx) &&
    (v.idx as number) >= 0 &&
    (v.idx as number) < 256
  );
}

type Endpoint = RTCRtpSender | RTCRtpReceiver;

/**
 * Encrypts and decrypts the encoded frames of peer connections in a worker
 * (WebRTC Encoded Transform, or Chrome's older encoded streams). Each link
 * (one peer connection) has a send and a receive key; until they are set
 * its frames are dropped, never sent in the clear.
 */
export class FrameCrypto {
  private readonly attached = new WeakSet<Endpoint>();

  private constructor(
    private readonly worker: Worker,
    readonly mode: 'script' | 'legacy',
  ) {}

  static async create(): Promise<FrameCrypto | null> {
    const mode = frameCryptoMode();
    if (!mode) return null;
    const { default: FrameWorker } = await import('./frame-crypto.worker?worker');
    return new FrameCrypto(new FrameWorker(), mode);
  }

  /** What a peer connection needs to allow transforms. */
  peerConfig(): Record<string, unknown> {
    return this.mode === 'legacy' ? { encodedInsertableStreams: true } : {};
  }

  /** Route an endpoint's frames through link `link`. */
  attach(link: string, endpoint: Endpoint, dir: 'send' | 'recv'): void {
    if (this.attached.has(endpoint)) return;
    this.attached.add(endpoint);
    const options = { link, dir };
    if (this.mode === 'script') {
      endpoint.transform = new RTCRtpScriptTransform(this.worker, options);
      return;
    }
    const legacy = endpoint as unknown as { createEncodedStreams(): { readable: ReadableStream; writable: WritableStream } };
    const { readable, writable } = legacy.createEncodedStreams();
    this.worker.postMessage({ type: 'stream', ...options, readable, writable }, [readable as unknown as Transferable, writable as unknown as Transferable]);
  }

  /** Encrypt what `link` sends with `send`, decrypt what it receives with `recv`. */
  setKeys(link: string, send: Uint8Array<ArrayBuffer>, recv: Uint8Array<ArrayBuffer>): void {
    this.worker.postMessage({ type: 'keys', link, send: send.slice().buffer, recv: recv.slice().buffer });
  }

  /** Let `link` pass media unencrypted (the other side cannot encrypt). */
  setPlain(link: string): void {
    this.worker.postMessage({ type: 'plain', link });
  }

  /** Forget a link's keys. */
  drop(link: string): void {
    this.worker.postMessage({ type: 'drop', link });
  }

  close(): void {
    this.worker.terminate();
  }
}
