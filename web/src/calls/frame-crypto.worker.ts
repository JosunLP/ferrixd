/**
 * The frame encryption worker of {@link FrameCrypto} (see `e2ee.ts`).
 *
 * An encrypted frame is `header | AES-GCM(payload) | iv (12) | 0x01`. The
 * header stays readable for the packetizer (1 byte of audio, 10 bytes of a
 * VP8 key frame, 3 of a delta frame) and is authenticated as additional
 * data. Frames of a link without keys are dropped; frames that fail to
 * decrypt too.
 */

interface EncodedFrame {
  data: ArrayBuffer;
  /** Video frames only: `key`, `delta` or `empty`. */
  type?: string;
}

interface Link {
  plain: boolean;
  send?: CryptoKey;
  recv?: CryptoKey;
}

interface Scope {
  onmessage: ((event: MessageEvent) => void) | null;
  onrtctransform?: ((event: { transformer: { readable: ReadableStream; writable: WritableStream; options: unknown } }) => void) | null;
}

const scope = globalThis as unknown as Scope;
const links = new Map<string, Link>();
const TRAILER = 0x01;
const IV = 12;
const TAG = 16;

function link(id: string): Link {
  let entry = links.get(id);
  if (!entry) {
    entry = { plain: false };
    links.set(id, entry);
  }
  return entry;
}

function aes(raw: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

function headerLength(frame: EncodedFrame): number {
  if (frame.type === undefined) return 1;
  if (frame.type === 'key') return 10;
  if (frame.type === 'delta') return 3;
  return 0;
}

async function encrypt(frame: EncodedFrame, out: TransformStreamDefaultController<EncodedFrame>, l: Link): Promise<void> {
  if (l.plain || frame.data.byteLength === 0) {
    out.enqueue(frame);
    return;
  }
  if (!l.send) return;
  const data = new Uint8Array(frame.data);
  const h = Math.min(headerLength(frame), data.length);
  const iv = crypto.getRandomValues(new Uint8Array(IV));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: data.slice(0, h) }, l.send, data.slice(h)));
  const result = new Uint8Array(h + ct.length + IV + 1);
  result.set(data.subarray(0, h));
  result.set(ct, h);
  result.set(iv, h + ct.length);
  result[result.length - 1] = TRAILER;
  frame.data = result.buffer;
  out.enqueue(frame);
}

async function decrypt(frame: EncodedFrame, out: TransformStreamDefaultController<EncodedFrame>, l: Link): Promise<void> {
  if (l.plain || frame.data.byteLength === 0) {
    out.enqueue(frame);
    return;
  }
  if (!l.recv) return;
  const data = new Uint8Array(frame.data);
  const h = headerLength(frame);
  if (data.length < h + TAG + IV + 1 || data[data.length - 1] !== TRAILER) return;
  const ivAt = data.length - 1 - IV;
  try {
    const plain = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: data.slice(ivAt, ivAt + IV), additionalData: data.slice(0, h) },
        l.recv,
        data.slice(h, ivAt),
      ),
    );
    const result = new Uint8Array(h + plain.length);
    result.set(data.subarray(0, h));
    result.set(plain, h);
    frame.data = result.buffer;
    out.enqueue(frame);
  } catch {
    /* not ours, or tampered with: drop it */
  }
}

function pipe(readable: ReadableStream, writable: WritableStream, options: unknown): void {
  const { link: id, dir } = (options ?? {}) as { link?: string; dir?: string };
  if (typeof id !== 'string') return;
  const run = dir === 'send' ? encrypt : decrypt;
  const transform = new TransformStream<EncodedFrame, EncodedFrame>({
    transform: (frame, out) => run(frame, out, link(id)),
  });
  readable
    .pipeThrough(transform)
    .pipeTo(writable)
    .catch(() => undefined);
}

scope.onrtctransform = (event) => {
  const { readable, writable, options } = event.transformer;
  pipe(readable, writable, options);
};

/** Control messages, applied strictly in order (importing keys is async:
 * a later `plain` or `drop` must not be undone by an earlier `keys`). */
let queue: Promise<void> = Promise.resolve();

async function control(msg: { type: string; link: string; send?: ArrayBuffer; recv?: ArrayBuffer }): Promise<void> {
  switch (msg.type) {
    case 'keys': {
      if (!msg.send || !msg.recv) return;
      const [send, recv] = await Promise.all([aes(msg.send), aes(msg.recv)]);
      const l = link(msg.link);
      l.plain = false;
      l.send = send;
      l.recv = recv;
      return;
    }
    case 'plain': {
      const l = link(msg.link);
      l.plain = true;
      delete l.send;
      delete l.recv;
      return;
    }
    case 'drop':
      links.delete(msg.link);
      return;
  }
}

scope.onmessage = (event: MessageEvent) => {
  const msg = event.data as { type: string; link: string; send?: ArrayBuffer; recv?: ArrayBuffer; readable?: ReadableStream; writable?: WritableStream; dir?: string };
  if (typeof msg?.link !== 'string') return;
  if (msg.type === 'stream') {
    if (msg.readable && msg.writable) pipe(msg.readable, msg.writable, { link: msg.link, dir: msg.dir });
    return;
  }
  queue = queue.then(() => control(msg)).catch(() => undefined);
};
