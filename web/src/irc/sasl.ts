/**
 * SASL mechanisms for the browser: PLAIN and SCRAM-SHA-256 (RFC 7677),
 * the latter on WebCrypto so the password never leaves the client.
 */

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toBase64(bytes: Uint8Array | string): string {
  const data = typeof bytes === 'string' ? enc.encode(bytes) : bytes;
  let bin = '';
  for (const b of data) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Split an `AUTHENTICATE` payload into 400-byte lines (RFC: a payload that
 * is an exact multiple of 400 is terminated by `+`). */
export function chunkAuthenticate(payload: string): string[] {
  if (payload === '') return ['+'];
  const out: string[] = [];
  for (let i = 0; i < payload.length; i += 400) out.push(payload.slice(i, i + 400));
  if (payload.length % 400 === 0) out.push('+');
  return out;
}

/** `AUTHENTICATE PLAIN` payload. */
export function plainPayload(account: string, password: string): string {
  return toBase64(`${account}\0${account}\0${password}`);
}

async function hmac(key: Uint8Array, data: Uint8Array | string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', key as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const d = typeof data === 'string' ? enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, d as BufferSource));
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource));
}

async function pbkdf2(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    key,
    256,
  );
  return new Uint8Array(bits);
}

function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  return a.map((v, i) => v ^ (b[i] ?? 0));
}

function saslName(name: string): string {
  return name.replace(/=/g, '=3D').replace(/,/g, '=2C');
}

function attributes(message: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of message.split(',')) {
    const eq = part.indexOf('=');
    if (eq > 0) out.set(part.slice(0, eq), part.slice(eq + 1));
  }
  return out;
}

/** A SCRAM-SHA-256 client conversation. */
export class ScramSha256 {
  private readonly clientFirstBare: string;
  private serverSignature: Uint8Array | null = null;

  constructor(
    private readonly account: string,
    private readonly password: string,
    private readonly nonce: string = toBase64(crypto.getRandomValues(new Uint8Array(18))),
  ) {
    this.clientFirstBare = `n=${saslName(this.account)},r=${this.nonce}`;
  }

  /** The client-first message (base64). */
  first(): string {
    return toBase64(`n,,${this.clientFirstBare}`);
  }

  /** Answer the server-first message (base64 in, base64 out). */
  async final(serverFirstB64: string): Promise<string> {
    const serverFirst = dec.decode(fromBase64(serverFirstB64));
    const attrs = attributes(serverFirst);
    const nonce = attrs.get('r');
    const salt = attrs.get('s');
    const iterations = Number(attrs.get('i'));
    if (!nonce?.startsWith(this.nonce) || !salt || !Number.isInteger(iterations) || iterations < 1) {
      throw new Error('malformed SCRAM server-first message');
    }
    const salted = await pbkdf2(this.password, fromBase64(salt), iterations);
    const clientKey = await hmac(salted, 'Client Key');
    const storedKey = await sha256(clientKey);
    const withoutProof = `c=biws,r=${nonce}`;
    const authMessage = `${this.clientFirstBare},${serverFirst},${withoutProof}`;
    const signature = await hmac(storedKey, authMessage);
    const proof = xor(clientKey, signature);
    const serverKey = await hmac(salted, 'Server Key');
    this.serverSignature = await hmac(serverKey, authMessage);
    return toBase64(`${withoutProof},p=${toBase64(proof)}`);
  }

  /** Verify the server-final message; `true` when the server proved it
   * knows the credentials. */
  verify(serverFinalB64: string): boolean {
    const attrs = attributes(dec.decode(fromBase64(serverFinalB64)));
    const v = attrs.get('v');
    return v !== undefined && this.serverSignature !== null && v === toBase64(this.serverSignature);
  }
}
