/**
 * Passkeys (WebAuthn) for the web client: login through the `WEBAUTHN` SASL
 * mechanism and passkey management through `ACCOUNT PASSKEY`.
 *
 * Nothing secret leaves the authenticator: the server stores the public key
 * and checks a signature over a single-use challenge bound to this origin.
 */

import type { IrcClient } from './irc/client';
import type { Message } from './irc/message';

export function b64urlEncode(bytes: ArrayBuffer | Uint8Array): string {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (const b of data) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(text: string): Uint8Array {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Whether this browser can use passkeys at all. */
export function passkeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.get === 'function'
  );
}

/** The challenge the server sends in the `WEBAUTHN` exchange. */
export interface PasskeyRequest {
  challenge: string;
  rpId: string;
  allowCredentials: string[];
  userVerification: UserVerificationRequirement;
  timeout: number;
}

/**
 * Answer a `WEBAUTHN` challenge: run `navigator.credentials.get` and return
 * the assertion JSON the server verifies.
 */
export async function assertPasskey(request: PasskeyRequest, signal?: AbortSignal): Promise<string> {
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: b64urlDecode(request.challenge) as BufferSource,
      rpId: request.rpId,
      timeout: request.timeout,
      userVerification: request.userVerification,
      allowCredentials: request.allowCredentials.map((id) => ({ type: 'public-key', id: b64urlDecode(id) as BufferSource })),
    },
    ...(signal ? { signal } : {}),
  })) as PublicKeyCredential | null;
  if (!credential) throw new DOMException('No passkey was chosen', 'NotAllowedError');
  const response = credential.response as AuthenticatorAssertionResponse;
  return JSON.stringify({
    id: credential.id,
    clientDataJSON: b64urlEncode(response.clientDataJSON),
    authenticatorData: b64urlEncode(response.authenticatorData),
    signature: b64urlEncode(response.signature),
    userHandle: response.userHandle ? b64urlEncode(response.userHandle) : null,
  });
}

/** A registered passkey, as `ACCOUNT PASSKEY LIST` reports it. */
export interface PasskeyInfo {
  id: string;
  alg: string;
  created: number;
  lastUsed: number;
  synced: boolean;
  name: string;
}

function notes(messages: Message[], code: string): Message[] {
  return messages.filter((m) => m.command === 'NOTE' && m.params[0] === 'ACCOUNT' && m.params[1] === code);
}

function failure(messages: Message[]): string | null {
  const fail = messages.find((m) => m.command === 'FAIL');
  return fail ? (fail.params.at(-1) ?? 'Failed') : null;
}

/**
 * Throw unless `reply` carries the server's acknowledgement `code` (a reply
 * without a FAIL is not proof that the change was made: the request may have
 * ended on an unrelated message).
 */
function expectAck(reply: Message[], code: string): Message {
  const err = failure(reply);
  if (err) throw new Error(err);
  const ack = notes(reply, code)[0];
  if (!ack) throw new Error('The server did not confirm the change');
  return ack;
}

/** The account's passkeys and the server's RP ID. */
export async function listPasskeys(client: IrcClient): Promise<{ passkeys: PasskeyInfo[]; rpId: string }> {
  const reply = await client.request('ACCOUNT', ['PASSKEY', 'LIST']);
  // Without the end marker the list may be cut short.
  const end = expectAck(reply, 'PASSKEY_END');
  const passkeys = notes(reply, 'PASSKEY').map((m) => {
    const [, , , id = '', alg = '', created = '0', lastUsed = '0', synced = ''] = m.params;
    const text = m.params.at(-1) ?? '';
    return {
      id,
      alg,
      created: Number(created),
      lastUsed: Number(lastUsed),
      synced: synced === 'synced',
      // The description is "<id> (<alg>): <label>".
      name: text.includes('): ') ? text.slice(text.indexOf('): ') + 3) : text,
    };
  });
  return { passkeys: passkeys.map((p) => ({ ...p, name: p.name === '-' ? '' : p.name })), rpId: end.params[3] ?? '' };
}

/** A label for a new passkey: the platform, e.g. "Mac" or "Android". */
export function defaultPasskeyName(): string {
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent;
  if (/iPhone|iPad/.test(ua)) return 'iPhone / iPad';
  if (/Android/.test(ua)) return 'Android';
  if (/Mac OS X/.test(ua)) return 'Mac';
  if (/Windows/.test(ua)) return 'Windows';
  if (/Linux/.test(ua)) return 'Linux';
  return 'Passkey';
}

/**
 * Create a passkey for the logged-in account: get a challenge, run
 * `navigator.credentials.create`, upload the attestation in 400-byte pieces
 * and let the server verify and store it.
 */
export async function registerPasskey(client: IrcClient, label: string, existing: string[] = []): Promise<void> {
  const reply = await client.request('ACCOUNT', ['PASSKEY', 'CHALLENGE']);
  const err = failure(reply);
  if (err) throw new Error(err);
  const note = notes(reply, 'PASSKEY_CHALLENGE')[0];
  if (!note) throw new Error('The server sent no passkey challenge');
  const [, , account = '', challenge = '', rpId = '', handle = ''] = note.params;
  const rpName = note.params.at(-1) ?? rpId;
  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: b64urlDecode(challenge) as BufferSource,
      rp: { id: rpId, name: rpName },
      user: { id: b64urlDecode(handle) as BufferSource, name: account, displayName: account },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -8 }, // EdDSA
        { type: 'public-key', alg: -35 }, // ES384
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
      attestation: 'none',
      excludeCredentials: existing.map((id) => ({ type: 'public-key', id: b64urlDecode(id) as BufferSource })),
      timeout: 300_000,
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new DOMException('Cancelled', 'NotAllowedError');
  const response = credential.response as AuthenticatorAttestationResponse;
  const payload = `${b64urlEncode(response.clientDataJSON)}.${b64urlEncode(response.attestationObject)}`;
  for (let i = 0; i < payload.length; i += 400) client.send('ACCOUNT', ['PASSKEY', 'DATA', payload.slice(i, i + 400)]);
  const added = await client.request('ACCOUNT', ['PASSKEY', 'ADD', label || defaultPasskeyName()]);
  expectAck(added, 'PASSKEY_ADDED');
}

export async function removePasskey(client: IrcClient, id: string): Promise<void> {
  const reply = await client.request('ACCOUNT', ['PASSKEY', 'DEL', id]);
  expectAck(reply, 'PASSKEY_REMOVED');
}

export async function renamePasskey(client: IrcClient, id: string, label: string): Promise<void> {
  const reply = await client.request('ACCOUNT', ['PASSKEY', 'RENAME', id, label]);
  expectAck(reply, 'PASSKEY_RENAMED');
}

/** Whether a WebAuthn failure was the user dismissing the prompt. */
export function cancelled(err: unknown): boolean {
  const name = (err as { name?: string } | null)?.name;
  return name === 'NotAllowedError' || name === 'AbortError';
}
