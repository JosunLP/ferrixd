/**
 * File uploads to the server's `soju.im/FILEHOST` endpoint, with a
 * password (HTTP Basic) or an `ACCOUNT TOKEN` bearer token.
 *
 * Every upload is end-to-end encrypted first (see `filecrypt.ts`): the
 * server receives only ciphertext, and the key is only in the returned
 * link's fragment.
 */

import { ENCRYPTED_MIME, MAX_FETCH_BYTES, cryptoAvailable, encryptFile, encryptedLink, kindOf } from './filecrypt';
import { t } from './i18n';
import { toBase64 } from './irc/sasl';

export class UploadError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** How an upload authenticates: the account password (HTTP Basic) or a
 * bearer token from `ACCOUNT TOKEN` (passkey and certificate logins). */
export type UploadAuth = { account: string; password: string } | { token: string };

/** Where and how to upload. */
export interface UploadTarget {
  endpoint: string;
  auth: UploadAuth;
}

export function authorization(auth: UploadAuth): string {
  return 'token' in auth ? `Bearer ${auth.token}` : `Basic ${toBase64(`${auth.account}:${auth.password}`)}`;
}

/** Encrypt and upload `file` (named `name`); returns the link to share,
 * which carries the decryption key in its fragment. */
export async function upload(endpoint: string, auth: UploadAuth, file: Blob, name: string): Promise<string> {
  if (!cryptoAvailable()) {
    // Never fall back to a plain upload: no encryption, no upload.
    throw new UploadError(0, t('media.noCrypto'));
  }
  // Clients open encrypted links only up to MAX_FETCH_BYTES: a larger
  // upload would make a link nobody can open.
  const tooLarge = () => new UploadError(413, t('media.tooLarge', { max: `${Math.floor(MAX_FETCH_BYTES / 1024 / 1024)} MiB` }));
  if (file.size > MAX_FETCH_BYTES) throw tooLarge();
  const type = file.type || 'application/octet-stream';
  const { body, key } = await encryptFile(file, name, type);
  if (body.size > MAX_FETCH_BYTES) throw tooLarge();
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { Authorization: authorization(auth), 'Content-Type': ENCRYPTED_MIME },
    body,
    credentials: 'omit',
  });
  if (response.status !== 201) {
    const text = (await response.text().catch(() => '')).trim();
    throw new UploadError(response.status, text || `Upload failed (${response.status})`);
  }
  const location = response.headers.get('Location') ?? (await response.text()).trim();
  return encryptedLink(new URL(location, endpoint).toString(), kindOf(type), key);
}
