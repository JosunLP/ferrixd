/**
 * File uploads to the server's `soju.im/FILEHOST` endpoint, with a
 * password (HTTP Basic) or an `ACCOUNT TOKEN` bearer token.
 */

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

/** Upload `file` and return its public URL. */
export async function upload(endpoint: string, auth: UploadAuth, file: Blob, name: string): Promise<string> {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      Authorization: authorization(auth),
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
