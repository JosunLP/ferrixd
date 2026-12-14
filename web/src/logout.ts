/**
 * Logout helpers that need the server's confirmation, not just a line
 * passed to the socket.
 */

import type { IrcClient } from './irc/client';

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Revoke a login token (`ACCOUNT LOGINTOKEN REVOKE <token>`) ahead of
 * queued lines, and resolve with whether the server confirmed it
 * (`NOTE ACCOUNT LOGINTOKEN_REVOKED`). A revocation the server could not
 * save yet (`TEMPORARILY_UNAVAILABLE`) or an answer that did not come is
 * tried again, up to `attempts` times. Without labelled responses the
 * answer cannot be told apart, so a sent line counts.
 */
export async function revokeLoginToken(client: Pick<IrcClient, 'request' | 'has'>, token: string, attempts = 3, pauseMs = 1_000): Promise<boolean> {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const reply = await client.request('ACCOUNT', ['LOGINTOKEN', 'REVOKE', token], {}, { first: true, timeoutMs: 5_000 });
    if (!client.has('labeled-response')) return true;
    if (reply.some((m) => m.command === 'NOTE' && m.params[0] === 'ACCOUNT' && m.params[1] === 'LOGINTOKEN_REVOKED')) return true;
    const fail = reply.find((m) => m.command === 'FAIL' && m.params[0] === 'ACCOUNT');
    // A refusal that will not change (not logged in, a configured account).
    if (fail && fail.params[1] !== 'TEMPORARILY_UNAVAILABLE') return false;
    if (attempt < attempts) await sleep(pauseMs);
  }
  return false;
}
