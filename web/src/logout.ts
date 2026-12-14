/**
 * Revocations a logout needs the server to confirm, not just a line
 * passed to the socket.
 */

import type { IrcClient } from './irc/client';
import type { Message } from './irc/message';

type Client = Pick<IrcClient, 'request' | 'has' | 'sendFirst' | 'onMessage'>;

/** How a server line answers a request: done, worth another try, refused
 * for good, or (undefined) not an answer to it. */
export type Verdict = 'ok' | 'retry' | 'fail';
export type Judge = (m: Message) => Verdict | undefined;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Send `command` ahead of queued lines and judge the answer. With labelled
 * responses only its own reply counts; without, the first line `judge`
 * recognises. No answer within `timeoutMs` after sending is worth another
 * try; a line never sent (the connection closed) is not. */
function askOnce(client: Client, command: string, params: readonly string[], judge: Judge, timeoutMs: number): Promise<Verdict> {
  if (client.has('labeled-response')) {
    return client.request(command, params, {}, { first: true, timeoutMs }).then((reply) => {
      for (const m of reply) {
        const verdict = judge(m);
        if (verdict) return verdict;
      }
      return 'retry';
    });
  }
  return new Promise((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (verdict: Verdict) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      off();
      resolve(verdict);
    };
    const off = client.onMessage((m) => {
      const verdict = judge(m);
      if (verdict) finish(verdict);
    });
    void client.sendFirst(command, params).then((sent) => {
      if (!sent) finish('fail');
      else if (!done) timer = setTimeout(() => finish('retry'), timeoutMs);
    });
  });
}

/** Whether the server confirmed `command`, trying up to `attempts` times
 * while it asks to try again or does not answer. Run one at a time: without
 * labelled responses, answers are told apart only by `judge`. */
export async function confirmed(client: Client, command: string, params: readonly string[], judge: Judge, { attempts = 3, pauseMs = 1_000, timeoutMs = 5_000 } = {}): Promise<boolean> {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const verdict = await askOnce(client, command, params, judge, timeoutMs);
    if (verdict !== 'retry') return verdict === 'ok';
    if (attempt < attempts) await sleep(pauseMs);
  }
  return false;
}

/** `FAIL ACCOUNT …`: worth another try only when the server could not save
 * the change yet. */
const accountFail = (m: Message): Verdict | undefined =>
  m.command === 'FAIL' && m.params[0] === 'ACCOUNT' ? (m.params[1] === 'TEMPORARILY_UNAVAILABLE' ? 'retry' : 'fail') : undefined;

/** Revoke a login token (`ACCOUNT LOGINTOKEN REVOKE <token>`); whether the
 * server confirmed it (`NOTE ACCOUNT LOGINTOKEN_REVOKED`). */
export function revokeLoginToken(client: Client, token: string, options?: Parameters<typeof confirmed>[4]): Promise<boolean> {
  return confirmed(client, 'ACCOUNT', ['LOGINTOKEN', 'REVOKE', token], (m) => (m.command === 'NOTE' && m.params[0] === 'ACCOUNT' && m.params[1] === 'LOGINTOKEN_REVOKED' ? 'ok' : accountFail(m)), options);
}

/** End this account's upload tokens (`ACCOUNT TOKEN REVOKE`); whether the
 * server confirmed it (`NOTE ACCOUNT TOKEN_REVOKED`). */
export function revokeUploadTokens(client: Client, options?: Parameters<typeof confirmed>[4]): Promise<boolean> {
  return confirmed(client, 'ACCOUNT', ['TOKEN', 'REVOKE'], (m) => (m.command === 'NOTE' && m.params[0] === 'ACCOUNT' && m.params[1] === 'TOKEN_REVOKED' ? 'ok' : accountFail(m)), options);
}

/** Unregister a push endpoint (`WEBPUSH UNREGISTER <endpoint>`); whether
 * the server confirmed it. Its answers name the endpoint. */
export function unregisterPush(client: Client, endpoint: string, options?: Parameters<typeof confirmed>[4]): Promise<boolean> {
  return confirmed(
    client,
    'WEBPUSH',
    ['UNREGISTER', endpoint],
    (m) => {
      if (m.command === 'WEBPUSH' && m.params[0] === 'UNREGISTER' && m.params[1] === endpoint) return 'ok';
      if (m.command !== 'FAIL' || m.params[0] !== 'WEBPUSH' || m.params[2] !== 'UNREGISTER' || m.params[3] !== endpoint) return undefined;
      return m.params[1] === 'INTERNAL_ERROR' ? 'retry' : 'fail';
    },
    options,
  );
}
