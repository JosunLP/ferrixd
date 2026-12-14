/**
 * Revocations a logout needs the server to confirm, not just a line
 * passed to the socket.
 */

import type { IrcClient } from './irc/client';
import type { Message } from './irc/message';

type Client = Pick<IrcClient, 'request' | 'has' | 'sendFirst' | 'onMessage'>;

/** How a server line answers a request: done, worth another try, or
 * refused for good. */
export type Verdict = 'ok' | 'retry' | 'fail';

/** What a request's answers look like. Without labelled responses, answers
 * are paired with requests by order, per `key`: every request of one key
 * must be answered by exactly one line `isAnswer` recognises. */
export interface Answers {
  key: string;
  isAnswer: (m: Message) => boolean;
  judge: (m: Message) => Verdict;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

interface Waiter {
  judge: (m: Message) => Verdict;
  settle: (verdict: Verdict) => void;
}

/** Requests sent without a label and not yet answered, oldest first, per
 * client and key. One that timed out stays in place, so its late answer is
 * not taken for a later request's. */
const unlabelled = new WeakMap<object, Map<string, Waiter[]>>();

function waiters(client: Client, answers: Answers): Waiter[] {
  let byKey = unlabelled.get(client);
  if (!byKey) unlabelled.set(client, (byKey = new Map()));
  let queue = byKey.get(answers.key);
  if (!queue) {
    const q: Waiter[] = [];
    byKey.set(answers.key, q);
    // The server answers in order: each answer belongs to the oldest
    // request still waiting.
    client.onMessage((m) => {
      if (!answers.isAnswer(m)) return;
      const waiter = q.shift();
      waiter?.settle(waiter.judge(m));
    });
    queue = q;
  }
  return queue;
}

/** Send `command` ahead of queued lines and judge the answer. No answer
 * within `timeoutMs` after sending is worth another try; a line never sent
 * (the connection closed) is not. */
function askOnce(client: Client, command: string, params: readonly string[], answers: Answers, timeoutMs: number): Promise<Verdict> {
  if (client.has('labeled-response')) {
    return client.request(command, params, {}, { first: true, timeoutMs }).then((reply) => {
      const answer = reply.find(answers.isAnswer);
      return answer ? answers.judge(answer) : 'retry';
    });
  }
  return new Promise((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const settle = (verdict: Verdict) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(verdict);
    };
    const queue = waiters(client, answers);
    queue.push({ judge: answers.judge, settle });
    void client.sendFirst(command, params).then((sent) => {
      // The connection is gone, and with it every answer still awaited.
      if (!sent) for (const waiter of queue.splice(0)) waiter.settle('fail');
      else if (!done) timer = setTimeout(() => settle('retry'), timeoutMs);
    });
  });
}

/** Whether the server confirmed `command`, trying up to `attempts` times
 * while it asks to try again or does not answer. */
export async function confirmed(client: Client, command: string, params: readonly string[], answers: Answers, { attempts = 3, pauseMs = 1_000, timeoutMs = 5_000 } = {}): Promise<boolean> {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const verdict = await askOnce(client, command, params, answers, timeoutMs);
    if (verdict !== 'retry') return verdict === 'ok';
    if (attempt < attempts) await sleep(pauseMs);
  }
  return false;
}

type Options = Parameters<typeof confirmed>[4];

/** The answers to the account revocations: they share `FAIL ACCOUNT`, so
 * they share one order. */
const isAccountAnswer = (m: Message) =>
  (m.command === 'NOTE' && m.params[0] === 'ACCOUNT' && (m.params[1] === 'LOGINTOKEN_REVOKED' || m.params[1] === 'TOKEN_REVOKED')) || (m.command === 'FAIL' && m.params[0] === 'ACCOUNT');

/** Done on `NOTE ACCOUNT <code>`; `FAIL ACCOUNT` is worth another try only
 * when the server could not save the change yet. */
const accountAnswers = (code: string): Answers => ({
  key: 'ACCOUNT',
  isAnswer: isAccountAnswer,
  judge: (m) => (m.command === 'NOTE' ? (m.params[1] === code ? 'ok' : 'fail') : m.params[1] === 'TEMPORARILY_UNAVAILABLE' ? 'retry' : 'fail'),
});

/** Revoke a login token (`ACCOUNT LOGINTOKEN REVOKE <token>`); whether the
 * server confirmed it (`NOTE ACCOUNT LOGINTOKEN_REVOKED`). */
export function revokeLoginToken(client: Client, token: string, options?: Options): Promise<boolean> {
  return confirmed(client, 'ACCOUNT', ['LOGINTOKEN', 'REVOKE', token], accountAnswers('LOGINTOKEN_REVOKED'), options);
}

/** End this account's upload tokens (`ACCOUNT TOKEN REVOKE`); whether the
 * server confirmed it (`NOTE ACCOUNT TOKEN_REVOKED`). */
export function revokeUploadTokens(client: Client, options?: Options): Promise<boolean> {
  return confirmed(client, 'ACCOUNT', ['TOKEN', 'REVOKE'], accountAnswers('TOKEN_REVOKED'), options);
}

/** Unregister a push endpoint (`WEBPUSH UNREGISTER <endpoint>`); whether
 * the server confirmed it. Its answers name the endpoint. */
export function unregisterPush(client: Client, endpoint: string, options?: Options): Promise<boolean> {
  return confirmed(
    client,
    'WEBPUSH',
    ['UNREGISTER', endpoint],
    {
      key: `WEBPUSH UNREGISTER ${endpoint}`,
      isAnswer: (m) =>
        (m.command === 'WEBPUSH' && m.params[0] === 'UNREGISTER' && m.params[1] === endpoint) ||
        (m.command === 'FAIL' && m.params[0] === 'WEBPUSH' && m.params[2] === 'UNREGISTER' && m.params[3] === endpoint),
      judge: (m) => (m.command === 'WEBPUSH' ? 'ok' : m.params[1] === 'INTERNAL_ERROR' ? 'retry' : 'fail'),
    },
    options,
  );
}

/** Login tokens whose revocation the server did not confirm, kept apart
 * from the saved login and retried at the next login to that account on
 * that server (revoking needs that account's session). */
const PENDING_KEY = 'ferrix.revoke';

interface PendingRevocation {
  url: string;
  account: string;
  token: string;
}

function pendingRevocations(): PendingRevocation[] {
  try {
    const list: unknown = JSON.parse(localStorage.getItem(PENDING_KEY) ?? '[]');
    return Array.isArray(list) ? list.filter((p): p is PendingRevocation => typeof p?.url === 'string' && typeof p?.account === 'string' && typeof p?.token === 'string') : [];
  } catch {
    return [];
  }
}

function savePending(list: PendingRevocation[]): void {
  try {
    if (list.length) localStorage.setItem(PENDING_KEY, JSON.stringify(list));
    else localStorage.removeItem(PENDING_KEY);
  } catch {
    // Storage refused: the token then expires on its own.
  }
}

const sameAccount = (p: PendingRevocation, url: string, account: string) => p.url === url && p.account.toLowerCase() === account.toLowerCase();

/** Remember a login token to revoke at the next login to `account`. */
export function rememberRevocation(url: string, account: string, token: string): void {
  const list = pendingRevocations().filter((p) => p.token !== token);
  // Bounded: a token expires on its own after 30 days anyway.
  savePending([...list, { url, account, token }].slice(-20));
}

/** Revoke, one at a time, the tokens a logout from `account` on `url` could
 * not; those the server confirms are forgotten. `inUse` (the token this
 * session logged in with) is never revoked here. */
export async function retryRevocations(client: Client, url: string, account: string, inUse?: string | null): Promise<void> {
  for (const pending of pendingRevocations().filter((p) => sameAccount(p, url, account))) {
    if (pending.token === inUse) continue;
    if (await revokeLoginToken(client, pending.token)) savePending(pendingRevocations().filter((p) => p.token !== pending.token));
  }
}
