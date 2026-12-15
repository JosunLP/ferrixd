/**
 * Revocations a logout needs the server to confirm, not just a line
 * passed to the socket.
 */

import type { IrcClient } from './irc/client';
import type { Message } from './irc/message';

type Client = Pick<IrcClient, 'request' | 'has' | 'sendFirst' | 'onMessage' | 'onClose'>;

/** How a server line answers a request: done, worth another try, or
 * refused for good. */
export type Verdict = 'ok' | 'retry' | 'fail';

/** What a request's answers look like. Without labelled responses, answers
 * are paired with requests by order, per `key`: every request of one key
 * must be answered by exactly one line `isAnswer` recognises. Without a
 * `key`, the answers do not say which request they answer and other
 * requests share them: only a labelled answer then confirms. */
export interface Answers {
  key?: string;
  isAnswer: (m: Message) => boolean;
  judge: (m: Message) => Verdict;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

interface Waiter {
  judge: (m: Message) => Verdict;
  settle: (verdict: Verdict) => void;
}

/** Requests sent without a label and not yet answered, oldest first, per
 * client and key. One that timed out stays in place while its connection
 * lasts, so its late answer is not taken for a later request's. */
const unlabelled = new WeakMap<object, Map<string, Waiter[]>>();

function waitersOf(client: Client): Map<string, Waiter[]> {
  let byKey = unlabelled.get(client);
  if (!byKey) {
    const all = new Map<string, Waiter[]>();
    // A closed connection answers nothing more: what it still owed is
    // unconfirmed, and a new connection starts with no one waiting.
    client.onClose(() => {
      for (const queue of all.values()) for (const waiter of queue.splice(0)) waiter.settle('fail');
    });
    unlabelled.set(client, (byKey = all));
  }
  return byKey;
}

function waiters(client: Client, answers: Answers & { key: string }): Waiter[] {
  const byKey = waitersOf(client);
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
 * (the connection closed) is not, and neither is one whose answer cannot
 * be told apart (no label, no `key`): it is sent, but unconfirmed. */
function askOnce(client: Client, command: string, params: readonly string[], answers: Answers, timeoutMs: number): Promise<Verdict> {
  if (client.has('labeled-response')) {
    return client.request(command, params, {}, { first: true, timeoutMs }).then((reply) => {
      const answer = reply.find(answers.isAnswer);
      return answer ? answers.judge(answer) : 'retry';
    });
  }
  const { key } = answers;
  if (key === undefined) return client.sendFirst(command, params).then(() => 'fail');
  return new Promise((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const settle = (verdict: Verdict) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(verdict);
    };
    const queue = waiters(client, { ...answers, key });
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

/** The answers to the account revocations. They name neither the token nor
 * the subcommand, and every other `ACCOUNT` request (a login or upload
 * token, passkeys) is answered with `FAIL ACCOUNT` too: only a labelled
 * answer tells which request it is for. */
const isAccountAnswer = (m: Message) =>
  (m.command === 'NOTE' && m.params[0] === 'ACCOUNT' && (m.params[1] === 'LOGINTOKEN_REVOKED' || m.params[1] === 'TOKEN_REVOKED')) || (m.command === 'FAIL' && m.params[0] === 'ACCOUNT');

/** Done on `NOTE ACCOUNT <code>`; `FAIL ACCOUNT` is worth another try only
 * when the server could not save the change yet. */
const accountAnswers = (code: string): Answers => ({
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
  /** When it was remembered (ms): a login token ends on its own after
   * {@link TOKEN_LIFETIME_MS}, and so does the need to revoke it. */
  at: number;
}

const TOKEN_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;

const isPending = (p: Partial<PendingRevocation> | null): p is PendingRevocation =>
  typeof p?.url === 'string' && typeof p.account === 'string' && typeof p.token === 'string' && typeof p.at === 'number' && Date.now() - p.at < TOKEN_LIFETIME_MS;

function pendingRevocations(): PendingRevocation[] {
  try {
    const list: unknown = JSON.parse(localStorage.getItem(PENDING_KEY) ?? '[]');
    return Array.isArray(list) ? list.filter(isPending) : [];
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
  savePending([...list, { url, account, token, at: Date.now() }].slice(-20));
}

/** Login tokens issued while logging out, and their revocations: a logout
 * waits for the token request that is out (whose answer may carry one more
 * token), then for every revocation, including any added while it waits. */
export class LateRevocations {
  private readonly issues: Promise<unknown>[] = [];
  // Each request that went out and has no answer yet: the server may issue
  // a token after the logout, one it cannot revoke. Labelled ones (by their
  // label) are answered by their own reply, even one too late for the
  // request; others by the next unlabelled token to arrive.
  private readonly open = new Set<{ label: string | undefined }>();
  private readonly pending: Promise<boolean>[] = [];
  // Revocations of tokens replaced by a renewal, still running: one that
  // fails keeps its token pending, for the logout to revoke it again.
  private readonly replaced: Promise<unknown>[] = [];

  /** Ask for a login token; resolves with the (labelled) answer, empty
   * when there is none (no answer in time, or no `labeled-response`). */
  request(client: Pick<IrcClient, 'request'>): Promise<Message[]> {
    const entry: { label: string | undefined } = { label: undefined };
    const sent = (label?: string) => {
      entry.label = label;
      this.open.add(entry);
    };
    const issue = client.request('ACCOUNT', ['LOGINTOKEN'], {}, { sent }).then((reply) => {
      if (reply.length > 0) this.open.delete(entry);
      return reply;
    });
    this.issues.push(issue);
    return issue;
  }

  /** A login token arrived, with the label of the request it answers if
   * any: that request has its answer, even one it no longer waited for;
   * an unlabelled one answers the oldest unlabelled request out. */
  answered(label?: string): void {
    for (const entry of this.open) {
      if (entry.label !== label) continue;
      this.open.delete(entry);
      return;
    }
  }

  /** A labelled refusal (`FAIL ACCOUNT`) answers the request with that
   * label, even one that no longer waited for it: no token will come. */
  refused(msg: Message): void {
    if (msg.command === 'FAIL' && msg.params[0] === 'ACCOUNT' && msg.tags.label) this.answered(msg.tags.label);
  }

  /** The revocation of a token issued while logging out. */
  add(revocation: Promise<boolean>): void {
    this.pending.push(revocation);
  }

  /** The revocation of a token a renewal replaced: a logout waits for it
   * (in {@link settle}), so its token is either revoked or still pending. */
  replacing(revocation: Promise<unknown>): void {
    this.replaced.push(revocation);
  }

  /** Whether each revocation was confirmed; a request left unanswered
   * counts as one not confirmed. */
  async settle(): Promise<boolean[]> {
    await Promise.all([...this.issues, ...this.replaced].map((work) => work.catch(() => undefined)));
    const results: boolean[] = [];
    // One at a time: the list may grow while an earlier one is awaited.
    for (let next = this.pending.shift(); next; next = this.pending.shift()) results.push(await next);
    for (let i = 0; i < this.open.size; i++) results.push(false);
    return results;
  }
}

/** Forget the revocations remembered for `account` on `url` (at logout:
 * no login token stays in this browser afterwards). */
/** Revoke, one at a time, each login token `known` lists that is not in
 * `done` yet (and add it there), looking at `known` again after every
 * revocation, so a token that turns up meanwhile (saved by another tab)
 * is revoked too. Resolves with whether each was confirmed. */
export async function revokeKnownTokens(client: Client, known: () => readonly (string | null | undefined)[], done: Set<string>, options?: Options): Promise<boolean[]> {
  const results: boolean[] = [];
  const next = () => known().find((token): token is string => !!token && !done.has(token));
  for (let token = next(); token; token = next()) {
    done.add(token);
    results.push(await revokeLoginToken(client, token, options));
  }
  return results;
}

/** The tokens of `account` on `url` whose revocation is still pending. */
export function pendingRevocationTokens(url: string, account: string): string[] {
  return pendingRevocations()
    .filter((p) => sameAccount(p, url, account))
    .map((p) => p.token);
}

export function forgetRevocations(url: string, account: string): void {
  savePending(pendingRevocations().filter((p) => !sameAccount(p, url, account)));
}

/** Revoke, one at a time, the tokens a logout from `account` on `url` could
 * not; those the server confirms are forgotten. `inUse` (the token this
 * session logged in with) is never revoked here. */
export async function retryRevocations(client: Client, url: string, account: string, inUse?: string | null): Promise<void> {
  // Without those that expired meanwhile.
  savePending(pendingRevocations());
  for (const pending of pendingRevocations().filter((p) => sameAccount(p, url, account))) {
    if (pending.token === inUse) continue;
    if (await revokeLoginToken(client, pending.token)) savePending(pendingRevocations().filter((p) => p.token !== pending.token));
  }
}
