import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { forgetRevocations, LateRevocations, pendingRevocationTokens, rememberRevocation, retryRevocations, revokeKnownTokens, revokeLoginToken, revokeUploadTokens, unregisterPush } from '../src/logout';
import { fakeChat } from './helpers';

/** A real client on a fake socket, its send bucket used up by joins. */
function busyClient(labeled: boolean) {
  const { chat, feed, sent } = fakeChat();
  const client = chat.client;
  if (labeled) (client as unknown as { caps: Set<string> }).caps.add('labeled-response');
  for (let i = 0; i < 40; i++) client.send('JOIN', [`#c${i}`]);
  /** Answer the last line starting with `prefix` (with its label, if any). */
  const answer = (prefix: string, reply: string) => {
    const line = [...sent].reverse().find((l) => l.replace(/^@\S+ /, '').startsWith(prefix));
    if (!line) throw new Error(`not sent: ${prefix}`);
    const label = /^@label=(\S+) /.exec(line)?.[1];
    feed(label ? `@label=${label} ${reply}` : reply);
  };
  return { client, sent, answer };
}

describe('logout revocations', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('waits past an exhausted send bucket and counts only the confirmation', async () => {
    const { client, sent, answer } = busyClient(true);
    let result: boolean | undefined;
    void revokeLoginToken(client, 'tok', { pauseMs: 0 }).then((r) => (result = r));
    // Not out yet: the bucket is empty, and nothing counts as revoked.
    await vi.advanceTimersByTimeAsync(0);
    expect(result).toBeUndefined();
    // Ahead of the queued joins once a token is back.
    await vi.advanceTimersByTimeAsync(200);
    expect(sent.filter((l) => l.includes('LOGINTOKEN'))).toHaveLength(1);
    expect(result).toBeUndefined();
    answer('ACCOUNT LOGINTOKEN', ':srv NOTE ACCOUNT LOGINTOKEN_REVOKED me :Login token revoked');
    await vi.advanceTimersByTimeAsync(0);
    expect(result).toBe(true);
  });

  it('retries a revocation the server could not save, and reports one never confirmed', async () => {
    const { client, sent, answer } = busyClient(true);
    let result: boolean | undefined;
    void revokeLoginToken(client, 'tok', { pauseMs: 0 }).then((r) => (result = r));
    for (let i = 0; i < 3; i++) {
      await vi.advanceTimersByTimeAsync(200);
      answer('ACCOUNT LOGINTOKEN', ':srv FAIL ACCOUNT TEMPORARILY_UNAVAILABLE me :The revocation could not be saved; try again later');
      await vi.advanceTimersByTimeAsync(0);
    }
    expect(sent.filter((l) => l.includes('LOGINTOKEN'))).toHaveLength(3);
    expect(result).toBe(false);
  });

  it('confirms upload tokens from their answer', async () => {
    const { client, answer } = busyClient(true);
    const uploads = revokeUploadTokens(client, { pauseMs: 0 });
    await vi.advanceTimersByTimeAsync(200);
    answer('ACCOUNT TOKEN', ':srv NOTE ACCOUNT TOKEN_REVOKED me :All upload tokens of this account were revoked');
    expect(await uploads).toBe(true);
  });

  it('sends account revocations without labelled responses, but never counts them as confirmed', async () => {
    // Their answers name no token, and other ACCOUNT requests (a login
    // token being issued) are answered alike: order proves nothing.
    const { client, sent, answer } = busyClient(false);
    let result: boolean | undefined;
    void revokeLoginToken(client, 'tok', { pauseMs: 0 }).then((r) => (result = r));
    await vi.advanceTimersByTimeAsync(200);
    expect(sent.filter((l) => l.endsWith('LOGINTOKEN REVOKE tok'))).toHaveLength(1);
    answer('ACCOUNT LOGINTOKEN', ':srv NOTE ACCOUNT LOGINTOKEN_REVOKED me :Login token revoked');
    await vi.advanceTimersByTimeAsync(10_000);
    expect(result).toBe(false);
    // Sent once: trying again would not tell more.
    expect(sent.filter((l) => l.includes('LOGINTOKEN'))).toHaveLength(1);
  });

  for (const labeled of [true, false]) {
    describe(labeled ? 'with labelled responses' : 'without labelled responses', () => {
      it('reports a revocation whose line never went out', async () => {
        const { client } = busyClient(labeled);
        const result = revokeLoginToken(client, 'tok', { pauseMs: 0 });
        // The connection closes while the line waits for the bucket.
        client.disconnect();
        await vi.advanceTimersByTimeAsync(20_000);
        expect(await result).toBe(false);
      });

      it('confirms push unregistration from its answer, not from another endpoint\'s', async () => {
        const { client, answer } = busyClient(labeled);
        let push: boolean | undefined;
        void unregisterPush(client, 'https://push.example/a', { pauseMs: 0 }).then((r) => (push = r));
        await vi.advanceTimersByTimeAsync(200);
        // A storage error is retried; another endpoint's answer is not this one's.
        answer('WEBPUSH UNREGISTER', ':srv FAIL WEBPUSH INTERNAL_ERROR UNREGISTER https://push.example/a :try again later');
        await vi.advanceTimersByTimeAsync(200);
        if (!labeled) answer('WEBPUSH UNREGISTER', ':srv WEBPUSH UNREGISTER https://push.example/other');
        await vi.advanceTimersByTimeAsync(0);
        expect(push).toBeUndefined();
        answer('WEBPUSH UNREGISTER', ':srv WEBPUSH UNREGISTER https://push.example/a');
        await vi.advanceTimersByTimeAsync(0);
        expect(push).toBe(true);
      });
    });
  }
});

describe('unlabelled answers after a timeout', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  const endpoint = 'https://push.example/a';
  const reply = `:srv WEBPUSH UNREGISTER ${endpoint}`;
  const unregisters = (sent: string[]) => sent.filter((l) => l === `WEBPUSH UNREGISTER ${endpoint}`);

  it('pairs a late answer with the request that timed out, not with the next one', async () => {
    const { client, sent, answer } = busyClient(false);
    let first: boolean | undefined;
    void unregisterPush(client, endpoint, { pauseMs: 0, timeoutMs: 1_000 }).then((r) => (first = r));
    await vi.advanceTimersByTimeAsync(200);
    // No answer in time: tried again.
    await vi.advanceTimersByTimeAsync(1_000);
    await vi.advanceTimersByTimeAsync(200);
    expect(unregisters(sent)).toHaveLength(2);
    // The first attempt's late answer is that attempt's, not the retry's.
    answer('WEBPUSH UNREGISTER', reply);
    await vi.advanceTimersByTimeAsync(0);
    expect(first).toBeUndefined();
    answer('WEBPUSH UNREGISTER', reply);
    await vi.advanceTimersByTimeAsync(0);
    expect(first).toBe(true);

    // The next request counts only on its own answer.
    let second: boolean | undefined;
    void unregisterPush(client, endpoint, { pauseMs: 0, timeoutMs: 1_000 }).then((r) => (second = r));
    await vi.advanceTimersByTimeAsync(200);
    expect(unregisters(sent)).toHaveLength(3);
    expect(second).toBeUndefined();
    answer('WEBPUSH UNREGISTER', reply);
    await vi.advanceTimersByTimeAsync(0);
    expect(second).toBe(true);
  });

  it("does not take a timed-out request's late answer for the next one's, even while queued", async () => {
    const { client, answer } = busyClient(false);
    // Only one try: the timed-out request stays unanswered.
    const first = unregisterPush(client, endpoint, { attempts: 1, timeoutMs: 1_000 });
    await vi.advanceTimersByTimeAsync(1_200);
    expect(await first).toBe(false);
    let second: boolean | undefined;
    void unregisterPush(client, endpoint, { attempts: 1, timeoutMs: 5_000 }).then((r) => (second = r));
    // The late answer to the first arrives while the second still waits.
    answer('WEBPUSH UNREGISTER', reply);
    await vi.advanceTimersByTimeAsync(0);
    expect(second).toBeUndefined();
    await vi.advanceTimersByTimeAsync(200);
    answer('WEBPUSH UNREGISTER', reply);
    await vi.advanceTimersByTimeAsync(0);
    expect(second).toBe(true);
  });

  it('forgets what a closed connection still owed, so a new one pairs its own answers', async () => {
    const { chat, feed, sent } = fakeChat();
    const client = chat.client;
    const raw = client as unknown as { ws: unknown };
    const socket = raw.ws;
    // Sent, unanswered, then the connection closes.
    const first = unregisterPush(client, endpoint, { attempts: 1, timeoutMs: 1_000 });
    await vi.advanceTimersByTimeAsync(1_200);
    expect(await first).toBe(false);
    client.disconnect();
    // A new connection: its first answer is the new request's.
    raw.ws = { ...(socket as object), readyState: 1 };
    let second: boolean | undefined;
    void unregisterPush(client, endpoint, { attempts: 1, timeoutMs: 5_000 }).then((r) => (second = r));
    await vi.advanceTimersByTimeAsync(0);
    expect(unregisters(sent)).toHaveLength(2);
    feed(reply);
    await vi.advanceTimersByTimeAsync(0);
    expect(second).toBe(true);
  });
});

describe('revocations left over from a logout', () => {
  afterEach(() => localStorage.removeItem('ferrix.revoke'));

  it('retries them at the next login to the same account and server, then forgets them', async () => {
    rememberRevocation('wss://a/irc', 'Alice', 'old1');
    rememberRevocation('wss://a/irc', 'alice', 'current');
    rememberRevocation('wss://b/irc', 'alice', 'other-server');
    rememberRevocation('wss://a/irc', 'bob', 'other-account');
    const { chat, feed, sent } = fakeChat();
    const client = chat.client;
    (client as unknown as { caps: Set<string> }).caps.add('labeled-response');
    const done = retryRevocations(client, 'wss://a/irc', 'ALICE', 'current');
    for (let i = 0; i < 10 && !sent.some((l) => l.includes('LOGINTOKEN')); i++) await Promise.resolve();
    const line = sent.find((l) => l.includes('LOGINTOKEN'))!;
    // Only this account's token on this server, never the one in use.
    expect(line).toMatch(/ACCOUNT LOGINTOKEN REVOKE old1$/);
    const label = /^@label=(\S+) /.exec(line)![1];
    feed(`@label=${label} :srv NOTE ACCOUNT LOGINTOKEN_REVOKED alice :Login token revoked`);
    await done;
    expect(sent.filter((l) => l.includes('LOGINTOKEN'))).toHaveLength(1);
    const left = JSON.parse(localStorage.getItem('ferrix.revoke') ?? '[]') as { token: string }[];
    expect(left.map((p) => p.token).sort()).toEqual(['current', 'other-account', 'other-server']);
  });

  it('lists the pending tokens of one account on one server', () => {
    rememberRevocation('wss://a/irc', 'Alice', 'one');
    rememberRevocation('wss://a/irc', 'bob', 'two');
    rememberRevocation('wss://b/irc', 'alice', 'three');
    expect(pendingRevocationTokens('wss://a/irc', 'ALICE')).toEqual(['one']);
  });

  it('forgets those of an account that logs out, and only those', () => {
    rememberRevocation('wss://a/irc', 'Alice', 'one');
    rememberRevocation('wss://a/irc', 'bob', 'two');
    rememberRevocation('wss://b/irc', 'alice', 'three');
    forgetRevocations('wss://a/irc', 'alice');
    const left = JSON.parse(localStorage.getItem('ferrix.revoke') ?? '[]') as { token: string }[];
    expect(left.map((p) => p.token).sort()).toEqual(['three', 'two']);
  });

  it('forgets one older than a login token lives', async () => {
    vi.useFakeTimers();
    try {
      rememberRevocation('wss://a/irc', 'alice', 'old1');
      vi.setSystemTime(Date.now() + 31 * 24 * 60 * 60 * 1000);
      const { chat, sent } = fakeChat();
      await retryRevocations(chat.client, 'wss://a/irc', 'alice');
      expect(sent.some((l) => l.includes('LOGINTOKEN'))).toBe(false);
      expect(localStorage.getItem('ferrix.revoke')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps a revocation the server still does not confirm', async () => {
    rememberRevocation('wss://a/irc', 'alice', 'old1');
    const { chat } = fakeChat();
    // The connection is gone: nothing can be sent.
    chat.client.disconnect();
    await retryRevocations(chat.client, 'wss://a/irc', 'alice');
    expect(localStorage.getItem('ferrix.revoke')).toContain('old1');
  });
});


describe('tokens issued while logging out', () => {
  afterEach(() => vi.useRealTimers());

  // A real client; a NOTE carrying a token is revoked as main.ts does.
  function setup(labelled: boolean) {
    const { chat, feed, sent } = fakeChat();
    const client = chat.client;
    if (labelled) (client as unknown as { caps: Set<string> }).caps.add('labeled-response');
    const late = new LateRevocations();
    const revoked: string[] = [];
    client.onMessage((m) => {
      late.refused(m);
      if (m.command !== 'NOTE' || m.params[1] !== 'LOGINTOKEN') return;
      late.answered(m.tags.label);
      revoked.push(m.params[3] ?? '');
      late.add(Promise.resolve(true));
    });
    return { client, feed, sent, late, revoked };
  }

  it('waits for the labelled answer to a request still out, and revokes its token', async () => {
    const { client, feed, sent, late, revoked } = setup(true);
    void late.request(client);
    expect(sent.at(-1)).toBe('@label=l1 ACCOUNT LOGINTOKEN');
    let settled: boolean[] | undefined;
    void late.settle().then((r) => (settled = r));
    await Promise.resolve();
    expect(settled).toBeUndefined();
    feed('@label=l1 :srv NOTE ACCOUNT LOGINTOKEN me fxlt1.late :Token issued');
    await vi.waitFor(() => expect(settled).toEqual([true]));
    expect(revoked).toEqual(['fxlt1.late']);
  });

  it('counts a labelled request never answered as not confirmed', async () => {
    vi.useFakeTimers();
    const { client, late } = setup(true);
    void late.request(client);
    const settled = late.settle();
    await vi.advanceTimersByTimeAsync(15_000);
    expect(await settled).toEqual([false]);
  });

  it('counts a request sent without labelled answers as not confirmed until its token arrives', async () => {
    const { client, late } = setup(false);
    void late.request(client);
    expect(await late.settle()).toEqual([false]);

    const again = setup(false);
    void again.late.request(again.client);
    again.feed(':srv NOTE ACCOUNT LOGINTOKEN me fxlt1.late :Token issued');
    expect(await again.late.settle()).toEqual([true]);
  });

  it('does not count a request that never went out', async () => {
    const { client, late } = setup(true);
    client.disconnect();
    void late.request(client);
    expect(await late.settle()).toEqual([]);
  });

  it('takes a labelled answer that comes after its request gave up as the answer to that request', async () => {
    vi.useFakeTimers();
    const { client, feed, late, revoked } = setup(true);
    void late.request(client);
    await vi.advanceTimersByTimeAsync(15_000);
    feed('@label=l1 :srv NOTE ACCOUNT LOGINTOKEN me fxlt1.late :Token issued');
    expect(revoked).toEqual(['fxlt1.late']);
    // Revoked, and no request left unanswered.
    expect(await late.settle()).toEqual([true]);
  });

  it('takes a labelled refusal that comes after its request gave up as its answer', async () => {
    vi.useFakeTimers();
    const { client, feed, late, revoked } = setup(true);
    void late.request(client);
    void late.request(client);
    await vi.advanceTimersByTimeAsync(15_000);
    feed('@label=l1 :srv FAIL ACCOUNT TEMPORARILY_UNAVAILABLE :Try again later');
    expect(revoked).toEqual([]);
    // No token for the first; the second is still unanswered.
    expect(await late.settle()).toEqual([false]);
  });

  it('does not take a late labelled answer as the answer to another request', async () => {
    vi.useFakeTimers();
    const { client, feed, late } = setup(true);
    void late.request(client);
    await vi.advanceTimersByTimeAsync(15_000);
    void late.request(client);
    await vi.advanceTimersByTimeAsync(15_000);
    // The answer to the second: the first stays unanswered.
    feed('@label=l2 :srv NOTE ACCOUNT LOGINTOKEN me fxlt1.second :Token issued');
    expect(await late.settle()).toEqual([true, false]);
  });

  it('keeps counting an earlier unanswered request after a later one is answered', async () => {
    vi.useFakeTimers();
    const { client, feed, late } = setup(true);
    void late.request(client);
    // Its answer never comes (lost with a connection, say).
    await vi.advanceTimersByTimeAsync(15_000);
    void late.request(client);
    feed('@label=l2 :srv NOTE ACCOUNT LOGINTOKEN me fxlt1.second :Token issued');
    expect(await late.settle()).toEqual([true, false]);
  });

  it('includes a revocation added while an earlier one is awaited', async () => {
    const late = new LateRevocations();
    let first!: (ok: boolean) => void;
    late.add(new Promise<boolean>((resolve) => (first = resolve)));
    const settled = late.settle();
    await Promise.resolve();
    late.add(Promise.resolve(true));
    first(true);
    expect(await settled).toEqual([true, true]);
  });

  it('settles at once with nothing issued', async () => {
    expect(await new LateRevocations().settle()).toEqual([]);
  });
});

describe('revoking the login tokens a logout knows of', () => {
  it('revokes each once, a token saved meanwhile included', async () => {
    const { chat, feed, sent } = fakeChat();
    const client = chat.client;
    (client as unknown as { caps: Set<string> }).caps.add('labeled-response');
    // Another tab saves a new token once the first saved one is being revoked.
    const known = () => ['session', sent.some((l) => l.endsWith(' saved1')) ? 'saved2' : 'saved1', null, 'session'];
    const done = new Set<string>();
    let finished = false;
    const results = revokeKnownTokens(client, known, done).finally(() => (finished = true));
    // The server confirms each revocation as it comes.
    const answered = new Set<string>();
    for (let i = 0; i < 200 && !finished; i++) {
      await Promise.resolve();
      for (const line of sent.filter((l) => l.includes('LOGINTOKEN REVOKE') && !answered.has(l))) {
        answered.add(line);
        feed(`@label=${/^@label=(\S+) /.exec(line)![1]} :srv NOTE ACCOUNT LOGINTOKEN_REVOKED me :Login token revoked`);
      }
    }
    expect(await results).toEqual([true, true, true]);
    expect(sent.filter((l) => l.includes('LOGINTOKEN REVOKE')).map((l) => l.split(' ').at(-1))).toEqual(['session', 'saved1', 'saved2']);
    // Asked again (after the tokens issued meanwhile): nothing twice.
    expect(await revokeKnownTokens(client, known, done)).toEqual([]);
  });
});

describe('a token a renewal replaced', () => {
  it('is revoked before a logout settles, or pending again for it', async () => {
    const late = new LateRevocations();
    let finish!: () => void;
    const order: string[] = [];
    late.replacing(
      new Promise<void>((resolve) => {
        finish = () => {
          order.push('replaced revoked');
          resolve();
        };
      }),
    );
    let settled = false;
    const settling = late.settle().then((results) => {
      order.push('settled');
      settled = true;
      return results;
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(settled).toBe(false);
    finish();
    // Its own outcome is not counted: a failure leaves the token pending,
    // which the logout then revokes (and counts).
    expect(await settling).toEqual([]);
    expect(order).toEqual(['replaced revoked', 'settled']);
  });

  it('does not hold a logout up when its revocation fails outright', async () => {
    const late = new LateRevocations();
    late.replacing(Promise.reject(new Error('gone')));
    expect(await late.settle()).toEqual([]);
  });
});
