import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { rememberRevocation, retryRevocations, revokeLoginToken, revokeUploadTokens, unregisterPush } from '../src/logout';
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

  for (const labeled of [true, false]) {
    describe(labeled ? 'with labelled responses' : 'without labelled responses', () => {
      it('waits past an exhausted send bucket and counts only the confirmation', async () => {
        const { client, sent, answer } = busyClient(labeled);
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
        const { client, sent, answer } = busyClient(labeled);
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

      it('reports a revocation whose line never went out', async () => {
        const { client } = busyClient(labeled);
        const result = revokeLoginToken(client, 'tok', { pauseMs: 0 });
        // The connection closes while the line waits for the bucket.
        client.disconnect();
        await vi.advanceTimersByTimeAsync(20_000);
        expect(await result).toBe(false);
      });

      it('confirms upload tokens and push unregistration from their answers', async () => {
        const { client, answer } = busyClient(labeled);
        const uploads = revokeUploadTokens(client, { pauseMs: 0 });
        await vi.advanceTimersByTimeAsync(200);
        answer('ACCOUNT TOKEN', ':srv NOTE ACCOUNT TOKEN_REVOKED me :All upload tokens of this account were revoked');
        expect(await uploads).toBe(true);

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

  it('keeps a revocation the server still does not confirm', async () => {
    rememberRevocation('wss://a/irc', 'alice', 'old1');
    const { chat } = fakeChat();
    // The connection is gone: nothing can be sent.
    chat.client.disconnect();
    await retryRevocations(chat.client, 'wss://a/irc', 'alice');
    expect(localStorage.getItem('ferrix.revoke')).toContain('old1');
  });
});

