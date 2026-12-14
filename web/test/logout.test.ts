import { describe, expect, it, vi } from 'vitest';

import { parse as parseLine } from '../src/irc/message';
import type { Message } from '../src/irc/message';
import { revokeLoginToken } from '../src/logout';

const parse = (line: string) => parseLine(line)!;

function fakeClient(answers: Message[][], labeled = true) {
  const request = vi.fn(async (..._args: unknown[]) => answers.shift() ?? []);
  return { client: { request, has: (cap: string) => labeled && cap === 'labeled-response' }, request };
}

describe('login token revocation on logout', () => {
  it('counts only a confirmed revocation, sent ahead of the queue', async () => {
    const { client, request } = fakeClient([[parse(':srv NOTE ACCOUNT LOGINTOKEN_REVOKED alice :Login token revoked')]]);
    expect(await revokeLoginToken(client, 'tok', 3, 0)).toBe(true);
    expect(request).toHaveBeenCalledWith('ACCOUNT', ['LOGINTOKEN', 'REVOKE', 'tok'], {}, { first: true, timeoutMs: 5_000 });
  });

  it('retries a revocation the server could not save, and reports one that never was', async () => {
    const unsaved = [parse(':srv FAIL ACCOUNT TEMPORARILY_UNAVAILABLE alice :The revocation could not be saved; try again later')];
    const retried = fakeClient([unsaved, [parse(':srv NOTE ACCOUNT LOGINTOKEN_REVOKED alice :ok')]]);
    expect(await revokeLoginToken(retried.client, 'tok', 3, 0)).toBe(true);
    expect(retried.request).toHaveBeenCalledTimes(2);

    const failing = fakeClient([unsaved, unsaved, unsaved]);
    expect(await revokeLoginToken(failing.client, 'tok', 3, 0)).toBe(false);
    expect(failing.request).toHaveBeenCalledTimes(3);
  });

  it('does not count a missing answer or a refusal as revoked', async () => {
    expect(await revokeLoginToken(fakeClient([[], [], []]).client, 'tok', 3, 0)).toBe(false);
    const refused = fakeClient([[parse(':srv FAIL ACCOUNT ACCOUNT_REQUIRED LOGINTOKEN :You must be logged in')]]);
    expect(await revokeLoginToken(refused.client, 'tok', 3, 0)).toBe(false);
    expect(refused.request).toHaveBeenCalledTimes(1);
  });
});
