import { describe, expect, it } from 'vitest';

import type { IrcClient } from '../src/irc/client';
import { parse, type Message } from '../src/irc/message';
import { listPasskeys, removePasskey, renamePasskey } from '../src/passkey';

/** A client whose requests answer with `lines`. */
function replying(...lines: string[]): IrcClient {
  const reply = lines.map((l) => parse(l)).filter((m): m is Message => m !== null);
  return { request: async () => reply } as unknown as IrcClient;
}

describe('passkey management', () => {
  it('needs the server to confirm a removal or rename', async () => {
    await expect(removePasskey(replying(':srv NOTE ACCOUNT PASSKEY_REMOVED alice abc :Passkey removed'), 'abc')).resolves.toBeUndefined();
    await expect(removePasskey(replying(), 'abc')).rejects.toThrow();
    await expect(renamePasskey(replying(':srv NOTE ACCOUNT PASSKEY_RENAMED alice abc :Passkey renamed'), 'abc', 'Mac')).resolves.toBeUndefined();
    await expect(renamePasskey(replying(':srv NOTE ACCOUNT PASSKEY_REMOVED alice abc :Passkey removed'), 'abc', 'Mac')).rejects.toThrow();
    await expect(removePasskey(replying(':srv FAIL ACCOUNT PASSKEY_NOT_FOUND alice :No such passkey'), 'abc')).rejects.toThrow('No such passkey');
  });

  it('treats a list without its end marker as incomplete', async () => {
    const entry = ':srv NOTE ACCOUNT PASSKEY alice abc ES256 1 2 local :abc (ES256): Mac';
    const list = await listPasskeys(replying(entry, ':srv NOTE ACCOUNT PASSKEY_END alice example.org :End'));
    expect(list.passkeys.map((p) => p.name)).toEqual(['Mac']);
    expect(list.rpId).toBe('example.org');
    await expect(listPasskeys(replying(entry))).rejects.toThrow();
  });
});
