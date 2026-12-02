import { describe, expect, it } from 'vitest';

import { ScramSha256, chunkAuthenticate, fromBase64, plainPayload, toBase64 } from '../src/irc/sasl';

const decode = (b64: string) => new TextDecoder().decode(fromBase64(b64));

describe('sasl', () => {
  it('builds PLAIN payloads', () => {
    expect(decode(plainPayload('alice', 'pw'))).toBe('alice\0alice\0pw');
  });

  it('chunks AUTHENTICATE payloads', () => {
    expect(chunkAuthenticate('')).toEqual(['+']);
    expect(chunkAuthenticate('a'.repeat(400))).toEqual(['a'.repeat(400), '+']);
    expect(chunkAuthenticate('a'.repeat(401)).map((c) => c.length)).toEqual([400, 1]);
  });

  it('follows the RFC 7677 SCRAM-SHA-256 example', async () => {
    const scram = new ScramSha256('user', 'pencil', 'rOprNGfwEbeRWgbNEkqO');
    expect(decode(scram.first())).toBe('n,,n=user,r=rOprNGfwEbeRWgbNEkqO');
    const serverFirst = 'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096';
    const final = await scram.final(toBase64(serverFirst));
    expect(decode(final)).toBe(
      'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=',
    );
    expect(scram.verify(toBase64('v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4='))).toBe(true);
    expect(scram.verify(toBase64('v=AAAA'))).toBe(false);
  });

  it('rejects a server nonce that does not extend ours', async () => {
    const scram = new ScramSha256('u', 'p', 'abc');
    await expect(scram.final(toBase64('r=zzz,s=AAAA,i=1'))).rejects.toThrow();
  });
});
