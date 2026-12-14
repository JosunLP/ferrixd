import { describe, expect, it } from 'vitest';

import { parse as parseLine } from '../src/irc/message';
import { RegisterQueue } from '../src/register';

const parse = (line: string) => parseLine(line)!;

describe('REGISTER answer pairing', () => {
  const first = { account: 'guest1', password: 'old-secret', upgrade: true };
  const second = { account: 'guest1', password: 'new-secret', upgrade: true };

  it('pairs a late answer with the abandoned request, not the newer one', () => {
    const q = new RegisterQueue();
    q.sent(first);
    // The form gave up on the first attempt; the user submitted again.
    q.sent(second);
    expect(q.take(parse(':srv REGISTER SUCCESS guest1 :Account created'))).toBe(first);
    expect(q.answered?.password).toBe('old-secret');
    expect(q.take(parse(':srv FAIL REGISTER ACCOUNT_EXISTS guest1 :Account exists'))).toBe(second);
  });

  it('pairs only REGISTER answers and forgets requests of a closed connection', () => {
    const q = new RegisterQueue();
    q.sent(first);
    expect(q.take(parse(':srv PRIVMSG me :hi'))).toBeUndefined();
    expect(q.answered).toBeUndefined();
    q.reset();
    q.sent(second);
    expect(q.take(parse(':srv REGISTER VERIFICATION_REQUIRED guest1 :Check mail'))).toBe(second);
    expect(q.take(parse(':srv REGISTER SUCCESS guest1 :ok'))).toBeUndefined();
  });

  it('keeps the credentials a late VERIFICATION_REQUIRED handed over when a newer attempt with the same password fails', () => {
    const q = new RegisterQueue();
    const a = { account: 'guest1', password: 'same', upgrade: true };
    const b = { account: 'guest1', password: 'same', upgrade: true };
    q.sent(a);
    // A gives up after 180 s: it still holds the credentials and clears them.
    expect(q.release(a)).toBe(true);
    q.sent(b);
    // A's late answer hands the credentials to A (for VERIFY SUCCESS).
    expect(q.take(parse(':srv REGISTER VERIFICATION_REQUIRED guest1 :Check mail'))).toBe(a);
    // B fails: it no longer holds them, so they stay.
    expect(q.take(parse(':srv FAIL REGISTER ACCOUNT_EXISTS guest1 :Account exists'))).toBe(b);
    expect(q.release(b)).toBe(false);
  });

  it('lets a failed attempt clear the credentials it still holds', () => {
    const q = new RegisterQueue();
    q.sent(first);
    expect(q.take(parse(':srv FAIL REGISTER WEAK_PASSWORD guest1 :Too short'))).toBe(first);
    expect(q.release(first)).toBe(true);
    expect(q.release(first)).toBe(false);
  });
});
