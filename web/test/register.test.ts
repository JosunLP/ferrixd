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
});
