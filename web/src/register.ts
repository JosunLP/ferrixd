/**
 * Pairs REGISTER answers with the requests they answer. The server answers
 * REGISTER lines in the order it got them, so a FIFO of the credentials
 * sent on the current connection tells which request each SUCCESS,
 * VERIFICATION_REQUIRED or FAIL REGISTER is for. A late answer to an
 * abandoned attempt thus carries that attempt's password, never the one a
 * newer attempt typed meanwhile.
 */

import type { Message } from './irc/message';

export interface RegisterOp {
  readonly account: string;
  readonly password: string;
  /** Sent by the in-app account upgrade (not the login screen). */
  readonly upgrade: boolean;
  /** "Remember me" as chosen for this attempt (unset: leave it as it is). */
  readonly remember?: boolean;
}

/** Whether `msg` answers a REGISTER request. */
export function isRegisterAnswer(msg: Message): boolean {
  return (msg.command === 'REGISTER' && (msg.params[0] === 'SUCCESS' || msg.params[0] === 'VERIFICATION_REQUIRED')) || (msg.command === 'FAIL' && msg.params[0] === 'REGISTER');
}

export class RegisterQueue {
  private pending: RegisterOp[] = [];
  /** The request the message last passed to `take` answers, if any. */
  answered: RegisterOp | undefined;
  /** The request whose credentials the login holds: the one just sent,
   * until an answer that keeps credentials (SUCCESS or
   * VERIFICATION_REQUIRED) hands them to the request it answers. */
  private holder: RegisterOp | undefined;

  /** A new connection: answers do not cross connections. */
  reset(): void {
    this.pending = [];
  }

  sent(op: RegisterOp): void {
    this.pending.push(op);
    this.holder = op;
  }

  /** Whether the login still holds `op`'s credentials, which a failure of
   * `op` may then clear (and no longer holds them afterwards). Another
   * request's answer may have taken them over, even with the same
   * password: those stay. */
  release(op: RegisterOp): boolean {
    if (this.holder !== op) return false;
    this.holder = undefined;
    return true;
  }

  /** Call once per incoming message, before anyone else looks at it. */
  take(msg: Message): RegisterOp | undefined {
    this.answered = isRegisterAnswer(msg) ? this.pending.shift() : undefined;
    if (this.answered && msg.command === 'REGISTER') this.holder = this.answered;
    return this.answered;
  }
}
