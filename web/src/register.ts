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
  /** Sent by the in-app guest upgrade (not the login screen). */
  readonly upgrade: boolean;
}

/** Whether `msg` answers a REGISTER request. */
export function isRegisterAnswer(msg: Message): boolean {
  return (msg.command === 'REGISTER' && (msg.params[0] === 'SUCCESS' || msg.params[0] === 'VERIFICATION_REQUIRED')) || (msg.command === 'FAIL' && msg.params[0] === 'REGISTER');
}

export class RegisterQueue {
  private pending: RegisterOp[] = [];
  /** The request the message last passed to `take` answers, if any. */
  answered: RegisterOp | undefined;

  /** A new connection: answers do not cross connections. */
  reset(): void {
    this.pending = [];
  }

  sent(op: RegisterOp): void {
    this.pending.push(op);
  }

  /** Call once per incoming message, before anyone else looks at it. */
  take(msg: Message): RegisterOp | undefined {
    this.answered = isRegisterAnswer(msg) ? this.pending.shift() : undefined;
    return this.answered;
  }
}
