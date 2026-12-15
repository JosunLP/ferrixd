import { describe, expect, it } from 'vitest';

import type { CallInfo } from '../src/calls/manager';
import type { Buffer } from '../src/state';
import { callButtons } from '../src/ui/call';
import { Scope } from '../src/ui/dom';
import { fakeCalls } from './helpers';

describe('call buttons', () => {
  function setup() {
    const { chat, calls, feed } = fakeCalls();
    chat.client.state.value = 'connected';
    const scope = new Scope();
    let active: Buffer = chat.buffer('alice', 'query');
    const el = callButtons(scope, calls, () => active, chat);
    const show = (buf: Buffer) => {
      active = buf;
      // The effect reads the active buffer through a signal it tracks:
      // rebuild for a new one, as the view does on a buffer switch.
      scope.dispose();
      const next = new Scope();
      const fresh = callButtons(next, calls, () => active, chat);
      return { el: fresh, dispose: () => next.dispose() };
    };
    const info = (patch: Partial<CallInfo>) => {
      calls.info.value = { ...(calls.info.peek() ?? ({ group: true, requireAccount: false } as CallInfo)), ...patch };
    };
    return { chat, calls, feed, el, show, info, scope };
  }

  it('offers calls in a query with someone else', () => {
    const { el, scope } = setup();
    expect(el.hidden).toBe(false);
    scope.dispose();
  });

  it('offers none in a query with oneself', () => {
    const { chat, show } = setup();
    const view = show(chat.buffer('me', 'query'));
    expect(view.el.hidden).toBe(true);
    view.dispose();
  });

  it('offers none without an account when the server wants one for calls', () => {
    const { chat, info, el, scope } = setup();
    info({ requireAccount: true });
    expect(el.hidden).toBe(true);
    chat.client.account.value = 'me';
    expect(el.hidden).toBe(false);
    scope.dispose();
  });

  it('offers none while disconnected, or without the server offering calls', () => {
    const { chat, el, scope } = setup();
    chat.client.state.value = 'connecting';
    expect(el.hidden).toBe(true);
    scope.dispose();
    const other = setup();
    (other.chat.client as unknown as { caps: Set<string> }).caps.delete('ferrix.chat/calls');
    other.chat.client.state.value = 'connecting';
    other.chat.client.state.value = 'connected';
    expect(other.el.hidden).toBe(true);
    other.scope.dispose();
  });

  it('offers channel calls only in a joined channel where group calls are on', () => {
    const { chat, feed, info, show } = setup();
    const notJoined = show(chat.buffer('#rust', 'channel'));
    expect(notJoined.el.hidden).toBe(true);
    notJoined.dispose();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End');
    const joined = show(chat.buffer('#rust', 'channel'));
    expect(joined.el.hidden).toBe(false);
    info({ group: false });
    expect(joined.el.hidden).toBe(true);
    joined.dispose();
  });
});
