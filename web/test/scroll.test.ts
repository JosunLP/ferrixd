import { describe, expect, it } from 'vitest';

import { appView } from '../src/ui/app';
import { Scope } from '../src/ui/dom';
import { fakeCalls } from './helpers';

describe('message list pinning', () => {
  // A pane with a fixed layout: 1000px of content in a 200px view.
  function pane() {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End');
    chat.select('#rust');
    const scope = new Scope();
    document.body.replaceChildren(appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined }));
    // A first row: an empty list always sticks to the bottom.
    feed(':bob!u@h PRIVMSG #rust :first');
    const scroller = document.querySelector<HTMLElement>('#messages')!;
    let top = 800;
    Object.defineProperty(scroller, 'scrollHeight', { configurable: true, get: () => 1000 });
    Object.defineProperty(scroller, 'clientHeight', { configurable: true, get: () => 200 });
    Object.defineProperty(scroller, 'scrollTop', {
      configurable: true,
      get: () => top,
      set: (v: number) => {
        top = Math.max(0, Math.min(800, v));
      },
    });
    Object.defineProperty(scroller, 'scrollTo', {
      configurable: true,
      value: ({ top: to }: { top: number }) => {
        scroller.scrollTop = to;
      },
    });
    const scrollTo = (to: number) => {
      top = to;
      scroller.dispatchEvent(new Event('scroll'));
    };
    return { feed, scope, scrollTo, top: () => top };
  }

  it('lets go of the bottom after a slow drag upwards made of tiny steps', () => {
    const { feed, scope, scrollTo, top } = pane();
    scrollTo(800);
    for (let at = 799.5; at >= 700; at -= 0.5) scrollTo(at);
    feed(':bob!u@h PRIVMSG #rust :new');
    expect(top()).toBe(700);
    scope.dispose();
  });

  it('keeps following the newest message while at the bottom', () => {
    const { feed, scope, scrollTo, top } = pane();
    scrollTo(780);
    feed(':bob!u@h PRIVMSG #rust :new');
    expect(top()).toBe(800);
    scope.dispose();
  });

  it('follows again once scrolled back down to the bottom', () => {
    const { feed, scope, scrollTo, top } = pane();
    scrollTo(500);
    scrollTo(790);
    feed(':bob!u@h PRIVMSG #rust :new');
    expect(top()).toBe(800);
    scope.dispose();
  });
});
