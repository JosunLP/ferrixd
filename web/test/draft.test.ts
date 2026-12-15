import { describe, expect, it } from 'vitest';

import { appView } from '../src/ui/app';
import { Scope } from '../src/ui/dom';
import { fakeCalls } from './helpers';

describe('composer draft', () => {
  it('survives the view being rebuilt (a language change), and is gone once sent', () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End');
    chat.select('#rust');
    const options = { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined };
    const show = () => {
      const scope = new Scope();
      document.body.replaceChildren(appView(scope, options));
      return { scope, input: document.querySelector<HTMLTextAreaElement>('.composer textarea')! };
    };
    const first = show();
    first.input.value = 'half a thought';
    first.scope.dispose();

    const second = show();
    expect(second.input.value).toBe('half a thought');
    second.input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    second.scope.dispose();

    expect(show().input.value).toBe('');
  });

  it('does not keep a command that switched buffers as the draft', () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End');
    chat.select('#rust');
    const scope = new Scope();
    document.body.replaceChildren(appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined }));
    const input = () => document.querySelector<HTMLTextAreaElement>('.composer textarea')!;
    input().value = '/query alice';
    input().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    expect(chat.active.peek()).toBe(chat.key('alice'));
    chat.select('#rust');
    expect(input().value).toBe('');
    scope.dispose();
  });
});
