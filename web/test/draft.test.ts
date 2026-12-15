import { describe, expect, it, vi } from 'vitest';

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

  it('gets a message back that the connection closed on before it went out', () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End');
    chat.select('#rust');
    const scope = new Scope();
    document.body.replaceChildren(appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined }));
    const input = () => document.querySelector<HTMLTextAreaElement>('.composer textarea')!;
    // The send bucket is used up: the message waits.
    for (let i = 0; i < 20; i++) chat.client.send('PING', [`${i}`]);
    input().value = 'are you there?';
    input().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    expect(input().value).toBe('');
    chat.client.disconnect();
    expect(input().value).toBe('are you there?');
    expect(chat.toasts.peek().at(-1)?.kind).toBe('error');
    scope.dispose();
  });

  it('gives an unsent message back to the composer opened since, or keeps it as the draft', () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End', ':me!u@h JOIN #go', ':srv 353 me = #go :@op me', ':srv 366 me #go :End');
    chat.select('#rust');
    const scope = new Scope();
    document.body.replaceChildren(appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined }));
    const input = () => document.querySelector<HTMLTextAreaElement>('.composer textarea')!;
    for (let i = 0; i < 20; i++) chat.client.send('PING', [`${i}`]);
    input().value = 'still there?';
    input().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    // Away and back before the connection closes: a new composer.
    chat.select('#go');
    chat.select('#rust');
    chat.client.disconnect();
    expect(input().value).toBe('still there?');
    // And it stays when the buffer is left again.
    chat.select('#go');
    chat.select('#rust');
    expect(input().value).toBe('still there?');
    scope.dispose();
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

  it('sizes a restored draft of several lines without waiting for an edit', () => {
    const frames: FrameRequestCallback[] = [];
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => frames.push(cb));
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
    first.input.value = 'one\ntwo\nthree';
    first.scope.dispose();
    frames.length = 0;
    const second = show();
    Object.defineProperty(second.input, 'scrollHeight', { configurable: true, value: 72 });
    frames.forEach((cb) => cb(0));
    expect(second.input.style.height).toBe('72px');
    second.scope.dispose();
    vi.unstubAllGlobals();
  });

  it('gives back a command that could not be sent, and says why', () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End');
    chat.select('#rust');
    const scope = new Scope();
    document.body.replaceChildren(appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined }));
    const input = document.querySelector<HTMLTextAreaElement>('.composer textarea')!;
    input.value = '/topic one\ntwo';
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    expect(input.value).toBe('/topic one\ntwo');
    expect(document.querySelector('.composer')?.classList.contains('has-text')).toBe(true);
    expect(chat.toasts.peek().some((toast) => toast.kind === 'error')).toBe(true);
    scope.dispose();
  });

  it('keeps a command that failed after switching buffers as the draft of the buffer it was typed in', () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End');
    chat.select('#rust');
    const scope = new Scope();
    document.body.replaceChildren(appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined }));
    const input = () => document.querySelector<HTMLTextAreaElement>('.composer textarea')!;
    // Without history: the query opens (and the composer goes) before the
    // target is refused.
    const caps = (chat.client as unknown as { caps: Set<string> }).caps;
    caps.delete('draft/chathistory');
    caps.delete('draft/read-marker');
    input().value = '/msg alice\nbob hi';
    input().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    expect(chat.toasts.peek().some((toast) => toast.kind === 'error')).toBe(true);
    expect(chat.active.peek()).not.toBe(chat.key('#rust'));
    chat.select('#rust');
    expect(input().value).toBe('/msg alice\nbob hi');
    scope.dispose();
  });
});
