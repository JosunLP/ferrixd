import { describe, expect, it } from 'vitest';

import { t } from '../src/i18n';
import { Scope } from '../src/ui/dom';
import { settingsView } from '../src/ui/settings';
import { fakeCalls } from './helpers';

function profile() {
  const { chat, feed, calls, sent } = fakeCalls();
  feed(':srv 001 me :Welcome');
  const scope = new Scope();
  const sig = <T,>(v: T) => ({ value: v, peek: () => v });
  const el = settingsView(scope, { chat, calls, uploadTarget: () => null, theme: sig('system' as const), applyTheme: () => undefined, density: sig('comfortable' as const), showEvents: sig(true), markdown: sig(true), logout: () => undefined }, () => undefined);
  document.body.replaceChildren(el);
  const nick = el.querySelector<HTMLInputElement>('#set-nick')!;
  const rename = (to: string) => {
    nick.value = to;
    nick.form!.requestSubmit();
  };
  const status = () => [...el.querySelectorAll('[role=status]')].map((s) => s.textContent).join('|');
  return { chat, feed, sent, rename, status, dispose: () => scope.dispose() };
}

describe('settings: nick', () => {
  it('confirms the last of several renames sent before any answer', () => {
    const { feed, sent, rename, status, dispose } = profile();
    rename('bob');
    rename('carol');
    expect(sent.filter((l) => l.startsWith('NICK '))).toEqual(['NICK bob', 'NICK carol']);
    feed(':me!u@h NICK bob');
    expect(status()).not.toContain('carol');
    feed(':bob!u@h NICK carol');
    expect(status()).toContain(t('settings.nickChanged', { nick: 'carol' }));
    dispose();
  });

  it('keeps waiting for the latest choice when an earlier one is refused', () => {
    const { feed, rename, status, dispose } = profile();
    rename('bob');
    rename('carol');
    feed(':srv 433 me bob :Nickname is already in use');
    expect(status()).toContain('Nickname is already in use');
    feed(':me!u@h NICK carol');
    expect(status()).toContain(t('settings.nickChanged', { nick: 'carol' }));
    dispose();
  });

  it('confirms a change of case only once that one is echoed', () => {
    const { feed, rename, status, dispose } = profile();
    rename('bob');
    rename('Bob');
    feed(':me!u@h NICK bob');
    expect(status()).not.toContain(t('settings.nickChanged', { nick: 'bob' }));
    feed(':bob!u@h NICK Bob');
    expect(status()).toContain(t('settings.nickChanged', { nick: 'Bob' }));
    dispose();
  });

  it('keeps a repeated request pending after the first one is refused', () => {
    const { feed, rename, sent, status, dispose } = profile();
    rename('bob');
    rename('bob');
    expect(sent.filter((l) => l === 'NICK bob')).toHaveLength(2);
    feed(':srv 433 me bob :Nickname is already in use');
    // Freed meanwhile: the second one goes through.
    feed(':me!u@h NICK bob');
    expect(status()).toContain(t('settings.nickChanged', { nick: 'bob' }));
    dispose();
  });

  it('starts afresh once the connection a rename was sent on closes', () => {
    const { chat, feed, rename, status, dispose } = profile();
    rename('bob');
    // The connection ends before the answer; the next one gets another nick.
    (chat.client as unknown as { closed(): void }).closed();
    feed(':srv 001 me_ :Welcome');
    rename('carol');
    feed(':me_!u@h NICK carol');
    expect(status()).toContain(t('settings.nickChanged', { nick: 'carol' }));
    dispose();
  });

  it('says so, and waits for nothing, when a rename cannot be sent', () => {
    const { chat, feed, sent, rename, status, dispose } = profile();
    const ws = (chat.client as unknown as { ws: { readyState: number } }).ws;
    ws.readyState = 3;
    rename('bob');
    expect(sent).not.toContain('NICK bob');
    expect(status()).toContain(t('upgrade.offline'));
    // Back, and asked again: the answer is this rename's.
    ws.readyState = 1;
    rename('carol');
    feed(':me!u@h NICK carol');
    expect(status()).toContain(t('settings.nickChanged', { nick: 'carol' }));
    dispose();
  });

  it("does not take someone else's rename to the chosen nick for ours", () => {
    const { feed, rename, status, dispose } = profile();
    rename('bob');
    feed(':dave!u@h NICK bob');
    expect(status()).not.toContain(t('settings.nickChanged', { nick: 'bob' }));
    dispose();
  });
});
