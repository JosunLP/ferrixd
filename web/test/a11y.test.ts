import { auditA11y } from '@bquery/bquery/a11y';
import { describe, expect, it } from 'vitest';

import { appView } from '../src/ui/app';
import { Scope } from '../src/ui/dom';
import { loginView } from '../src/ui/login';
import { openProfileCard } from '../src/ui/profile';
import { settingsView } from '../src/ui/settings';
import { voicePlayer } from '../src/ui/voice';
import { fakeCalls } from './helpers';

function audit(el: HTMLElement) {
  document.body.replaceChildren(el);
  const result = auditA11y(document.body);
  return result.findings.filter((f) => f.severity === 'error').map((f) => `${f.rule}: ${f.message} <${f.element.tagName.toLowerCase()} class="${f.element.getAttribute('class') ?? ''}">`);
}

describe('accessibility', () => {
  it('the login screen has no audit errors', () => {
    const scope = new Scope();
    const el = loginView(scope, { registration: true, calls: false, e2ee: false }, {}, () => null, () => undefined);
    expect(audit(el)).toEqual([]);
    scope.dispose();
  });

  it('the chat shell has no audit errors', () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End', '@msgid=x :op!u@h PRIVMSG #rust :hi https://example.org/a.png');
    chat.select('#rust');
    const scope = new Scope();
    const el = appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined });
    expect(audit(el)).toEqual([]);
    scope.dispose();
  });

  it('the call panel and an incoming call have no audit errors', async () => {
    const { chat, feed, calls } = fakeCalls();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me bob', ':srv 366 me #rust :End', ':srv CALL STARTED #rust g1 video op');
    chat.select('#rust');
    const scope = new Scope();
    const el = appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined });
    feed('@+ferrix.chat/call=offer;+ferrix.chat/call-id=c9;+ferrix.chat/call-data=eyJ0eXBlIjoib2ZmZXIiLCJzZHAiOiJ2PTAifQ;+ferrix.chat/call-seq=1/1 :carol!u@h TAGMSG me');
    await calls.joinGroup('g1', false);
    feed(':srv CALL JOINED g1 #rust :{"channel":"#rust","media":"video","mode":"mesh","self":{"nick":"me","sid":"me~1","audio":true,"video":false,"muted":false,"conn":"ok"},"participants":[{"nick":"bob","sid":"bob~2","audio":true,"video":true,"muted":false,"conn":"ok"}],"ice":{"iceServers":[]}}');
    expect(el.querySelector('.call-panel')?.hasAttribute('hidden')).toBe(false);
    expect(el.querySelectorAll('.tile').length).toBe(2);
    expect(el.querySelector('.ringing')).not.toBeNull();
    expect(audit(el)).toEqual([]);
    scope.dispose();
  });

  it('every settings tab has no audit errors', () => {
    const { chat, feed, calls } = fakeCalls();
    (chat.client as unknown as { caps: Set<string> }).caps.add('draft/metadata-2');
    feed(':srv 900 me me!u@h me :Logged in', ':srv 001 me :Welcome', ':srv METADATA me display-name * :Me');
    const scope = new Scope();
    const sig = <T,>(v: T) => ({ value: v, peek: () => v });
    const el = settingsView(scope, { chat, calls, uploadTarget: () => null, theme: sig('system' as const), applyTheme: () => undefined, density: sig('comfortable' as const), showEvents: sig(true), markdown: sig(true), logout: () => undefined }, () => undefined);
    for (const tab of [...el.querySelectorAll<HTMLButtonElement>('[role=tab]')]) {
      tab.click();
      expect(audit(el), tab.id).toEqual([]);
    }
    scope.dispose();
  });

  it('the profile card and the voice player have no audit errors', () => {
    const { chat, feed } = fakeCalls();
    feed(':srv METADATA bob display-name * :Bob', ':srv METADATA bob homepage * :https://bob.example', ':srv METADATA bob timezone * :Europe/Berlin');
    (HTMLDialogElement.prototype as { showModal?: () => void }).showModal ??= function (this: HTMLDialogElement) {
      this.setAttribute('open', '');
    };
    openProfileCard(chat, 'bob', { message: () => undefined });
    const card = document.querySelector('dialog.profile-card') as HTMLElement;
    expect(card.textContent).toContain('Bob');
    expect(audit(card)).toEqual([]);
    expect(audit(voicePlayer('https://x.example/voice-1.ogg', { duration: 4000, peaks: [0.2, 1, 0.5] }))).toEqual([]);
  });
});
