import { auditA11y } from '@bquery/bquery/a11y';
import { describe, expect, it } from 'vitest';

import { appView } from '../src/ui/app';
import { Scope } from '../src/ui/dom';
import { loginView } from '../src/ui/login';
import { fakeChat } from './helpers';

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
    const { chat, feed } = fakeChat();
    feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End', '@msgid=x :op!u@h PRIVMSG #rust :hi https://example.org/a.png');
    chat.select('#rust');
    const scope = new Scope();
    const el = appView(scope, { chat, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined });
    expect(audit(el)).toEqual([]);
    scope.dispose();
  });
});
