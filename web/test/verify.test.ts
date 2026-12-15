import { signal } from '@bquery/bquery/reactive';
import { describe, expect, it, vi } from 'vitest';

import { appView } from '../src/ui/app';
import { Scope } from '../src/ui/dom';
import { verifyView } from '../src/ui/login';
import { fakeCalls } from './helpers';

describe('verification step', () => {
  it('shows a refused code and lets it be entered again', () => {
    const submit = vi.fn();
    const { view, fail } = verifyView('alice', submit, () => undefined);
    const code = view.querySelector<HTMLInputElement>('#verify-code')!;
    const error = view.querySelector<HTMLElement>('[role=alert]')!;
    code.value = ' 1234 ';
    view.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    expect(submit).toHaveBeenCalledWith('1234');
    expect(error.hidden).toBe(true);
    fail('Invalid code');
    expect(error.hidden).toBe(false);
    expect(error.textContent).toBe('Invalid code');
    // Sending again hides the old refusal.
    view.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    expect(error.hidden).toBe(true);
  });

  it('can be left to verify later', () => {
    const later = vi.fn();
    const { view } = verifyView('alice', () => undefined, later);
    view.querySelector<HTMLButtonElement>('button.link')!.click();
    expect(later).toHaveBeenCalledOnce();
  });

  it('offers the screen left for later again until the account is confirmed', () => {
    const { chat, calls } = fakeCalls();
    chat.client.state.value = 'connected';
    const pending = signal<string | null>(null);
    const resume = vi.fn();
    const scope = new Scope();
    document.body.replaceChildren(
      appView(scope, {
        chat,
        calls,
        network: 'Test',
        canUpload: () => false,
        uploadTarget: () => null,
        logout: () => undefined,
        accountOffer: { login: () => undefined, verification: { account: () => pending.value, resume } },
      }),
    );
    const button = document.querySelector<HTMLButtonElement>('.account-card .verify-resume')!;
    expect(button.hidden).toBe(true);
    pending.value = 'alice';
    expect(button.hidden).toBe(false);
    expect(button.textContent).toContain('alice');
    button.click();
    expect(resume).toHaveBeenCalledOnce();
    pending.value = null;
    expect(button.hidden).toBe(true);
    scope.dispose();
  });
});
