import { describe, expect, it, vi } from 'vitest';

import { verifyView } from '../src/ui/login';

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
});
