import { describe, expect, it } from 'vitest';

import { Scope } from '../src/ui/dom';
import { profileEditor } from '../src/ui/profile';
import { fakeCalls } from './helpers';

describe('profile editor', () => {
  it('drops the not-logged-in hint once the session logs in to an account', () => {
    const { chat, feed } = fakeCalls();
    feed(':srv 001 me :Welcome');
    chat.profiles.supported.value = true;
    const scope = new Scope();
    const el = profileEditor(scope, chat, () => null);
    const hint = () => el.querySelector<HTMLElement>('.hint');
    expect(hint()?.hidden).toBe(false);
    // Registered from the settings: logged in, in place.
    feed(':srv 900 me me!u@h me :You are now logged in as me');
    expect(hint()?.hidden).toBe(true);
    scope.dispose();
  });
});
