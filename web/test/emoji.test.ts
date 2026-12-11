import { auditA11y } from '@bquery/bquery/a11y';
import { afterEach, describe, expect, it } from 'vitest';

import { appView } from '../src/ui/app';
import { Scope } from '../src/ui/dom';
import { closeEmojiPicker, emojiPickerOpen, insertAtCaret, openEmojiPicker, recentEmoji, rememberEmoji } from '../src/ui/emoji';
import { CATEGORIES, EMOJI, searchEmoji } from '../src/ui/emoji-data';
import { fakeCalls } from './helpers';

function chatShell() {
  const { chat, feed, calls, sent } = fakeCalls();
  feed(':me!u@h JOIN #rust', ':srv 353 me = #rust :@op me', ':srv 366 me #rust :End', '@msgid=m1 :op!u@h PRIVMSG #rust :hello');
  chat.select('#rust');
  const scope = new Scope();
  const el = appView(scope, { chat, calls, network: 'Test', canUpload: () => true, uploadTarget: () => null, logout: () => undefined });
  document.body.replaceChildren(el);
  return { el, scope, sent };
}

const picker = () => document.querySelector<HTMLElement>('.emoji-picker');
const emojiButton = (char: string) => picker()?.querySelector<HTMLButtonElement>(`button.emoji[data-emoji="${char}"]`);

afterEach(() => {
  closeEmojiPicker();
  localStorage.clear();
});

describe('emoji data', () => {
  it('has unique entries with names in every category', () => {
    const all = CATEGORIES.flatMap((c) => EMOJI[c]);
    expect(all.length).toBeGreaterThan(300);
    expect(new Set(all.map((e) => e.char)).size).toBe(all.length);
    for (const e of all) {
      expect(e.char).not.toBe('');
      expect(e.en).not.toBe('');
      expect(e.de).not.toBe('');
    }
  });

  it('searches English and German names', () => {
    expect(searchEmoji('thumbs up').map((e) => e.char)).toContain('👍');
    expect(searchEmoji('Herz').map((e) => e.char)).toContain('❤️');
    expect(searchEmoji('  ')).toEqual([]);
  });
});

describe('recently used emoji', () => {
  it('keeps the newest first, without duplicates', () => {
    rememberEmoji('👍');
    rememberEmoji('🎉');
    rememberEmoji('👍');
    expect(recentEmoji()).toEqual(['👍', '🎉']);
  });

  it('ignores damaged storage', () => {
    localStorage.setItem('ferrix.emoji.recent', '{"x":1}');
    expect(recentEmoji()).toEqual([]);
    localStorage.setItem('ferrix.emoji.recent', '[1, "😀", "' + 'x'.repeat(100) + '"]');
    expect(recentEmoji()).toEqual(['😀']);
  });
});

describe('insertAtCaret', () => {
  it('replaces the selection and moves the caret behind the insert', () => {
    const input = document.createElement('textarea');
    input.value = 'hello world';
    input.setSelectionRange(6, 11);
    insertAtCaret(input, '🌍');
    expect(input.value).toBe('hello 🌍');
    expect(input.selectionStart).toBe(6 + '🌍'.length);
  });
});

describe('composer emoji picker', () => {
  it('inserts the picked emoji at the caret and closes', () => {
    const { el, scope } = chatShell();
    const input = el.querySelector<HTMLTextAreaElement>('.composer textarea');
    const button = el.querySelector<HTMLButtonElement>('.composer .emoji-button');
    if (!input || !button) throw new Error('composer missing');
    input.value = 'hi !';
    input.setSelectionRange(3, 3);
    button.click();
    expect(picker()).not.toBeNull();
    expect(button.getAttribute('aria-expanded')).toBe('true');
    emojiButton('👋')?.click();
    expect(input.value).toBe('hi 👋!');
    expect(picker()).toBeNull();
    expect(button.getAttribute('aria-expanded')).toBe('false');
    expect(el.querySelector('.composer')?.classList.contains('has-text')).toBe(true);
    // The pick is remembered and shown first next time.
    button.click();
    expect(picker()?.querySelector('[data-category="recent"] button.emoji')?.textContent).toBe('👋');
    scope.dispose();
    expect(emojiPickerOpen()).toBe(false);
  });

  it('keeps the picker open on shift+click and closes on Escape', () => {
    const { el, scope } = chatShell();
    const input = el.querySelector<HTMLTextAreaElement>('.composer textarea');
    el.querySelector<HTMLButtonElement>('.composer .emoji-button')?.click();
    emojiButton('🔥')?.dispatchEvent(new MouseEvent('click', { bubbles: true, shiftKey: true }));
    emojiButton('🚀')?.dispatchEvent(new MouseEvent('click', { bubbles: true, shiftKey: true }));
    expect(input?.value).toBe('🔥🚀');
    expect(picker()).not.toBeNull();
    picker()?.querySelector('input')?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(picker()).toBeNull();
    scope.dispose();
  });

  it('filters by search and picks the first hit with Enter', () => {
    const { el, scope } = chatShell();
    const input = el.querySelector<HTMLTextAreaElement>('.composer textarea');
    el.querySelector<HTMLButtonElement>('.composer .emoji-button')?.click();
    const search = picker()?.querySelector<HTMLInputElement>('input.emoji-search');
    if (!search) throw new Error('no search');
    search.value = 'pizza';
    search.dispatchEvent(new Event('input'));
    expect([...(picker()?.querySelectorAll('button.emoji') ?? [])].map((b) => b.textContent)).toEqual(['🍕']);
    search.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    expect(input?.value).toBe('🍕');
    scope.dispose();
  });

  it('closes on a click outside', () => {
    const { el, scope } = chatShell();
    el.querySelector<HTMLButtonElement>('.composer .emoji-button')?.click();
    el.querySelector('.lines')?.dispatchEvent(new Event('pointerdown', { bubbles: true }));
    expect(picker()).toBeNull();
    scope.dispose();
  });

  it('has no accessibility audit errors while open', () => {
    const { el, scope } = chatShell();
    el.querySelector<HTMLButtonElement>('.composer .emoji-button')?.click();
    const errors = auditA11y(document.body).findings.filter((f) => f.severity === 'error').map((f) => `${f.rule}: ${f.message}`);
    expect(errors).toEqual([]);
    scope.dispose();
  });
});

describe('reaction picker', () => {
  it('reacts with any emoji from the full picker', () => {
    const { el, scope, sent } = chatShell();
    const more = [...el.querySelectorAll<HTMLButtonElement>('.palette button')].find((b) => b.getAttribute('aria-haspopup') === 'dialog');
    if (!more) throw new Error('no "more reactions" button');
    more.click();
    emojiButton('🦀')?.click();
    expect(sent.some((line) => line.includes('+draft/react=🦀') && line.includes('TAGMSG #rust'))).toBe(true);
    expect(picker()).toBeNull();
    scope.dispose();
  });
});

describe('emoji picker keyboard', () => {
  it('keeps the visual column when ArrowDown crosses into the next section', () => {
    rememberEmoji('👍');
    const anchor = document.createElement('button');
    document.body.replaceChildren(anchor);
    openEmojiPicker(anchor, () => undefined);
    const grids = [...(picker()?.querySelectorAll<HTMLElement>('.emoji-grid') ?? [])].map((g) => [...g.querySelectorAll<HTMLButtonElement>('button.emoji')]);
    const [recent, first] = grids;
    if (!recent?.[0] || !first?.[1]) throw new Error('picker sections missing');
    expect(recent).toHaveLength(1);
    // From the only recent emoji (column 0) down to column 0 of the next
    // section, not eight buttons on.
    recent[0].focus();
    recent[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
    expect(document.activeElement).toBe(first[0]);
    // Column 1 of the first row goes up to the recent row's last button.
    first[1].focus();
    first[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true }));
    expect(document.activeElement).toBe(recent[0]);
  });
});
