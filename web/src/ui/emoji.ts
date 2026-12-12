/**
 * The emoji picker: a popover with search (English and German names),
 * category tabs and recently used emoji, opened from the composer (insert
 * into the message) or from a message's reaction bar (react with any
 * emoji). Fixed-positioned on <body> so the scrolling message list cannot
 * clip it. Shift+click picks without closing.
 */

import { i18n, t } from '../i18n';
import { CATEGORIES, CATEGORY_ICON, EMOJI, type Emoji, type EmojiCategory, emojiInfo, searchEmoji } from './emoji-data';
import { type Scope, h } from './dom';

const RECENT_KEY = 'ferrix.emoji.recent';
const MAX_RECENT = 24;
const COLUMNS = 8;

/** Recently picked emoji, newest first. */
export function recentEmoji(): string[] {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(RECENT_KEY) ?? '[]');
    if (!Array.isArray(raw)) return [];
    return raw.filter((e): e is string => typeof e === 'string' && e.length > 0 && e.length <= 16).slice(0, MAX_RECENT);
  } catch {
    return [];
  }
}

export function rememberEmoji(emoji: string): void {
  const list = [emoji, ...recentEmoji().filter((e) => e !== emoji)].slice(0, MAX_RECENT);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(list));
  } catch {
    // Storage full or blocked: recents are a convenience only.
  }
}

/** Insert `text` at the caret of `input`, replacing any selection. */
export function insertAtCaret(input: HTMLTextAreaElement | HTMLInputElement, text: string): void {
  const start = input.selectionStart ?? input.value.length;
  const end = input.selectionEnd ?? start;
  input.value = input.value.slice(0, start) + text + input.value.slice(end);
  const caret = start + text.length;
  input.setSelectionRange(caret, caret);
  // Let the composer update its height, send button and typing state.
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

let closeOpen: (() => void) | null = null;

/** Close the picker if one is open. */
export function closeEmojiPicker(): void {
  closeOpen?.();
}

/** Open the picker next to `anchor`. Returns a function that closes it. */
export function openEmojiPicker(anchor: HTMLElement, onPick: (emoji: string, keepOpen: boolean) => void, scope?: Scope, restoreFocus?: () => void): () => void {
  closeOpen?.();

  const search = h('input', { type: 'search', class: 'emoji-search', placeholder: t('emoji.search'), 'aria-label': t('emoji.search'), autocomplete: 'off', spellcheck: 'false' });
  const list = h('div', { class: 'emoji-list' });
  const tabs = h('div', { class: 'emoji-tabs', role: 'toolbar', 'aria-label': t('emoji.categories') });
  const picker = h('div', { class: 'emoji-picker', role: 'dialog', 'aria-label': t('emoji.picker') }, search, tabs, list);

  const button = (e: Emoji | string) => {
    const char = typeof e === 'string' ? e : e.char;
    const info = typeof e === 'string' ? emojiInfo(e) : e;
    const name = info ? (i18n.$locale.peek() === 'de' ? info.de : info.en) : char;
    return h('button', { type: 'button', class: 'emoji', title: name, 'aria-label': name, 'data-emoji': char }, char);
  };
  const section = (id: string, title: string, items: (Emoji | string)[]) =>
    h('section', { class: 'emoji-section', 'data-category': id }, h('p', { class: 'emoji-heading', id: `emoji-h-${id}` }, title), h('div', { class: 'emoji-grid', role: 'group', 'aria-labelledby': `emoji-h-${id}` }, ...items.map(button)));

  const showAll = () => {
    const recent = recentEmoji();
    list.replaceChildren(
      ...(recent.length ? [section('recent', t('emoji.cat.recent'), recent)] : []),
      ...CATEGORIES.map((cat) => section(cat, t(`emoji.cat.${cat}`), EMOJI[cat])),
    );
  };
  const showSearch = (query: string) => {
    const found = searchEmoji(query);
    list.replaceChildren(found.length ? section('results', t('emoji.results'), found) : h('p', { class: 'muted emoji-empty' }, t('emoji.none')));
  };
  showAll();

  for (const cat of CATEGORIES) {
    tabs.append(
      h('button', {
        type: 'button',
        title: t(`emoji.cat.${cat}`),
        'aria-label': t(`emoji.cat.${cat}`),
        onclick: () => {
          if (search.value) {
            search.value = '';
            showAll();
          }
          list.querySelector(`[data-category="${cat satisfies EmojiCategory}"]`)?.scrollIntoView({ block: 'start' });
        },
      }, CATEGORY_ICON[cat]),
    );
  }

  search.addEventListener('input', () => (search.value.trim() ? showSearch(search.value) : showAll()));

  const pick = (char: string, keepOpen: boolean) => {
    rememberEmoji(char);
    onPick(char, keepOpen);
    if (!keepOpen) close();
  };
  list.addEventListener('click', (e) => {
    const target = (e.target as Element | null)?.closest<HTMLElement>('button.emoji');
    const char = target?.dataset.emoji;
    if (char) pick(char, e.shiftKey);
  });

  // Arrow keys move through the grid; Enter in the search picks the first hit.
  picker.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      close();
      return;
    }
    const buttons = [...list.querySelectorAll<HTMLButtonElement>('button.emoji')];
    if (e.target === search) {
      if (e.key === 'Enter') {
        e.preventDefault();
        const first = buttons[0]?.dataset.emoji;
        if (first && search.value.trim()) pick(first, e.shiftKey);
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        buttons[0]?.focus();
      }
      return;
    }
    const index = buttons.indexOf(e.target as HTMLButtonElement);
    if (index === -1) return;
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const next = index + (e.key === 'ArrowRight' ? 1 : -1);
      if (next < 0) search.focus();
      else buttons[Math.min(next, buttons.length - 1)]?.focus();
      return;
    }
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    // Up and down keep the visual column, each section being its own grid
    // (a short section ends its last row early).
    const grids = [...list.querySelectorAll<HTMLElement>('.emoji-grid')].map((g) => [...g.querySelectorAll<HTMLButtonElement>('button.emoji')]);
    const at = grids.findIndex((g) => g.includes(e.target as HTMLButtonElement));
    const grid = grids[at];
    if (!grid) return;
    const local = grid.indexOf(e.target as HTMLButtonElement);
    const row = Math.floor(local / COLUMNS);
    const col = local % COLUMNS;
    if (e.key === 'ArrowDown') {
      if ((row + 1) * COLUMNS < grid.length) grid[Math.min((row + 1) * COLUMNS + col, grid.length - 1)]?.focus();
      else {
        const below = grids[at + 1];
        if (below?.length) below[Math.min(col, below.length - 1)]?.focus();
      }
      return;
    }
    if (row > 0) {
      grid[(row - 1) * COLUMNS + col]?.focus();
      return;
    }
    const above = grids[at - 1];
    if (!above?.length) {
      search.focus();
      return;
    }
    const lastRow = Math.floor((above.length - 1) / COLUMNS) * COLUMNS;
    above[Math.min(lastRow + col, above.length - 1)]?.focus();
  });

  const place = () => {
    const rect = anchor.getBoundingClientRect();
    const width = Math.min(340, window.innerWidth - 16);
    const height = Math.min(380, window.innerHeight - 16);
    const above = rect.top > height + 12 || rect.top > window.innerHeight - rect.bottom;
    picker.style.width = `${width}px`;
    picker.style.maxHeight = `${height}px`;
    picker.style.left = `${Math.max(8, Math.min(rect.right - width, window.innerWidth - width - 8))}px`;
    if (above) {
      picker.style.top = '';
      picker.style.bottom = `${Math.max(8, Math.min(window.innerHeight - rect.top + 6, window.innerHeight - height - 8))}px`;
    } else {
      picker.style.bottom = '';
      picker.style.top = `${Math.max(8, Math.min(rect.bottom + 6, window.innerHeight - height - 8))}px`;
    }
  };

  const outside = (e: Event) => {
    const target = e.target as Node | null;
    if (target && !picker.contains(target) && !anchor.contains(target)) close();
  };
  let open = true;
  let release: (() => void) | undefined;
  function close() {
    if (!open) return;
    open = false;
    const hadFocus = picker.contains(document.activeElement);
    picker.remove();
    anchor.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
    window.removeEventListener('resize', close);
    if (closeOpen === close) closeOpen = null;
    // The pane no longer needs to close it (nor keep its tree alive).
    release?.();
    // Focus goes back where the caller says (a control that is current and
    // visible), else to the button that opened it if that can still take it.
    if (!hadFocus) return;
    if (restoreFocus) restoreFocus();
    else if (anchor.isConnected && !anchor.closest('[hidden]')) anchor.focus();
  }

  document.body.append(picker);
  place();
  anchor.setAttribute('aria-expanded', 'true');
  document.addEventListener('pointerdown', outside, true);
  window.addEventListener('resize', close);
  release = scope?.onCleanup(close);
  closeOpen = close;
  search.focus();
  return close;
}

/** Whether a picker is open (for tests and toggling). */
export function emojiPickerOpen(): boolean {
  return closeOpen !== null;
}
