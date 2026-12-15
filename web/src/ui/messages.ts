/**
 * The message list (incremental rendering, infinite history scroll, read
 * markers, replies, reactions, redaction) and the composer (multiline,
 * replies, typing notifications, uploads, voice messages).
 */

import { signal } from '@bquery/bquery/reactive';

import { t } from '../i18n';
import type { Buffer, Chat, Line } from '../state';
import { isMessage } from '../state';
import { externalMedia } from '../trust';
import { UploadError, upload, type UploadTarget } from '../upload';
import { VOICE_TAG, encodeVoice, voiceMime } from '../voice';
import { Scope, h, icon } from './dom';
import { closeEmojiPicker, insertAtCaret, openEmojiPicker } from './emoji';
import { previewText, previews, previewsOf, renderText } from './format';
import { avatar, openProfileCard } from './profile';
import { startRecording } from './voice';

const QUICK_REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🎉'];
/** Messages by the same nick within this window are grouped. */
const GROUP_MS = 5 * 60 * 1000;

/** Unsent text per buffer: a composer rebuilt (another buffer shown and
 * back, or the whole view after a language change) starts from it. */
const drafts = new WeakMap<Buffer, string>();
/** The open composer of each buffer, to give it a message back that did
 * not go out (the one it was typed in may have closed since). */
const composers = new WeakMap<Buffer, (text: string) => void>();

/** A stable colour slot (0–11) for a nick. */
export function nickColour(nick: string): number {
  let hash = 0;
  for (const c of nick.toLowerCase()) hash = (hash * 31 + c.charCodeAt(0)) >>> 0;
  return hash % 12;
}

function time(ms: number): string {
  return new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

function day(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' });
}

export interface ComposerState {
  replyTo: ReturnType<typeof signal<Line | null>>;
}

export interface MessageContext {
  chat: Chat;
  showEvents: () => boolean;
  /** Whether message text is formatted as Markdown. */
  markdown: () => boolean;
  canUpload: () => boolean;
  uploadTarget: () => UploadTarget | null;
}

function eventText(line: Line): string {
  const p = { nick: line.nick, text: line.text };
  switch (line.kind) {
    case 'join':
      return t('chat.joined', p);
    case 'part':
      return t('chat.parted', p) + (line.text ? ` (${line.text})` : '');
    case 'quit':
      return t('chat.quit', p) + (line.text ? ` (${line.text})` : '');
    case 'kick':
      return t('chat.kicked', p);
    case 'nick':
      return t('chat.nickChange', p);
    case 'topic':
      return t('chat.topicChange', p);
    case 'mode':
      return t('chat.modeChange', p);
    default:
      return line.text;
  }
}

/** Build the message pane for `buffer`. */
export function messagePane(scope: Scope, ctx: MessageContext, buffer: Buffer): HTMLElement {
  const { chat } = ctx;
  const replyTo = signal<Line | null>(null);
  const list = h('ol', { class: 'lines', 'aria-live': 'polite', 'aria-relevant': 'additions' });
  const scroller = h('div', { class: 'scroller', id: 'messages', tabindex: '-1' });
  const older = h('button', { class: 'link', type: 'button', onclick: () => chat.loadOlder(buffer) }, t('chat.loadOlder'));
  const top = h('div', { class: 'history-top' });
  scroller.append(top, list);

  scope.effect(() => {
    const done = buffer.historyDone.value || buffer.kind === 'server';
    top.replaceChildren(done ? h('p', { class: 'muted' }, t('chat.noMore')) : buffer.loadingHistory.value ? h('span', { class: 'spinner', 'aria-hidden': 'true' }) : older);
  });

  // Infinite scroll: load older history when the top comes into view.
  if (typeof IntersectionObserver !== 'undefined') {
    const io = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting) && list.childElementCount > 0) chat.loadOlder(buffer);
    }, { root: scroller, rootMargin: '200px 0px 0px 0px' });
    io.observe(top);
    scope.onCleanup(() => io.disconnect());
  }

  // Each rendered row has its own scope for its effects (avatar, name), so
  // a row that is rendered again or leaves the buffer gives them up.
  const cache = new Map<Line, { el: HTMLElement; sig: string; scope: Scope }>();
  scope.onCleanup(() => {
    for (const entry of cache.values()) entry.scope.dispose();
    cache.clear();
  });
  const byMsgid = (msgid: string) => buffer.lines.peek().find((l) => l.msgid === msgid);
  // External previews a reader asked to load, by message (or row) and URL,
  // for the pane's lifetime: a row rebuilt for a reaction keeps them.
  const loadedExternal = new Set<string>();
  // The message the open reaction picker reacts to.
  let pickerTarget: { msgid: string; close: () => void } | null = null;

  const renderLine = (line: Line, continuation: boolean, markdown: boolean, rowScope: Scope): HTMLElement => {
    if (!isMessage(line.kind)) {
      return h('li', { class: `line event ${line.kind}` }, h('time', { datetime: new Date(line.time).toISOString() }, time(line.time)), h('span', { class: 'text' }, eventText(line)));
    }
    const classes = ['line', line.kind, continuation ? 'cont' : '', line.self ? 'self' : '', line.highlight ? 'highlight' : '', line.voice ? 'voice' : ''].filter(Boolean).join(' ');
    const li = h('li', { class: classes, 'data-key': line.key });
    const gutter = h('div', { class: 'gutter' });
    const content = h('div', { class: 'content' });
    li.append(gutter, content);
    const showProfile = () => openProfileCard(chat, line.nick, { message: () => chat.openQuery(line.nick), ...(line.account ? { account: line.account } : {}) });
    if (line.replyTo) {
      const parent = byMsgid(line.replyTo);
      const jump = () => {
        if (!parent) return;
        const target = list.querySelector<HTMLElement>(`[data-key="${CSS.escape(parent.key)}"]`);
        target?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        target?.classList.add('flash');
        setTimeout(() => target?.classList.remove('flash'), 1600);
      };
      const quoteName = h('strong', { class: parent ? `nick c${nickColour(parent.nick)}` : 'nick' });
      if (parent) rowScope.text(quoteName, () => chat.profiles.displayName(parent.nick));
      content.append(
        h('button', { type: 'button', class: 'quote', onclick: jump }, icon('reply'), parent ? quoteName : null, ' ', h('span', { class: 'quote-text' }, parent ? (parent.redacted ? t('chat.deleted') : parent.voice ? t('voice.message') : previewText(parent.text, markdown)) : '…')),
      );
    }
    if (!continuation || line.replyTo) {
      gutter.append(h('button', { type: 'button', class: 'avatar-button', tabindex: '-1', 'aria-hidden': 'true', onclick: showProfile }, avatar(rowScope, chat, line.nick, 'md')));
      const name = h('button', { class: `nick c${nickColour(line.nick)}`, type: 'button', onclick: showProfile });
      const handle = h('span', { class: 'handle' });
      rowScope.effect(() => {
        const p = chat.profiles.get(line.nick);
        const display = p['display-name']?.trim();
        name.textContent = display || line.nick;
        if (p.color && /^#[0-9a-fA-F]{6}$/.test(p.color)) name.style.setProperty('--nick', p.color);
        else name.style.removeProperty('--nick');
        handle.textContent = display && display !== line.nick ? line.nick : '';
        handle.hidden = !handle.textContent;
      });
      content.append(
        h(
          'div',
          { class: 'head' },
          name,
          handle,
          line.account && !line.self ? h('span', { class: 'verified', title: t('profile.loggedInAs', { account: line.account }) }, icon('check')) : null,
          h('time', { datetime: new Date(line.time).toISOString(), title: new Date(line.time).toLocaleString() }, time(line.time)),
        ),
      );
    } else {
      // Focusable where the row has actions: a continuation row has no
      // other control outside its toolbar, which shows on focus-within.
      const reachable = !!line.msgid && !line.redacted && buffer.kind !== 'server';
      gutter.append(
        h(
          'time',
          { class: 'hover-time', datetime: new Date(line.time).toISOString(), title: new Date(line.time).toLocaleString(), ...(reachable ? { tabindex: '0' } : {}) },
          time(line.time),
        ),
      );
    }
    const body = h('div', { class: 'body' });
    if (line.redacted) {
      body.append(h('em', { class: 'muted' }, t('chat.deleted')));
    } else {
      if (line.kind === 'action') body.append(h('span', { class: 'muted' }, `* ${line.nick} `));
      body.append(...renderText(line.text, markdown));
    }
    content.append(body);
    if (!line.redacted) {
      const consentKey = (url: string) => `${line.msgid ?? line.key}\0${url}`;
      const consent = {
        has: (url: string) => loadedExternal.has(consentKey(url)),
        add: (url: string) => { loadedExternal.add(consentKey(url)); },
      };
      // With Markdown the rendered links are the targets: formatting
      // markers around a URL are not part of it.
      const media = markdown
        ? previewsOf(Array.from(body.querySelectorAll('a[href]'), (a) => a.getAttribute('href') ?? ''), line.voice ?? null, rowScope, consent)
        : previews(line.text, line.voice ?? null, rowScope, consent);
      if (media.length) content.append(h('div', { class: 'media' }, ...media));
      // A voice message's URL is shown by its player.
      if (line.voice && media.some((m) => m.classList.contains('voice-player'))) body.hidden = true;
    }
    const reactions = Object.entries(line.reactions);
    if (reactions.length) {
      content.append(
        h(
          'div',
          { class: 'reactions' },
          ...reactions.map(([emoji, who]) =>
            h(
              'button',
              {
                type: 'button',
                class: `reaction${who.some((n) => chat.client.fold(n) === chat.client.fold(chat.client.nick.peek())) ? ' mine' : ''}`,
                title: who.join(', '),
                onclick: () => line.msgid && chat.react(buffer, line.msgid, emoji),
              },
              h('span', { class: 'emoji' }, emoji),
              h('span', { class: 'count' }, String(who.length)),
            ),
          ),
        ),
      );
    }
    if (line.msgid && !line.redacted && buffer.kind !== 'server') {
      const msgid = line.msgid;
      const actions = h('div', { class: 'actions', role: 'toolbar', 'aria-label': t('chat.react') });
      actions.append(
        h('button', { type: 'button', title: t('chat.reply'), 'aria-label': t('chat.reply'), onclick: () => (replyTo.value = line) }, icon('reply')),
      );
      if (chat.client.has('message-tags')) {
        const palette = h('div', { class: 'palette', hidden: true });
        const toggle = h('button', { type: 'button', class: 'react-toggle', title: t('chat.react'), 'aria-label': t('chat.react'), onclick: () => (palette.hidden = !palette.hidden) }, icon('smile'));
        // Done reacting: close the palette and leave focus on a control that
        // is still visible.
        const done = () => {
          palette.hidden = true;
          focusReactToggle(line.key);
        };
        for (const emoji of QUICK_REACTIONS) {
          palette.append(h('button', { type: 'button', onclick: () => { chat.react(buffer, msgid, emoji); done(); } }, emoji));
        }
        const more = h('button', { type: 'button', title: t('chat.moreReactions'), 'aria-label': t('chat.moreReactions'), 'aria-haspopup': 'dialog', 'aria-expanded': 'false' }, icon('plus'));
        more.addEventListener('click', () => {
          if (more.getAttribute('aria-expanded') === 'true') closeEmojiPicker();
          else {
            const close = openEmojiPicker(more, (emoji, keepOpen) => {
              chat.react(buffer, msgid, emoji);
              // Shift picks several: the palette (and the picker's anchor)
              // stays until the last one.
              if (!keepOpen) done();
            }, scope, () => focusReactToggle(line.key));
            // Bound to the message, not to this row (a reaction echo
            // rebuilds the row): it closes once the message is gone.
            pickerTarget = { msgid, close };
          }
        });
        palette.append(more);
        actions.append(toggle, palette);
      }
      if (line.self && chat.client.has('draft/message-redaction')) {
        actions.append(h('button', { type: 'button', title: t('chat.delete'), 'aria-label': t('chat.delete'), onclick: () => chat.redact(buffer, msgid) }, icon('trash')));
      }
      li.append(actions);
    }
    return li;
  };

  /** Focus the react button of the row now showing the line `key` (an echo
   * may have replaced the row the picker was opened from), showing its
   * toolbar while it has focus. */
  function focusReactToggle(key: string): void {
    const row = [...list.children].find((el): el is HTMLElement => el instanceof HTMLElement && el.dataset.key === key);
    const target = row?.querySelector<HTMLElement>('.actions .react-toggle');
    if (!row || !target) return;
    row.classList.add('show-actions');
    target.focus();
    row.addEventListener('focusout', (e) => {
      if (!row.contains(e.relatedTarget as Node | null)) row.classList.remove('show-actions');
    });
  }

  const atBottom = () => scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 40;
  // Whether the view follows the newest message. Kept from the user's own
  // scrolling, not measured at render time: a pane that is rendered before
  // it is in the layout, or rows that grow after rendering (fonts,
  // previews, voice players), would otherwise leave it stranded mid-way.
  let pinned = true;
  let lastTop = 0;
  // Where the view last was at the bottom or moved down: upward movement
  // counts from there, so many small steps (a slow drag) add up.
  let anchorTop = 0;
  let lastKey: string | undefined;
  // Instant: a smooth scroll would pass through positions that read as
  // the user scrolling up.
  const setTop = (top: number) => {
    if (typeof scroller.scrollTo === 'function') scroller.scrollTo({ top, behavior: 'instant' });
    else scroller.scrollTop = top;
  };
  const toBottom = () => setTop(scroller.scrollHeight);

  scope.effect(() => {
    const lines = buffer.lines.value;
    // The reaction picker's message was redacted or left the buffer: a
    // pick would react to something no longer shown.
    if (pickerTarget) {
      const { msgid, close } = pickerTarget;
      const target = lines.find((l) => l.msgid === msgid);
      if (!target || target.redacted) {
        pickerTarget = null;
        close();
      }
    }
    const showEvents = ctx.showEvents();
    const markdown = ctx.markdown();
    // Rows are rebuilt when the external-media setting changes, so a switch
    // turned off stops previews that have not been fetched yet.
    const external = externalMedia.value;
    const marker = buffer.readMarker.peek();
    const last = lines.at(-1);
    // Sending a message brings the view back to the newest one. Compared by
    // key: a reaction or edit replaces the line object, not the message.
    const ownNew = !!last?.self && last.key !== lastKey;
    lastKey = last?.key;
    const stick = pinned || ownNew || list.childElementCount === 0;
    const firstBefore = list.firstElementChild;
    const prevHeight = scroller.scrollHeight;
    const prevTop = scroller.scrollTop;

    const nodes: HTMLElement[] = [];
    let prev: Line | undefined;
    let markerShown = false;
    for (const line of lines) {
      if (!showEvents && ['join', 'part', 'quit', 'nick'].includes(line.kind)) continue;
      if (!prev || day(prev.time) !== day(line.time)) nodes.push(h('li', { class: 'day', role: 'separator' }, day(line.time)));
      if (!markerShown && marker && prev && prev.time <= marker && line.time > marker && !line.self && isMessage(line.kind)) {
        nodes.push(h('li', { class: 'unread-marker', role: 'separator' }, t('chat.newMessages')));
        markerShown = true;
      }
      const cont = Boolean(prev && isMessage(prev.kind) && isMessage(line.kind) && prev.nick === line.nick && line.time - prev.time < GROUP_MS && !line.replyTo);
      const sig = `${cont}|${markdown}|${external}`;
      let cached = cache.get(line);
      if (!cached || cached.sig !== sig) {
        cached?.scope.dispose();
        const rowScope = new Scope();
        cached = { el: renderLine(line, cont, markdown, rowScope), sig, scope: rowScope };
        cache.set(line, cached);
      }
      nodes.push(cached.el);
      prev = line;
    }
    // Rows of lines that left the buffer (replaced by an echo, trimmed).
    const present = new Set(lines);
    for (const [line, entry] of cache) {
      if (!present.has(line)) {
        entry.scope.dispose();
        cache.delete(line);
      }
    }
    // A focused react button whose row is replaced (its reaction's echo
    // arrives) keeps the focus on the new row, unless the user moved on.
    const focused = document.activeElement;
    const focusedKey = focused instanceof HTMLElement && focused.classList.contains('react-toggle') && list.contains(focused) ? focused.closest<HTMLElement>('li[data-key]')?.dataset.key : undefined;
    list.replaceChildren(...nodes);
    // The focus is lost when the old row left the list (focus fell back
    // to the body); a focus still on the same node needs no restore.
    if (focusedKey && document.activeElement !== focused) focusReactToggle(focusedKey);
    if (stick) {
      pinned = true;
      toBottom();
    } else if (firstBefore && list.firstElementChild !== firstBefore) {
      // History was prepended: keep the visible messages in place.
      setTop(prevTop + (scroller.scrollHeight - prevHeight));
    }
  });

  // Rows that change size, and the pane entering the layout, keep a pinned
  // view at the bottom.
  if (typeof ResizeObserver !== 'undefined') {
    const ro = new ResizeObserver(() => {
      if (pinned) toBottom();
    });
    ro.observe(scroller);
    ro.observe(list);
    scope.onCleanup(() => ro.disconnect());
  }

  scroller.addEventListener('scroll', () => {
    // A hidden or detached pane reports no size: that is no scrolling.
    if (scroller.clientHeight === 0) return;
    // Only scrolling up lets go of the bottom; content added above (older
    // history) moves the position down and keeps the choice.
    const top = scroller.scrollTop;
    if (atBottom()) {
      pinned = true;
      anchorTop = top;
    } else if (top >= lastTop) {
      anchorTop = top;
    } else if (top < anchorTop - 1) {
      pinned = false;
    }
    lastTop = top;
    if (atBottom() && buffer.unread.peek() > 0) chat.markRead(buffer);
  });

  // Typing indicator.
  const typing = h('div', { class: 'typing', 'aria-live': 'polite' });
  scope.text(typing, () => {
    const who = buffer.typing.value;
    if (who.length === 0) return '';
    if (who.length === 1) return t('chat.typingOne', { a: who[0] ?? '' });
    if (who.length === 2) return t('chat.typingTwo', { a: who[0] ?? '', b: who[1] ?? '' });
    return t('chat.typingMany');
  });

  const pane = h('section', { class: 'pane', 'aria-label': buffer.name.peek() }, scroller, typing);
  if (buffer.kind !== 'server') pane.append(composer(scope, ctx, buffer, replyTo));
  return pane;
}

function composer(scope: Scope, ctx: MessageContext, buffer: Buffer, replyTo: ReturnType<typeof signal<Line | null>>): HTMLElement {
  const { chat } = ctx;
  const input = h('textarea', { rows: 1, enterkeyhint: 'send', 'aria-label': t('chat.placeholder', { target: buffer.name.peek() }) });
  scope.attr(input, 'placeholder', () => t('chat.placeholder', { target: buffer.name.value }));
  input.value = drafts.get(buffer) ?? '';
  let closed = false;
  // A message that did not go out (the connection closed while it waited):
  // its text back into this buffer's composer, unless something new is there.
  const restore = (text: string) => {
    if (input.value) return;
    input.value = text;
    form.classList.add('has-text');
    resize();
  };
  composers.set(buffer, restore);
  scope.onCleanup(() => {
    closed = true;
    if (composers.get(buffer) === restore) composers.delete(buffer);
    if (input.value) drafts.set(buffer, input.value);
    else drafts.delete(buffer);
  });
  const busy = signal('');

  const resize = () => {
    input.style.height = 'auto';
    input.style.height = `${Math.min(input.scrollHeight, 160)}px`;
  };
  // To the composer open for the buffer now (this one, or one opened
  // since), else as its draft.
  const unsent = (text: string) => () => {
    const open = composers.get(buffer);
    if (open) open(text);
    else if (!drafts.get(buffer)) drafts.set(buffer, text);
    chat.toast(t('chat.notSent'), 'error');
  };
  const send = () => {
    const text = input.value.replace(/\s+$/, '');
    if (!text.trim()) return;
    const reply = replyTo.peek();
    const parent = reply?.msgid;
    // Cleared first: a command may switch buffers (`/query`, `/msg`), and
    // the composer saves what it still holds as this buffer's draft.
    input.value = '';
    replyTo.value = null;
    form.classList.remove('has-text');
    resize();
    try {
      if (text.startsWith('/') && !text.startsWith('/me ') && !text.startsWith('//')) {
        command(chat, buffer, text.slice(1));
      } else {
        chat.say(buffer, text.startsWith('//') ? text.slice(1) : text, parent, {}, unsent(text));
      }
    } catch (err) {
      // Not sent (a line break in a command, say): give the text back, as
      // this buffer's draft if the command switched away from it already.
      if (closed) drafts.set(buffer, text);
      input.value = text;
      replyTo.value = reply;
      form.classList.add('has-text');
      resize();
      chat.toast(err instanceof Error ? err.message : String(err), 'error');
    }
  };
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      send();
    } else if (e.key === 'Escape') {
      replyTo.value = null;
    }
  });
  input.addEventListener('input', () => {
    form.classList.toggle('has-text', input.value.trim().length > 0);
    resize();
    if (input.value) chat.typing(buffer);
  });

  const doUpload = async (file: Blob, name: string, tags: Record<string, string> = {}) => {
    const target = ctx.uploadTarget();
    if (!target) return;
    busy.value = t('chat.uploading');
    try {
      const url = await upload(target.endpoint, target.auth, file, name);
      chat.say(buffer, url, replyTo.peek()?.msgid, tags, () => chat.toast(t('chat.notSent'), 'error'));
      replyTo.value = null;
    } catch (err) {
      chat.toast(err instanceof UploadError ? err.message : String(err), 'error');
    } finally {
      busy.value = '';
    }
  };

  const fileInput = h('input', { type: 'file', hidden: true, multiple: true, 'aria-label': t('chat.upload'), tabindex: '-1' });
  fileInput.addEventListener('change', () => {
    for (const file of fileInput.files ?? []) void doUpload(file, file.name);
    fileInput.value = '';
  });
  input.addEventListener('paste', (e) => {
    const files = [...(e.clipboardData?.files ?? [])];
    if (files.length && ctx.canUpload()) {
      e.preventDefault();
      for (const file of files) void doUpload(file, file.name || 'pasted.png');
    }
  });

  const attach = h('button', { type: 'button', class: 'icon-button', title: t('chat.upload'), 'aria-label': t('chat.upload'), onclick: () => fileInput.click() }, icon('clip'));
  // Voice messages: the recording bar replaces the composer row while
  // it runs (Escape cancels, Enter sends).
  let activeRecording: { cancel: () => void } | null = null;
  // Set while the microphone permission prompt is open, so a second click
  // cannot start a second (leaked, still-live) recording.
  let starting = false;
  let disposed = false;
  const mic = h('button', { type: 'button', class: 'icon-button', title: t('chat.record'), 'aria-label': t('chat.record') }, icon('mic'));
  mic.addEventListener('click', async () => {
    if (starting || activeRecording) return;
    starting = true;
    try {
      const started = await startRecording({
        send: (recording) => void doUpload(recording.blob, recording.name, { [VOICE_TAG]: encodeVoice(recording.meta) }),
        done: () => {
          activeRecording = null;
          bar?.remove();
          row.hidden = false;
          input.focus();
        },
        error: (message) => chat.toast(message, 'error'),
      });
      if (!started) return;
      if (disposed) {
        started.cancel();
        return;
      }
      activeRecording = started;
      bar = started.el;
      row.hidden = true;
      row.after(bar);
      // The bar's send button takes the focus (the mic button just hid):
      // Enter sends, Escape discards.
      bar.querySelector<HTMLButtonElement>('button.primary')?.focus();
    } finally {
      starting = false;
    }
  });
  let bar: HTMLElement | null = null;
  scope.onCleanup(() => {
    disposed = true;
    activeRecording?.cancel();
  });
  scope.effect(() => {
    const allowed = ctx.canUpload();
    attach.hidden = !allowed;
    mic.hidden = !allowed || voiceMime() === null;
  });

  const emojiButton = h('button', { type: 'button', class: 'icon-button emoji-button', title: t('chat.emoji'), 'aria-label': t('chat.emoji'), 'aria-haspopup': 'dialog', 'aria-expanded': 'false' }, icon('smile'));
  emojiButton.addEventListener('click', () => {
    if (emojiButton.getAttribute('aria-expanded') === 'true') {
      closeEmojiPicker();
      input.focus();
      return;
    }
    // Remember the caret: the picker's search field takes the focus.
    noteCaret();
    openEmojiPicker(emojiButton, (emoji, keepOpen) => {
      // Offsets taken from another draft (keyboard focus can return to it
      // with the picker still open, and edit it) mean nothing.
      if (input.value === caret.draft) input.setSelectionRange(caret.start, caret.end);
      insertAtCaret(input, emoji);
      // Shift+click keeps the picker open: the next emoji goes after this one.
      noteCaret();
      if (!keepOpen) input.focus();
    }, scope);
  });
  // The caret the operator chose last, with the draft it belongs to: kept
  // up to date while the picker is open, so moving the caret (without
  // editing) before picking an emoji puts the emoji there.
  let caret = { start: 0, end: 0, draft: '' };
  function noteCaret(): void {
    const start = input.selectionStart ?? input.value.length;
    caret = { start, end: input.selectionEnd ?? start, draft: input.value };
  }
  for (const type of ['select', 'keyup', 'mouseup', 'input'] as const) input.addEventListener(type, noteCaret);
  const onSelectionChange = () => {
    if (document.activeElement === input) noteCaret();
  };
  document.addEventListener('selectionchange', onSelectionChange);
  scope.onCleanup(() => document.removeEventListener('selectionchange', onSelectionChange));

  const sendButton = h('button', { type: 'button', class: 'icon-button primary', title: t('chat.send'), 'aria-label': t('chat.send'), onclick: send }, icon('send'));

  const replyBanner = h('div', { class: 'reply-banner' });
  scope.effect(() => {
    const line = replyTo.value;
    replyBanner.hidden = !line;
    replyBanner.replaceChildren();
    if (line) {
      replyBanner.append(
        h('span', {}, t('chat.replyingTo', { nick: line.nick }), ': ', h('span', { class: 'muted' }, line.voice ? t('voice.message') : previewText(line.text, ctx.markdown(), 80))),
        h('button', { type: 'button', class: 'icon-button', 'aria-label': t('chat.cancel'), onclick: () => (replyTo.value = null) }, icon('close')),
      );
      input.focus();
    }
  });
  const status = h('div', { class: 'upload-status', 'aria-live': 'polite' });
  scope.text(status, () => busy.value);

  // Drag and drop onto the composer.
  const row = h('div', { class: 'composer-row' }, attach, input, emojiButton, mic, sendButton);
  const form = h('div', { class: 'composer' }, replyBanner, status, row, fileInput);
  form.classList.toggle('has-text', input.value.trim().length > 0);
  // A restored draft of several lines: sized once the composer is laid out.
  if (input.value) requestAnimationFrame(resize);
  form.addEventListener('dragover', (e) => {
    if (ctx.canUpload()) e.preventDefault();
  });
  form.addEventListener('drop', (e) => {
    if (!ctx.canUpload()) return;
    e.preventDefault();
    for (const file of e.dataTransfer?.files ?? []) void doUpload(file, file.name);
  });
  return form;
}

/** Slash commands typed into the composer. */
export function command(chat: Chat, buffer: Buffer, line: string): void {
  const [verb = '', ...rest] = line.split(' ');
  const arg = rest.join(' ');
  switch (verb.toLowerCase()) {
    case 'join':
    case 'j':
      if (rest[0]) chat.join(rest[0], rest[1]);
      break;
    case 'part':
    case 'leave':
      chat.part(buffer, arg);
      break;
    case 'msg':
    case 'query':
      if (rest[0]) {
        chat.openQuery(rest[0]);
        const text = rest.slice(1).join(' ');
        if (text) chat.say(chat.buffer(rest[0], 'query'), text, undefined, {}, () => chat.toast(t('chat.notSent'), 'error'));
      }
      break;
    case 'nick':
      if (rest[0]) chat.client.send('NICK', [rest[0]]);
      break;
    case 'away':
      chat.client.send('AWAY', arg ? [arg] : []);
      break;
    case 'back':
      chat.client.send('AWAY', []);
      break;
    case 'topic':
      chat.client.send('TOPIC', arg ? [buffer.name.peek(), arg] : [buffer.name.peek()]);
      break;
    case 'me':
      chat.say(buffer, `/me ${arg}`, undefined, {}, () => chat.toast(t('chat.notSent'), 'error'));
      break;
    case 'quote':
    case 'raw':
      if (arg) {
        const [cmd = '', ...params] = arg.split(' ');
        const trailing = arg.indexOf(' :');
        if (trailing !== -1) {
          const head = arg.slice(0, trailing).split(' ').slice(1);
          chat.client.send(cmd.toUpperCase(), [...head, arg.slice(trailing + 2)]);
        } else {
          chat.client.send(cmd.toUpperCase(), params);
        }
      }
      break;
    default:
      chat.toast(`/${verb}?`, 'error');
  }
}
