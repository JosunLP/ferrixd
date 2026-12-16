/**
 * Render message text as DOM nodes (never HTML): mIRC formatting codes
 * (bold, italic, underline, strikethrough, monospace, the 16 base colours),
 * optional Markdown (see markdown.ts), clickable links, and inline previews
 * for image/audio/video links — end-to-end encrypted uploads are fetched
 * and decrypted in the browser.
 */

import { type EncryptedLink, openEncrypted, parseEncryptedLink, saveFile } from '../filecrypt';
import { t } from '../i18n';
import { hostOf, mayAutoload } from '../trust';
import type { VoiceMeta } from '../voice';
import { type Scope, h, icon } from './dom';
import { type Block, type Inline, MAX_MARKDOWN, blocksText, findLinks, hasMarkdown, parseMarkdown, plainText } from './markdown';
import { voicePlayer } from './voice';


interface Style {
  bold: boolean;
  italic: boolean;
  underline: boolean;
  strike: boolean;
  mono: boolean;
  fg: number | null;
  bg: number | null;
}

const plain = (): Style => ({ bold: false, italic: false, underline: false, strike: false, mono: false, fg: null, bg: null });

type Run = { text: string; style: Style };

/** Split text into styled runs. */
export function styleRuns(text: string): Run[] {
  return styleRunsFrom(text, plain()).runs;
}

/** Apply the mIRC colour code whose digits start `rest` to `style`;
 * returns how many characters of `rest` it takes. */
function colour(style: Style, rest: string): number {
  const m = /^(\d{1,2})(?:,(\d{1,2}))?/.exec(rest);
  if (!m) {
    style.fg = null;
    style.bg = null;
    return 0;
  }
  // 0–15 are the base colours we style; 99 means "default", and the
  // extended 16–98 palette is shown as default too.
  const base = (code: string) => (Number(code) <= 15 ? Number(code) : null);
  style.fg = base(m[1] ?? '');
  if (m[2] !== undefined) style.bg = base(m[2]);
  return m[0].length;
}

/** Apply a hex colour code (\x04RRGGBB[,RRGGBB]) whose digits start
 * `rest` to `style`: its code is not shown, and it replaces the colours it
 * sets (bare, both), though it is drawn as the default (only the 16 base
 * colours are styled). Returns how many characters of `rest` it takes. */
function hexColour(style: Style, rest: string): number {
  const m = /^([0-9a-fA-F]{6})(?:,([0-9a-fA-F]{6}))?/.exec(rest);
  style.fg = null;
  if (!m || m[2] !== undefined) style.bg = null;
  return m ? m[0].length : 0;
}

/** Split text into styled runs, starting in `initial` (not changed); also
 * returns the style in effect at the end, so formatting can carry on
 * across the pieces of a Markdown message. */
export function styleRunsFrom(text: string, initial: Style): { runs: Run[]; style: Style } {
  const runs: Run[] = [];
  let style = { ...initial };
  let buf = '';
  const flush = () => {
    if (buf) runs.push({ text: buf, style: { ...style } });
    buf = '';
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    switch (c) {
      case '\x02':
        flush();
        style.bold = !style.bold;
        break;
      case '\x1d':
        flush();
        style.italic = !style.italic;
        break;
      case '\x1f':
        flush();
        style.underline = !style.underline;
        break;
      case '\x1e':
        flush();
        style.strike = !style.strike;
        break;
      case '\x11':
        flush();
        style.mono = !style.mono;
        break;
      case '\x0f':
        flush();
        style = plain();
        break;
      case '\x16':
        flush();
        [style.fg, style.bg] = [style.bg, style.fg];
        break;
      case '\x04':
        flush();
        i += hexColour(style, text.slice(i + 1));
        break;
      case '\x03':
        flush();
        i += colour(style, text.slice(i + 1));
        break;
      default:
        buf += c;
    }
  }
  flush();
  return { runs, style };
}

function styled(text: string, style: Style): Node {
  const classes = [
    style.bold && 'b',
    style.italic && 'i',
    style.underline && 'u',
    style.strike && 's',
    style.mono && 'mono',
    style.fg !== null && `fg${style.fg}`,
    style.bg !== null && `bg${style.bg}`,
  ].filter(Boolean);
  return classes.length ? h('span', { class: classes.join(' ') }, text) : document.createTextNode(text);
}

const linkAttrs = (href: string) => ({ href, target: '_blank', rel: 'noopener noreferrer nofollow' });

/** Message text → nodes, with links; with `markdown`, also Markdown. */
export function renderText(text: string, markdown = false): Node[] {
  if (markdown && text.length <= MAX_MARKDOWN && hasMarkdown(text)) return renderMarkdown(text);
  const out: Node[] = [];
  for (const run of styleRuns(text)) {
    let last = 0;
    // The same links Markdown finds (see bareLinkAt): what is a link does
    // not depend on the Markdown setting.
    for (const link of findLinks(run.text)) {
      if (link.index > last) out.push(styled(run.text.slice(last, link.index), run.style));
      out.push(h('a', linkAttrs(link.href), link.text));
      last = link.index + link.text.length;
    }
    if (last < run.text.length) out.push(styled(run.text.slice(last), run.style));
  }
  return out;
}

/** Message text as one plain line for a preview (a quoted reply, a
 * notification): without mIRC codes and, with `markdown`, without its
 * markers; newlines become spaces. At most `max` characters. */
export function previewText(text: string, markdown = false, max = 140): string {
  // The whole message is parsed (up to the Markdown limit) before cutting:
  // a cut first could split a link and show its raw markers.
  const head = markdown && text.length <= MAX_MARKDOWN ? text : text.slice(0, Math.max(max * 4, 400));
  const md = markdown && hasMarkdown(head) ? blocksText(parseMarkdown(head)) : head;
  const plainLine = styleRuns(md)
    .map((run) => run.text)
    .join('')
    .replace(/\s+/g, ' ')
    .trim();
  return plainLine.length > max ? `${plainLine.slice(0, max - 1)}…` : plainLine;
}

/** Markdown → nodes. Built with createElement and text nodes only: the
 * tree holds no HTML, and every link target was checked to be http(s). */
export function renderMarkdown(text: string): Node[] {
  // mIRC codes run through the whole message in reading order.
  let state = plain();
  const runs = (value: string): Node[] => {
    const result = styleRunsFrom(value, state);
    state = result.style;
    return result.runs.map((run) => styled(run.text, run.style));
  };
  const inline = (nodes: Inline[]): Node[] => nodes.flatMap(inlineNode);
  const inlineNode = (node: Inline): Node[] => {
    switch (node.t) {
      case 'text':
        return runs(node.v);
      case 'code':
        return [h('code', { class: 'md-code' }, ...runs(node.v))];
      case 'strong':
        return [h('strong', {}, ...inline(node.c))];
      case 'em':
        return [h('em', {}, ...inline(node.c))];
      case 'del':
        return [h('del', {}, ...inline(node.c))];
      case 'mark':
        return [h('mark', { class: 'md-mark' }, ...inline(node.c))];
      case 'sub':
        return [h('sub', {}, ...inline(node.c))];
      case 'sup':
        return [h('sup', {}, ...inline(node.c))];
      case 'fnref':
        // No link: anchors would collide between messages.
        return [h('sup', { class: 'md-fnref' }, `[${node.n}]`)];
      case 'url':
        return [h('a', linkAttrs(node.href), node.v ?? node.href)];
      case 'link': {
        const label = inline(node.c);
        // A label can claim to be any site: name the real one beside it.
        const host = plainText(node.c) === node.href ? null : h('span', { class: 'md-host' }, ` (${hostOf(node.href)})`);
        // A title is shown on hover, above the real address.
        return [h('a', { ...linkAttrs(node.href), title: node.title ? `${node.title}\n${node.href}` : node.href }, ...label), ...(host ? [host] : [])];
      }
      case 'image':
        // Never loaded here: the preview row below the message handles
        // media (external images only on request).
        // The alt text goes through the mIRC state like any other text.
        // Alt text can claim any site too: the real host goes beside it.
        return [
          h(
            'a',
            { ...linkAttrs(node.href), title: node.title ? `${node.title}\n${node.href}` : node.href, class: 'md-image' },
            icon('link'),
            ...(node.alt ? runs(node.alt) : [document.createTextNode(hostOf(node.href))]),
          ),
          ...(node.alt ? [h('span', { class: 'md-host' }, ` (${hostOf(node.href)})`)] : []),
        ];
    }
  };
  const block = (node: Block): Node => {
    switch (node.t) {
      case 'para':
        return h('p', { class: 'md-p' }, ...inline(node.c));
      case 'heading':
        // Not real <h1>–<h6>: a message must not add to the page's outline.
        return h('p', { class: `md-h md-h${Math.min(node.level, 6)}`, role: 'heading', 'aria-level': String(Math.min(node.level + 2, 6)) }, ...inline(node.c));
      case 'code':
        return h('pre', { class: 'md-pre', tabindex: '0' }, h('code', {}, ...runs(node.v)));
      case 'quote':
        return h('blockquote', { class: 'md-quote' }, ...node.c.map(block));
      case 'hr':
        return h('hr', { class: 'md-hr' });
      case 'list': {
        const items = node.items.map((item) => {
          const li = h('li', item.checked === null ? {} : { class: 'md-task' });
          if (item.checked !== null) {
            li.append(h('input', { type: 'checkbox', disabled: true, checked: item.checked, tabindex: '-1', 'aria-label': item.checked ? t('chat.taskDone') : t('chat.taskOpen') }));
          }
          // An item's first paragraph stays inline (a tight list); later
          // blocks (more paragraphs, nested lists, code) follow it.
          item.c.forEach((child, index) => {
            if (index === 0 && child.t === 'para') li.append(...inline(child.c));
            else li.append(block(child));
          });
          return li;
        });
        return node.ordered ? h('ol', { class: 'md-list', start: node.start }, ...items) : h('ul', { class: 'md-list' }, ...items);
      }
      case 'table': {
        const cell = (tag: 'th' | 'td', content: Inline[], column: number) => {
          const align = node.align[column];
          return h(tag, align ? { class: `md-${align}` } : {}, ...inline(content));
        };
        return h(
          'div',
          { class: 'md-table-wrap', tabindex: '0' },
          h(
            'table',
            { class: 'md-table' },
            h('thead', {}, h('tr', {}, ...node.head.map((c, n) => cell('th', c, n)))),
            h('tbody', {}, ...node.rows.map((row) => h('tr', {}, ...row.map((c, n) => cell('td', c, n))))),
          ),
        );
      }
      case 'deflist':
        return h(
          'dl',
          { class: 'md-dl' },
          ...node.items.flatMap((item) => [h('dt', {}, ...inline(item.term)), ...item.defs.map((def) => h('dd', {}, ...blockContent(def)))]),
        );
      case 'footnotes':
        return h(
          'ol',
          { class: 'md-footnotes', 'aria-label': t('chat.footnotes') },
          ...node.items.map((item) => h('li', { value: String(item.n) }, ...blockContent(item.c))),
        );
    }
  };
  /** Blocks inside an item: a leading paragraph stays inline. */
  const blockContent = (blocks: Block[]): Node[] =>
    blocks.flatMap((child, index) => (index === 0 && child.t === 'para' ? inline(child.c) : [block(child)]));
  const blocks = parseMarkdown(text);
  // A one-paragraph message stays inline, like plain text.
  const [only] = blocks;
  if (blocks.length === 1 && only?.t === 'para') return inline(only.c);
  return blocks.map(block);
}

export type MediaKind = 'image' | 'audio' | 'video';

/** The kind of media a URL points at: for an encrypted upload, the kind
 * its link names; otherwise judged by the file extension. */
export function mediaKind(url: string): MediaKind | null {
  const encrypted = parseEncryptedLink(url);
  if (encrypted) return encrypted.kind === 'file' ? null : encrypted.kind;
  let path: string;
  try {
    path = new URL(url).pathname.toLowerCase();
  } catch {
    return null;
  }
  if (/\.(png|jpe?g|gif|webp|avif)$/.test(path)) return 'image';
  if (/\.(ogg|opus|oga|mp3|m4a|wav)$/.test(path) || /voice-[^/]*\.webm$/.test(path)) return 'audio';
  if (/\.(mp4|webm|mov)$/.test(path)) return 'video';
  return null;
}

/** Run `load` once `el` scrolls into view (at once without an observer).
 * The observer goes with `scope` (the pane showing `el`) if it is disposed
 * first. */
function whenVisible(el: HTMLElement, load: () => void, scope?: Scope): void {
  if (typeof IntersectionObserver === 'undefined') {
    load();
    return;
  }
  // The scope's clean-up holds the observer only while it still waits:
  // once it fired, the observer (and the preview it loads) can go. Both
  // live in `waiting` alone, and the clean-up is made in another function,
  // so its closure cannot keep this one's variables alive.
  const waiting: Waiting = { observer: null, load };
  waiting.observer = new IntersectionObserver((entries) => {
    if (!entries.some((e) => e.isIntersecting)) return;
    const run = waiting.load;
    waiting.observer?.disconnect();
    waiting.observer = null;
    waiting.load = null;
    run?.();
  }, { rootMargin: '200px' });
  waiting.observer.observe(el);
  if (scope) scope.onCleanup(disconnectLater(waiting));
}

interface Waiting {
  observer: IntersectionObserver | null;
  load: (() => void) | null;
}

/** The pane's clean-up for a lazy preview: it sees only `waiting`. */
function disconnectLater(waiting: Waiting): () => void {
  return () => {
    waiting.observer?.disconnect();
    waiting.observer = null;
    waiting.load = null;
  };
}

/** Decrypt an encrypted image into `img` when it becomes visible. */
function encryptedImage(url: string, link: EncryptedLink, scope?: Scope): HTMLElement {
  const img = h('img', { alt: t('media.encryptedImage'), decoding: 'async' });
  const anchor = h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'preview encrypted loading', title: t('media.encrypted') }, img);
  whenVisible(anchor, () => {
    openEncrypted(link)
      .then((file) => {
        // Only a raster image type survives decryption as one (see safeType).
        if (!file.blob.type.startsWith('image/')) throw new Error('not an image');
        img.src = file.objectUrl;
        anchor.classList.remove('loading');
      })
      .catch(() => anchor.replaceWith(failed()));
  }, scope);
  return anchor;
}

/** A video that is decrypted when asked for. */
function encryptedVideo(link: EncryptedLink): HTMLElement {
  const button = h('button', { type: 'button', class: 'encrypted-file' }, icon('play'), t('media.loadVideo'));
  const box = h('div', { class: 'preview encrypted' }, button);
  button.addEventListener('click', () => {
    button.disabled = true;
    openEncrypted(link)
      .then((file) => {
        if (!file.blob.type.startsWith('video/')) throw new Error('not a video');
        box.replaceChildren(h('video', { src: file.objectUrl, controls: true, autoplay: true, class: 'preview' }));
      })
      .catch(() => box.replaceWith(failed()));
  });
  return box;
}

/** Any other encrypted file: decrypted and saved under its real name. */
function encryptedFile(link: EncryptedLink): HTMLElement {
  const button = h('button', { type: 'button', class: 'encrypted-file', title: t('media.encrypted') }, icon('lock'), t('media.download'));
  button.addEventListener('click', () => {
    button.disabled = true;
    openEncrypted(link)
      .then((file) => {
        saveFile(file);
        button.replaceChildren(icon('download'), file.name);
        button.disabled = false;
      })
      .catch(() => button.replaceWith(failed()));
  });
  return button;
}

function failed(): HTMLElement {
  return h('span', { class: 'muted small encrypted-failed' }, icon('lock'), t('media.decryptFailed'));
}

/** External URLs whose preview the reader already asked to load. */
export interface PreviewConsent {
  has(url: string): boolean;
  add(url: string): void;
}

/** Inline previews for the media links in `text` (https only). Audio
 * gets the voice player; `voice` is the sender's duration and waveform.
 * `consent` remembers external previews the reader loaded (for this
 * message), so a rebuilt row shows them again without another click. */
export function previews(text: string, voice: VoiceMeta | null = null, scope?: Scope, consent?: PreviewConsent): HTMLElement[] {
  return previewsOf(findLinks(text).map((link) => link.href), voice, scope, consent);
}

/** {@link previews} for URLs already picked out of the text (the link
 * targets of rendered Markdown, without its formatting markers). */
export function previewsOf(urls: Iterable<string>, voice: VoiceMeta | null = null, scope?: Scope, consent?: PreviewConsent): HTMLElement[] {
  const out: HTMLElement[] = [];
  for (const url of urls) {
    if (!url.startsWith('https://') && !sameOrigin(url)) continue;
    const encrypted = parseEncryptedLink(url);
    const preview = previewFor(url, encrypted, voice, scope);
    if (!preview) continue;
    // Media on another site would learn every reader's IP address: those
    // load only on request, unless the reader allows external media.
    out.push(mayAutoload(encrypted ? encrypted.url : url) || consent?.has(url) ? preview() : external(url, preview, consent));
    if (out.length >= 3) break;
  }
  return out;
}

/** Whether `url` is on this page's origin (compared parsed, not as a
 * prefix: `http://host.evil.test` is not `http://host`). */
function sameOrigin(url: string): boolean {
  try {
    return new URL(url).origin === location.origin;
  } catch {
    return false;
  }
}

/** A button that loads an external preview when clicked. */
function external(url: string, preview: () => HTMLElement, consent?: PreviewConsent): HTMLElement {
  const button = h('button', { type: 'button', class: 'encrypted-file external-media', title: url }, icon('download'), t('media.loadExternal', { host: hostOf(url) }));
  button.addEventListener('click', () => {
    consent?.add(url);
    button.replaceWith(preview());
  });
  return button;
}

/** How to build the preview for one media link (null: not media). */
function previewFor(url: string, encrypted: EncryptedLink | null, voice: VoiceMeta | null, scope?: Scope): (() => HTMLElement) | null {
  {
    if (encrypted) {
      if (encrypted.kind === 'image') return () => encryptedImage(url, encrypted, scope);
      if (encrypted.kind === 'audio') return () => voicePlayer(url, voice, () => openEncrypted(encrypted).then((f) => f.objectUrl));
      if (encrypted.kind === 'video') return () => encryptedVideo(encrypted);
      return () => encryptedFile(encrypted);
    }
    const kind = mediaKind(url);
    if (kind === 'image') {
      return () => h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'preview' }, h('img', { src: url, alt: '', loading: 'lazy', referrerpolicy: 'no-referrer' }));
    }
    if (kind === 'audio') return () => voicePlayer(url, voice);
    if (kind === 'video') return () => h('video', { src: url, controls: true, preload: 'metadata', class: 'preview' });
    return null;
  }
}
