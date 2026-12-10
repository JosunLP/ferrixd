/**
 * Render message text as DOM nodes (never HTML): mIRC formatting codes
 * (bold, italic, underline, strikethrough, monospace, the 16 base colours),
 * clickable links, and inline previews for image/audio/video links —
 * end-to-end encrypted uploads are fetched and decrypted in the browser.
 */

import { type EncryptedLink, openEncrypted, parseEncryptedLink, saveFile } from '../filecrypt';
import { t } from '../i18n';
import { hostOf, isTrustedUrl } from '../trust';
import type { VoiceMeta } from '../voice';
import { type Scope, h, icon } from './dom';
import { voicePlayer } from './voice';

const URL_RE = /\bhttps?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]}]/g;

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

/** Split text into styled runs. */
export function styleRuns(text: string): { text: string; style: Style }[] {
  const runs: { text: string; style: Style }[] = [];
  let style = plain();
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
      case '\x03': {
        flush();
        const m = /^(\d{1,2})(?:,(\d{1,2}))?/.exec(text.slice(i + 1));
        if (m) {
          // 0–15 are the base colours we style; 99 means "default", and the
          // extended 16–98 palette is shown as default too.
          const colour = (code: string) => (Number(code) <= 15 ? Number(code) : null);
          style.fg = colour(m[1] ?? '');
          if (m[2] !== undefined) style.bg = colour(m[2]);
          i += m[0].length;
        } else {
          style.fg = null;
          style.bg = null;
        }
        break;
      }
      default:
        buf += c;
    }
  }
  flush();
  return runs;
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

/** Message text → nodes, with links. */
export function renderText(text: string): Node[] {
  const out: Node[] = [];
  for (const run of styleRuns(text)) {
    let last = 0;
    for (const match of run.text.matchAll(URL_RE)) {
      const index = match.index ?? 0;
      if (index > last) out.push(styled(run.text.slice(last, index), run.style));
      out.push(h('a', { href: match[0], target: '_blank', rel: 'noopener noreferrer nofollow' }, match[0]));
      last = index + match[0].length;
    }
    if (last < run.text.length) out.push(styled(run.text.slice(last), run.style));
  }
  return out;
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

/** Inline previews for the media links in `text` (https only). Audio
 * gets the voice player; `voice` is the sender's duration and waveform. */
export function previews(text: string, voice: VoiceMeta | null = null, scope?: Scope): HTMLElement[] {
  const out: HTMLElement[] = [];
  for (const match of text.matchAll(URL_RE)) {
    const url = match[0];
    if (!url.startsWith('https://') && !url.startsWith(location.origin)) continue;
    const encrypted = parseEncryptedLink(url);
    const preview = previewFor(url, encrypted, voice, scope);
    if (!preview) continue;
    // Media on another site would learn every reader's IP address: those
    // load only on request.
    out.push(isTrustedUrl(encrypted ? encrypted.url : url) ? preview() : external(url, preview));
    if (out.length >= 3) break;
  }
  return out;
}

/** A button that loads an external preview when clicked. */
function external(url: string, preview: () => HTMLElement): HTMLElement {
  const button = h('button', { type: 'button', class: 'encrypted-file external-media', title: url }, icon('download'), t('media.loadExternal', { host: hostOf(url) }));
  button.addEventListener('click', () => button.replaceWith(preview()));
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
