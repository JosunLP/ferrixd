/**
 * Render message text as DOM nodes (never HTML): mIRC formatting codes
 * (bold, italic, underline, strikethrough, monospace, the 16 base colours),
 * clickable links, and inline previews for image/audio/video links.
 */

import type { VoiceMeta } from '../voice';
import { h } from './dom';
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

/** The kind of media a URL points at, judged by its file extension. */
export function mediaKind(url: string): MediaKind | null {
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

/** Inline previews for the media links in `text` (https only). Audio
 * gets the voice player; `voice` is the sender's duration and waveform. */
export function previews(text: string, voice: VoiceMeta | null = null): HTMLElement[] {
  const out: HTMLElement[] = [];
  for (const match of text.matchAll(URL_RE)) {
    const url = match[0];
    if (!url.startsWith('https://') && !url.startsWith(location.origin)) continue;
    const kind = mediaKind(url);
    if (kind === 'image') {
      out.push(
        h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'preview' }, h('img', { src: url, alt: '', loading: 'lazy', referrerpolicy: 'no-referrer' })),
      );
    } else if (kind === 'audio') {
      out.push(voicePlayer(url, voice));
    } else if (kind === 'video') {
      out.push(h('video', { src: url, controls: true, preload: 'metadata', class: 'preview' }));
    }
    if (out.length >= 3) break;
  }
  return out;
}
