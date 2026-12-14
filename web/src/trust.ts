/**
 * Which origins the client may load media from on its own. Anything else
 * (an image link in a message, a profile's avatar on another site) would
 * tell that site the reader's IP address, which the server's cloaking
 * otherwise hides; such media load only when the reader asks for it, or
 * when the reader has turned on {@link externalMedia} in the settings.
 */

import { persistedSignal } from '@bquery/bquery/reactive';

const trusted = new Set<string>();

/** Whether media and avatars from other sites load without asking. Off by
 * default: turning it on tells those sites the reader's IP address. */
export const externalMedia = persistedSignal('ferrix.externalMedia', false);

/** Trust this page's origin and the server's file host. */
export function setTrustedOrigins(filehost?: string): void {
  trusted.clear();
  if (typeof location !== 'undefined') trusted.add(location.origin);
  if (filehost) {
    try {
      trusted.add(new URL(filehost, typeof location !== 'undefined' ? location.href : undefined).origin);
    } catch {
      /* not a URL */
    }
  }
}

/** Whether `url` is on this server or its file host. */
export function isTrustedUrl(url: string): boolean {
  if (trusted.size === 0) setTrustedOrigins();
  try {
    return trusted.has(new URL(url).origin);
  } catch {
    return false;
  }
}

/** Whether `url` may be fetched without the reader asking: it is trusted,
 * or the reader lets media from other sites load. Read inside an effect,
 * it follows the setting. */
export function mayAutoload(url: string): boolean {
  if (isTrustedUrl(url)) return true;
  if (!externalMedia.value) return false;
  try {
    return new URL(url).protocol === 'https:';
  } catch {
    return false;
  }
}

/** The host name of `url`, for "load from …" buttons. */
export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}
