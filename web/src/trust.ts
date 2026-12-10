/**
 * Which origins the client may load media from on its own. Anything else
 * (an image link in a message, a profile's avatar on another site) would
 * tell that site the reader's IP address, which the server's cloaking
 * otherwise hides; such media load only when the reader asks for it.
 */

const trusted = new Set<string>();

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

/** Whether `url` may be fetched without the reader asking. */
export function isTrustedUrl(url: string): boolean {
  if (trusted.size === 0) setTrustedOrigins();
  try {
    return trusted.has(new URL(url).origin);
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
