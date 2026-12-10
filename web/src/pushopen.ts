/**
 * Conversations to open for clicked push notifications. A target waits
 * until a client has finished its welcome burst (`376`/`422`), so a login
 * that fails first, and the retry after it, still open the clicked
 * conversation.
 */
export class PushOpener {
  private pending: string | null;
  private open: ((target: string) => void) | null = null;

  constructor(initial: string | null = null) {
    this.pending = initial;
  }

  /** A notification was clicked: open `target` now, or once ready. */
  request(target: string): void {
    if (this.open) this.open(target);
    else this.pending = target;
  }

  /** A client is welcomed: open the waiting target (if any) and every
   * later one through `open`. */
  ready(open: (target: string) => void): void {
    this.open = open;
    const target = this.pending;
    this.pending = null;
    if (target) open(target);
  }

  /** The client lost its connection: later targets wait for the next
   * welcome (a channel JOIN sent now would be lost). */
  unready(): void {
    this.open = null;
  }

  /** The waiting target, if any. */
  get waiting(): string | null {
    return this.pending;
  }
}

/** A conversation name from a notification or the address bar, or null
 * when it cannot be one: empty, too long, or with spaces, commas, control
 * characters (line breaks included) or a leading `:`. */
export function validTarget(value: unknown): string | null {
  if (typeof value !== 'string' || !value || value.length > 200) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0020\u007f,]/.test(value) || value.startsWith(':')) return null;
  return value;
}
