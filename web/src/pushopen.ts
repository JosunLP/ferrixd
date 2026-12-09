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

  /** The waiting target, if any. */
  get waiting(): string | null {
    return this.pending;
  }
}
