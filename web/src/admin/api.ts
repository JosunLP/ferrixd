/**
 * The admin HTTP API (`crates/ferrixd/src/admin.rs`): a session cookie,
 * `X-Ferrixd-Admin: 1` on every request, and `/api/control` for every
 * `ferrixd ctl` operation.
 */

import type { Json } from './util';

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status = 0,
    /** A change that got no answer in time: it may or may not have been
     * applied (never retried on its own). */
    readonly unconfirmed = false,
  ) {
    super(message);
  }

  get unauthorised(): boolean {
    return this.status === 401;
  }
}

/** A reply that came back after the session it was asked for ended (a
 * logout, or a newer login): its caller must not act on it. */
export class StaleReply extends ApiError {
  constructor() {
    super('your session has ended', 401);
  }
}

/** Called once whenever a request finds the session gone. */
let onUnauthorised: () => void = () => undefined;

export function setUnauthorisedHandler(fn: () => void): void {
  onUnauthorised = fn;
}

/** Called once when a change is refused because another tab replaced the
 * session (409): the tab must be reloaded to act for the newer one. */
let onReplaced: () => void = () => undefined;

export function setReplacedHandler(fn: () => void): void {
  onReplaced = fn;
}

/** Counts sessions: a login and an ended session each start a new one, so a
 * late 401 from a request of an earlier session ends nothing. */
let generation = 0;
/** The server's name for this tab's session (not a secret): sent with
 * every change, so one made after another tab logged in (the cookie is
 * shared) is refused instead of running as that other session. */
let sessionId: string | null = null;
/** The session a login just opened, until the session read that follows
 * it confirms it (see `api`). A cold page load has none and adopts the
 * cookie's session. */
let loginSession: string | null = null;

/** The current session's number: compare it before and after an awaited
 * request to tell whether the session that made it is still the one shown. */
export function sessionGeneration(): number {
  return generation;
}

/** How long a read (`GET`) may take, body included, unless the caller
 * says otherwise: a stalled section load must not keep later ones waiting. */
export const READ_TIMEOUT_MS = 15_000;

/** How long a change may wait for its answer: a stalled one is reported
 * as unconfirmed (it may have been applied), so a bulk action can stop and
 * say so instead of waiting for good. */
export const CHANGE_TIMEOUT_MS = 30_000;

export async function api(method: 'GET' | 'POST', path: string, body?: unknown, options: { timeoutMs?: number } = {}): Promise<Json> {
  const started = generation;
  // A deadline covers the body too: a response that stalls half-way must
  // not hold its caller (a single-flight poll) for good.
  const timeoutMs = options.timeoutMs ?? (method === 'GET' ? READ_TIMEOUT_MS : undefined);
  const abort = timeoutMs ? new AbortController() : null;
  const timer = abort ? setTimeout(() => abort.abort(), timeoutMs) : undefined;
  let response: Response;
  let data: Json;
  try {
    try {
      response = await fetch(path, {
        method,
        headers: {
          'X-Ferrixd-Admin': '1',
          ...(body ? { 'Content-Type': 'application/json' } : {}),
          ...(method === 'POST' && sessionId && path !== '/api/login' ? { 'X-Ferrixd-Session': sessionId } : {}),
        },
        credentials: 'same-origin',
        cache: 'no-store',
        ...(body ? { body: JSON.stringify(body) } : {}),
        ...(abort ? { signal: abort.signal } : {}),
      });
    } catch {
      if (abort?.signal.aborted && method === 'POST') throw timedOutChange();
      throw new ApiError(abort?.signal.aborted ? 'the server did not answer in time' : 'the server is unreachable', 0);
    }
    data = (await response.json().catch(() => ({}))) as Json;
    if (abort?.signal.aborted) throw method === 'POST' ? timedOutChange() : new ApiError('the server did not answer in time', 0);
  } finally {
    clearTimeout(timer);
  }
  // The session that made the request has ended meanwhile (a logout, or an
  // expiry another request noticed): its reply must not reach the next one.
  // A session read from before a newer login must not set this tab's
  // session id or show its outcome either.
  if (started !== generation && path !== '/api/login') throw new StaleReply();
  if (response.status === 401) {
    const err = new ApiError(path === '/api/login' ? String(data.error ?? 'invalid credentials') : 'your session has ended', 401);
    if (path !== '/api/login' && path !== '/api/session' && started === generation) {
      generation++;
      sessionId = null;
      onUnauthorised();
    }
    throw err;
  }
  if (response.status === 409 && path !== '/api/login' && path !== '/api/session' && path !== '/api/logout') {
    // This tab's session was replaced by another tab's login: a session
    // transition, not a failed command. Nothing is retried and the shared
    // cookie (the newer session's) is left alone.
    if (started === generation) {
      generation++;
      sessionId = null;
      onReplaced();
    }
    throw new ApiError(String(data.error ?? 'the session changed in another tab'), 409);
  }
  if (!response.ok) throw new ApiError(String(data.error ?? response.statusText), response.status);
  if (path === '/api/login') {
    generation++;
    // The bootstrap read that follows must return this login's session:
    // another tab may have replaced the shared cookie in between.
    loginSession = typeof data.session === 'string' ? data.session : null;
  }
  if (path === '/api/session') {
    // The expectation stays until a read confirms it (or the login attempt
    // ends): a retry after a failed or mismatched read is checked too.
    const expected = loginSession;
    if (expected !== null && data.session !== expected) {
      throw new ApiError('another tab logged in meanwhile; reload the dashboard to use that session', 409);
    }
    loginSession = null;
  }
  if ((path === '/api/login' || path === '/api/session') && typeof data.session === 'string') sessionId = data.session;
  return data;
}

function timedOutChange(): ApiError {
  return new ApiError('no answer in time; the change may or may not have been applied', 0, true);
}

/** End the current session on this side (a logout): requests it started
 * that are still on their way are dropped when they come back. */
export function endSession(): void {
  generation++;
  sessionId = null;
  loginSession = null;
}

/** Control commands that only read (with their subcommand, where the
 * command also changes things). */
const READ_COMMANDS = new Set(['help', 'status', 'settings', 'clients', 'channels', 'links', 'accounts', 'plugins', 'drain-status', 'channel list']);

/** Whether `cmd args…` only reads: such a call gets the read deadline
 * (body included), so a stalled one ends and the section can be loaded
 * again. A change gets the longer change deadline, and a late one is
 * reported as unconfirmed, never as failed: a reply that is late does not
 * mean the server did not apply it. */
export function isReadCommand(cmd: string, args: readonly string[]): boolean {
  const sub = args[0]?.toLowerCase();
  // `log-level` alone shows the filter; with one it sets it.
  if (cmd === 'log-level') return sub === undefined;
  if (cmd === 'bans') return sub === undefined || sub === 'list';
  return READ_COMMANDS.has(cmd) || (sub !== undefined && READ_COMMANDS.has(`${cmd} ${sub}`));
}

/** Run a control command; throws its error message. */
export async function control<T = unknown>(cmd: string, ...args: string[]): Promise<T> {
  const reply = await api('POST', '/api/control', { cmd, args }, { timeoutMs: isReadCommand(cmd, args) ? READ_TIMEOUT_MS : CHANGE_TIMEOUT_MS });
  if (reply.ok !== true) throw new ApiError(String(reply.error ?? 'failed'), 200);
  return reply.data as T;
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
