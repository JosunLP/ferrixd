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
  ) {
    super(message);
  }

  get unauthorised(): boolean {
    return this.status === 401;
  }
}

/** Called once whenever a request finds the session gone. */
let onUnauthorised: () => void = () => undefined;

export function setUnauthorisedHandler(fn: () => void): void {
  onUnauthorised = fn;
}

/** Counts sessions: a login and an ended session each start a new one, so a
 * late 401 from a request of an earlier session ends nothing. */
let generation = 0;

/** The current session's number: compare it before and after an awaited
 * request to tell whether the session that made it is still the one shown. */
export function sessionGeneration(): number {
  return generation;
}

export async function api(method: 'GET' | 'POST', path: string, body?: unknown, options: { timeoutMs?: number } = {}): Promise<Json> {
  const started = generation;
  // A deadline covers the body too: a response that stalls half-way must
  // not hold its caller (a single-flight poll) for good.
  const abort = options.timeoutMs ? new AbortController() : null;
  const timer = abort ? setTimeout(() => abort.abort(), options.timeoutMs) : undefined;
  let response: Response;
  let data: Json;
  try {
    try {
      response = await fetch(path, {
        method,
        headers: { 'X-Ferrixd-Admin': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
        credentials: 'same-origin',
        cache: 'no-store',
        ...(body ? { body: JSON.stringify(body) } : {}),
        ...(abort ? { signal: abort.signal } : {}),
      });
    } catch {
      throw new ApiError(abort?.signal.aborted ? 'the server did not answer in time' : 'the server is unreachable', 0);
    }
    data = (await response.json().catch(() => ({}))) as Json;
    if (abort?.signal.aborted) throw new ApiError('the server did not answer in time', 0);
  } finally {
    clearTimeout(timer);
  }
  // The session that made the request has ended meanwhile (a logout, or an
  // expiry another request noticed): its reply must not reach the next one.
  if (started !== generation && path !== '/api/login' && path !== '/api/session') {
    throw new ApiError('your session has ended', 401);
  }
  if (response.status === 401) {
    const err = new ApiError(path === '/api/login' ? String(data.error ?? 'invalid credentials') : 'your session has ended', 401);
    if (path !== '/api/login' && path !== '/api/session' && started === generation) {
      generation++;
      onUnauthorised();
    }
    throw err;
  }
  if (!response.ok) throw new ApiError(String(data.error ?? response.statusText), response.status);
  if (path === '/api/login') generation++;
  return data;
}

/** End the current session on this side (a logout): requests it started
 * that are still on their way are dropped when they come back. */
export function endSession(): void {
  generation++;
}

/** Run a control command; throws its error message. */
export async function control<T = unknown>(cmd: string, ...args: string[]): Promise<T> {
  const reply = await api('POST', '/api/control', { cmd, args });
  if (reply.ok !== true) throw new ApiError(String(reply.error ?? 'failed'), 200);
  return reply.data as T;
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
