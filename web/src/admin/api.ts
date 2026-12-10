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

export async function api(method: 'GET' | 'POST', path: string, body?: unknown): Promise<Json> {
  const started = generation;
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers: { 'X-Ferrixd-Admin': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      credentials: 'same-origin',
      cache: 'no-store',
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
  } catch {
    throw new ApiError('the server is unreachable', 0);
  }
  const data = (await response.json().catch(() => ({}))) as Json;
  if (response.status === 401) {
    const err = new ApiError(path === '/api/login' ? String(data.error ?? 'invalid credentials') : 'your session has ended', 401);
    if (path !== '/api/login' && path !== '/api/session' && started === generation) {
      generation++;
      onUnauthorised();
    }
    throw err;
  }
  if (!response.ok) throw new ApiError(String(data.error ?? response.statusText), response.status);
  if (path === '/api/login' || path === '/api/logout') generation++;
  return data;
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
