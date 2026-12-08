/**
 * What the client learns about its server from `/config.json` (served by
 * ferrixd's `[web]` listener). Missing when the client is hosted elsewhere;
 * the user then enters the WebSocket address.
 */

export interface ServerConfig {
  network?: string;
  server?: string;
  version?: string;
  /** Absolute `wss://…/irc` URL derived from `websocket_path`. */
  websocketUrl?: string;
  filehost?: string;
  registration: boolean;
  calls: boolean;
  e2ee: boolean;
  /** Passkey login (SASL `WEBAUTHN`); undefined when unknown. */
  passkeys?: boolean;
}

export async function loadConfig(): Promise<ServerConfig> {
  const fallback: ServerConfig = { registration: true, calls: false, e2ee: false };
  try {
    const response = await fetch('/config.json', { cache: 'no-cache', credentials: 'omit' });
    if (!response.ok) return fallback;
    const raw = (await response.json()) as Record<string, unknown>;
    const config: ServerConfig = {
      registration: raw.registration !== false,
      calls: raw.calls === true,
      e2ee: raw.e2ee === true,
    };
    if (typeof raw.network === 'string') config.network = raw.network;
    if (typeof raw.server === 'string') config.server = raw.server;
    if (typeof raw.version === 'string') config.version = raw.version;
    if (typeof raw.filehost === 'string') config.filehost = raw.filehost;
    if (typeof raw.passkeys === 'boolean') config.passkeys = raw.passkeys;
    if (typeof raw.websocket_path === 'string') {
      const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
      config.websocketUrl = `${scheme}//${location.host}${raw.websocket_path}`;
    }
    return config;
  } catch {
    return fallback;
  }
}
