/**
 * User profiles over IRCv3 `draft/metadata-2`: display name, pronouns,
 * status, bio, homepage, location, time zone, avatar and colour.
 *
 * ferrixd binds these keys to the account, so a profile follows its owner
 * across sessions and linked servers. The client subscribes to the keys,
 * keeps what it hears per nick, and edits its own with `METADATA * SET`.
 */

import { signal, type Signal } from '@bquery/bquery/reactive';

import type { IrcClient } from './irc/client';
import type { Message } from './irc/message';

export const PROFILE_KEYS = ['display-name', 'pronouns', 'status', 'bio', 'homepage', 'location', 'timezone', 'avatar', 'color'] as const;
export type ProfileKey = (typeof PROFILE_KEYS)[number];
export type Profile = Partial<Record<ProfileKey, string>>;
/** How a profile save ended (see `Profiles.set`). */
export type SaveResult = 'saved' | 'refused' | 'unconfirmed';

/** Longest value the server accepts per key (mirrors ferrixd). */
export const PROFILE_LIMITS: Record<ProfileKey, number> = {
  'display-name': 64,
  pronouns: 32,
  status: 128,
  bio: 300,
  homepage: 256,
  location: 64,
  timezone: 64,
  avatar: 256,
  color: 7,
};

const isKey = (key: string): key is ProfileKey => (PROFILE_KEYS as readonly string[]).includes(key);

/** Check a value the way the server will, so the editor can say why early. */
export function validateProfile(key: ProfileKey, value: string): string | null {
  if (!value) return null;
  if ([...value].length > PROFILE_LIMITS[key]) return 'tooLong';
  if (/\p{Cc}/u.test(value)) return 'invalid';
  if (key === 'avatar' && !value.startsWith('https://')) return 'https';
  if (key === 'homepage' && !/^https?:\/\//.test(value)) return 'url';
  if (key === 'color' && !/^#[0-9a-fA-F]{6}$/.test(value)) return 'color';
  if (key === 'timezone') {
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: value });
    } catch {
      return 'timezone';
    }
  }
  return null;
}

/** The time now in `timeZone`, or null when the zone is unknown. */
export function localTime(timeZone: string | undefined, now = new Date()): string | null {
  if (!timeZone) return null;
  try {
    return now.toLocaleTimeString(undefined, { timeZone, hour: '2-digit', minute: '2-digit' });
  } catch {
    return null;
  }
}

/** Up to two initials for an avatar placeholder. */
export function initials(name: string): string {
  const words = name.replace(/[^\p{L}\p{N}\s_-]/gu, ' ').split(/[\s_-]+/).filter(Boolean);
  const first = [...(words[0] ?? name)][0] ?? '?';
  const second = words.length > 1 ? [...(words[1] ?? '')][0] ?? '' : '';
  return (first + second).toUpperCase();
}

export class Profiles {
  /** Profiles by folded nick; replaced on every change so readers re-run. */
  readonly all: Signal<Map<string, Profile>> = signal(new Map());
  /** Whether the server supports profiles (`draft/metadata-2`). */
  readonly supported = signal(false);

  /**
   * My keys as the server last confirmed them (its `METADATA`/`761` replies),
   * never an optimistic edit: what a refused save goes back to.
   */
  private readonly confirmed = new Map<ProfileKey, string | undefined>();

  constructor(private readonly client: IrcClient) {
    client.onMessage((msg) => this.handle(msg));
  }

  /** `nick`'s profile (reactive). */
  get(nick: string): Profile {
    return this.all.value.get(this.client.fold(nick)) ?? {};
  }

  /** `nick`'s profile without subscribing. */
  peek(nick: string): Profile {
    return this.all.peek().get(this.client.fold(nick)) ?? {};
  }

  /** The name to show for `nick`: its display name, else the nick. */
  displayName(nick: string): string {
    return this.get(nick)['display-name']?.trim() || nick;
  }

  /** My own profile (reactive). */
  mine(): Profile {
    return this.get(this.client.nick.value);
  }

  /**
   * Set (or clear, with an empty value) one of my profile keys. Resolves
   * `saved` only when the server confirmed it (a labelled reply without
   * `FAIL`); `refused` puts the shown value back; `unconfirmed` (no answer
   * in time, or no `labeled-response`) leaves it, as the server may have
   * stored it. Both of the latter leave the edit to retry.
   */
  async set(key: ProfileKey, value: string): Promise<SaveResult> {
    const trimmed = value.trim() || undefined;
    // The server echoes the change (we are subscribed); show it now.
    this.store(this.client.nick.peek(), key, trimmed);
    const reply = await this.client.request('METADATA', trimmed ? ['*', 'SET', key, trimmed] : ['*', 'SET', key]);
    // Clearing a field that is already empty is not a refusal.
    const refused = reply.some((m) => m.command === 'FAIL' && !(trimmed === undefined && m.params[1] === 'KEY_NOT_SET'));
    if (reply.length > 0 && !refused) return 'saved';
    if (!refused) return 'unconfirmed';
    // Back to what the server last confirmed, unless something newer
    // replaced the optimistic value meanwhile.
    if (this.peek(this.client.nick.peek())[key] === trimmed) this.store(this.client.nick.peek(), key, this.confirmed.get(key));
    return 'refused';
  }

  /** Ask for `nick`'s profile (when no shared channel delivered it). */
  fetch(nick: string): void {
    if (this.supported.peek()) this.client.send('METADATA', [nick, 'GET', ...PROFILE_KEYS]);
  }

  private store(nick: string, key: string, value: string | undefined): void {
    if (!isKey(key) || !nick) return;
    const folded = this.client.fold(nick);
    const map = new Map(this.all.peek());
    const profile = { ...(map.get(folded) ?? {}) };
    if (value) profile[key] = value;
    else delete profile[key];
    map.set(folded, profile);
    this.all.value = map;
  }

  /** A value the server reported for `target`: kept, and confirmed if mine. */
  private heard(target: string, key: string, value: string | undefined): void {
    const me = target === '*' || this.client.fold(target) === this.client.fold(this.client.nick.peek());
    if (me && isKey(key)) this.confirmed.set(key, value || undefined);
    this.store(me ? this.client.nick.peek() : target, key, value);
  }

  private rename(from: string, to: string): void {
    const map = new Map(this.all.peek());
    const profile = map.get(this.client.fold(from));
    if (!profile) return;
    map.delete(this.client.fold(from));
    map.set(this.client.fold(to), profile);
    this.all.value = map;
  }

  private handle(msg: Message): void {
    const p = msg.params;
    switch (msg.command) {
      case '001':
        this.all.value = new Map();
        this.confirmed.clear();
        this.supported.value = this.client.has('draft/metadata-2');
        if (this.supported.peek()) {
          this.client.send('METADATA', ['*', 'SUB', ...PROFILE_KEYS]);
          this.client.send('METADATA', ['*', 'LIST']);
        }
        break;
      case 'METADATA':
        // METADATA <target> <key> <visibility> [:<value>]
        if (p[0] && p[1] && !this.client.isChannel(p[0])) this.heard(p[0], p[1], p[3]);
        break;
      case '761':
        // RPL_KEYVALUE <me> <target> <key> <visibility> :<value>
        if (p[1] && p[2] && !this.client.isChannel(p[1])) this.heard(p[1], p[2], p[4]);
        break;
      case '766':
        // RPL_KEYNOTSET <me> <target> <key> :key not set — an empty field.
        if (p[1] && p[2] && !this.client.isChannel(p[1])) this.heard(p[1], p[2], undefined);
        break;
      case 'FAIL':
        // FAIL METADATA KEY_NOT_SET <target> <key> :Key not set — the answer
        // to a GET for an empty field: forget any value we still hold.
        if (p[0] === 'METADATA' && p[1] === 'KEY_NOT_SET' && p[2] && p[3] && !this.client.isChannel(p[2])) this.heard(p[2], p[3], undefined);
        break;
      case 'NICK':
        if (msg.source?.name && p[0]) this.rename(msg.source.name, p[0]);
        break;
      case '900':
        // A login (or re-login) brings the account's profile with it.
        if (this.supported.peek()) this.client.send('METADATA', ['*', 'LIST']);
        break;
    }
  }
}
