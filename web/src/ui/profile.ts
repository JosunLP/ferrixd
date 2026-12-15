/**
 * Profile UI: avatars, the profile card shown when a nick is clicked, and
 * the profile editor in the settings.
 */

import { mayAutoload } from '../trust';
import { openEncrypted, parseEncryptedLink } from '../filecrypt';
import { t } from '../i18n';
import { PROFILE_KEYS, PROFILE_LIMITS, type Profile, type ProfileKey, type SaveResult, initials, localTime, validateProfile } from '../profiles';
import type { Chat } from '../state';
import { UploadError, type UploadTarget, upload } from '../upload';
import { Scope, h, icon } from './dom';
import { nickColour } from './messages';

/** An avatar for `nick`: its picture, or initials on its colour. */
export function avatar(scope: Scope, chat: Chat, nick: string | (() => string), size: 'xs' | 'sm' | 'md' | 'lg' | 'xl' = 'md'): HTMLElement {
  const nickOf = typeof nick === 'function' ? nick : () => nick;
  const el = h('span', { class: `avatar ${size}`, 'aria-hidden': 'true' });
  let shown = '';
  scope.effect(() => {
    const name = nickOf();
    const profile = chat.profiles.get(name);
    // Avatars on another site would learn the IP address of everyone who
    // sees them: those load only when the reader allows external media.
    const candidate = profile.avatar && profile.avatar.startsWith('https://') ? profile.avatar : '';
    const encryptedCandidate = candidate ? parseEncryptedLink(candidate) : null;
    const url = candidate && mayAutoload(encryptedCandidate ? encryptedCandidate.url : candidate) ? candidate : '';
    const key = `${name}|${url}|${profile.color ?? ''}|${profile['display-name'] ?? ''}`;
    if (key === shown) return;
    shown = key;
    el.className = `avatar ${size} c${nickColour(name)}`;
    el.style.removeProperty('--avatar-bg');
    if (profile.color && /^#[0-9a-fA-F]{6}$/.test(profile.color)) el.style.setProperty('--avatar-bg', profile.color);
    const letters = h('span', { class: 'initials' }, initials(profile['display-name'] || name));
    const encrypted = url ? parseEncryptedLink(url) : null;
    if (encrypted) {
      // An end-to-end encrypted upload: initials until it is decrypted.
      el.replaceChildren(letters);
      openEncrypted(encrypted)
        .then((file) => {
          if (shown !== key || !file.blob.type.startsWith('image/')) return;
          const img = h('img', { src: file.objectUrl, alt: '', decoding: 'async' });
          img.addEventListener('error', () => img.replaceWith(letters));
          el.replaceChildren(img);
        })
        .catch(() => undefined);
    } else if (url) {
      const img = h('img', { src: url, alt: '', loading: 'lazy', referrerpolicy: 'no-referrer', decoding: 'async' });
      img.addEventListener('error', () => img.replaceWith(letters));
      el.replaceChildren(img);
    } else {
      el.replaceChildren(letters);
    }
  });
  return el;
}

/** The profile card for `nick`, in a modal dialog. */
export function openProfileCard(chat: Chat, nick: string, actions: { message?: () => void; account?: string } = {}): void {
  const scope = new Scope();
  const client = chat.client;
  const me = client.fold(nick) === client.fold(client.nick.peek());
  if (!me && !chat.profiles.peek(nick)['display-name']) chat.profiles.fetch(nick);

  const dialog = h('dialog', { class: 'profile-card', 'aria-label': nick });
  const banner = h('div', { class: 'banner' });
  const name = h('h2', { class: 'display-name' });
  const handle = h('p', { class: 'handle' });
  const status = h('p', { class: 'status' });
  const bio = h('p', { class: 'bio' });
  const facts = h('dl', { class: 'facts' });
  const account = (): string | undefined => {
    for (const b of chat.buffers.peek()) {
      const m = b.members.peek().get(client.fold(nick));
      if (m?.account) return m.account;
    }
    return me ? (client.account.peek() ?? undefined) : actions.account;
  };

  scope.effect(() => {
    const p: Profile = chat.profiles.get(nick);
    banner.style.removeProperty('--banner');
    if (p.color && /^#[0-9a-fA-F]{6}$/.test(p.color)) banner.style.setProperty('--banner', p.color);
    name.textContent = p['display-name']?.trim() || nick;
    handle.replaceChildren(h('span', {}, nick), ...(p.pronouns ? [h('span', { class: 'pronouns' }, p.pronouns)] : []));
    status.textContent = p.status ?? '';
    status.hidden = !p.status;
    bio.textContent = p.bio ?? '';
    bio.hidden = !p.bio;
    const rows: HTMLElement[] = [];
    const fact = (ic: string, label: string, value: Node | string) => rows.push(h('div', {}, h('dt', {}, icon(ic), h('span', { class: 'sr-only' }, label)), h('dd', {}, value)));
    const acct = account();
    if (acct) fact('shield', t('profile.account'), acct);
    if (p.location) fact('pin', t('profile.location'), p.location);
    const local = localTime(p.timezone);
    if (local) fact('clock', t('profile.localTime'), t('profile.localTimeValue', { time: local, zone: p.timezone ?? '' }));
    if (p.homepage && /^https?:\/\//.test(p.homepage)) {
      fact('link', t('profile.homepage'), h('a', { href: p.homepage, target: '_blank', rel: 'noopener noreferrer nofollow me' }, p.homepage.replace(/^https?:\/\//, '').replace(/\/$/, '')));
    }
    facts.replaceChildren(...rows);
    facts.hidden = rows.length === 0;
  });

  const close = () => dialog.close();
  const buttons = h('div', { class: 'row end' });
  if (!me && actions.message) {
    buttons.append(h('button', { type: 'button', class: 'primary', onclick: () => { close(); actions.message?.(); } }, icon('at'), t('profile.message')));
  }
  buttons.append(h('button', { type: 'button', onclick: close }, t('nav.close')));

  dialog.append(
    banner,
    h('div', { class: 'card-body' }, avatar(scope, chat, nick, 'xl'), name, handle, status, bio, facts, buttons),
  );
  dialog.addEventListener('click', (e) => {
    if (e.target === dialog) close();
  });
  dialog.addEventListener('close', () => {
    scope.dispose();
    dialog.remove();
  });
  document.body.append(dialog);
  dialog.showModal();
}

const FIELD_ICONS: Record<ProfileKey, string> = {
  'display-name': 'user',
  pronouns: 'user',
  status: 'smile',
  bio: 'edit',
  homepage: 'link',
  location: 'pin',
  timezone: 'clock',
  avatar: 'upload',
  color: 'palette',
};

/** Mark a field as edited, with a new edit revision (see the Save button). */
function markEdited(input: HTMLInputElement | HTMLTextAreaElement): void {
  input.dataset.touched = 'yes';
  input.dataset.rev = String(Number(input.dataset.rev ?? '0') + 1);
}

/** Save `key` from `input`, clearing its edited mark only if the server
 * confirmed this very edit (not one made while the save was pending). */
async function saveField(profiles: Chat['profiles'], key: ProfileKey, input: HTMLInputElement | HTMLTextAreaElement, value: string): Promise<SaveResult> {
  const rev = input.dataset.rev;
  const result = await profiles.set(key, value);
  if (result === 'saved' && input.dataset.rev === rev) {
    delete input.dataset.touched;
    delete input.dataset.cleared;
  }
  return result;
}

/** The toast for the worst of some save results (none: nothing). */
function saveToast(chat: Chat, results: SaveResult[]): void {
  if (results.includes('refused')) chat.toast(t('profile.saveFailed'), 'error');
  else if (results.includes('unconfirmed')) chat.toast(t('profile.saveUnconfirmed'), 'error');
  else chat.toast(t('profile.saved'));
}

/** The profile editor (settings). */
export function profileEditor(scope: Scope, chat: Chat, uploadTarget: () => UploadTarget | null): HTMLElement {
  const profiles = chat.profiles;
  const client = chat.client;
  const section = h('section', { class: 'settings-section', 'aria-labelledby': 'profile-heading' });
  section.append(h('h3', { id: 'profile-heading' }, t('profile.heading')));
  if (!profiles.supported.peek()) {
    section.append(h('p', { class: 'muted' }, t('profile.unsupported')));
    return section;
  }
  // Follows the account: registering from the settings logs in in place.
  const noAccountHint = h('p', { class: 'hint' }, icon('alert'), t('profile.noAccountHint'));
  section.append(noAccountHint);
  scope.effect(() => {
    noAccountHint.hidden = Boolean(client.account.value);
  });

  const current = profiles.peek(client.nick.peek());
  const inputs = new Map<ProfileKey, HTMLInputElement | HTMLTextAreaElement>();
  const errors = new Map<ProfileKey, HTMLElement>();
  const id = (key: string) => `profile-${key}`;

  // Avatar row: preview, upload, remove.
  const avatarInput = h('input', { id: id('avatar'), type: 'url', value: current.avatar ?? '', placeholder: 'https://…', maxlength: PROFILE_LIMITS.avatar });
  inputs.set('avatar', avatarInput);
  avatarInput.addEventListener('input', () => markEdited(avatarInput));
  const avatarError = h('p', { class: 'field-error', role: 'alert', hidden: true });
  errors.set('avatar', avatarError);
  const picker = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp,image/gif,image/avif', hidden: true, tabindex: '-1', 'aria-label': t('profile.uploadAvatar') });
  const uploadButton = h('button', { type: 'button', onclick: () => picker.click() }, icon('upload'), t('profile.uploadAvatar'));
  uploadButton.hidden = !uploadTarget();
  picker.addEventListener('change', async () => {
    const file = picker.files?.[0];
    picker.value = '';
    const target = uploadTarget();
    if (!file || !target) return;
    if (file.size > 4 * 1024 * 1024) {
      chat.toast(t('profile.avatarTooLarge'), 'error');
      return;
    }
    uploadButton.disabled = true;
    // An edit or removal made while the picture uploads supersedes it.
    const startRev = avatarInput.dataset.rev;
    try {
      const blob = await squareAvatar(file).catch(() => file);
      const url = await upload(target.endpoint, target.auth, blob, blob === file ? file.name : 'avatar.webp');
      if (avatarInput.dataset.rev !== startRev) return;
      avatarInput.value = url;
      // Marked as an edit until confirmed, so Save can retry it without
      // uploading the picture again.
      markEdited(avatarInput);
      saveToast(chat, [await saveField(profiles, 'avatar', avatarInput, url)]);
    } catch (err) {
      chat.toast(err instanceof UploadError ? err.message : String(err), 'error');
    } finally {
      uploadButton.disabled = false;
    }
  });
  const removeButton = h('button', { type: 'button', class: 'ghost', onclick: async () => { avatarInput.value = ''; markEdited(avatarInput); saveToast(chat, [await saveField(profiles, 'avatar', avatarInput, '')]); } }, t('profile.removeAvatar'));
  section.append(
    h(
      'div',
      { class: 'avatar-editor' },
      avatar(scope, chat, () => client.nick.value, 'xl'),
      h('div', { class: 'stack' }, h('div', { class: 'row' }, uploadButton, removeButton), h('label', { for: id('avatar'), class: 'sr-only' }, t('profile.keys.avatar')), avatarInput, avatarError),
      picker,
    ),
  );

  const grid = h('div', { class: 'profile-grid' });
  for (const key of PROFILE_KEYS) {
    if (key === 'avatar') continue;
    let input: HTMLInputElement | HTMLTextAreaElement;
    if (key === 'bio') {
      input = h('textarea', { id: id(key), rows: 3, maxlength: PROFILE_LIMITS[key] });
      input.value = current[key] ?? '';
    } else if (key === 'color') {
      input = h('input', { id: id(key), type: 'color', value: current.color ?? '#6d5dfc' });
    } else {
      input = h('input', { id: id(key), value: current[key] ?? '', maxlength: PROFILE_LIMITS[key], autocomplete: key === 'display-name' ? 'name' : 'off' });
    }
    if (key === 'timezone') {
      input.setAttribute('list', 'tz-list');
      input.setAttribute('placeholder', Intl.DateTimeFormat().resolvedOptions().timeZone);
    }
    if (key === 'homepage') input.setAttribute('placeholder', 'https://');
    if (key === 'pronouns') input.setAttribute('placeholder', t('profile.pronounsHint'));
    inputs.set(key, input);
    input.addEventListener('input', () => {
      // Picking a colour replaces a pending reset.
      delete input.dataset.cleared;
      markEdited(input);
    });
    const error = h('p', { class: 'field-error', role: 'alert', hidden: true });
    errors.set(key, error);
    const counter = h('span', { class: 'counter' });
    const count = () => {
      counter.textContent = key === 'color' ? '' : `${[...input.value].length}/${PROFILE_LIMITS[key]}`;
    };
    count();
    input.addEventListener('input', count);
    grid.append(
      h(
        'div',
        { class: `field${key === 'bio' || key === 'status' ? ' wide' : ''}` },
        h('label', { for: id(key) }, icon(FIELD_ICONS[key]), t(`profile.keys.${key}`), counter),
        input,
        error,
      ),
    );
  }
  const zones = h('datalist', { id: 'tz-list' });
  try {
    const list = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.('timeZone') ?? [];
    for (const zone of list) zones.append(h('option', { value: zone }));
  } catch {
    /* older browsers */
  }
  section.append(grid, zones);

  const save = h('button', {
    type: 'button',
    class: 'primary',
    onclick: async () => {
      let failed = false;
      const pending: Promise<SaveResult>[] = [];
      for (const [key, input] of inputs) {
        // Only fields edited here are saved: an untouched field may hold a
        // value another session has changed since this dialog opened.
        if (input.dataset.touched !== 'yes') continue;
        // A reset colour is saved as unset, not as the picker's default.
        const value = input.dataset.cleared === 'yes' ? '' : input.value.trim();
        const problem = validateProfile(key, value);
        const error = errors.get(key);
        if (error) {
          error.hidden = !problem;
          error.textContent = problem ? t(`profile.errors.${problem}`) : '';
        }
        if (problem) {
          failed = true;
          continue;
        }
        // The field counts as saved only once the server has confirmed
        // it, and only if it was not edited again meanwhile: otherwise it
        // stays marked, so the next Save sends it (again).
        pending.push(saveField(profiles, key, input, value));
      }
      const results = await Promise.all(pending);
      if (!failed || results.some((r) => r !== 'saved')) saveToast(chat, results);
    },
  }, icon('check'), t('profile.save'));
  const clearColour = h('button', {
    type: 'button',
    class: 'ghost',
    onclick: async () => {
      const c = inputs.get('color');
      if (!c) return;
      // The reset is an edit (to "unset") until the server confirms it, so
      // Save retries it after a failure instead of storing the default.
      c.value = '#6d5dfc';
      c.dataset.cleared = 'yes';
      markEdited(c);
      saveToast(chat, [await saveField(profiles, 'color', c, '')]);
    },
  }, t('profile.resetColour'));
  section.append(h('div', { class: 'row end' }, clearColour, save));
  return section;
}

/** Crop and scale an image to a 256px square WebP. */
async function squareAvatar(file: File): Promise<Blob> {
  if (typeof createImageBitmap !== 'function' || file.type === 'image/gif') return file;
  const bitmap = await createImageBitmap(file);
  const side = Math.min(bitmap.width, bitmap.height);
  const size = Math.min(256, side);
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return file;
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, size, size);
  bitmap.close();
  return new Promise((resolve) => canvas.toBlob((b) => resolve(b ?? file), 'image/webp', 0.9));
}
