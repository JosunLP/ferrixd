/**
 * The call UI: header buttons, the call panel (video tiles, controls,
 * participants and moderation), incoming calls, the pre-join preview with
 * device selection and the in-call device dialog. Text chat stays usable
 * beside it; every control is a labelled button reachable by keyboard.
 */

import { trapFocus, releaseFocus } from '@bquery/bquery/a11y';
import { computed, signal } from '@bquery/bquery/reactive';

import type { ActiveCall, CallManager, Privacy, Tile } from '../calls/manager';
import { MediaError, canChooseOutput, capture, listDevices, mediaSupported, setOutput, stopStream } from '../calls/media';
import { t } from '../i18n';
import type { Buffer, Chat } from '../state';
import { Scope, h, icon } from './dom';
import { nickColour } from './messages';

/** A translation with a fallback when the key is unknown. */
function tr(key: string, params: Record<string, string | number> = {}, fallback = 'call.ended.error'): string {
  const text = t(key, params);
  return text === key ? t(fallback, params) : text;
}

function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const mm = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
  const ss = String(s % 60).padStart(2, '0');
  return s >= 3600 ? `${Math.floor(s / 3600)}:${mm}:${ss}` : `${mm}:${ss}`;
}

// ----- header buttons --------------------------------------------------------

/** Call buttons for the top bar; they follow the active buffer. */
export function callButtons(scope: Scope, calls: CallManager, active: () => Buffer, chat: Chat): HTMLElement {
  const audio = h('button', { type: 'button', class: 'icon-button', 'aria-label': t('call.audioCall'), title: t('call.audioCall') }, icon('phone'));
  const video = h('button', { type: 'button', class: 'icon-button', 'aria-label': t('call.videoCall'), title: t('call.videoCall') }, icon('video'));
  const join = h('button', { type: 'button', class: 'join-call', 'aria-label': t('call.joinChannel', { count: 0 }) }, icon('phone'), h('span', {}));
  const wrap = h('div', { class: 'call-buttons' }, join, audio, video);
  const start = (withVideo: boolean) => {
    const buf = active();
    if (buf.kind === 'query') previewDialog(calls, { kind: 'direct', target: buf.name.peek(), video: withVideo });
    else if (buf.kind === 'channel') previewDialog(calls, { kind: 'start', target: buf.name.peek(), video: withVideo });
  };
  audio.addEventListener('click', () => start(false));
  video.addEventListener('click', () => start(true));
  join.addEventListener('click', () => {
    const running = calls.channelCalls.peek().get(chat.key(active().name.peek()));
    if (running) previewDialog(calls, { kind: 'join', target: running.id, label: running.channel, video: running.media === 'video' });
  });
  scope.effect(() => {
    const buf = active();
    const call = calls.call.value;
    const running = buf.kind === 'channel' ? calls.channelCalls.value.get(chat.key(buf.name.value)) : undefined;
    const client = calls.client;
    // A server that wants an account for calls refuses one without: no
    // buttons then (rather than ones that fail), nor for a query with
    // oneself.
    const allowed = !(calls.info.value?.requireAccount && !client.account.value);
    const self = buf.kind === 'query' && client.fold(buf.name.value) === client.fold(client.nick.value);
    const usable =
      client.state.value === 'connected' && calls.available() && allowed && !self && (buf.kind === 'query' || (buf.kind === 'channel' && buf.joined.value && calls.groupAvailable()));
    const inThis = call?.kind === 'group' && running && call.id === running.id;
    wrap.hidden = !usable;
    join.hidden = !running || !!inThis;
    if (running) {
      (join.lastChild as HTMLElement).textContent = t('call.joinChannel', { count: running.count });
      join.setAttribute('aria-label', t('call.joinLabel', { channel: running.channel, count: running.count }));
    }
    audio.hidden = video.hidden = !!running;
    const label = buf.kind === 'channel' ? ['call.startChannel', 'call.startChannelVideo'] : ['call.audioCall', 'call.videoCall'];
    audio.title = t(label[0] ?? '');
    video.title = t(label[1] ?? '');
    audio.setAttribute('aria-label', audio.title);
    video.setAttribute('aria-label', video.title);
    audio.disabled = video.disabled = !!call;
  });
  return wrap;
}

// ----- pre-join preview ----------------------------------------------------

export type PreviewTarget =
  | { kind: 'direct'; target: string; video: boolean }
  | { kind: 'start'; target: string; video: boolean }
  | { kind: 'join'; target: string; label: string; video: boolean };

/** The preview before calling, starting or joining: camera preview, device
 * choice, microphone/camera switches. Media is only opened here, by the
 * user's click that opened the dialog. */
export function previewDialog(calls: CallManager, target: PreviewTarget): void {
  const scope = new Scope();
  const dialog = h('dialog', { class: 'sheet call-preview', 'aria-labelledby': 'call-preview-title' });
  const withVideo = signal(target.video);
  const withAudio = signal(true);
  const preview = h('video', { autoplay: true, playsinline: true, class: 'preview-video', 'aria-hidden': 'true' });
  preview.muted = true;
  const placeholder = h('div', { class: 'preview-off' }, t('call.noPreview'));
  const error = h('p', { class: 'error', role: 'alert' });
  let stream: MediaStream | null = null;
  let handedOver = false;
  let closed = false;
  // Each refresh supersedes the one before: a capture that resolves after a
  // newer refresh started, or after the dialog closed, is stopped at once.
  let generation = 0;

  const mediaMessage = (err: unknown) => t(`call.errors.${err instanceof MediaError ? err.kind : 'media'}`);
  const refresh = async () => {
    const mine = ++generation;
    stopStream(stream);
    stream = null;
    preview.srcObject = null;
    error.textContent = '';
    const audio = withAudio.peek();
    const video = withVideo.peek();
    if (closed || (!video && !audio)) return;
    // As asked, then each device alone: a refused microphone need not cost
    // the camera, nor a refused camera the microphone.
    const attempts: [boolean, boolean][] = audio && video ? [[true, true], [true, false], [false, true]] : [[audio, video]];
    let failure: unknown;
    for (const [a, v] of attempts) {
      let captured: MediaStream;
      try {
        captured = await capture(a, v, calls.devices.peek());
      } catch (err) {
        if (closed || mine !== generation) return;
        failure ??= err;
        continue;
      }
      if (closed || mine !== generation) {
        stopStream(captured);
        return;
      }
      stream = captured;
      preview.srcObject = stream;
      if (failure !== undefined) {
        withAudio.value = a;
        withVideo.value = v;
        error.textContent = mediaMessage(failure);
      }
      await fillDevices(selects, calls);
      return;
    }
    // Nothing to capture: the call goes ahead listening only, and is not
    // asked for again (the browser would only refuse once more).
    withAudio.value = false;
    withVideo.value = false;
    error.textContent = `${mediaMessage(failure)} ${t('call.listenOnly')}`;
  };

  const selects = deviceSelects(calls, async () => refresh());
  // Starting a channel call: encrypt it end to end (when the server leaves
  // the choice to us and this browser can).
  const e2eeToggle = h('input', { type: 'checkbox', id: 'pv-e2ee', checked: calls.preferE2ee.peek() });
  e2eeToggle.addEventListener('change', () => (calls.preferE2ee.value = e2eeToggle.checked));
  const e2eeField =
    target.kind === 'start' && calls.e2eeAvailable() && calls.info.peek()?.e2ee !== 'required'
      ? h('div', { class: 'field inline' }, e2eeToggle, h('label', { for: 'pv-e2ee' }, t('call.e2eeStart')))
      : null;
  const camToggle = h('input', { type: 'checkbox', id: 'pv-cam', checked: target.video });
  const micToggle = h('input', { type: 'checkbox', id: 'pv-mic', checked: true });
  camToggle.addEventListener('change', () => {
    withVideo.value = camToggle.checked;
    void refresh();
  });
  micToggle.addEventListener('change', () => {
    withAudio.value = micToggle.checked;
    void refresh();
  });
  scope.effect(() => {
    micToggle.checked = withAudio.value;
  });
  scope.effect(() => {
    const on = withVideo.value;
    camToggle.checked = on;
    preview.hidden = !on;
    placeholder.hidden = on;
  });

  const heading =
    target.kind === 'direct' ? t('call.previewCall', { peer: target.target }) : target.kind === 'start' ? t('call.startChannel') : t('call.previewHeading');
  const go = h('button', { type: 'submit', class: 'primary' }, target.kind === 'join' ? t('call.previewJoin') : target.kind === 'start' ? t('call.previewStart') : t('call.previewCall', { peer: target.target }));
  const form = h(
    'form',
    {
      method: 'dialog',
      class: 'card',
      onsubmit: (e: Event) => {
        e.preventDefault();
        handedOver = true;
        calls.adoptStream(stream, withAudio.peek(), withVideo.peek());
        const video = withVideo.peek();
        dialog.close();
        if (target.kind === 'direct') void calls.startDirect(target.target, video);
        else if (target.kind === 'start') void calls.startGroup(target.target, video);
        else void calls.joinGroup(target.target, video);
      },
    },
    h('h2', { id: 'call-preview-title' }, heading),
    target.kind === 'join' ? h('p', { class: 'muted' }, target.label) : null,
    h('div', { class: 'preview-frame' }, preview, placeholder),
    error,
    h('div', { class: 'field inline' }, micToggle, h('label', { for: 'pv-mic' }, t('call.withMicrophone'))),
    h('div', { class: 'field inline' }, camToggle, h('label', { for: 'pv-cam' }, t('call.withCamera'))),
    ...selects.fields,
    e2eeField,
    h('p', { class: 'muted small' }, t(calls.e2eeAvailable() ? 'call.encryption' : 'call.encryptionTransport')),
    h('div', { class: 'row end' }, h('button', { type: 'button', onclick: () => dialog.close() }, t('chat.cancel')), go),
  );
  dialog.append(form);
  document.body.append(dialog);
  const trap = trapFocus(dialog);
  dialog.addEventListener('close', () => {
    closed = true;
    releaseFocus(trap);
    scope.dispose();
    if (!handedOver) stopStream(stream);
    dialog.remove();
  });
  dialog.showModal();
  // Start at the top (the focus trap may have scrolled to a later control).
  form.scrollTop = 0;
  if (!mediaSupported()) {
    error.textContent = t('call.errors.unsupported');
    go.disabled = true;
    return;
  }
  void refresh();
}

interface Selects {
  fields: HTMLElement[];
  mic: HTMLSelectElement;
  cam: HTMLSelectElement;
  out: HTMLSelectElement;
}

function deviceSelects(calls: CallManager, changed: (kind: 'audioInput' | 'videoInput' | 'audioOutput') => void | Promise<void>): Selects {
  const mic = h('select', { id: 'dev-mic' });
  const cam = h('select', { id: 'dev-cam' });
  const out = h('select', { id: 'dev-out' });
  const bind = (el: HTMLSelectElement, kind: 'audioInput' | 'videoInput' | 'audioOutput') =>
    el.addEventListener('change', () => {
      calls.devices.value = { ...calls.devices.peek(), [kind]: el.value || undefined };
      void changed(kind);
    });
  bind(mic, 'audioInput');
  bind(cam, 'videoInput');
  bind(out, 'audioOutput');
  const fields = [
    h('div', { class: 'field' }, h('label', { for: 'dev-mic' }, t('call.microphone')), mic),
    h('div', { class: 'field' }, h('label', { for: 'dev-cam' }, t('call.camera')), cam),
  ];
  if (canChooseOutput()) fields.push(h('div', { class: 'field' }, h('label', { for: 'dev-out' }, t('call.speaker')), out));
  void fillDevices({ fields, mic, cam, out }, calls);
  return { fields, mic, cam, out };
}

async function fillDevices(selects: Selects, calls: CallManager): Promise<void> {
  const devices = await listDevices().catch(() => null);
  if (!devices) return;
  const choice = calls.devices.peek();
  const fill = (el: HTMLSelectElement, list: MediaDeviceInfo[], chosen: string | undefined, fallback: string) => {
    el.replaceChildren(
      h('option', { value: '' }, t('call.defaultDevice')),
      ...list.filter((d) => d.deviceId && d.deviceId !== 'default').map((d, i) => h('option', { value: d.deviceId, selected: d.deviceId === chosen }, d.label || `${fallback} ${i + 1}`)),
    );
  };
  fill(selects.mic, devices.audioInput, choice.audioInput, t('call.microphone'));
  fill(selects.cam, devices.videoInput, choice.videoInput, t('call.camera'));
  fill(selects.out, devices.audioOutput, choice.audioOutput, t('call.speaker'));
}

/** Switch devices during a call. */
function devicesDialog(calls: CallManager): void {
  const dialog = h('dialog', { class: 'sheet', 'aria-labelledby': 'call-devices-title' });
  const selects = deviceSelects(calls, (kind) => {
    const value = (kind === 'audioInput' ? selects.mic : kind === 'videoInput' ? selects.cam : selects.out).value;
    return calls.useDevice(kind, value);
  });
  dialog.append(
    h(
      'form',
      { method: 'dialog', class: 'card' },
      h('h2', { id: 'call-devices-title' }, t('call.devices')),
      ...selects.fields,
      h('div', { class: 'row end' }, h('button', { type: 'submit', class: 'primary' }, t('nav.close'))),
    ),
  );
  document.body.append(dialog);
  const trap = trapFocus(dialog);
  dialog.addEventListener('close', () => {
    releaseFocus(trap);
    dialog.remove();
  });
  dialog.showModal();
}

// ----- incoming calls --------------------------------------------------------

/** Ringing calls and invitations, with an accessible accept/decline card
 * and a soft ring tone. */
export function ringingView(scope: Scope, calls: CallManager): HTMLElement {
  const host = h('div', { class: 'ringing-host' });
  let tone: { stop(): void } | null = null;
  const notified = new Set<string>();
  // Cards are kept per call id and only added or removed, never rebuilt or
  // moved: another call ending must not take the focus from this card's
  // buttons.
  const cards = new Map<string, HTMLElement>();
  const makeCard = (ring: (typeof calls.ringing.value)[number]): HTMLElement => {
    const text =
      ring.kind === 'group'
        ? t('call.invited', { nick: ring.from, channel: ring.channel ?? '' })
        : t(ring.video ? 'call.incomingVideo' : 'call.incoming', { nick: ring.from });
    const accept = h('button', { type: 'button', class: 'accept', onclick: () => void calls.accept(ring.id, false) }, icon('phone'), t('call.accept'));
    const card = h(
      'div',
      { class: 'ringing card', role: 'alertdialog', 'aria-live': 'assertive', 'aria-label': text },
      h('span', { class: `avatar c${nickColour(ring.from)}`, 'aria-hidden': 'true' }, ring.from.slice(0, 1).toUpperCase()),
      h('p', {}, text),
      h(
        'div',
        { class: 'row' },
        accept,
        h('button', { type: 'button', class: 'accept', onclick: () => void calls.accept(ring.id, true) }, icon('video'), t('call.acceptVideo')),
        h('button', { type: 'button', class: 'decline', onclick: () => calls.reject(ring.id) }, icon('phone'), t('call.decline')),
      ),
    );
    if (!notified.has(ring.id)) {
      notified.add(ring.id);
      queueMicrotask(() => accept.focus());
      notify(text, ring.id);
    }
    return card;
  };
  scope.effect(() => {
    const list = calls.ringing.value;
    const live = new Set(list.map((r) => r.id));
    for (const [id, card] of cards) {
      if (!live.has(id)) {
        card.remove();
        cards.delete(id);
      }
    }
    list.forEach((ring, index) => {
      let card = cards.get(ring.id);
      if (!card) {
        card = makeCard(ring);
        cards.set(ring.id, card);
      }
      const at = host.children[index] ?? null;
      if (at !== card) host.insertBefore(card, at);
    });
    if (list.length && !tone) tone = ringTone();
    if (!list.length && tone) {
      tone.stop();
      tone = null;
    }
  });
  scope.onCleanup(() => tone?.stop());
  return host;
}

function notify(text: string, tag: string): void {
  if (typeof Notification === 'undefined' || Notification.permission !== 'granted' || document.visibilityState === 'visible') return;
  const n = new Notification(text, { tag, icon: '/icon.svg', requireInteraction: true });
  n.onclick = () => {
    window.focus();
    n.close();
  };
}

/** A quiet two-tone ring (no audio asset needed). */
function ringTone(): { stop(): void } {
  const Ctx = (globalThis as { AudioContext?: typeof AudioContext }).AudioContext;
  if (!Ctx) return { stop: () => undefined };
  let ctx: AudioContext | null = null;
  try {
    ctx = new Ctx();
  } catch {
    return { stop: () => undefined };
  }
  const beep = () => {
    if (!ctx || ctx.state === 'closed') return;
    for (const [freq, at] of [[480, 0], [620, 0.25]] as const) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.frequency.value = freq;
      gain.gain.value = 0.05;
      osc.connect(gain).connect(ctx.destination);
      osc.start(ctx.currentTime + at);
      osc.stop(ctx.currentTime + at + 0.2);
    }
  };
  beep();
  const timer = setInterval(beep, 2500);
  return {
    stop: () => {
      clearInterval(timer);
      void ctx?.close().catch(() => undefined);
      ctx = null;
    },
  };
}

// ----- the call panel ---------------------------------------------------------

interface TileView {
  root: HTMLElement;
  video: HTMLVideoElement;
  label: HTMLElement;
  state: HTMLElement;
  avatar: HTMLElement;
}

/** A shared screen, shown whole (not cropped) above the people, with its
 * sound (a speaker toggle mutes it locally). Our own share stays silent
 * here: we already hear what we share. */
function screenView(self: boolean): TileView & { sound: HTMLButtonElement; moderate: (muted: boolean) => void } {
  const video = h('video', { autoplay: true, playsinline: true });
  video.muted = true;
  const label = h('span', { class: 'tile-name' });
  const state = h('span', { class: 'tile-state' });
  const avatar = h('span', { hidden: true });
  const sound = h('button', { type: 'button', class: 'icon-button tile-sound', hidden: true });
  let silenced = false;
  // A moderator's mute silences the sharer's screen sound too.
  let moderated = false;
  const paint = () => {
    sound.replaceChildren(icon(silenced ? 'volumeOff' : 'volume'));
    sound.title = silenced ? t('call.screenSoundOn') : t('call.screenSoundOff');
    sound.setAttribute('aria-label', sound.title);
    sound.setAttribute('aria-pressed', String(silenced));
    video.muted = self || silenced || moderated;
  };
  sound.addEventListener('click', () => {
    silenced = !silenced;
    paint();
  });
  paint();
  const root = h('li', { class: 'tile screen has-video' }, video, h('div', { class: 'tile-caption' }, label, state, sound));
  const moderate = (muted: boolean) => {
    if (moderated === muted) return;
    moderated = muted;
    paint();
  };
  return { root, video, label, state, avatar, sound, moderate };
}

function tileView(tile: Tile): TileView {
  const video = h('video', { autoplay: true, playsinline: true });
  video.muted = tile.self;
  const avatar = h('span', { class: `avatar c${nickColour(tile.nick)}`, 'aria-hidden': 'true' }, tile.nick.slice(0, 1).toUpperCase());
  const label = h('span', { class: 'tile-name' });
  const state = h('span', { class: 'tile-state' });
  const root = h('li', { class: 'tile' }, video, avatar, h('div', { class: 'tile-caption' }, label, state));
  return { root, video, label, state, avatar };
}

/** The panel shown while in a call (above the messages: chat stays usable). */
export function callPanel(scope: Scope, calls: CallManager, chat: Chat): HTMLElement {
  const minimized = signal(false);
  const showPeople = signal(false);
  const now = signal(Date.now());
  const clock = setInterval(() => (now.value = Date.now()), 1000);
  scope.onCleanup(() => clearInterval(clock));

  const title = h('h2', { class: 'call-title' });
  const status = h('span', { class: 'call-status', role: 'status' });
  const grid = h('ul', { class: 'tiles', 'aria-label': t('nav.members') });
  const views = new Map<string, TileView>();
  const screens = new Map<string, ReturnType<typeof screenView>>();
  const lock = h('span', { class: 'call-lock', role: 'img' });

  const mic = h('button', { type: 'button', class: 'icon-button ctl', 'aria-label': t('call.mute'), 'aria-keyshortcuts': 'Alt+M', onclick: () => void calls.toggleAudio() });
  const cam = h('button', { type: 'button', class: 'icon-button ctl', 'aria-label': t('call.camOn'), 'aria-keyshortcuts': 'Alt+V', onclick: () => void calls.toggleVideo() });
  const screen = h('button', { type: 'button', class: 'icon-button ctl', 'aria-label': t('call.screenShare'), onclick: () => void calls.toggleScreen() }, icon('monitor'));
  const devices = h('button', { type: 'button', class: 'icon-button ctl', 'aria-label': t('call.devices'), title: t('call.devices'), onclick: () => devicesDialog(calls) }, icon('sliders'));
  const people = h('button', { type: 'button', class: 'icon-button ctl', 'aria-label': t('call.participants', { count: 0 }), 'aria-controls': 'call-people', onclick: () => (showPeople.value = !showPeople.peek()) }, icon('users'));
  const hangup = h('button', { type: 'button', class: 'icon-button ctl hangup', 'aria-label': t('call.hangup'), onclick: () => calls.hangup() }, icon('phone'));
  const shrink = h('button', { type: 'button', class: 'icon-button', 'aria-label': t('call.minimize'), onclick: () => (minimized.value = !minimized.peek()) });
  const peopleList = h('ul', { class: 'call-people', id: 'call-people' });
  const inviteInput = h('input', { placeholder: t('call.invitePlaceholder'), 'aria-label': t('call.invite'), autocapitalize: 'off', spellcheck: 'false' });
  const inviteForm = h(
    'form',
    {
      class: 'quick',
      onsubmit: (e: Event) => {
        e.preventDefault();
        const nick = inviteInput.value.trim();
        if (nick) calls.invite(nick);
        inviteInput.value = '';
      },
    },
    inviteInput,
    h('button', { type: 'submit', class: 'icon-button', 'aria-label': t('call.invite'), title: t('call.invite') }, icon('userPlus')),
  );
  const endAll = h('button', { type: 'button', class: 'link danger', onclick: () => calls.moderate('END') }, t('call.endForAll'));
  const peoplePanel = h('div', { class: 'call-people-panel' }, peopleList, inviteForm, endAll);

  const panel = h(
    'section',
    { class: 'call-panel', 'aria-label': t('call.connected') },
    h('header', { class: 'call-head' }, h('div', { class: 'titles' }, title, h('span', { class: 'call-sub' }, lock, status)), shrink),
    grid,
    peoplePanel,
    h('div', { class: 'call-controls', role: 'toolbar', 'aria-label': t('call.devices') }, mic, cam, screen, devices, people, hangup),
  );

  const call = computed<ActiveCall | null>(() => calls.call.value);
  scope.effect(() => {
    const c = call.value;
    panel.hidden = !c;
    if (!c) return;
    title.textContent = c.peer;
    const label =
      c.status === 'outgoing'
        ? t('call.outgoing', { peer: c.peer })
        : c.status === 'connected'
          ? `${t('call.connected')} · ${duration(now.value - c.since)}`
          : t(`call.${c.status}`);
    status.textContent = label;
    hangup.setAttribute('aria-label', c.kind === 'group' ? t('call.leave') : t('call.hangup'));
    hangup.title = hangup.getAttribute('aria-label') ?? '';
    people.hidden = c.kind !== 'group';
    inviteForm.hidden = c.kind !== 'group';
    screen.hidden = !calls.screenAvailable();
  });
  // End-to-end encryption: a lock, and the safety code to compare.
  scope.effect(() => {
    const c = call.value;
    const code = calls.safety.value;
    const on = !!c?.e2ee;
    lock.replaceChildren(icon(on ? 'lock' : 'unlock'));
    lock.classList.toggle('on', on);
    const label = on ? (code ? `${t('call.e2eeOn')}. ${t('call.safetyCode', { code })}` : t('call.e2eeOn')) : t('call.e2eeOff');
    lock.setAttribute('aria-label', label);
    lock.title = label;
  });
  scope.effect(() => {
    const local = calls.local.value;
    mic.replaceChildren(icon(local.audio ? 'mic' : 'micOff'));
    mic.setAttribute('aria-pressed', String(!local.audio));
    mic.setAttribute('aria-label', local.audio ? t('call.mute') : t('call.unmute'));
    mic.title = `${mic.getAttribute('aria-label')} (Alt+M)`;
    mic.classList.toggle('off', !local.audio);
    mic.disabled = local.muted;
    cam.replaceChildren(icon(local.video ? 'video' : 'videoOff'));
    cam.setAttribute('aria-pressed', String(local.video));
    cam.setAttribute('aria-label', local.video ? t('call.camOff') : t('call.camOn'));
    cam.title = `${cam.getAttribute('aria-label')} (Alt+V)`;
    cam.classList.toggle('off', !local.video);
    screen.setAttribute('aria-pressed', String(local.screen));
    screen.setAttribute('aria-label', local.screen ? t('call.screenStop') : t('call.screenShare'));
    screen.title = screen.getAttribute('aria-label') ?? '';
    screen.classList.toggle('active', local.screen);
  });
  scope.effect(() => {
    const small = minimized.value;
    panel.classList.toggle('minimized', small);
    shrink.replaceChildren(icon(small ? 'maximize' : 'minimize'));
    shrink.setAttribute('aria-label', small ? t('call.expand') : t('call.minimize'));
    shrink.title = shrink.getAttribute('aria-label') ?? '';
    peoplePanel.hidden = !showPeople.value || small;
    people.setAttribute('aria-expanded', String(showPeople.value));
  });

  // Tiles: updated in place, so video elements keep playing.
  scope.effect(() => {
    const tiles = calls.tiles.value;
    const output = calls.devices.value.audioOutput;
    const speaking = calls.localSpeaking.value;
    for (const [sid, view] of views) {
      if (!tiles.has(sid)) {
        view.root.remove();
        views.delete(sid);
      }
    }
    for (const tile of tiles.values()) {
      let view = views.get(tile.sid);
      if (!view) {
        view = tileView(tile);
        views.set(tile.sid, view);
        grid.append(view.root);
        if (!tile.self) void setOutput(view.video, output);
      }
      if (view.video.srcObject !== tile.stream) {
        try {
          view.video.srcObject = tile.stream;
        } catch {
          /* not a real MediaStream (tests) */
        }
      }
      // A participant a moderator muted is not played (mesh calls have no
      // server in the media path to enforce it).
      if (!tile.self) view.video.muted = tile.muted;
      const hasVideo = tile.video && !!tile.stream?.getVideoTracks().some((tr) => tr.readyState === 'live');
      view.root.classList.toggle('has-video', hasVideo);
      view.root.classList.toggle('self', tile.self);
      const isSpeaking = tile.self ? speaking && tile.audio : tile.speaking && tile.audio && !tile.muted;
      view.root.classList.toggle('speaking', isSpeaking);
      view.root.classList.toggle('poor', tile.conn !== 'ok' && tile.conn !== 'connected');
      view.label.textContent = tile.self ? t('call.you', { nick: tile.nick }) : tile.nick;
      const flags = [
        !tile.audio ? t('call.micOff') : '',
        !tile.video ? t('call.camOffState') : '',
        tile.muted ? t('call.mutedByModerator') : '',
        tile.conn === 'poor' ? t('call.poor') : tile.conn === 'lost' || tile.conn === 'reconnecting' ? t('call.lost') : '',
        isSpeaking ? t('call.speaking') : '',
      ].filter(Boolean);
      view.state.replaceChildren(...(tile.audio && !tile.muted ? [] : [icon('micOff')]), ...(tile.conn === 'ok' || tile.conn === 'connected' ? [] : [icon('alert')]));
      view.root.setAttribute('aria-label', [view.label.textContent, ...flags].join(', '));
    }
    // Shared screens, ahead of the people.
    for (const [sid, view] of screens) {
      if (!tiles.get(sid)?.screen) {
        view.root.remove();
        screens.delete(sid);
      }
    }
    let at = 0;
    for (const tile of tiles.values()) {
      if (!tile.screen) continue;
      let view = screens.get(tile.sid);
      if (!view) {
        view = screenView(tile.self);
        screens.set(tile.sid, view);
        if (!tile.self) void setOutput(view.video, calls.devices.peek().audioOutput);
      }
      const hasSound = !tile.self && (tile.screen.getAudioTracks?.().length ?? 0) > 0;
      view.sound.hidden = !hasSound;
      view.moderate(tile.muted);
      view.state.replaceChildren(...(tile.self && !calls.local.peek().screenAudio ? [h('span', { class: 'tile-hint' }, t('call.screenNoSound'))] : []));
      if (view.video.srcObject !== tile.screen) {
        try {
          view.video.srcObject = tile.screen;
        } catch {
          /* not a real MediaStream (tests) */
        }
      }
      view.label.textContent = tile.self ? t('call.screenYours') : t('call.screenOf', { nick: tile.nick });
      view.root.setAttribute('aria-label', view.label.textContent);
      // In a stable order, so videos are not moved on every update.
      if (grid.children[at] !== view.root) grid.insertBefore(view.root, grid.children[at] ?? null);
      at++;
    }
    grid.dataset.count = String(Math.min(tiles.size, 9));
    grid.classList.toggle('sharing', screens.size > 0);
  });
  scope.effect(() => {
    const output = calls.devices.value.audioOutput;
    for (const view of views.values()) if (!view.root.classList.contains('self')) void setOutput(view.video, output);
    for (const view of screens.values()) void setOutput(view.video, output);
  });

  // Participants and moderation.
  scope.effect(() => {
    const c = call.value;
    const tiles = [...calls.tiles.value.values()];
    people.setAttribute('aria-label', t('call.participants', { count: tiles.length }));
    people.title = people.getAttribute('aria-label') ?? '';
    const channel = c?.kind === 'group' ? chat.find(c.peer) : undefined;
    const mine = channel?.members.value.get(chat.client.fold(chat.client.nick.value));
    const level = calls.info.value?.moderateLevel ?? 'op';
    const canModerate = !!mine && (mine.prefix.includes('@') || (level === 'voice' && mine.prefix.includes('+')) || level === 'member');
    endAll.hidden = !canModerate;
    peopleList.replaceChildren(
      ...tiles.map((tile) => {
        const flags = [!tile.audio ? t('call.micOff') : '', !tile.video ? t('call.camOffState') : '', tile.muted ? t('call.mutedByModerator') : '', tile.conn === 'lost' ? t('call.lost') : '']
          .filter(Boolean)
          .join(', ');
        const actions =
          canModerate && !tile.self
            ? h(
                'span',
                { class: 'mod-actions' },
                h('button', { type: 'button', class: 'link', onclick: () => calls.moderate(tile.muted ? 'UNMUTE' : 'MUTE', tile.nick) }, tile.muted ? t('call.modUnmute') : t('call.modMute')),
                h('button', { type: 'button', class: 'link danger', onclick: () => calls.moderate('KICK', tile.nick) }, t('call.kick')),
                h('button', { type: 'button', class: 'link danger', onclick: () => calls.moderate('BAN', tile.nick) }, t('call.ban')),
              )
            : null;
        return h('li', {}, h('span', { class: `c${nickColour(tile.nick)}` }, tile.self ? t('call.you', { nick: tile.nick }) : tile.nick), flags ? h('span', { class: 'muted small' }, ` · ${flags}`) : null, actions);
      }),
    );
  });

  // Keyboard shortcuts while in a call.
  const onKey = (e: KeyboardEvent) => {
    if (!calls.call.peek() || !e.altKey || e.ctrlKey || e.metaKey) return;
    const key = e.key.toLowerCase();
    if (key === 'm') {
      e.preventDefault();
      void calls.toggleAudio();
    } else if (key === 'v') {
      e.preventDefault();
      void calls.toggleVideo();
    }
  };
  document.addEventListener('keydown', onKey);
  scope.onCleanup(() => document.removeEventListener('keydown', onKey));

  // Outcomes and problems as toasts.
  scope.effect(() => {
    const ended = calls.ended.value;
    if (ended) chat.toast(tr(`call.ended.${ended.reason}`, { peer: ended.peer }), ['hangup', 'left', 'empty', 'answered-elsewhere', 'rejected-elsewhere', 'moved', 'replaced'].includes(ended.reason) ? 'info' : 'error');
  });
  scope.effect(() => {
    const problem = calls.problem.value;
    if (problem) {
      chat.toast(tr(`call.errors.${problem}`, {}, 'call.errors.media'), problem === 'unmutedByModerator' || problem === 'alreadyActive' ? 'info' : 'error');
      calls.problem.value = null;
    }
  });
  return panel;
}

/** The incoming-call privacy setting for the settings dialog. */
export function privacyField(calls: CallManager): HTMLElement | null {
  if (!calls.available()) return null;
  const select = h('select', { id: 'set-call-privacy' });
  for (const [value, label] of [
    ['all', t('call.privacyAll')],
    ['accounts', t('call.privacyAccounts')],
    ['channels', t('call.privacyChannels')],
    ['none', t('call.privacyNone')],
  ] as const) {
    select.append(h('option', { value, selected: calls.privacy.peek() === value }, label));
  }
  select.addEventListener('change', () => calls.setPrivacy(select.value as Privacy));
  return h('div', { class: 'field' }, h('label', { for: 'set-call-privacy' }, t('call.privacy')), select, h('span', { class: 'muted small' }, t('call.shortcuts')));
}
