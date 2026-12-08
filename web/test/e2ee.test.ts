import { describe, expect, it, vi } from 'vitest';

import { CallKeys, type FrameCrypto, fromBase64url, newMediaKey, safetyCode, toBase64url } from '../src/calls/e2ee';
import { frameTags, decodePayload } from '../src/calls/frames';
import type { SfuSession } from '../src/calls/sfu';
import { parse } from '../src/irc/message';
import { fakeCalls, fakeStream } from './helpers';

/** A frame-crypto stand-in that records the keys it is given. */
function fakeFrameCrypto() {
  const keys = new Map<string, { send: string; recv: string } | 'plain'>();
  const crypto = {
    peerConfig: () => ({}),
    attach: () => undefined,
    setKeys: (link: string, send: Uint8Array, recv: Uint8Array) => keys.set(link, { send: toBase64url(send), recv: toBase64url(recv) }),
    setPlain: (link: string) => keys.set(link, 'plain'),
    drop: (link: string) => keys.delete(link),
    close: () => undefined,
  } as unknown as FrameCrypto;
  return { crypto, keys };
}

/** Turn what `from` sent to `to` into the lines `to` receives. */
function relay(sent: string[], from: string, to: string): string[] {
  return sent
    .filter((l) => l.includes(` TAGMSG ${to}`))
    .map((l) => l.replace(` TAGMSG ${to}`, ` :${from}!u@h TAGMSG ${to}`));
}

/** The decoded payload of the first frame of `kind` in `lines`. */
function payloadOf(lines: string[], kind: string): unknown {
  const msgs = lines.filter((l) => l.includes(' TAGMSG ')).map((l) => parse(l)!);
  const first = msgs.findIndex((m) => m.tags['+ferrix.chat/call'] === kind);
  if (first < 0) return undefined;
  const total = Number((msgs[first]!.tags['+ferrix.chat/call-seq'] ?? '1/1').split('/')[1]);
  return decodePayload(msgs.slice(first, first + total).map((m) => m.tags['+ferrix.chat/call-data'] ?? ''));
}

describe('call keys', () => {
  it('derive mirrored link keys and hand media keys over', async () => {
    const [a, b] = await Promise.all([CallKeys.create('c1'), CallKeys.create('c1')]);
    const [ab, ba] = await Promise.all([a.linkKeys(b.pub), b.linkKeys(a.pub)]);
    expect(toBase64url(ab.send)).toBe(toBase64url(ba.recv));
    expect(toBase64url(ab.recv)).toBe(toBase64url(ba.send));
    expect(toBase64url(ab.send)).not.toBe(toBase64url(ab.recv));

    const media = newMediaKey();
    const wrapped = await a.wrap(b.pub, 'a~1', 'b~2', 3, media);
    expect(toBase64url((await b.unwrap(a.pub, wrapped))!)).toBe(toBase64url(media));
    // Bound to sender, recipient, index and call.
    expect(await b.unwrap(a.pub, { ...wrapped, idx: 4 })).toBeNull();
    expect(await b.unwrap(a.pub, { ...wrapped, from: 'm~9' })).toBeNull();
    const other = await CallKeys.create('c2');
    expect(await other.unwrap(a.pub, wrapped)).toBeNull();
    expect(fromBase64url(a.pub).length).toBe(65);
  });

  it('show one safety code whatever the order', async () => {
    const code = await safetyCode(['k1', 'k2', 'k3']);
    expect(code).toMatch(/^\d{5}( \d{5}){5}$/);
    expect(await safetyCode(['k3', 'k1', 'k2', 'k1'])).toBe(code);
    expect(await safetyCode(['k1', 'k2', 'k4'])).not.toBe(code);
  });
});

describe('encrypted calls', () => {
  it('encrypt a 1:1 call when both sides can', async () => {
    const fa = fakeFrameCrypto();
    const fb = fakeFrameCrypto();
    const alice = fakeCalls('alice', { e2eeSupported: () => true, frameCrypto: async () => fa.crypto });
    const bob = fakeCalls('bob', { e2eeSupported: () => true, frameCrypto: async () => fb.crypto });
    alice.feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    bob.feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');

    await alice.calls.startDirect('bob', false);
    const id = alice.calls.call.peek()!.id;
    expect(alice.peers[0]?.crypto).toBe(true);
    const offer = payloadOf(alice.sent, 'offer') as { key?: string };
    expect(typeof offer.key).toBe('string');

    bob.feed(...relay(alice.sent, 'alice', 'bob'));
    await bob.calls.accept(id, false);
    expect(bob.peers[0]?.accepted).toEqual({ type: 'offer', sdp: 'v=0 fake' });
    expect(bob.calls.call.peek()?.e2ee).toBe(true);
    const answer = payloadOf(bob.sent, 'answer') as { key?: string };
    expect(typeof answer.key).toBe('string');

    alice.feed(...relay(bob.sent, 'bob', 'alice'));
    await vi.waitFor(() => expect(alice.calls.call.peek()?.e2ee).toBe(true));
    expect(alice.peers[0]?.handled[0]).toEqual(['answer', { type: 'answer', sdp: 'v=0 answer' }]);
    const ka = fa.keys.get(id);
    const kb = fb.keys.get(id);
    expect(ka !== 'plain' && kb !== 'plain' && ka?.send === kb?.recv && ka?.recv === kb?.send).toBe(true);
    await vi.waitFor(() => expect(alice.calls.safety.peek()).toMatch(/^\d{5}/));
    await vi.waitFor(() => expect(bob.calls.safety.peek()).toBe(alice.calls.safety.peek()));
  });

  it('fall back to plain media when the other side cannot encrypt', async () => {
    const fa = fakeFrameCrypto();
    const alice = fakeCalls('alice', { e2eeSupported: () => true, frameCrypto: async () => fa.crypto });
    alice.feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    await alice.calls.startDirect('bob', false);
    const id = alice.calls.call.peek()!.id;
    alice.feed(...frameTags('answer', id, { type: 'answer', sdp: 'x' }).map((t) => `@${Object.entries(t).map(([k, v]) => `${k}=${v}`).join(';')} :bob!u@h TAGMSG alice`));
    await vi.waitFor(() => expect(fa.keys.get(id)).toBe('plain'));
    expect(alice.calls.call.peek()?.e2ee).toBe(false);
  });

  it('refuse plain media when the server requires encryption', async () => {
    const fa = fakeFrameCrypto();
    const alice = fakeCalls('alice', { e2eeSupported: () => true, frameCrypto: async () => fa.crypto });
    alice.feed(':srv CALL INFO :{"version":2,"group":true,"e2ee":"required"}', ':srv CALL ICE :{"iceServers":[],"ttl":600}');
    await alice.calls.startDirect('bob', false);
    const id = alice.calls.call.peek()!.id;
    alice.feed(...frameTags('answer', id, { type: 'answer', sdp: 'x' }).map((t) => `@${Object.entries(t).map(([k, v]) => `${k}=${v}`).join(';')} :bob!u@h TAGMSG alice`));
    await vi.waitFor(() => expect(alice.calls.call.peek()).toBeNull());
    expect(alice.calls.ended.peek()?.reason).toBe('e2ee');

    const plain = fakeCalls('carol', { e2eeSupported: () => false });
    plain.feed(':srv CALL INFO :{"version":2,"group":true,"e2ee":"required"}');
    await plain.calls.startDirect('bob', false);
    expect(plain.calls.call.peek()).toBeNull();
    expect(plain.calls.problem.peek()).toBe('e2eeUnsupported');
  });

  it('hand SFU media keys to every participant and rotate them', async () => {
    const setKey = vi.fn(async (_identity: string, _raw: Uint8Array, _idx: number) => undefined);
    const sfu = { connect: async () => undefined, disconnect: () => undefined, setTrack: async () => undefined, setScreen: async () => undefined, setScreenAudio: async () => undefined, setKey, setOutput: async () => undefined } as unknown as SfuSession;
    const me = fakeCalls('me', { e2eeSupported: () => true, sfu: () => sfu });
    const alice = await CallKeys.create();
    await me.calls.joinGroup('g1', false);
    const join = me.sent.find((l) => l.startsWith('CALL JOIN g1 audio key='));
    expect(join).toBeTruthy();
    const myPub = join!.split('key=')[1]!;
    alice.callId = 'g1';
    me.feed(
      `:srv CALL JOINED g1 #c :${JSON.stringify({
        channel: '#c',
        media: 'audio',
        mode: 'sfu',
        e2ee: true,
        self: { nick: 'me', sid: 'me~1', audio: true, video: false, muted: false, conn: 'ok', key: myPub },
        participants: [{ nick: 'alice', sid: 'alice~2', audio: true, video: false, muted: false, conn: 'ok', key: alice.pub }],
        ice: { iceServers: [] },
        sfu: { url: 'wss://sfu', token: 't' },
      })}`,
    );
    expect(me.calls.call.peek()?.e2ee).toBe(true);
    // Our key for alice: she can unwrap it.
    await vi.waitFor(() => expect(payloadOf(me.sent, 'key')).toBeTruthy());
    const wrapped = payloadOf(me.sent, 'key') as Parameters<CallKeys['unwrap']>[1];
    expect(wrapped).toMatchObject({ from: 'me~1', to: 'alice~2', idx: 0 });
    const mine = await alice.unwrap(myPub, wrapped);
    expect(mine).not.toBeNull();
    expect(setKey).toHaveBeenCalledWith('me~1', mine, 0);

    // Alice's key for us.
    const hers = newMediaKey();
    me.feed(...frameTags('key', 'g1', await alice.wrap(myPub, 'alice~2', 'me~1', 0, hers)).map((t) => `@${Object.entries(t).map(([k, v]) => `${k}=${v}`).join(';')} :alice!u@h TAGMSG me`));
    await vi.waitFor(() => expect(setKey).toHaveBeenCalledWith('alice~2', hers, 0));
    // A key claiming to be from someone else is ignored.
    me.feed(...frameTags('key', 'g1', await alice.wrap(myPub, 'alice~2', 'me~1', 1, newMediaKey())).map((t) => `@${Object.entries(t).map(([k, v]) => `${k}=${v}`).join(';')} :mallory!u@h TAGMSG me`));

    // Bob joins (gets our key), then leaves: the key changes.
    const bob = await CallKeys.create('g1');
    me.sent.length = 0;
    me.feed(`:srv CALL PARTICIPANT g1 bob JOIN audio=on,video=off,muted=no,conn=ok,screen=off,sid=bob~3,key=${bob.pub}`);
    await vi.waitFor(() => expect((payloadOf(me.sent, 'key') as { to?: string } | undefined)?.to).toBe('bob~3'));
    const safetyWithBob = me.calls.safety.peek();
    me.sent.length = 0;
    me.feed(':srv CALL PARTICIPANT g1 bob LEAVE reason=left,sid=bob~3');
    await vi.waitFor(() => expect(payloadOf(me.sent, 'key')).toMatchObject({ to: 'alice~2', idx: 1 }));
    expect(me.sent.some((l) => l.includes('TAGMSG bob'))).toBe(false);
    await vi.waitFor(() => expect(setKey.mock.calls.some(([id, , idx]) => id === 'me~1' && idx === 1)).toBe(true), { timeout: 3000 });
    expect(setKey.mock.calls.filter(([id]) => id === 'alice~2')).toHaveLength(1);
    await vi.waitFor(() => expect(me.calls.safety.peek()).not.toBe(safetyWithBob));
  });

  it('refuse to join an encrypted call without keys', async () => {
    const me = fakeCalls('me');
    await me.calls.joinGroup('g1', false);
    expect(me.sent).toContain('CALL JOIN g1 audio');
    me.feed(':srv FAIL CALL E2EE_REQUIRED JOIN g1 :This call is end-to-end encrypted; join with key=');
    expect(me.calls.call.peek()).toBeNull();
    expect(me.calls.ended.peek()?.reason).toBe('e2eeUnsupported');
  });
});

describe('screen sharing', () => {
  // happy-dom's MediaStream does not hold tracks.
  vi.stubGlobal(
    'MediaStream',
    class {
      readonly id = `s${Math.random().toString(36).slice(2)}`;
      private readonly tracks: MediaStreamTrack[] = [];
      getTracks = () => [...this.tracks];
      getVideoTracks = () => this.tracks.filter((t) => t.kind === 'video');
      getAudioTracks = () => this.tracks.filter((t) => t.kind === 'audio');
      addTrack = (t: MediaStreamTrack) => this.tracks.push(t);
      removeTrack = (t: MediaStreamTrack) => this.tracks.splice(this.tracks.indexOf(t), 1);
    },
  );

  it('shares a screen in a 1:1 call and shows the peer’s', async () => {
    const { calls, feed, sent, peers } = fakeCalls('me');
    feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    await calls.startDirect('bob', false);
    const id = calls.call.peek()!.id;
    calls.call.value = { ...calls.call.peek()!, status: 'connected' };
    await calls.toggleScreen();
    expect(calls.local.peek().screen).toBe(true);
    expect(peers[0]?.screen?.kind).toBe('video');
    const media = sent.filter((l) => l.includes('call=media')).map((l) => parse(l)!.tags['+ferrix.chat/call-media']);
    expect(media.at(-1)).toMatch(/screen=(?!off)/);
    expect(calls.tiles.peek().get('\u0000self')?.screen).toBeTruthy();
    await calls.toggleScreen();
    expect(peers[0]?.screen).toBeNull();
    expect(sent.at(-1)).toContain('screen=off');

    // The peer's screen: the stream it announced, apart from its camera.
    const camera = fakeStream(true, false);
    const screen = fakeStream(false, true);
    Object.assign(camera, { id: 'cam' });
    Object.assign(screen, { id: 'scr' });
    const onStream = (calls as unknown as { peerStream(sid: string, s: MediaStream): void }).peerStream.bind(calls);
    onStream('bob', camera);
    onStream('bob', screen);
    feed(`@+ferrix.chat/call=media;+ferrix.chat/call-id=${id};+ferrix.chat/call-media=audio=on,video=off,screen=scr :bob!u@h TAGMSG me`);
    expect(calls.tiles.peek().get('bob')).toMatchObject({ stream: camera, screen });
    feed(`@+ferrix.chat/call=media;+ferrix.chat/call-id=${id};+ferrix.chat/call-media=audio=on,video=off,screen=off :bob!u@h TAGMSG me`);
    expect(calls.tiles.peek().get('bob')).toMatchObject({ stream: camera, screen: null });
  });

  it('announces screen sharing in channel calls', async () => {
    const { calls, feed, sent } = fakeCalls('me');
    await calls.joinGroup('g1', false);
    feed(':srv CALL JOINED g1 #c :{"channel":"#c","media":"audio","mode":"sfu","self":{"nick":"me","sid":"me~1","audio":true,"video":false,"muted":false,"conn":"ok"},"participants":[],"ice":{"iceServers":[]},"sfu":{"url":"wss://x","token":"t"}}');
    await calls.toggleScreen();
    expect(sent).toContain('CALL STATE g1 audio=on,video=off,screen=on');
    feed(':srv CALL INFO :{"version":2,"group":true,"screenShare":false}');
    expect(calls.screenAvailable()).toBe(false);
  });
});

describe('call lifecycle', () => {
  it('does not start a call the user cancelled while it was being prepared', async () => {
    let release: (s: MediaStream) => void = () => undefined;
    const me = fakeCalls('me', { e2eeSupported: () => true, capture: () => new Promise((resolve) => (release = resolve)) });
    const starting = me.calls.startGroup('#c', false);
    me.calls.hangup();
    release(fakeStream(true, false));
    await starting;
    expect(me.sent.some((l) => l.startsWith('CALL START'))).toBe(false);
    expect(me.calls.call.peek()).toBeNull();
  });

  it('forgets participants that left while it was away', async () => {
    const me = fakeCalls('me', { e2eeSupported: () => true });
    await me.calls.joinGroup('g1', false);
    const info = (participants: { nick: string; sid: string }[]) =>
      `:srv CALL JOINED g1 #c :${JSON.stringify({
        channel: '#c',
        media: 'audio',
        mode: 'mesh',
        self: { nick: 'me', sid: 'me~1', audio: true, video: false, muted: false, conn: 'ok' },
        participants: participants.map((p) => ({ ...p, audio: true, video: false, muted: false, conn: 'ok' })),
        ice: { iceServers: [] },
      })}`;
    me.feed(info([{ nick: 'alice', sid: 'alice~2' }, { nick: 'bob', sid: 'bob~3' }]));
    expect([...me.calls.tiles.peek().keys()].sort()).toEqual(['alice~2', 'bob~3', 'me~1']);
    // Reconnected: bob left meanwhile.
    me.feed(':srv 001 me :Welcome', info([{ nick: 'alice', sid: 'alice~2' }]));
    await vi.waitFor(() => expect([...me.calls.tiles.peek().keys()].sort()).toEqual(['alice~2', 'me~1']));
    expect(me.peers.filter((p) => p.closed)).toHaveLength(1);
  });

  it('connects afresh when it comes back on a new connection', async () => {
    const me = fakeCalls('me');
    await me.calls.joinGroup('g1', false);
    const joined = (self: string) =>
      `:srv CALL JOINED g1 #c :${JSON.stringify({
        channel: '#c',
        media: 'audio',
        mode: 'mesh',
        self: { nick: 'me', sid: self, audio: true, video: false, muted: false, conn: 'ok' },
        participants: [{ nick: 'alice', sid: 'alice~2', audio: true, video: false, muted: false, conn: 'ok' }],
        ice: { iceServers: [] },
      })}`;
    me.feed(joined('me~1'));
    expect(me.peers).toHaveLength(1);
    me.calls.call.value = { ...me.calls.call.peek()!, status: 'connected' };
    // Same connection: an ICE restart is enough.
    me.feed(joined('me~1'));
    expect(me.peers).toHaveLength(1);
    // A new connection (new sid): alice dropped our old seat, so we offer anew.
    me.feed(':srv 001 me :Welcome', joined('me~9'));
    await vi.waitFor(() => expect(me.peers).toHaveLength(2));
    expect(me.peers[0]!.closed).toBe(true);
    expect(me.peers[1]!.started).toBe(true);
  });
});
