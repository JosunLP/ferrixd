import { describe, expect, it } from 'vitest';

import { CHUNK, MAX_CHUNKS, Reassembler, decodePayload, encodePayload, frameTags, parseFlags, readFrame } from '../src/calls/frames';
import { parse } from '../src/irc/message';
import type { SfuSession } from '../src/calls/sfu';
import { fakeCalls } from './helpers';

/** The tags of the TAGMSGs a client sent. */
function frames(sent: string[]) {
  return sent.filter((l) => l.includes(' TAGMSG ')).map((l) => parse(l)!);
}

describe('call frames', () => {
  it('chunks big payloads and reassembles them in order', () => {
    const sdp = { type: 'offer', sdp: 'a=x'.repeat(4000) };
    const tags = frameTags('offer', 'c1', sdp, { '+ferrix.chat/call-media': 'video' });
    expect(tags.length).toBe(Math.ceil(encodePayload(sdp).join('').length / CHUNK));
    expect(tags[0]!['+ferrix.chat/call']).toBe('offer');
    expect(tags.slice(1).every((t) => t['+ferrix.chat/call'] === 'part')).toBe(true);
    expect(tags.every((t) => /^[A-Za-z0-9_-]*$/.test(t['+ferrix.chat/call-data'] ?? ''))).toBe(true);
    const r = new Reassembler();
    let done: ReturnType<Reassembler['push']> = null;
    for (const t of tags) done = r.push(readFrame(t, 'bob')!);
    expect(done?.frame.kind).toBe('offer');
    expect(done?.frame.tags['+ferrix.chat/call-media']).toBe('video');
    expect(done?.payload).toEqual(sdp);
    expect(decodePayload(encodePayload({ a: 'ü€' }))).toEqual({ a: 'ü€' });
  });

  it('drops out-of-order and foreign parts', () => {
    const tags = frameTags('offer', 'c1', { s: 'x'.repeat(7000) });
    const r = new Reassembler();
    expect(r.push(readFrame(tags[0]!, 'bob')!)).toBeNull();
    expect(r.push(readFrame(tags[2]!, 'bob')!)).toBeNull();
    expect(r.push(readFrame(tags[1]!, 'mallory')!)).toBeNull();
    expect(readFrame({ '+ferrix.chat/call': 'bogus', '+ferrix.chat/call-id': 'x' }, 'a')).toBeNull();
    expect(parseFlags('audio=on,video=off,sid=a~1')).toEqual({ audio: 'on', video: 'off', sid: 'a~1' });
  });

  it('checks both fields of every chunk sequence', () => {
    const tags = frameTags('offer', 'c1', { s: 'x'.repeat(7000) });
    const total = tags.length;
    const r = new Reassembler();
    // A first frame must be chunk 1.
    expect(r.push(readFrame({ ...tags[0]!, '+ferrix.chat/call-seq': `2/${total}` }, 'bob')!)).toBeNull();
    // A continuation must keep the total.
    expect(r.push(readFrame(tags[0]!, 'bob')!)).toBeNull();
    expect(r.push(readFrame({ ...tags[1]!, '+ferrix.chat/call-seq': `2/${total + 1}` }, 'bob')!)).toBeNull();
    let done: ReturnType<Reassembler['push']> = null;
    for (const t of tags.slice(1)) done = r.push(readFrame(t, 'bob')!);
    expect(done?.payload).toEqual({ s: 'x'.repeat(7000) });
  });

  it('refuses to send a payload larger than any receiver accepts', () => {
    expect(frameTags('offer', 'c1', { s: 'x'.repeat(CHUNK * MAX_CHUNKS) })).toEqual([]);
    expect(frameTags('offer', 'c1', { s: 'x'.repeat(CHUNK) }).length).toBeGreaterThan(1);
  });
});

describe('call manager', () => {
  it('rings for an incoming call and stops when answered elsewhere', () => {
    const { calls, feed, sent } = fakeCalls();
    feed(...frameTags('offer', 'c1', { type: 'offer', sdp: 'v=0' }, { '+ferrix.chat/call-media': 'video' }).map((t) => `@${Object.entries(t).map(([k, v]) => `${k}=${v}`).join(';')} :bob!u@h TAGMSG me`));
    expect(calls.ringing.peek()).toMatchObject([{ id: 'c1', kind: 'direct', from: 'bob', video: true }]);
    expect(frames(sent).some((m) => m.tags['+ferrix.chat/call'] === 'ringing' && m.params[0] === 'bob')).toBe(true);
    feed('@+ferrix.chat/call=hangup;+ferrix.chat/call-id=c1;+ferrix.chat/call-reason=answered-elsewhere :srv TAGMSG me');
    expect(calls.ringing.peek()).toEqual([]);
  });

  it('does not ring for an offer without an SDP', () => {
    const { calls, feed, sent } = fakeCalls();
    feed('@+ferrix.chat/call=offer;+ferrix.chat/call-id=c9 :bob!u@h TAGMSG me');
    feed(...frameTags('offer', 'c8', { type: 'answer', sdp: 'v=0' }).map((t) => `@${Object.entries(t).map(([k, v]) => `${k}=${v}`).join(';')} :bob!u@h TAGMSG me`));
    expect(calls.ringing.peek()).toEqual([]);
    expect(frames(sent).some((m) => m.tags['+ferrix.chat/call'] === 'ringing')).toBe(false);
  });

  it('does not bring media back when the call hangs up while the camera turns off', async () => {
    const { calls, feed, peers } = fakeCalls();
    const wire = (tags: Record<string, string>) => `@${Object.entries(tags).map(([k, v]) => `${k}=${v}`).join(';')} :bob!u@h TAGMSG me`;
    feed(...frameTags('offer', 'c3', { type: 'offer', sdp: 'v=0' }).map(wire));
    const accepting = calls.accept('c3', true);
    feed(':srv CALL ICE :{"iceServers":[{"urls":["stun:s"]}],"ttl":600}');
    await accepting;
    expect(calls.local.peek().video).toBe(true);
    let release!: () => void;
    peers[0]!.gate = new Promise<void>((resolve) => (release = resolve));
    const turningOff = calls.toggleVideo();
    calls.hangup();
    release();
    await turningOff;
    expect(calls.local.peek()).toEqual({ stream: null, audio: false, video: false, muted: false, screen: false });
  });

  it('accepts a call, answers the offer and hangs up', async () => {
    const { calls, feed, sent, peers } = fakeCalls();
    const wire = (tags: Record<string, string>) => `@${Object.entries(tags).map(([k, v]) => `${k}=${v}`).join(';')} :bob!u@h TAGMSG me`;
    feed(...frameTags('offer', 'c2', { type: 'offer', sdp: 'v=0' }).map(wire));
    feed(...frameTags('candidate', 'c2', { candidate: 'a=1' }).map(wire));
    const accepting = calls.accept('c2', false);
    feed(':srv CALL ICE :{"iceServers":[{"urls":["stun:s"]}],"ttl":600}');
    await accepting;
    expect(calls.call.peek()).toMatchObject({ kind: 'direct', id: 'c2', peer: 'bob' });
    expect(peers[0]?.polite).toBe(true);
    expect(frames(sent).some((m) => m.tags['+ferrix.chat/call'] === 'answer')).toBe(true);
    expect(peers[0]?.handled.map(([k]) => k)).toEqual(['candidate']);
    // Adding video mid-call: the peer renegotiates, the other side learns.
    await calls.toggleVideo();
    expect(calls.local.peek().video).toBe(true);
    expect(frames(sent).some((m) => m.tags['+ferrix.chat/call'] === 'media' && m.tags['+ferrix.chat/call-media'] === 'audio=on,video=on,screen=off')).toBe(true);
    await calls.toggleAudio();
    expect(calls.local.peek().audio).toBe(false);
    calls.hangup();
    expect(calls.call.peek()).toBeNull();
    expect(calls.ended.peek()?.reason).toBe('hangup');
    expect(peers[0]?.closed).toBe(true);
    expect(frames(sent).at(-1)?.tags['+ferrix.chat/call']).toBe('hangup');
  });

  it('reports an unreachable callee and a declined call', async () => {
    const { calls, feed, sent } = fakeCalls();
    feed(':srv CALL ICE :{"iceServers":[],"ttl":600}');
    await calls.startDirect('bob', false);
    const id = calls.call.peek()!.id;
    const offer = frames(sent).find((m) => m.tags['+ferrix.chat/call'] === 'offer');
    expect(offer?.tags['+ferrix.chat/call-media']).toBe('audio');
    feed(`:srv FAIL TAGMSG CALL_UNAVAILABLE bob ${id} :That user cannot be called right now`);
    expect(calls.call.peek()).toBeNull();
    expect(calls.ended.peek()?.reason).toBe('unavailable');

    await calls.startDirect('bob', true);
    const id2 = calls.call.peek()!.id;
    feed(`@+ferrix.chat/call=reject;+ferrix.chat/call-id=${id2} :bob!u@h TAGMSG me`);
    expect(calls.ended.peek()?.reason).toBe('rejected');
  });

  it('tracks channel calls, participants and moderation', async () => {
    const { calls, feed, sent, peers } = fakeCalls();
    feed(':me!u@h JOIN #c');
    expect(sent).toContain('CALL LIST #c');
    feed(':srv CALL ACTIVE #c g1 video 2 alice 1767225600', ':srv CALL ENDLIST #c');
    expect(calls.channelCalls.peek().get('#c')).toMatchObject({ id: 'g1', media: 'video', count: 2 });

    await calls.joinGroup('g1', false);
    expect(sent).toContain('CALL JOIN g1 audio');
    feed(':srv CALL JOINED g1 #c :{"channel":"#c","media":"video","mode":"mesh","self":{"nick":"me","sid":"me~1","audio":true,"video":false,"muted":false,"conn":"ok"},"participants":[{"nick":"alice","sid":"alice~2","audio":true,"video":true,"muted":false,"conn":"ok"}],"ice":{"iceServers":[]}}');
    expect([...calls.tiles.peek().keys()].sort()).toEqual(['alice~2', 'me~1']);
    expect(peers[0]?.started).toBe(true);
    expect(frames(sent).some((m) => m.params[0] === 'alice' && m.tags['+ferrix.chat/call-id'] === 'g1')).toBe(true);

    // A newcomer offers to us: we answer as the polite side.
    feed(':srv CALL PARTICIPANT g1 bob JOIN audio=on,video=off,muted=no,conn=ok,sid=bob~3');
    feed(...frameTags('offer', 'g1', { type: 'offer', sdp: 'x' }).map((t) => `@${Object.entries(t).map(([k, v]) => `${k}=${v}`).join(';')} :bob!u@h TAGMSG me`));
    await Promise.resolve();
    expect(peers[1]?.polite).toBe(true);
    expect(peers[1]?.accepted).toEqual({ type: 'offer', sdp: 'x' });
    expect(calls.channelCalls.peek().get('#c')?.count).toBe(3);

    // Muted by a moderator: the microphone cannot be turned on.
    feed(':srv CALL MUTED g1 alice');
    expect(calls.local.peek()).toMatchObject({ muted: true, audio: false });
    await calls.toggleAudio();
    expect(calls.local.peek().audio).toBe(false);
    feed(':srv CALL UNMUTED g1 alice');
    expect(calls.local.peek()).toMatchObject({ muted: false, audio: false });

    feed(':srv CALL PARTICIPANT g1 bob LEAVE reason=left,sid=bob~3');
    expect(calls.tiles.peek().has('bob~3')).toBe(false);
    feed(':srv CALL KICKED g1 alice :bye', ':srv CALL LEFT g1 kicked');
    expect(calls.call.peek()).toBeNull();
    expect(calls.ended.peek()?.reason).toBe('kicked');
    feed(':srv CALL ENDED #c g1 empty');
    expect(calls.channelCalls.peek().has('#c')).toBe(false);
  });

  it('matches a late failure to the abandoned attempt that caused it', async () => {
    const { calls, feed, sent } = fakeCalls();
    await calls.joinGroup('#a', false);
    calls.hangup();
    // Again, for the same channel, before the first answer arrived.
    await calls.joinGroup('#a', false);
    expect(sent.filter((l) => l === 'CALL JOIN #a audio')).toHaveLength(2);
    feed(':srv FAIL CALL NO_SUCH_CALL JOIN #a :No such call');
    expect(calls.call.peek()).toMatchObject({ peer: '#a', status: 'connecting' });
    feed(':srv FAIL CALL NO_SUCH_CALL JOIN #a :No such call');
    expect(calls.call.peek()).toBeNull();
  });

  it('keeps the SFU session for the same seat and replaces it when the rights change', async () => {
    const sessions: { connects: number; disconnects: unknown[] }[] = [];
    const { calls, feed } = fakeCalls('me', {
      sfu: (events) => {
        const record = { connects: 0, disconnects: [] as unknown[] };
        sessions.push(record);
        return {
          connect: async () => {
            record.connects++;
            events.onState('connected');
          },
          disconnect: (options?: unknown) => {
            record.disconnects.push(options ?? null);
          },
          setTrack: async () => undefined,
          setScreen: async () => undefined,
          setScreenAudio: async () => undefined,
          setKey: async () => undefined,
          setOutput: async () => undefined,
        } as unknown as SfuSession;
      },
    });
    const joined = (muted: boolean) =>
      `:srv CALL JOINED s1 #c :{"channel":"#c","media":"audio","mode":"sfu","sfu":{"url":"wss://sfu","token":"t"},"self":{"nick":"me","sid":"me~1","audio":true,"video":false,"muted":${muted},"conn":"ok"},"participants":[],"ice":{"iceServers":[]}}`;
    await calls.joinGroup('#c', false);
    feed(joined(false));
    await Promise.resolve();
    expect(sessions).toHaveLength(1);
    // A resume with the same seat and rights: the session carries on.
    feed(joined(false));
    await Promise.resolve();
    expect(sessions).toHaveLength(1);
    // Muted by a moderator meanwhile: a new token, a new session; the old
    // one is replaced, not hung up (the local tracks stay).
    feed(joined(true));
    await Promise.resolve();
    expect(sessions).toHaveLength(2);
    expect(sessions[0]?.disconnects).toEqual([{ keepTracks: true }]);
    // An ordinary hang-up ends the session and its tracks.
    calls.hangup();
    expect(sessions[1]?.disconnects.at(-1)).not.toEqual({ keepTracks: true });
    expect(calls.local.peek().stream).toBeNull();
  });

  it('resumes a channel call after reconnecting', async () => {
    const { calls, feed, sent } = fakeCalls();
    await calls.joinGroup('#c', true);
    feed(':srv CALL JOINED g7 #c :{"channel":"#c","media":"audio","mode":"mesh","self":{"nick":"me","sid":"me~1","audio":true,"video":true,"muted":false,"conn":"ok"},"participants":[],"ice":{"iceServers":[]}}');
    expect(calls.call.peek()).toMatchObject({ id: 'g7', status: 'connected' });
    sent.length = 0;
    feed(':srv 001 me :Welcome');
    expect(sent).toContain('CALL JOIN g7 video');
  });
});
