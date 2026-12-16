# S2S Protocol

The ferrixd server-to-server link protocol — modern, minimal, and distinct
from TS6. (Links to TS6 IRCds are possible through the [TS6
bridge](/guide/federation#bridging-to-ts6-ircds), which translates between
this protocol and TS6 at the edge of the network.) Operational guide:
[Federation](/guide/federation).

## Transport

- **Mutual TLS.** The dialing side verifies the peer's certificate against
  the pinned SHA-256 fingerprint from `[[links]]` before speaking; each
  server presents its own `[tls]` certificate.
- **Line-oriented**, reusing the IRC message grammar (same parser, same
  escaping), with a dedicated frame budget of **16,384 bytes** per line.
- **Bounded mailbox** — each link's outbound queue holds 4096 frames; a
  peer that stops reading is disconnected rather than ballooning memory.
- **Reconnect** — the dialing side retries every 30 seconds, forever.

## Handshake

Both sides send, immediately upon connect:

```
PASS <shared-secret>
SERVER <name> <sid> :<description>
```

Each side validates: the `PASS` token (constant-time comparison), and that
`SERVER <name>` matches the peer name configured for this link. Any
mismatch aborts with `ERROR`. Finally, **loop prevention**: if the peer's
SID or name is already present in the network (our own identity, another
direct link, or a server reachable through one), the link would close a
cycle and is refused with `ERROR :Server … already exists`. After the
handshake, both sides **burst** (below), then exchange deltas.
`PING`/`PONG` keep the link verified.

## Ordering: Lamport clocks

Events carry a **Lamport logical clock** — a monotonic counter merged on
receive (`observe`), incremented on send (`tick`). This gives the network
a consistent happens-before ordering with **no synchronized wall clocks**;
there is no TS6-style timestamp negotiation and no clock-skew failure
mode. Deterministic tie-breaks (e.g. nick collisions) use network UIDs,
which both sides compute identically.

## Message kinds

Users are identified by network-unique **UIDs** (`<sid>` + local id);
channel-membership and mode arguments always use UIDs, never nicks.

### Session / topology

| Frame | Meaning |
| --- | --- |
| `PASS <token>` | handshake secret |
| `SERVER <name> <sid> :<desc>` | identity announcement (handshake only) |
| `SSERVER <name> <sid> <uplink> :<desc>` | introduce a server elsewhere in the network (`uplink` = its tree parent's SID); an introduction of an already-known SID or name is a detected cycle → `ERROR`, link drop |
| `PING <token>` / `PONG <token>` | liveness |
| `SQUIT <sid> :<reason>` | a server (subtree) is leaving the network; forwarded so every server splits the same subtree |
| `ERROR :<reason>` | fatal link error, connection closes |

### Users

| Frame | Meaning |
| --- | --- |
| `UID <sid> <uid> <lamport> <nick> <user> <host> <account> :<realname>` | introduce a user (`account` is `*` when logged out) |
| `NICK <uid> <newnick>` | nick change |
| `QUIT <uid> :<reason>` | user left |
| `SAWAY <uid> [:<reason>]` | away set/cleared |
| `SACCOUNT <uid> <account\|*>` | login/logout |
| `SSETNAME <uid> :<realname>` | realname change (`setname`) |
| `SCHGHOST <uid> <host>` | displayed-host change (`chghost`) |
| `KILL <uid> :<reason>` | forced disconnect (routed toward the user's server) |

### Channels

| Frame | Meaning |
| --- | --- |
| `SJOIN <channel> <uid> <flags> <ts>` | membership (`flags`: `o`, `v`, `ov`, or `-`); `ts` is the sender's channel-creation time |
| `SPART <channel> <uid> :<reason>` | leave |
| `SKICK <channel> <source> <target> :<reason>` | kick, attributed |
| `STOPIC <channel> <source> <setby> <setat> :<text>` | topic with provenance |
| `SMODE <channel> <source> <ts> <flags> [args…]` | mode change (o/v args are UIDs); modes from a *younger* view of the channel are ignored |
| `SUMODE <uid> <flags>` | user modes (`+o`, `+i`) — keeps oper status visible network-wide |
| `SKNOCK <source> <channel> :<mask>` | a knock on an invite-only channel, delivered to that channel's ops on every server |
| `SINVITE <source> <target> <channel>` | cross-server invitation, routed toward the target's server, which records the pending invite and notifies the target |
| `SRENAME <source> <old> <new> :<reason>` | channel rename (draft/channel-rename): every server moves the channel, its history and registration to the new name and resyncs local members |

### Messages

| Frame | Meaning |
| --- | --- |
| `SMSG <source> <target> <P\|N> <msgid\|*> <time_ms\|*> <tags\|*> :<text>` | direct message relay (`P`RIVMSG / `N`OTICE); carries the origin's msgid, send time and client-only tags so every server shows the same message identity (`*` = absent → the receiver mints; the 4- and 6-param legacy forms are still parsed) |
| `SCMSG <source> <channel> <P\|N> <msgid\|*> <time_ms\|*> <tags\|*> :<text>` | channel message relay; a STATUSMSG target keeps its `@`/`+` sigil |
| `SMULTI +<msgid> <source> <target> <P\|N> <time_ms> <tags\|*>` … `SMULTI -<msgid> <source> <target>` (1.9.1+) | wraps the `SMSG`/`SCMSG` lines of a `draft/multiline` batch. `<msgid>` is the batch's msgid, `<tags>` its client-only tags; each line inside carries the msgid `<msgid>` (the first) or `<msgid>/<n>` (`<n>` counting from 0, a trailing `c` for a `draft/multiline-concat` line). The lines are the batch's text cut at line feeds and, for a line too long for one frame, into pieces of at most `max(64, 510 − len(":<source> <COMMAND> <target> :"))` bytes (at least 64: a source and target that leave less get pieces past the frame limit, not a flood of tiny ones), cut between UTF-8 characters; they follow from the stored message, whatever pieces the client sent (unless a plugin rewrote a piece of a continued line to another length). A 1.9.1+ receiver collects the lines and delivers them as one `draft/multiline` batch under `<msgid>`, records one history message and relays the frames on; an unfinished batch is delivered after 30 s or when its link drops (one at a time, each waiting for room on the links it goes out on), and at most 256 are open at once: a receiver collecting 256 ignores the next `SMULTI +`, and that batch's lines then reach it as from an older server — each delivered, recorded and passed on as a message of its own (a valid batch, not dropped). A receiver drops a batch it collects past the limits a valid sender stays in (`MULTILINE_MAX_LINES` plus its bytes over 64-byte pieces, twice `MULTILINE_MAX_BYTES`); lines a plugin grew past them, at the origin or on a server on the way, are sent on without `SMULTI`, one by one under their line msgids. Older servers ignore `SMULTI` and show the lines one by one; a server's `SREDACT` of the batch is followed by one per line msgid (remembered for the last 4096 batches it sent or received, else derived from the stored message), which those servers match and 1.9.1 servers apply to lines they stored one by one, telling no client otherwise. Every server passes the lines on under the origin's line msgids, while a server's stored message may differ from the origin's (a plugin there or on the way rewrote or dropped a line): so the origin, when an `SREDACT` from elsewhere removes one of its channel batches, sends one per line msgid too, with source `*`, on every link |
| `STAGMSG <source> <target> :<tags>`, or `STAGMSG <source> <target> <tags> :<msgid> <time_ms>` (1.8+) | tags-only message (`TAGMSG`) — typing/react/reply reach members on other servers; the second form carries the origin's msgid and time, so a persistent one is kept under the same id on every server it reaches through 1.8+ servers only (an older server reads the tags and drops the rest, so a server behind it mints its own id). `<msgid>` is 1–64 ASCII graphic bytes without `;`, `<time_ms>` an unsigned 64-bit count of milliseconds; if either does not parse, the receiver mints its own id and time |
| `SREDACT <source> <target> <msgid> :<reason>` | message redaction (draft/message-redaction): flooded; every server deletes the message from its history and tells capable local clients |

### Services

| Frame | Meaning |
| --- | --- |
| `SVC <sid> <name> <type> :<info>` | an RFC 2812 service with distribution `*` registered on server `sid`; accepted only from the link routing `sid`, refused (not forwarded) if the name is taken. Burst after users. Added in 1.4 — older peers ignore the verb |
| `SVCQUIT <name>` | the service left; a netsplit forgets every service behind the split |

### Accounts

| Frame | Meaning |
| --- | --- |
| `SACCT <account> <updated_ms> :<fields>` | a self-registered account was created or changed; `fields` is a `key=value;…` list (IRCv3 tag escaping) carrying the Argon2id hash, SCRAM credential, certificate fingerprints, e-mail, verification state and pending code *hash* — and, since 1.6, the account's passkeys (`pk`: public keys, sign counters and names, never a private key), its WebAuthn user handle (`uh`) and its profile (`pf`: the `draft/metadata-2` profile keys as JSON). Unknown fields are ignored, so a 1.5 peer keeps the rest of the record and simply does not learn passkeys or profiles. A 1.6 sender adds the marker `x=1`; a record without it comes from an older peer, and the receiver keeps its own passkeys, user handle and profile for that account instead of clearing them. A record is never stored over a newer one, also in the database. Last writer wins by `updated_ms`; config-seeded accounts are never overwritten. Burst to every new peer. Added in 1.4 |
| `SACCTDEL <account> <updated_ms>` | the account was dropped; ignored if the receiver holds a newer copy. Every server deletes its own channel registrations, read markers and DM history for it and logs out its local sessions |
| `SKEY <account> <device> <updated_ms> :<record\|*>` | an E2EE key-directory device was published, had a prekey consumed, or (`*`) was removed; `record` is the device's JSON bundle. Last writer wins by `updated_ms`; removals are kept as tombstones so an older record cannot revive a device. Devices and tombstones are burst to every new peer. Added in 1.4 |

### Calls {#calls}

Channel calls (`ferrix.chat/calls`) are replicated so members on every
server see and join them; each server is authoritative for its own
participants. Added in 1.5 — older peers ignore the verbs (their users do
not see calls of other servers).

| Frame | Meaning |
| --- | --- |
| `SCALL <id> <channel> :<json>` | a channel call exists (started, or burst): media, mode, `e2ee`, who started it and when, and capacity. Its ban decisions follow it in the burst as one `SCALLMOD` record each (source: the server's SID, target `*`), so the call's ban list never has to fit in one line. Participants travel separately as `SCALLP`, in a burst too. If two servers started calls in the same channel, every server keeps the older one (start time, then id) and ends the other with `replaced` |
| `SCALLEND <id> :<reason>` | a moderator ended the call (`ended`); calls ending because they emptied are ended by each server on its own |
| `SCALLP <id> <uid> + :<json>` | a participant of the sender's server joined or changed (flags, screen sharing, public key, join time). If the same identity joined on two servers, the later join wins |
| `SCALLP <id> <uid> - :<reason>` | that participant left (`left`, `kicked`, `banned`, `moved`, `lost`, …) |
| `SCALLMOD <id> <src-uid\|sid> <action> <target-uid\|*> <key> <at-ms> :<reason>` | a moderator asks the target's server to `MUTE`, `UNMUTE`, `KICK` or `BAN` its participant (`BAN`/`UNBAN` with target `*` update the call's ban list everywhere); the target's server checks the call and applies it. The participant acted on is chosen the same way on every server: a `BAN` acts on the seat holding `<key>` (the banned identity); `KICK`, `MUTE` and `UNMUTE` act only on the seat of `<target-uid>`, on the server that holds it. Actions are uppercase and matched exactly, e.g. `SCALLMOD g1aa 1AAAAAAAA BAN * a:erin 1700000000000 :spam`. `<at-ms>` is when the moderator decided: every server records a ban decision with that same time, so per identity the latest decision wins (a ban over an unban at the same time), whatever order the frames arrive in. A call's ban list holds at most 1.5 MiB of decisions (each server lets its own moderators record 6 KiB, so 256 servers' full lists fit). Past that the oldest decisions (by `<at-ms>`, then identity) drop out and are logged (`calls.ban_limit`), and a decision not newer than the newest one dropped is ignored, so a lifted ban's older copy cannot come back. A server's burst sends that floor first, as `SCALLMOD <id> <sid> FLOOR * <key> <at-ms> :` (from a server source only): the receiver raises its own floor to it and drops every decision not newer. Every server keeps the network's newest decisions, the same set whatever order the records arrive in and across splits; past the cap the oldest bans lapse on every server alike. Decision times above 2<sup>53</sup> ms are rejected. A server source (its SID) carries replicated ban decisions in a burst, and its server removes a local participant whom such a ban (still) covers |
| `SCALLINV <src-uid> <target-uid> <id>` | `CALL INVITE` of a member of another server, routed to the target's server, which rings the target |

1:1 call frames and mesh signalling are ordinary `STAGMSG`s. A link line
may be up to 16 KiB long (a client's whole tag budget fits), unlike client
lines — but only when every hop is a 1.5 server on a native link: a 1.4
server in between ignores the `SCALL*` verbs and keeps the old line limit,
and the TS6 bridge does not carry channel-call frames. On a netsplit each server removes the participants behind the split
(reason `split`).

### Nick holds

| Frame | Meaning |
| --- | --- |
| `SNICKHOLD <nick> <secs> <account\|*>` | RFC 2811 nick delay hint: a user left by ping timeout, hold the nick network-wide (each receiver caps `secs` at its own `nicks.delay_secs`, and ignores it when that is `0`). Netsplit holds need no frame — every server sees the split. Added in 1.4 |

### Network-wide operator actions

| Frame | Meaning |
| --- | --- |
| `SWALLOPS <source> :<text>` | operator broadcast, fanned out to `+w` users on every server |
| `SBAN <+\|-> <mask> <setby> :<reason>` | network ban (G-Line) add/remove, applied as a local K-Line everywhere. On a 1.8+ server, a removal with the reason `by-setter` ends only the G-Line `<setby>` set on the mask, and any other removal ends every G-Line on it (local K-Lines stay). A server before 1.8 removes every ban on the mask for any `SBAN -`, its local K-Lines included |

Like `KILL`, these are trusted network-wide (every link is mutually
authenticated); they are flooded to all links rather than routed.

## Burst

Immediately after the handshake, each side sends the other its view of the
network:

1. the **topology** — every other server it knows (`SSERVER`), parents
   before children, so each `uplink` and each user's SID below is already
   introduced;
2. every local user (`UID`, plus `SAWAY` and `SUMODE` where set);
3. every remote user it routes for **other** links (excluding the peer's
   own users, avoiding echo);
4. per channel: memberships with prefixes (`SJOIN`, carrying the channel's
   timestamp), the topic (`STOPIC`), non-default modes (`SMODE` with source
   `*`), the ban/exception/invite lists chunked six masks per `SMODE`, and
   any outstanding invitations (`SINVITE` with source `*`);
5. a closing `PING` as the **end-of-burst** marker, so the peer can tell
   when it has the complete picture.

## Channel timestamps (netjoin conflicts)

When both sides independently created the same channel, the **older channel
wins** (the TS6 rule). `SJOIN`/`SMODE` therefore carry the sender's
channel-creation timestamp:

- the peer's channel is **older** → we adopt its timestamp and wipe our
  modes and every member's status (for the winner, our channel never
  existed); local members see the resulting `MODE` deltas;
- the peer's channel is **younger** → we keep ours; the joining members
  arrive with no status and the peer's burst modes are ignored;
- equal (or `0`, i.e. unknown — a legacy peer) → the views are merged.

## Routing & security invariants

Enforced on every inbound frame:

- **Route ownership.** The first link to announce a SID owns the route to
  it. A server's own SID is never accepted from a peer.
- **Tree enforcement.** Registering a link claims its SID's route
  atomically; a handshake or `SSERVER` introduction whose SID or name is
  already owned elsewhere is refused (`ERROR`) — the network never runs
  with an active cycle.
- **Origin authorization.** Every user-scoped frame must arrive on the
  link that owns the originating SID's route — a peer cannot speak for
  users or servers it does not route. Violations are dropped and logged.
- **Loop-free forwarding.** Authorized frames are re-forwarded to every
  *other* link (spanning-tree flooding), so multi-hop topologies converge
  without duplicate delivery; channel fan-out is deduplicated per link.
- **UID collisions** resolve deterministically: the smaller network UID
  wins; the loser's server receives a `KILL` for its user.
- **Server-local channels stay local.** No frame naming a `&` channel
  (RFC 2811) is ever serialised for a link — membership, messages, modes,
  topics, kicks, invites, knocks, renames and redactions alike — and such a
  frame arriving from a peer is dropped and logged. Two servers may each
  host an unrelated `&ops`.

## Netsplit semantics

On link loss (transport EOF, `ERROR`, or `SQUIT`): every SID reachable
only through that link is removed transitively; all its users are quit
locally with reason `*.net *.split`; channel memberships are cleaned up
and empty channels disappear. A later reconnect triggers a fresh burst —
state re-converges from scratch rather than trusting a stale delta stream.
