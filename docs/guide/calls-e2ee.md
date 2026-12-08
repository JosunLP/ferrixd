# Calls & End-to-End Encryption

ferrixd ships two opt-in vendor extensions for modern clients:

- **`ferrix.chat/calls`** — voice and video calls with screen sharing: 1:1
  calls between two users and calls in channels, across
  [linked servers](/guide/federation) too, optionally end-to-end encrypted
  (when the server's [`e2ee` policy](#end-to-end-encrypted-media) allows or requires
  it, the call is started encrypted, and every participant's client can do
  it). The server never touches media; it relays
  and polices the signalling, keeps the authoritative state of every call,
  hands out STUN/TURN (and SFU) credentials and enforces moderation.
- **`ferrix.chat/e2ee`** *(experimental)* — a key directory for
  Signal/OMEMO-style end-to-end encryption. The server brokers **public**
  prekey bundles and stores ciphertext it cannot read.

Both are off by default and do nothing for clients that do not request them.
The [web client](/guide/web-client) supports both call kinds out of the box.

## Calls

```toml
[calls]
enabled = true
stun_urls = ["stun:turn.example.org:3478"]
turn_urls = ["turn:turn.example.org:3478", "turns:turn.example.org:5349"]
turn_secret_env = "FERRIXD_TURN_SECRET"   # coturn static-auth-secret
require_account = true
screen_share = true        # allow sharing screens (default)
e2ee = "optional"          # end-to-end encrypted media: off | optional | required

# Channel calls through a LiveKit SFU (optional; without it small channel
# calls use a peer-to-peer mesh).
[calls.sfu]
url = "wss://sfu.example.org"
api_key = "ferrixd"
api_secret_env = "FERRIXD_SFU_SECRET"
```

All settings are in the [configuration reference](/reference/config#calls-optional).

### How media flows

| | Media path | Who enforces mute/removal |
| --- | --- | --- |
| **1:1 call** | WebRTC directly between the two browsers; TURN relays when a direct path fails (or always, with `relay_only`) | the server ends the call |
| **Channel call, SFU** | every participant sends once to the SFU, which forwards to the others | the SFU (the server revokes publish rights / removes the participant through the LiveKit room-service API) |
| **Channel call, mesh** | a 1:1 WebRTC connection between every pair — small calls only (`mesh_max_participants`) | the server stops relaying signalling; clients stop playing a muted participant |

Channel calls are opt-in: set `group_calls = true`. `group_media = "auto"`
(the default) uses the SFU when `[calls.sfu]` is configured **and** its
secret environment variable is set and non-empty, and the mesh otherwise.

::: info Encryption
WebRTC media is always encrypted in transit (DTLS-SRTP). On top of that,
a call is **end-to-end encrypted** when the server's `e2ee` policy permits
it (not `"off"`), the call uses it (a 1:1 call whose clients negotiated
end-to-end encryption; a channel call started with `e2ee`, or any call
under `"required"`) and every
participant's client can do it (see
[End-to-end encrypted media](#end-to-end-encrypted-media)): then neither
ferrixd, nor the SFU, nor a TURN relay can see or hear the media — they
only ever handle ciphertext.
:::

### Discovery — `CALL INFO`

```
CALL INFO
:irc.example.org CALL INFO :{"version":2,"group":true,"groupMode":"sfu","maxParticipants":25,"meshMaxParticipants":4,"ringTimeout":45,"reconnectGrace":30,"requireAccount":true,"relayOnly":false,"maxBitrateKbps":0,"startLevel":"member","moderateLevel":"op","privacy":"all","screenShare":true,"e2ee":"optional"}
```

The capability is advertised as `ferrix.chat/calls=version=2`. `INFO` and
`PRIVACY` work without an account; everything else needs one while
`require_account` is on (`FAIL CALL ACCOUNT_REQUIRED`).

### ICE servers — `CALL ICE` {#ice-servers-call-ice}

```
CALL ICE
:irc.example.org CALL ICE :{"iceServers":[{"urls":["stun:…"]},{"urls":["turn:…"],"username":"1767225600:alice","credential":"…"}],"ttl":3600}
```

The JSON is shaped like WebRTC's `RTCConfiguration`; with `relay_only` it
also carries `"iceTransportPolicy":"relay"`, and with `max_bitrate_kbps` a
`"maxBitrateKbps"` cap clients should apply per track. TURN credentials
follow the [coturn REST scheme](https://github.com/coturn/coturn/wiki/turnserver#turn-rest-api):
`username = <expiry>:<account>`, `credential = base64(HMAC-SHA1(secret, username))`.
Configure coturn with `use-auth-secret` and the same `static-auth-secret`.
They are only minted for logged-in users, and only when the secret
environment variable is set. `relay_only = true` means no participant of a
1:1 or mesh call learns another's IP address, at the cost of relaying all
media; it needs `require_account = true` (guests get no TURN credentials).
If TURN cannot be offered (the secret is missing), `CALL ICE` answers
`FAIL CALL RELAY_UNAVAILABLE` rather than handing out a configuration that
would expose addresses; `CALL START` and `CALL JOIN` of a mesh call refuse
the same way, before your current call is touched. `relay_only` does not reach **SFU-backed** channel
calls: media to the SFU follows the SFU's own ICE settings, so configure
relay-only transport there (LiveKit: its TURN settings) if you need it.

### 1:1 calls — signalling frames

1:1 signalling travels as `TAGMSG`s to a **nick** carrying client tags:

| Tag | Meaning |
| --- | --- |
| `+ferrix.chat/call` | the frame kind (below) |
| `+ferrix.chat/call-id` | a client-chosen id, 1–64 of `[A-Za-z0-9_-]`, on every frame |
| `+ferrix.chat/call-data` | the payload (SDP, ICE candidate) as base64url JSON — or one chunk of it |
| `+ferrix.chat/call-seq` | `i/n`: chunk `i` of `n` |
| `+ferrix.chat/call-media` | `audio`/`video` on an offer; `audio=on,video=off,screen=<stream id>\|off` on a `media` frame |
| `+ferrix.chat/call-reason` | why a call ended (on `hangup`/`reject`) |
| any other client tags | relayed untouched |

| Kind | Sent by | Meaning |
| --- | --- | --- |
| `offer` | caller | start a call (first chunk of the SDP offer); also renegotiation |
| `ringing` | callee | a device of the callee is ringing |
| `answer` | callee | accept (first chunk of the SDP answer); also renegotiation |
| `candidate` | both | an ICE candidate |
| `media` | both | the sender turned its microphone, camera or screen share on/off |
| `key` | both | an end-to-end media key, wrapped for the recipient (channel calls through an SFU) |
| `part` | both | a further chunk of the previous frame's payload |
| `reject` | callee | decline (`call-reason=busy` when already in a call, `e2ee` when the call cannot be encrypted as required) |
| `hangup` | both | end the call (`call-reason=e2ee`: see below) |

An SDP offer is larger than the IRCv3 client-tag limit, so the payload is
split into chunks of ≤ 3000 characters: the first chunk rides on the frame's
own kind with `call-seq=1/n`, the others follow as `part` frames with the
same call id and `call-seq=2/n` … `n/n`.

```
@+ferrix.chat/call=offer;+ferrix.chat/call-id=k3j9;+ferrix.chat/call-media=video;+ferrix.chat/call-data=eyJ0eXBl…;+ferrix.chat/call-seq=1/2 TAGMSG bob
@+ferrix.chat/call=part;+ferrix.chat/call-id=k3j9;+ferrix.chat/call-data=…;+ferrix.chat/call-seq=2/2 TAGMSG bob
@+ferrix.chat/call=ringing;+ferrix.chat/call-id=k3j9 TAGMSG alice
@+ferrix.chat/call=answer;+ferrix.chat/call-id=k3j9;+ferrix.chat/call-data=…;+ferrix.chat/call-seq=1/1 TAGMSG alice
@+ferrix.chat/call=hangup;+ferrix.chat/call-id=k3j9 TAGMSG bob
```

#### Several devices

With [multiclient](/guide/accounts#several-devices-one-user-multiclient) a user may be connected from several
devices. An offer rings **every** connection of the callee that negotiated
`ferrix.chat/calls`. The first device to `answer` (or `reject`) takes the
call; the others get
`@+ferrix.chat/call=hangup;+ferrix.chat/call-reason=answered-elsewhere`
(or `rejected-elsewhere`) from the server and stop ringing. From then on
the call is **bound** to the two devices that placed and answered it:
frames from or to other connections of the same users are refused, so a
second tab cannot hijack a running call.

If a bound device's connection drops, the call survives for
`reconnect_grace_secs`; the user's next connection (recognised by account,
or nick for guests) takes over the call by sending a frame for it — the web
client re-sends its media state and restarts ICE. After the grace period the
server ends the call with reason `lost`.

#### Server-side policy

The server refuses a frame with `FAIL TAGMSG <code> <target> [<call-id>]`:

| Code | When |
| --- | --- |
| `INVALID_CALL` | unknown frame kind or missing/malformed `call-id` |
| `CALL_NOT_ALLOWED` | the target is a channel, the call id belongs to other users, the frame comes from a device the call is not bound to, or the frame does not fit the call's state |
| `CALL_UNAVAILABLE` | the callee does not accept calls from you (privacy, `SILENCE`), has no calls-capable connection, or is offline |
| `CALL_ENDED` | the call has already ended |
| `NO_SUCH_CALL` | a non-offer frame for an unknown call |
| `CALL_LIMIT` | `max_concurrent_calls` reached |
| `ACCOUNT_REQUIRED` | `require_account` is on and the sender is not logged in |
| `RATE_LIMITED` | more than `offers_per_minute` offers |

The server itself ends a call by sending
`@+ferrix.chat/call=hangup;+ferrix.chat/call-id=…;+ferrix.chat/call-reason=<reason> :<server> TAGMSG <nick>`
to both parties. Reasons: `unanswered` (rang `ring_timeout_secs` without
answer), `timeout` (`max_duration_secs`), `gone` (a party disconnected
before the call was answered), `lost` (did not come back within the grace
period), `disabled` (calls were switched off), `answered-elsewhere`,
`rejected-elsewhere`. Calls to users on [linked servers](#across-linked-servers)
work the same way.

#### Who may call you — `CALL PRIVACY`

```
CALL PRIVACY [all|accounts|channels|none]
:irc.example.org CALL PRIVACY channels
```

| Value | Who may ring you |
| --- | --- |
| `all` | anyone (default) |
| `accounts` | logged-in users |
| `channels` | users sharing a channel with you |
| `none` | nobody |

A user you `SILENCE` cannot ring you either. A refused offer looks the same
as an offline callee (`CALL_UNAVAILABLE`), so it does not reveal your
setting. The setting lasts for your session; the web client stores it and
sends it again after connecting.

### Channel calls

Each channel has at most one call. Only channel members see it, can join or
are rung for it.

| Command | Who | Reply / effect |
| --- | --- | --- |
| `CALL START <#channel> [audio\|video] [e2ee] [key=<public key>]` | `start_level` | `CALL STARTED <#channel> <id> <media> <nick>` to all members, then `JOINED` for the starter |
| `CALL JOIN <id\|#channel> [audio\|video] [key=<public key>]` | members | `CALL JOINED <id> <#channel> :<json>` to the joiner, `PARTICIPANT … JOIN` to the others |
| `CALL LEAVE <id\|#channel>` | participants | `CALL LEFT <id> left`; `PARTICIPANT … LEAVE` to the others |
| `CALL STATE <id> audio=on,video=off[,screen=on\|off][,conn=ok\|poor\|reconnecting][,key=<public key>]` | participants | `PARTICIPANT … UPDATE` to everyone (only when something changed) |
| `CALL LIST <#channel>` | members | `CALL ACTIVE <#channel> <id> <media> <count> <started-by> <started-at>` per call, then `CALL ENDLIST <#channel>` |
| `CALL WHO <id\|#channel>` | members | `CALL PARTICIPANT <id> <nick> STATE <flags>` each, then `CALL ENDWHO <id>` |
| `CALL INVITE <id\|#channel> <nick>` | participants | `:<you> CALL INVITE <id> <#channel> <media>` rings every capable device of `<nick>` (who must be on the channel); `CALL INVITED <id> <nick>` to you |
| `CALL MUTE\|UNMUTE <id\|#channel> <nick>` | `moderate_level` | `CALL MUTED\|UNMUTED <id> <by>` to the participant, `PARTICIPANT … UPDATE` to everyone |
| `CALL KICK <id\|#channel> <nick> [:reason]` | `moderate_level` | `CALL KICKED <id> <by> :<reason>` to the participant; may rejoin |
| `CALL BAN <id\|#channel> <nick> [:reason]` | `moderate_level` | like `KICK`, and the participant cannot rejoin this call |
| `CALL UNBAN <id\|#channel> <nick>` | `moderate_level` | `CALL UNBANNED <id> <nick>` |
| `CALL END <id\|#channel>` | `moderate_level` | `CALL ENDED <#channel> <id> ended` to all members |

Levels are `member`, `voice` (`+v` or `+o`) and `op` (`+o`); IRC operators
count as `op`. In a moderated (`+m`) channel those who may not speak join
muted. Participant flags look like
`audio=on,video=off,muted=no,conn=ok,screen=off,sid=alice~1hb42,key=BKx…` —
`muted=yes` means a moderator withholds the participant's audio (it cannot
turn its microphone on until unmuted), `conn=lost` that its connection
dropped and it may still come back, `screen=on` that it shares its screen,
`sid` is its media identity (the SFU participant identity, unique across
the network) and `key` its public key for end-to-end encryption.

`JOINED` carries everything the client needs:

```json
{
  "channel": "#rust", "media": "video", "mode": "sfu", "e2ee": true,
  "self": {"nick": "alice", "sid": "alice~1hb42", "audio": true, "video": true, "muted": false, "conn": "ok", "screen": false, "key": "BKx…"},
  "participants": [{"nick": "bob", "sid": "bob~2lf7", "audio": true, "video": false, "muted": false, "conn": "ok", "screen": true, "key": "BPq…"}],
  "startedBy": "alice", "startedAt": 1767225600000, "capacity": 25,
  "ice": {"iceServers": […]},
  "sfu": {"url": "wss://sfu.example.org", "token": "<join token>"}
}
```

`PARTICIPANT <id> <nick> JOIN|UPDATE|LEAVE <flags> [:<reason>]` keeps every
participant's view current. A call ends — `CALL ENDED <#channel> <id> <reason>`
to every member — when its last participant leaves (`empty`), a
moderator ends it (`ended`), it lasts longer than `max_duration_secs`
(`timeout`), calls are disabled (`disabled`), or — across linked servers —
it lost to an older call started in the same channel at the same time
(`replaced`), or the channel started hiding its members (`+q`/`+a`, reason
`hidden` — `CALL WHO` is refused there too). If joins on two linked servers
overfill a call at once, the latest joins leave again with reason `full`.
A participant who parts the
channel or quits leaves the call; one whose connection drops is shown as
`conn=lost` and removed after `reconnect_grace_secs` unless it sends
`CALL JOIN` again from a new connection, which resumes its place (keeping a
moderator's mute). `CALL JOIN` from another device of the same user moves
the call there; the old device gets `CALL LEFT <id> moved`. A seat taken
over by a new connection (a resume or a move, here or on a linked server)
gets a new `sid`: the others see `PARTICIPANT <id> <nick> LEAVE
reason=moved,sid=<old>` before the `JOIN` with the new one, and drop their
media connections and keys for the old seat. A user is in at most one
channel call at a time.

Errors are `FAIL CALL <code> <subcommand> …`: `INVALID_PARAMS`,
`ACCOUNT_REQUIRED`, `NOT_ON_CHANNEL`, `NO_SUCH_CALL`, `CALL_NOT_ALLOWED`
(channel calls disabled), `NOT_PERMITTED`, `ALREADY_ACTIVE` (with the
running call's id), `CALL_FULL`, `BANNED_FROM_CALL`, `NOT_IN_CALL`,
`ALREADY_IN_CALL`, `USER_NOT_ON_CHANNEL`, `CALL_UNAVAILABLE`, `MUTED`,
`CALL_LIMIT` (also: the call cannot record another ban decision on
`CALL BAN`/`CALL UNBAN`),
`RATE_LIMITED`, `SFU_UNAVAILABLE`, `E2EE_REQUIRED` (an end-to-end encrypted
call joined without `key=`, or an unencrypted call on a server that
requires encryption), `RELAY_UNAVAILABLE` (`CALL ICE`, or `START`/`JOIN` of
a mesh call, under `relay_only` without TURN). Switching to another call keeps your current one until the
new join has succeeded.

#### Mesh signalling

In a mesh call the participants signal each other pairwise with the 1:1
frames above, using the **channel call's id** as `call-id`. The participant
that joined later sends the offers to everyone already in the call. The
server relays such frames only between current participants (from and to
the devices they joined from), so a removed participant cannot negotiate
again. Withholding signalling does not close a media path already
established: the remaining clients close their peer connection to a seat
when its departure arrives (the web client does).

#### SFU (LiveKit)

ferrixd speaks the [LiveKit](https://livekit.io) protocol: it mints HS256
join tokens (identity = participant `sid`, room = `ferrix-<call id>`,
valid `token_ttl_secs`) and calls the room-service API (`UpdateParticipant`
to mute, `RemoveParticipant` to kick or ban, `DeleteRoom` when the call
ends). Run a LiveKit server with the same API key and secret:

```yaml
# livekit.yaml
keys:
  ferrixd: <the secret in FERRIXD_SFU_SECRET>
room:
  auto_create: true
```

The SFU decides what it forwards; set its own TURN/ports according to the
[LiveKit deployment guide](https://docs.livekit.io/home/self-hosting/deployment/).
The web client's CSP already allows `wss:` connections; the SFU's URL must
be reachable from the browsers.

### Screen sharing

A participant shares a screen (or a window, or a tab) as an additional video
track; `screen_share = false` forbids it.

- **1:1 and mesh calls:** the screen travels in a stream of its own on the
  existing peer connection(s). The sharer tells its peers which stream it is
  with a `media` frame, `+ferrix.chat/call-media=audio=on,video=on,screen=<stream id>`
  (`screen=off` when it stops), so they can show it apart from the camera.
- **SFU calls:** the client publishes the track with the LiveKit source
  `screen_share`; the join token allows it (and moderation withholds it like
  the camera).
- In channel calls the sharer also sends `CALL STATE <id> screen=on|off`,
  so every participant sees `screen=on` in its flags. With
  `screen_share = false` the server refuses `screen=on` with
  `FAIL CALL CALL_NOT_ALLOWED` and the SFU token does not grant the source.

The web client shows a shared screen whole, above the participants.

**Sound.** The share asks the browser for the audio of what is shared — a
tab's sound, a window's sound where the platform supports it, or the
system's sound for a whole screen — without echo cancellation, noise
suppression or gain control, in stereo at 48 kHz. It travels as a second
audio track next to the microphone (1:1 and mesh: on the same peer
connection, sent at up to 128 kbit/s; SFU: the LiveKit source
`screen_share_audio`), so the microphone can stay muted while the shared
sound plays. Viewers get a speaker button on the shared screen to mute or
unmute it; the sharer sees a hint when no sound is being shared (for
example when "Share audio" was left unticked in the browser's picker).
Which surfaces can share sound is up to the browser: Chromium shares tab
audio everywhere and system audio on Windows and ChromeOS; Firefox and
Safari currently share no screen audio.

### End-to-end encrypted media

`e2ee = "optional"` (the default) lets clients encrypt calls end to end;
`"required"` makes every call encrypted (clients that cannot encrypt cannot
take part, and a call mirrored from a linked server that is not encrypted
cannot be joined from here — `FAIL CALL E2EE_REQUIRED`); `"off"` leaves media with transport encryption only. Clients see
the setting in `CALL INFO` (`"e2ee"`).

Every participant makes two fresh key pairs for each call — **ECDH P-384**
and **ML-KEM-1024** (FIPS 203) — and agrees keys with each other participant
through both, a hybrid as BSI TR-02102 recommends: the result stays secret
as long as either half holds, so recorded calls stay safe from a future
quantum computer ("harvest now, decrypt later") without trusting ML-KEM
alone. The **public key** a participant announces is the raw P-384 point
followed by the first 16 bytes of SHA-256 over its ML-KEM encapsulation key
(113 bytes, base64url — 151 characters):

| Call | Where the public key travels |
| --- | --- |
| 1:1 | in the JSON of the SDP payload of `offer` and `answer`: `{"type":"offer","sdp":"…","key":"<public key>"}` |
| channel | `key=` on `CALL START`/`JOIN` (also `CALL STATE … key=`); the server hands it out in `JOINED` (`"key"`) and in the participant flags (`key=`) |

The ML-KEM keys themselves (1568 bytes) are too large for `key=`, so they
travel in call frames, which are chunked:

| Call | ML-KEM exchange |
| --- | --- |
| 1:1 | the offer carries `"kem":{"ek":"<caller's encapsulation key>"}`; the first answer `"kem":{"ek":"<callee's key>","ct":"<ciphertext for the caller>"}`; the caller finishes with a `key` frame `{"kem":{"ct":"<ciphertext for the callee>"}}` |
| channel | `key` frames to the participant's nick: `{"from":"<sid>","to":"<sid>","kem":{"ek":"…"}}`, then `{"from":…,"to":…,"kem":{"ct":"…"}}` once the other side's key arrived |

Each side checks that a received encapsulation key matches the commitment
in the public key it announced (otherwise the call fails with an encryption
error), encapsulates a secret to it and sends the ciphertext. A pair is
ready once both secrets exist — one encapsulated by each side — and gives
up after 20 seconds. Until then, no media is sent or accepted on that link.
Keys of clients from before the hybrid scheme (a bare P-256 point) are
refused: such clients cannot join encrypted calls with current ones.

A channel call is end-to-end encrypted when it was started with the `e2ee`
option (or the policy is `required`): `JOINED` says `"e2ee":true`, and a
`JOIN` without `key=` fails with `E2EE_REQUIRED`. A 1:1 call is encrypted when
both sides announced a key; if only one did, it continues with transport
encryption only — unless the policy is `required`, in which case the client
hangs up with `call-reason=e2ee`.

Each pair of participants combines the ECDH secret (48 bytes) and both
ML-KEM secrets (32 bytes each, the one encapsulated by the holder of the
smaller public key first); HKDF-SHA-256 (salt: both public keys, sorted and
joined with `.`) turns that into keys:

- **1:1 and mesh calls** — one peer connection per pair: the media key of
  each direction is `HKDF(info = "ferrix.chat/call-media|<sender's public key>|<call id>")`.
- **SFU calls** — every participant picks a random 32-byte media key and
  hands it to every other participant in a `key` frame (to their nick, with
  the call's id), wrapped with AES-256-GCM under
  `HKDF(info = "ferrix.chat/call-key|<call id>")`:

  ```json
  {"from": "alice~1hb42", "to": "bob~2lf7", "idx": 0, "iv": "<base64url>", "ct": "<base64url>"}
  ```

  with `<call id>|<from>|<to>|<idx>` as additional data. When someone
  leaves, everyone still in the call picks a new key (the next `idx`), hands
  it out and switches to it a moment later, so the leaver cannot follow the
  rest of the call. The web client feeds the keys to LiveKit's frame
  encryption (one key per participant identity).

Media frames are encrypted with AES-GCM in an encoded-transform worker
(WebRTC Encoded Transform, or Chrome's encoded streams): `header | ciphertext | iv (12 bytes) | 0x01`, where the header —
1 byte of audio, 10 bytes of a VP8 key frame, 3 of a delta frame — stays
readable for the packetizer and is authenticated. Encrypted mesh and 1:1 video is limited to VP8 (whose header this assumes). A
client never sends unencrypted frames on a link meant to be encrypted, and
drops frames that do not decrypt.

The server cannot read the media, but it could hand out a key of its own (a
man in the middle). The **safety code** shows that: SHA-256 over every
participant's public key, sorted, shown as six groups of five digits. It is
a fingerprint of the keys: when it matches for everyone, they saw the same
keys (a shortened hash, so a match is overwhelming evidence, not a
mathematical proof) — compare it out of band (the web client shows it on the lock in the call
header). It covers the set of keys, not which participant holds which.
Because each public key commits to its
ML-KEM key, the code covers both halves of the hybrid. It changes whenever someone joins or leaves.

### Across linked servers

Calls work across [linked servers](/guide/federation):

- **1:1 calls** — frames to a user on another server are routed there; that
  server tracks the call too and binds it to the device that answers, so the
  same device rules apply on both sides. A refused call comes back as
  `reject` with `call-reason=unavailable`.
- **Channel calls** are replicated: each server is authoritative for its own
  participants and mirrors the rest (`SCALL`, `SCALLP`, `SCALLEND`,
  `SCALLMOD`, `SCALLINV` in the [S2S protocol](/reference/s2s-protocol#calls)).
  Members on every server see the call, join it, are moderated, invited and
  muted as on one server; mesh signalling and media keys are routed to the
  device a remote participant joined from. If two servers start a call in
  the same channel at once, the older one wins everywhere and the other
  ends with `replaced`. When a link splits, the participants behind it leave
  with reason `split`.
- With an SFU, all servers of a network must use the same LiveKit
  deployment (`[calls.sfu]`), since participants of one call meet in one
  room.

### Limits

- Mesh calls grow with the square of the participants; keep
  `mesh_max_participants` small (4 is the default) and configure an SFU for
  bigger calls.
- End-to-end encryption needs WebRTC encoded transforms (current Chrome,
  Edge, Safari, Firefox). The safety code only helps when participants
  compare it, and it checks the set of keys (with the small collision risk
  of a shortened digest), not which participant holds which key.
- No recording.

## End-to-end encryption key directory

```toml
[e2ee]
enabled = true
max_devices = 10          # devices per account
max_prekeys = 100         # one-time prekeys per device
fetches_per_minute = 30   # bundle fetches per user
```

Each logged-in account publishes, per device, its public identity key, a
signed prekey with its signature, and one-time prekeys. Keys are opaque
base64/base64url strings (≤ 2048 characters) — the server never interprets
them.

| Command | Reply |
| --- | --- |
| `KEYS PUBLISH <device> :<json>` | `KEYS PUBLISHED <device> <prekeys>` — json: `{"identity_key","signed_prekey","signature","prekeys":[…]}`; replaces the device |
| `KEYS PREKEYS <device> <key> [<key>…]` | `KEYS PUBLISHED <device> <prekeys>` — top up one-time prekeys |
| `KEYS DEVICES <account>` | `KEYS DEVICE <account> <device> <identity_key> <prekeys-left>` each, then `KEYS ENDDEVICES <account>` |
| `KEYS FETCH <account> <device>` | `KEYS BUNDLE <account> <device> :<json>` with **at most one** one-time prekey, which is consumed |
| `KEYS REMOVE <device>` | `KEYS REMOVED <device>` |

Errors are `FAIL KEYS <code>`: `ACCOUNT_REQUIRED`, `INVALID_BUNDLE`,
`TOO_MANY_DEVICES`, `TOO_MANY_PREKEYS`, `NO_SUCH_DEVICE`, `RATE_LIMITED`,
`INVALID_PARAMS`. Publishing, removing and listing need no channel
membership; anyone may fetch a bundle (rate-limited), as in Signal.

Encrypted messages are ordinary `PRIVMSG`s whose text starts with
`ferrix-e2ee:`. History keeps them for offline devices (still encrypted);
the [search index](/guide/history#searching-history) never returns them.

The directory is persisted with `[persistence]` and synced network-wide over
S2S (`SKEY`, last writer wins). A removed device leaves a tombstone, so a
stale copy from a server that missed the removal (e.g. across a netsplit)
cannot bring it back. Dropping an account removes its devices.

::: warning Experimental
The `ferrix.chat/e2ee` wire format may change to follow the IRCv3 end-to-end
encryption work once that stabilises. The server is a *blind* broker: key
verification (safety numbers) and the ratchet are entirely the clients' job.
:::
