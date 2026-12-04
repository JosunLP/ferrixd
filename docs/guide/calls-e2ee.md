# Calls & End-to-End Encryption

ferrixd ships two opt-in vendor extensions for modern clients:

- **`ferrix.chat/calls`** — voice and video calls: 1:1 calls between two
  users and calls in channels. The server never touches media; it relays and
  polices the signalling, keeps the authoritative state of every call, hands
  out STUN/TURN (and SFU) credentials and enforces moderation.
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

`group_media = "auto"` (the default) uses the SFU when `[calls.sfu]` is
configured and the mesh otherwise.

::: info Encryption
WebRTC media is always encrypted in transit (DTLS-SRTP). That is
**transport** encryption: with an SFU the SFU sees the media it forwards,
and a TURN relay forwards ciphertext. Calls are **not** end-to-end
encrypted; the web client says so in its call preview.
:::

### Discovery — `CALL INFO`

```
CALL INFO
:irc.example.org CALL INFO :{"version":2,"group":true,"groupMode":"sfu","maxParticipants":25,"meshMaxParticipants":4,"ringTimeout":45,"reconnectGrace":30,"requireAccount":true,"relayOnly":false,"maxBitrateKbps":0,"startLevel":"member","moderateLevel":"op","privacy":"all"}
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
environment variable is set. `relay_only = true` means no participant learns
another's IP address, at the cost of relaying all media.

### 1:1 calls — signalling frames

1:1 signalling travels as `TAGMSG`s to a **nick** carrying client tags:

| Tag | Meaning |
| --- | --- |
| `+ferrix.chat/call` | the frame kind (below) |
| `+ferrix.chat/call-id` | a client-chosen id, 1–64 of `[A-Za-z0-9_-]`, on every frame |
| `+ferrix.chat/call-data` | the payload (SDP, ICE candidate) as base64url JSON — or one chunk of it |
| `+ferrix.chat/call-seq` | `i/n`: chunk `i` of `n` |
| `+ferrix.chat/call-media` | `audio`/`video` on an offer; `audio=on,video=off` on a `media` frame |
| `+ferrix.chat/call-reason` | why a call ended (on `hangup`/`reject`) |
| any other client tags | relayed untouched |

| Kind | Sent by | Meaning |
| --- | --- | --- |
| `offer` | caller | start a call (first chunk of the SDP offer); also renegotiation |
| `ringing` | callee | a device of the callee is ringing |
| `answer` | callee | accept (first chunk of the SDP answer); also renegotiation |
| `candidate` | both | an ICE candidate |
| `media` | both | the sender turned its microphone or camera on/off |
| `part` | both | a further chunk of the previous frame's payload |
| `reject` | callee | decline (`call-reason=busy` when already in a call) |
| `hangup` | both | end the call |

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
`rejected-elsewhere`. Frames to users on linked servers are routed like any
`TAGMSG`.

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
| `CALL START <#channel> [audio\|video]` | `start_level` | `CALL STARTED <#channel> <id> <media> <nick>` to all members, then `JOINED` for the starter |
| `CALL JOIN <id\|#channel> [audio\|video]` | members | `CALL JOINED <id> <#channel> :<json>` to the joiner, `PARTICIPANT … JOIN` to the others |
| `CALL LEAVE <id\|#channel>` | participants | `CALL LEFT <id> left`; `PARTICIPANT … LEAVE` to the others |
| `CALL STATE <id> audio=on,video=off[,conn=ok\|poor\|reconnecting]` | participants | `PARTICIPANT … UPDATE` to everyone (only when something changed) |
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
`audio=on,video=off,muted=no,conn=ok,sid=alice~42` — `muted=yes` means a
moderator withholds the participant's audio (it cannot turn its microphone
on until unmuted), `conn=lost` that its connection dropped and it may still
come back, `sid` is its media identity (the SFU participant identity).

`JOINED` carries everything the client needs:

```json
{
  "channel": "#rust", "media": "video", "mode": "sfu",
  "self": {"nick": "alice", "sid": "alice~42", "audio": true, "video": true, "muted": false, "conn": "ok"},
  "participants": [{"nick": "bob", "sid": "bob~7", "audio": true, "video": false, "muted": false, "conn": "ok"}],
  "startedBy": "alice", "startedAt": 1767225600000, "capacity": 25,
  "ice": {"iceServers": […]},
  "sfu": {"url": "wss://sfu.example.org", "token": "<join token>"}
}
```

`PARTICIPANT <id> <nick> JOIN|UPDATE|LEAVE <flags> [:<reason>]` keeps every
participant's view current. A call ends — `CALL ENDED <#channel> <id> <reason>`
to every member — when its last participant leaves (`empty`), a
moderator ends it (`ended`), it lasts longer than `max_duration_secs`
(`timeout`) or calls are disabled (`disabled`). A participant who parts the
channel or quits leaves the call; one whose connection drops is shown as
`conn=lost` and removed after `reconnect_grace_secs` unless it sends
`CALL JOIN` again from a new connection, which resumes its place (keeping a
moderator's mute). `CALL JOIN` from another device of the same user moves
the call there; the old device gets `CALL LEFT <id> moved`. A user is in
at most one channel call at a time.

Errors are `FAIL CALL <code> <subcommand> …`: `INVALID_PARAMS`,
`ACCOUNT_REQUIRED`, `NOT_ON_CHANNEL`, `NO_SUCH_CALL`, `CALL_NOT_ALLOWED`
(channel calls disabled), `NOT_PERMITTED`, `ALREADY_ACTIVE` (with the
running call's id), `CALL_FULL`, `BANNED_FROM_CALL`, `NOT_IN_CALL`,
`ALREADY_IN_CALL`, `USER_NOT_ON_CHANNEL`, `CALL_UNAVAILABLE`, `MUTED`,
`CALL_LIMIT`, `RATE_LIMITED`, `SFU_UNAVAILABLE`.

#### Mesh signalling

In a mesh call the participants signal each other pairwise with the 1:1
frames above, using the **channel call's id** as `call-id`. The participant
that joined later sends the offers to everyone already in the call. The
server relays such frames only between current participants (from and to
the devices they joined from), so a removed participant cannot keep a
connection alive.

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

### Limits

- Call state lives on the server the participants are connected to. 1:1
  calls work across [linked servers](/guide/federation) (frames are routed
  like any `TAGMSG`, without device binding on the far side); **channel
  calls are local to one server** — members on other servers of a network
  do not see them.
- Mesh calls grow with the square of the participants; keep
  `mesh_max_participants` small (4 is the default) and configure an SFU for
  bigger calls.
- No recording, screen sharing or end-to-end encrypted media.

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
