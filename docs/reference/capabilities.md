# IRCv3 Capabilities

ferrixd implements **34 negotiable capabilities**. 30 of them are always
advertised in `CAP LS 302`; the other four — `soju.im/search`,
`draft/webpush`, `ferrix.chat/calls` and `ferrix.chat/e2ee` — only when
their feature is enabled (search is on by default whenever `[persistence]`
is configured). `draft/webpush` is also advertised under the soju vendor
name `soju.im/webpush` (an alias, not counted).
`sts` is advertised as well when a policy is configured, but it is not
negotiable and not counted. They are implemented
against the [IRCv3 specifications](https://ircv3.net/ircv3.html). Negotiation
notes:

- `CAP REQ` is **all-or-nothing**: if any requested token is unknown, the
  entire request is NAK'd.
- Replies stay within the 512-byte line limit: `CAP LS 302` continues
  over several lines (`CAP * LS * :…`, the last without `*`); a client
  without 302 gets one line, without vendor aliases if it must. `CAP LIST`
  continues the same way for 302 clients. ISUPPORT (`005`) lines are split
  by size as well; a single token too long for any line (for example an
  oversized `draft/ICON` URL) is left out and logged.
- `cap-notify` clients are informed via `CAP NEW`/`CAP DEL` if the
  advertised set ever changes.
- `sasl` carries a value (`sasl=PLAIN,EXTERNAL,SCRAM-SHA-256`), and so does
  `sts` when `[server].sts` is configured: plaintext connections see
  `sts=port=<tls-port>`, TLS connections see `sts=duration=<secs>[,preload]`.
  `sts` cannot be `REQ`ed — it is advisory only.

## The full set

| Capability | Spec status | What it gives the client |
| --- | --- | --- |
| `sasl` | ratified | authentication during registration and re-authentication later (SASL 3.2); mechanisms `PLAIN`, `EXTERNAL`, `SCRAM-SHA-256`, and `WEBAUTHN` (passkeys) while `[passkeys]` is enabled; an unknown mechanism gets `908 RPL_SASLMECHS` with the list — [guide](/guide/accounts#passkeys-webauthn) |
| `message-tags` | ratified | send/receive message tags, incl. client-only `+tags` and `TAGMSG` |
| `server-time` | ratified | `time=` tag (millisecond UTC) on all relayed messages — essential for history |
| `echo-message` | ratified | your own messages echoed back with their final tags (`msgid`, `time`) |
| `account-tag` | ratified | `account=` tag on everything a logged-in user sends, users on linked servers included |
| `away-notify` | ratified | `AWAY` changes broadcast to common channels |
| `extended-join` | ratified | `JOIN` carries account name and realname |
| `chghost` | ratified | in-place `user@host` changes instead of quit/rejoin fakery |
| `setname` | ratified | live realname changes via `SETNAME`, at most `NAMELEN` characters (`FAIL SETNAME INVALID_REALNAME` / `CANNOT_CHANGE_REALNAME`) |
| `multi-prefix` | ratified | all prefixes in `NAMES`/`WHO` (`@+nick`) |
| `userhost-in-names` | ratified | `NAMES` entries as full `nick!user@host` |
| `cap-notify` | ratified | `CAP NEW`/`DEL` on capability changes |
| `invite-notify` | ratified | channel ops see `INVITE`s issued by others |
| `batch` | ratified | grouped message delivery: `chathistory`, `labeled-response`, `netsplit` (the QUITs of a split, `*.net *.split`) and `netjoin` (the JOINs of a peer's burst, `*.net *.join`), `metadata`/`metadata-subs`, `draft/isupport`, `draft/multiline` |
| `labeled-response` | ratified | `label=` tag echoed on all responses to a labeled command — including the `echo-message` echo itself, and on the `BATCH` reference when the handler frames its own batch (CHATHISTORY). A command with no response gets a labeled `ACK` |
| `standard-replies` | ratified | machine-readable `FAIL`/`WARN`/`NOTE` — [codes ferrixd emits](/reference/commands#standard-replies-fail) |
| `account-notify` | ratified | login/logout of channel members broadcast as `ACCOUNT` |
| `extended-monitor` | ratified | `MONITOR` watchers also receive `AWAY`/`ACCOUNT`/`SETNAME`/`CHGHOST` for monitored nicks (each gated on the matching cap) |
| `no-implicit-names` | ratified | suppress the automatic `NAMES` reply on `JOIN` (explicit `NAMES` still answers) — faster joins for clients that don't need member lists |
| `sts` | ratified | strict transport security policy (`[server].sts` config); advertised per connection, never `REQ`able |
| `draft/chathistory` | draft | server-side history replay; the batch start carries `draft/chathistory-end` (a message tag, so only with `message-tags`) when no further page exists; it can be missing when a page exactly fills the limit, and `AROUND` never carries it — [reference](/reference/chathistory) |
| `draft/metadata-2` | draft | key-value metadata on users and channels via `METADATA`, incl. `SUB`/`UNSUB`/`SUBS` subscriptions, `SYNC`, and push notifications when a subscribed key changes; value `max-subs=20` (custom keys: at most 20 per target and 300 bytes each; profile keys have their own limits) — [commands](/reference/commands#history-metadata) |
| `draft/multiline` | draft | multi-line messages in a batch; the cap's value carries the limits (`max-bytes=4096,max-lines=100`, line feeds between lines count), which are enforced (`FAIL BATCH MULTILINE_MAX_LINES/MULTILINE_MAX_BYTES`), as are one target and one command per batch. Client batches follow the client-batch framework (`FAIL BATCH INVALID_REFTAG/UNKNOWN_TYPE/TIMEOUT`, 30 s). Capable recipients receive a real batch; everyone else gets the lines as individual messages (the spec's fallback) |
| `draft/account-registration` | draft | account self-registration via `REGISTER` / `VERIFY`; value `custom-account-name,max-password-length=256`, plus `before-connect` when `[account_registration] before_connect` is on and `email-required` when `[account_registration] verification` is on. `draft/ACCOUNTREQUIRED` is never advertised: no setting makes an account mandatory for connecting |
| `draft/read-marker` | draft | per-account read markers via `MARKREAD`, synced across a user's connections |
| `draft/event-playback` | draft | `CHATHISTORY` also replays JOIN/PART/QUIT/NICK/KICK/TOPIC/MODE events |
| `draft/message-redaction` | draft | delete sent messages from history via `REDACT` (author or channel op), federated over S2S |
| `draft/channel-rename` | draft | rename channels in place via `RENAME`; non-supporting members get a PART/JOIN resync |
| `draft/pre-away` | draft | set `AWAY` before registration completes (bouncers, multi-connection clients) |
| `draft/extended-isupport` | draft | receive `RPL_ISUPPORT` during CAP negotiation, before `RPL_WELCOME`, and on request with the `ISUPPORT` command (also before registration); with `batch`, every 005 comes in a `draft/isupport` batch |
| `draft/oper-tag` | draft | a bare `draft/oper` tag on the messages an IRC operator sends and on their channel `JOIN`s (users on linked servers included; not on `WALLOPS`, and not in anonymous `+a` channels), visible to every client that negotiated the cap |
| `draft/webpush` | proposed | Web Push subscriptions via `WEBPUSH REGISTER`/`UNREGISTER`; direct messages and mentions are pushed, encrypted for the browser (RFC 8291), to a closed tab. Also offered as `soju.im/webpush`; the VAPID key is in `ISUPPORT VAPID` — [guide](/guide/web-push). Offered only with `[webpush] enabled = true` |
| `soju.im/search` | vendor | server-side full-text message search via `SEARCH` — [guide](/guide/history#searching-history). Offered only when `[persistence]` is configured with `search = true` (the default); otherwise neither advertised nor grantable |
| `ferrix.chat/calls` | vendor | voice/video calls: 1:1 signalling over `TAGMSG` and channel calls via `CALL`, across linked servers, with screen sharing and end-to-end encrypted media (advertised as `ferrix.chat/calls=version=2`) — [guide](/guide/calls-e2ee#calls). Offered only with `[calls] enabled = true` |
| `ferrix.chat/e2ee` | vendor (experimental) | end-to-end encryption key directory via `KEYS` — [guide](/guide/calls-e2ee#end-to-end-encryption-key-directory). Offered only with `[e2ee] enabled = true` |

## Server features that are not capabilities

Some IRCv3 server features are advertised through `ISUPPORT` or user modes
rather than `CAP`, so clients never `REQ` them:

| Feature | Advertised as | Notes |
| --- | --- | --- |
| File uploads | `ISUPPORT soju.im/FILEHOST=<url>` | the HTTPS upload endpoint when `[filehost]` is enabled — [guide](/guide/uploads) |
| Encrypted uploads | `ISUPPORT ferrix.chat/FILEHOST-E2EE=required\|optional` | whether uploads must be end-to-end encrypted client-side (`application/vnd.ferrix.encrypted`) — [guide](/guide/uploads#end-to-end-encryption) |
| Multiline flood cost | `ISUPPORT ferrix.chat/MULTILINE-COST=0.1` | what one line of an open `draft/multiline` batch (within its `max-lines`/`max-bytes`) costs in the inbound flood limit, where a command costs 1; clients may pace batch lines by it |
| Web Push key | `ISUPPORT VAPID=<base64url>` | the server's VAPID public key (P-256), for `PushManager.subscribe`; present while Web Push is offered — [guide](/guide/web-push) |
| Account bans | `ISUPPORT EXTBAN=~,a ACCOUNTEXTBAN=a` | `MODE #chan +b ~a:<account>` bans (or with `+e`/`+I` excepts/invites) by account name (IRCv3 account-extban) |
| Realname length | `ISUPPORT NAMELEN=150` | the longest realname `USER` keeps and `SETNAME` accepts |
| Bot mode | `ISUPPORT BOT=B`, umode `+B` | a user sets `MODE <nick> +B` to declare itself a bot; shown in `WHOIS` (`RPL_WHOISBOT`, 335), the `WHO` flags, and a bare `@bot` message tag on its messages (for `message-tags` clients). Synced across S2S links |
| UTF8ONLY | `ISUPPORT UTF8ONLY` | the wire protocol is UTF-8-validated at parse time, so non-UTF-8 content is never relayed |
| Network icon | `ISUPPORT draft/ICON=<url>` | set via `[server].icon`; a URL (ideally HTTPS, square) to the network's icon, with an optional `{size}` template |
| WEBIRC | `WEBIRC` command | trusted gateways (`[[webirc]]`) rewrite a client's apparent host/IP after a constant-time password check and a source-address allow-list |
| WebSockets | `ws://` / `wss://` listeners | `ws_bind`/`wss_bind`; negotiates the `text.ircv3.net` and `binary.ircv3.net` subprotocols, one IRC line per WebSocket message |
| Profiles | `draft/metadata-2` keys | `display-name`, `pronouns`, `status`, `bio`, `homepage`, `location`, `timezone`, `avatar`, `color` are saved on the logged-in account and restored at every login — [guide](/guide/accounts#profiles) |
| Voice messages | client tag `+ferrix.chat/voice` | `<milliseconds>.<waveform>` (48 base-32 bar heights) on a `PRIVMSG` whose text is the audio file's URL; relayed like any client tag, so other clients see a plain link |

## A note on tagged delivery

Tags are attached **per recipient**: each client receives exactly the tags
its negotiated capability set entitles it to. A `server-time`-only client
sees `time=`; a client with `message-tags` + `account-tag` also sees
`account=` and `msgid=`; a tagless legacy client sees a bare classic line.
No client ever pays (in bytes or parsing) for a capability it didn't ask
for.

## Example negotiation

```
» CAP LS 302
« :irc.example.org CAP * LS * :sasl=PLAIN,EXTERNAL,SCRAM-SHA-256 message-tags server-time echo-message account-tag away-notify extended-join chghost setname multi-prefix …
« :irc.example.org CAP * LS :… batch draft/chathistory standard-replies draft/metadata-2 labeled-response draft/multiline draft/account-registration account-notify
» CAP REQ :sasl server-time message-tags batch labeled-response
« :irc.example.org CAP * ACK :sasl server-time message-tags batch labeled-response
» AUTHENTICATE SCRAM-SHA-256
  …
» CAP END
```

## Compatibility

Clients that negotiate nothing get a well-behaved RFC 1459 server — every
modern capability-negotiated behavior is opt-in via CAP.

### Draft specifications and ratification

Draft capabilities, ISUPPORT tokens and tags (`draft/` prefix) follow their
upstream specifications and are excluded from the stability promise. They
are tracked systematically:

- [`ci/ircv3-drafts.toml`](https://github.com/ferrixd/ferrixd/blob/main/ci/ircv3-drafts.toml)
  lists every draft ferrixd implements with its spec file in
  [ircv3-specifications](https://github.com/ircv3/ircv3-specifications) and
  the upstream commit it was last checked against. A unit test fails when a
  `draft/` capability is added without an entry.
- A weekly workflow (`spec-watch`) compares each pin with upstream and opens
  — or refreshes — one tracking issue when a spec changed, moved, or no
  longer uses its `draft/` name (a likely ratification).

When a draft is **ratified**:

1. The ratified name is added to `cap::RATIFIED`. For an **alias window of
   one minor release** ferrixd advertises both names in `CAP LS`, accepts
   either in `CAP REQ` (the `ACK` echoes the name you asked for) and lists
   both in `CAP LIST`. Clients can switch at their own pace.
2. The changelog announces the new name and the release that drops the
   alias; the next minor release advertises only the ratified name.
3. Server-to-server frames never carry capability names, so mixed-version
   networks are unaffected.

### Live capability changes

Capabilities can appear or disappear while you are connected — a runtime
switch (`ferrixd ctl set calls on`, the admin dashboard) or a `REHASH` that
enables or disables a feature. Connections that negotiated `cap-notify`
(implied by `CAP LS 302`) receive `CAP <nick> NEW :<caps>` and
`CAP <nick> DEL :<caps>`; a deleted capability is switched off for every
connection that had it.
