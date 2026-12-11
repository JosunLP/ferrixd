# IRC Commands

Every client command ferrixd handles. Unknown commands receive
`421 ERR_UNKNOWNCOMMAND`; commands other than the registration set sent
before registration receive `451 ERR_NOTREGISTERED`.

Legend: **○** available pre-registration · **⚙** requires IRC operator ·
**@** requires channel operator (context-dependent).

## Connection & registration

| Command | | Description |
| --- | --- | --- |
| `CAP LS 302` / `REQ` / `END` / `LIST` | ○ | capability negotiation; `REQ` is all-or-nothing — one unknown token NAKs the whole request |
| `AUTHENTICATE <mech\|payload\|*>` | ○ | SASL (`PLAIN`, `EXTERNAL`, `SCRAM-SHA-256`); 400-byte chunking; `*` aborts. A registered `sasl` client may re-run it to switch/add an account (SASL 3.2 reauth); a failed attempt keeps the current login |
| `PASS <password>` | ○ | connection password; required before registration completes when `[server].password` is configured (464 otherwise) |
| `WEBIRC <password> <gateway> <host> <ip> [opts]` | ○ | trusted gateway spoofs a client's host/IP; must be the connection's first command, from an allow-listed source, with a matching secret ([`[[webirc]]`](/reference/config#webirc-optional-repeatable)) |
| `NICK <nick>` | ○ | set/change nick (≤ 30 chars; refused if held anywhere on the network) |
| `USER <user> 0 * :<realname>` | ○ | complete registration |
| `PING <token>` / `PONG` | ○ | keepalive (client `PONG` answers the server's idle ping) |
| `QUIT [:<reason>]` | ○ | disconnect gracefully |
| `SERVICE <name> * <distribution> <type> * :<info>` | ○ | register as an RFC 2812 **service** instead of `NICK`/`USER`; needs a matching [`[[services]]`](/reference/config#services-optional-repeatable) entry and its password sent with `PASS` first (464 + disconnect otherwise). Replies 383/002/004. See [Services](#services) |

## Messaging

| Command | | Description |
| --- | --- | --- |
| `PRIVMSG <target> :<text>` | | message a channel or user; single target per command (`TARGMAX=PRIVMSG:1`); recorded in history; may be vetoed by a [plugin](/guide/plugins) (`FAIL PRIVMSG MSG_BLOCKED`) |
| `NOTICE <target> :<text>` | | as PRIVMSG, but never generates automatic replies |
| `TAGMSG <target>` | | client-tags-only message (reactions, typing indicators) — requires `message-tags` |
| `BATCH +<ref> <type>` … `BATCH -<ref>` | | client-initiated batches; `draft/multiline` batches are accepted (≤ 100 lines) |
| `AWAY [:<reason>]` | ○ | set/clear away state (`away-notify` broadcasts to common channels; propagated over S2S); with `draft/pre-away`, accepted before registration completes |
| `SETNAME :<realname>` | | change realname live (`setname` cap; propagated over S2S); at most `NAMELEN` (150) characters, else `FAIL SETNAME INVALID_REALNAME`; 5 changes per minute, then `FAIL SETNAME CANNOT_CHANGE_REALNAME`. `USER` cuts a longer realname to `NAMELEN` |

STATUSMSG: `PRIVMSG`/`NOTICE` to `@#chan` or `+#chan` deliver only to
members holding at least that prefix (advertised as `STATUSMSG=@+`).
Status-targeted messages are not recorded in the shared channel history.

## Channels

| Command | | Description |
| --- | --- | --- |
| `JOIN <#chan>[,<#chan>…] [key…]` | | join; enforces `+k`/`+b`/`+i`/`+l` and `max_channels`; plugin `on_join` may veto (`FAIL JOIN JOIN_BLOCKED`) |
| `PART <#chan>[,…] [:<reason>]` | | leave |
| `TOPIC <#chan> [:<text>]` | @ | get, or set (op-only while `+t` — the default) |
| `MODE <#chan> [modes…]` | @ | query or change channel modes — full table in [Modes & ISUPPORT](/reference/modes); ≤ 6 changes per command |
| `KICK <#chan> <nick> [:<reason>]` | @ | remove a member |
| `INVITE [<nick> <#chan>]` | @ | invite (op-only when `+i`); `invite-notify` informs other ops; works cross-server; with no arguments lists your pending invitations (336/337) |
| `KNOCK <#chan>` | | ask the ops of an invite-only channel for an invitation (710 to ops, 711 to you) |
| `NAMES <#chan>` | | member list with prefixes (`multi-prefix`, `userhost-in-names` honored); `@` symbol marks a secret channel |
| `LIST [filters]` | | channel directory; `+s` channels hidden from non-members; `SAFELIST`; ELIST filters: `>n`/`<n` member counts, `C<n`/`C>n` creation age, `T<n`/`T>n` topic age (minutes), name masks and `!mask` |
| `REGISTER <#chan>` | @ | register the channel to your account (founder, persisted topic/modes, auto-op) — [details](/guide/channels#channel-registration) |

## Queries

| Command | | Description |
| --- | --- | --- |
| `WHO <mask> [%fields]` | | classic (352) or WHOX (354) with field selection; mask-based and network-wide |
| `WHOIS <nick>` | | user details incl. account (330), idle (317), operator (313), secure connection (671, naming the TLS key exchange group, e.g. `post-quantum key exchange X25519MLKEM768`), profile fields — display name, pronouns, status, homepage, location, time zone — (320), actual host for privileged viewers (338); works cross-server |
| `WHOWAS <nick> [count]` | | recently-departed identities (314/369); fed by disconnects and nick changes |
| `USERHOST <nick>…` | | up to 5 nicks, short form |
| `ISON <nick>…` | | presence poll |
| `MONITOR +/-/C/L/S <nicks>` | | server-side presence notifications (730/731); ≤ 100 entries; presence is **network-wide** (a nick on a linked server counts as online); with `extended-monitor`, watchers also receive AWAY/ACCOUNT/SETNAME/CHGHOST for monitored nicks |
| `WATCH [+nick\|-nick\|C\|L\|S]…` | | the legacy spelling of MONITOR (600–607); shares the same watch list and its limit of 100 entries (`512` when full) |
| `SILENCE [+mask\|-mask]` | | personal server-side ignore list (≤ 32 masks, `SILENCE=32`): private messages from a matching mask are dropped, local or remote |
| `MAP` | | the network as a tree of servers (015/017) |
| `LUSERS` | | population statistics incl. operators (252) and unknown connections (253) |
| `MOTD` | | message of the day |
| `VERSION` / `TIME` / `ADMIN` / `INFO` | | server metadata |
| `ISUPPORT` | | the `RPL_ISUPPORT` (005) list again; with `draft/extended-isupport` also before registration, and in a `draft/isupport` batch when `batch` is negotiated too |
| `LINKS` | | the servers of the network with uplinks and hop counts (364/365) |
| `STATS u\|o\|k\|d` | | uptime is public; operator/ban reports require the oper flag |
| `HELP [topic]` | | command index, or usage for one command (704/705/706) |
| `TRACE [<server\|nick>]` | | this server's connections and links (200–209, 262). IRC operators see every connection (205 users, 203 unregistered); others see only operators (204), services (207) and links (206). A remote target answers with the next hop (200 `RPL_TRACELINK`); unknown → 402 |
| `SERVLIST [<mask> [<type>]]` | | the services visible from here (234/235) |
| `SQUERY <service> :<text>` | | message a service (408 if there is none) |

## History & metadata

| Command | | Description |
| --- | --- | --- |
| `SEARCH <attrs>` | | full-text search over your channels and conversations (`soju.im/search`; needs `[persistence]`) — attributes `in`, `from`, `after`, `before`, `text`, `limit`; results in a `soju.im/search` batch — [guide](/guide/history#searching-history) |
| `CALL ICE` | | STUN/TURN servers (with short-lived TURN credentials) for calls (`ferrix.chat/calls`) — [guide](/guide/calls-e2ee#ice-servers-call-ice) |
| `CALL INFO\|PRIVACY …` | | what the server supports for calls; who may ring you — [guide](/guide/calls-e2ee#who-may-call-you-call-privacy) |
| `CALL START\|JOIN\|LEAVE\|STATE\|LIST\|WHO\|INVITE …` | | channel calls — [guide](/guide/calls-e2ee#channel-calls) |
| `CALL MUTE\|UNMUTE\|KICK\|BAN\|UNBAN\|END …` | | moderate a channel call (`moderate_level`) — [guide](/guide/calls-e2ee#channel-calls) |
| `WEBPUSH REGISTER <endpoint> <keys>` / `WEBPUSH UNREGISTER <endpoint>` | | register or remove a Web Push subscription for the logged-in account (`draft/webpush`, `soju.im/webpush`) — [guide](/guide/web-push#protocol) |
| `KEYS PUBLISH\|PREKEYS\|DEVICES\|FETCH\|REMOVE …` | | the E2EE prekey directory (`ferrix.chat/e2ee`) — [guide](/guide/calls-e2ee#end-to-end-encryption-key-directory) |
| `CHATHISTORY <sub> …` | | `LATEST` / `BEFORE` / `AFTER` / `AROUND` / `BETWEEN` / `TARGETS` — full grammar in the [CHATHISTORY reference](/reference/chathistory); with `draft/event-playback`, JOIN/PART/QUIT/NICK/KICK/TOPIC/MODE events are replayed too |
| `METADATA <target> GET\|LIST\|SET\|CLEAR\|SUB\|UNSUB\|SUBS\|SYNC …` | | `draft/metadata-2` key-value store on users and channels; ≤ 20 keys (`FAIL METADATA LIMIT_REACHED` beyond; profile keys do not count), key ≤ 32 chars of `a-z0-9_./-`, custom values ≤ 300 bytes (profile keys such as `bio` have their own limits, in characters); channel keys are op-gated (`FAIL METADATA KEY_NO_PERMISSION`). `GET` answers each key with `761 RPL_KEYVALUE` or `766 RPL_KEYNOTSET`, `LIST` with 761s, `CLEAR` with a 766 per cleared key, all in a `metadata` batch; `SET` answers 761, or 766 when it removed the key (removing an unset key is `FAIL METADATA KEY_NOT_SET`). `SUB`/`UNSUB` (770/771) manage key subscriptions and `SUBS` lists them (772, in a `metadata-subs` batch) — a subscriber gets a `METADATA` event whenever a visible user or channel changes that key. `SYNC` sends the subscribed keys of a user, or of a channel and its members, in a `metadata` batch. With `draft/metadata-2` the registration burst carries the client's own metadata in a `metadata` batch |
| `MARKREAD <target> [timestamp=…]` | | get or set your read marker (`draft/read-marker`); markers only move forward and sync to every connection of the same account |
| `REDACT <target> <msgid> [:<reason>]` | | delete a sent message from history (`draft/message-redaction`); channel ops may redact anything, everyone else only their own (sent from the same account, or without one from the same `nick!user@host`); federated over S2S |
| `RENAME <#old> <#new> [:<reason>]` | | rename a channel in place (`draft/channel-rename`, op-only); members, modes, topic, history, registration and read markers follow; non-supporting members get a PART/JOIN resync; the channel type (its prefix) cannot change (`CANNOT_RENAME`) |

## Accounts

| Command | | Description |
| --- | --- | --- |
| `REGISTER <acct\|*> <email\|*> <password>` | ○ | self-register an account (`draft/account-registration`, also before registration completes); persisted when `[persistence]` is on, synced network-wide; with e-mail verification on, answers `REGISTER VERIFICATION_REQUIRED` — [details](/guide/accounts#self-registration-register) |
| `VERIFY <account> <code>` | ○ | complete a registration (and log in) or confirm an `ACCOUNT EMAIL` change — [details](/guide/accounts#e-mail-verification-verify) |
| `ACCOUNT INFO\|PASSWORD\|CERT\|EMAIL\|DROP …` | | manage your self-registered account; `ACCOUNT SET <account> …` for operators — [details](/guide/accounts#managing-your-account-account) |
| `ACCOUNT PASSKEY CHALLENGE\|DATA\|ADD\|LIST\|DEL\|RENAME …` | | enrol and manage passkeys (WebAuthn) — [details](/guide/accounts#passkeys-webauthn) |
| `ACCOUNT LOGINTOKEN [REVOKE <token\|*>]` | | a 30-day "stay logged in" token, used as the SASL `PLAIN` password — [details](/guide/accounts#staying-logged-in-account-logintoken) |
| `ACCOUNT TOKEN` | | a 12-hour bearer token for the HTTP endpoints (uploads) for sessions logged in without a password — [details](/guide/accounts#upload-tokens-account-token) |
| `OPER <name> <password>` | | authenticate as an IRC operator; the block's optional `hosts` list gates by hostmask/IP (491), then the password is checked (464/381) |

*(Both spellings of `REGISTER` — channel and account — are distinguished by
the first parameter: `#`-prefixed = channel registration.)*

## Operator commands

All require the oper flag; without it: `481 ERR_NOPRIVILEGES`. Guide:
[Operators & Moderation](/guide/operators).

| Command | Description |
| --- | --- |
| `KILL <nick>[,<nick>] :<reason>` | forcibly disconnect users — local or on any linked server; server names are refused (483) |
| `KLINE <mask> :<reason>` / `UNKLINE <mask>` | host-mask ban at registration (+ kills current matches), this server only |
| `GLINE <mask> :<reason>` / `UNGLINE <mask>` | network-wide ban: applied like a K-Line on every linked server |
| `DLINE <ip-mask> :<reason>` / `UNDLINE <ip-mask>` | IP ban at TCP accept — cheapest rejection, pre-TLS |
| `CHGHOST <nick> <user> <host>` | change a user's displayed user@host (`chghost` cap broadcast; propagated over S2S) |
| `WALLOPS :<text>` | broadcast to all `+w` users, network-wide |
| `GLOBOPS :<text>` (`OPERWALL`) | the same broadcast, marked `[GLOBOPS]` |
| `REHASH` | hot-reload the reloadable configuration (accounts, operators, bans, MOTD, connection password, WEBIRC, services, link definitions, registration, nicks, DNSBL, multiclient, calls, E2EE, upload limits, plugin grants) and the TLS certificate/key — no restart, no dropped connections (382). Full list: [What `REHASH` reloads](/reference/config#what-rehash-reloads) |
| `CONNECT <name>` | bring up a configured S2S link at runtime (one attempt); `402 ERR_NOSUCHSERVER` if the name is not a configured `[[links]]` peer |
| `SQUIT <server> [:reason]` | disconnect a directly-linked peer (by name or SID); the peer and the subtree behind it split off; `402` if not directly linked |
| `DIE` | graceful shutdown of this server (announced via WALLOPS) |
| `RESTART` | graceful shutdown (persistence drained, as for `DIE`), then the server re-executes the same binary with the same arguments — on Unix via `exec`, so the PID and any supervisor tracking stay intact. Listeners are closed before the re-exec |

## Standard replies (`FAIL`)

With the `standard-replies` capability, errors outside the numeric system
arrive as `FAIL <command> <code> [context] :<description>`; without the
cap, the same content falls back to a server `NOTICE`. Commands whose
specification requires standard replies (`BATCH`, `CHATHISTORY`,
`MARKREAD`, `METADATA`, `REDACT`, `REGISTER`, `RENAME`, `SEARCH`,
`VERIFY`, `WEBPUSH`) always answer with `FAIL`, cap or not. Codes ferrixd emits:

| Command | Codes |
| --- | --- |
| `BATCH` | `INVALID_REFTAG`, `UNKNOWN_TYPE`, `TIMEOUT` (client-batch: the batch's lines are dropped); `MULTILINE_INVALID_TARGET`, `MULTILINE_INVALID`, `MULTILINE_MAX_LINES`, `MULTILINE_MAX_BYTES` |
| `CHATHISTORY` | `NEED_MORE_PARAMS`, `INVALID_TARGET`, `INVALID_PARAMS` |
| `SETNAME` | `INVALID_REALNAME`, `CANNOT_CHANGE_REALNAME` |
| `JOIN` | `JOIN_BLOCKED` (plugin veto) |
| `PRIVMSG`/`NOTICE` | `MSG_BLOCKED` (plugin veto) |
| `TOPIC` | `TOPIC_BLOCKED` (plugin veto) |
| `METADATA` | `INVALID_PARAMS`, `INVALID_TARGET`, `KEY_NOT_SET` (`SET` removing an unset key), `KEY_INVALID`, `VALUE_INVALID`, `KEY_NO_PERMISSION`, `LIMIT_REACHED`, `TOO_MANY_SUBS`, `SUBCOMMAND_INVALID`, `TEMPORARILY_UNAVAILABLE` |
| `MARKREAD` | `NEED_MORE_PARAMS`, `INVALID_PARAMS` |
| `REDACT` | `NEED_MORE_PARAMS`, `INVALID_TARGET`, `UNKNOWN_MSGID`, `REDACT_FORBIDDEN` |
| `RENAME` | `NEED_MORE_PARAMS`, `CANNOT_RENAME`, `CHANNEL_NAME_IN_USE` |
| `REGISTER` | `NEED_MORE_PARAMS`, `BAD_ACCOUNT_NAME`, `ACCOUNT_EXISTS`, `ALREADY_AUTHENTICATED`, `INVALID_EMAIL`, `TEMPORARILY_UNAVAILABLE`, `ACCOUNT_REQUIRED`, `INVALID_CHANNEL`, `CHANOPRIVSNEEDED`, `ALREADY_REGISTERED` |
| `VERIFY` | `NEED_MORE_PARAMS`, `INVALID_CODE`, `TEMPORARILY_UNAVAILABLE` |
| `SEARCH` | `NEED_MORE_PARAMS`, `INVALID_PARAMS`, `INTERNAL_ERROR` |
| `TAGMSG` | `INVALID_CALL`, `CALL_NOT_ALLOWED`, `CALL_UNAVAILABLE`, `CALL_ENDED`, `NO_SUCH_CALL`, `CALL_LIMIT`, `ACCOUNT_REQUIRED`, `RATE_LIMITED` (call signalling) |
| `CALL` | `INVALID_PARAMS`, `ACCOUNT_REQUIRED`, `NOT_ON_CHANNEL`, `NO_SUCH_CALL`, `CALL_NOT_ALLOWED`, `NOT_PERMITTED`, `ALREADY_ACTIVE`, `CALL_FULL`, `BANNED_FROM_CALL`, `NOT_IN_CALL`, `ALREADY_IN_CALL`, `USER_NOT_ON_CHANNEL`, `CALL_UNAVAILABLE`, `MUTED`, `CALL_LIMIT`, `RATE_LIMITED`, `SFU_UNAVAILABLE`, `E2EE_REQUIRED`, `RELAY_UNAVAILABLE` (`ICE`, or a mesh `START`/`JOIN`, under `relay_only` without TURN) |
| `WEBPUSH` | `INVALID_PARAMS`, `ACCOUNT_REQUIRED`, `MAX_REGISTRATIONS`, `INTERNAL_ERROR` |
| `KEYS` | `INVALID_PARAMS`, `ACCOUNT_REQUIRED`, `INVALID_BUNDLE`, `TOO_MANY_DEVICES`, `TOO_MANY_PREKEYS`, `NO_SUCH_DEVICE`, `RATE_LIMITED` |
| `ACCOUNT` | `NEED_MORE_PARAMS`, `UNKNOWN_SUBCOMMAND`, `ACCOUNT_REQUIRED`, `ACCOUNT_READONLY`, `NO_SUCH_ACCOUNT`, `INVALID_PASSWORD`, `WEAK_PASSWORD`, `NO_CERTIFICATE`, `INVALID_CERT`, `CERT_IN_USE`, `TOO_MANY_CERTS`, `NO_SUCH_CERT`, `INVALID_EMAIL`, `TEMPORARILY_UNAVAILABLE`; passkeys: `PASSKEYS_DISABLED`, `PASSKEY_NO_CHALLENGE`, `PASSKEY_INVALID`, `PASSKEY_IN_USE`, `PASSKEY_TOO_LONG`, `TOO_MANY_PASSKEYS`, `NO_SUCH_PASSKEY` |

## Services

An RFC 2812 service is a connection that registers with `SERVICE` instead
of `NICK`/`USER` — the clean way to attach an external helper (a
NickServ-style bot, a stats responder) without giving it a user identity:

```
PASS <service password>
SERVICE stats * * 0 0 :Network statistics
```

- It claims its name in the nick namespace (nobody can `NICK` to it) but is
  invisible to `WHO`, joins no channels, and may only use `PRIVMSG`,
  `NOTICE`, `SQUERY`, `SERVLIST` and the informational queries; anything
  else answers `481`.
- Users reach it with `SQUERY stats :<text>`; it receives
  `:<nick>!<user>@<host> SQUERY stats :<text>` and answers with
  `PRIVMSG`/`NOTICE`.
- A distribution of `*` announces the service to the whole network
  (S2S `SVC`/`SVCQUIT`); a query from another server arrives as a
  `PRIVMSG`. Any narrower distribution keeps the service on its own server.

## Not implemented

`SUMMON` and `USERS` answer `445`/`446` (RFC 2812 allows servers to disable
them). S2S links are still *defined* through `[[links]]` in the
[configuration](/reference/config#links-optional-repeatable); operators
bring them up and down at runtime with `CONNECT`/`SQUIT` (above).
