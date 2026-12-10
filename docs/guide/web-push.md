# Web Push

With `[webpush]` enabled, ferrixd sends **Web Push notifications** for
direct messages and mentions, so they reach a browser whose ferrix tab is
closed. Payloads are **end-to-end encrypted for the browser** (RFC 8291):
the push service (Google, Mozilla, Apple, …) relays ciphertext it cannot
read.

```toml
[webpush]
enabled = true
# subject = "mailto:ops@example.org"   # VAPID contact; default https://<server name>
# max_subscriptions = 10               # browsers per account
# pushes_per_minute = 30               # per account
```

The feature is off by default. `REHASH` turns it on or off; clients with
`cap-notify` see `CAP NEW` / `CAP DEL`.

## Requirements

- **An account.** Subscriptions belong to the logged-in account; guests
  cannot register one (`FAIL WEBPUSH ACCOUNT_REQUIRED`).
- **The account stays on the server.** A push is sent when a message is
  delivered to the account's user. Once the last connection quits, there is
  no user to deliver to, so for a truly closed tab enable
  [`[multiclient] always_on`](/reference/config#multiclient-optional) (the
  user stays present while no device is connected), or keep another device
  connected.
- **`[persistence]`** (recommended). The VAPID key and the subscriptions
  are kept in the database. Without it both live in memory: after a restart
  every browser must subscribe again (the web client does this on its next
  connect, but a closed tab gets nothing until then). If the stored
  subscriptions cannot be read at startup, ferrixd refuses to start
  rather than silently stop pushing to them.
- **HTTPS outbound.** ferrixd posts to the browser's push service over
  `https://` (port 443 normally). Allow egress to the push services your
  users' browsers use.
- **The web client served over HTTPS** (or `localhost`): browsers offer
  push only to secure origins with a service worker.

## What is pushed

| Event | Pushed |
| --- | --- |
| `PRIVMSG` to the account (a direct message), including `/me` | yes |
| `PRIVMSG` to a channel that mentions the account's nick as a whole word (case-insensitive, by the server's `CASEMAPPING`) | yes |
| Other channel messages | no |
| `NOTICE`, CTCP requests other than `ACTION`, `STATUSMSG` (`@#chan`) | no |
| Messages sent by the same account (from another device) | no |
| Messages from federated users | yes — like local ones |
| A `draft/multiline` batch sent on this server | once per batch, not once per line; in a channel, mentions are matched on the whole reassembled text (concatenated lines joined) |
| A multiline message relayed from a linked server | once per line (it arrives as separate lines), within `pushes_per_minute` |

At most `pushes_per_minute` messages per account trigger a push per
minute; the rest are skipped (they are still in the history). The limit
counts triggering messages, not deliveries: each admitted message is sent
once to every subscription of the account, so the outbound volume is at
most `pushes_per_minute × max_subscriptions` requests per account and
minute. At most 256 pushes wait
for or use one of 32 delivery slots at a time; beyond that new pushes are
dropped (counted as `dropped`), so a slow push service never delays chat
traffic. A push that waited is skipped if Web Push was switched off or
its subscription removed meanwhile. Each push is sent with
`TTL: 86400` and `Urgency: high`.

The payload is the IRC line as the account would receive it (tags
included), shortened to fit the 4 KiB record: tags other than `msgid` are
dropped first, then the tail of the text. The web client's service worker
shows a notification (sender, channel, the first 200 characters) unless a
ferrix window is focused, and clicking it opens the conversation.

## Turning it on in the web client

Settings → Notifications → **Notify me even when this tab is closed**. The
switch appears when the server offers Web Push, the browser supports it,
and you are logged in. It is **opt-in per account and browser**; turning
it off unregisters the subscription at the server and at the push service.
The client renews its subscription on every connect. Logging out turns
push off for that account in this browser: it unregisters the
subscription at the server and drops it at the push service. Should both
fail (the connection already gone and the push service unreachable), the
subscription stays, and the account's notifications can still appear,
until the next login on this browser removes it. When another account or a
guest connects on a browser where push was left on, the client drops the
old subscription instead of handing it over; if the browser refuses
(the push service unreachable), it keeps trying on every connect, and
until then the old account's notifications can still appear in this
browser. On a shared computer, log out before leaving.

## Privacy and security

- **Encryption.** Every payload is encrypted with the browser's
  subscription keys (`aes128gcm`, RFC 8291: ECDH P-256 + HKDF +
  AES-128-GCM, a fresh ephemeral key and salt per push). The push service
  sees ciphertext, its length (one 4 KiB-bounded record) and the timing.
- **VAPID** (RFC 8292). ferrixd signs each request with an ES256 key it
  generates on first use and stores in the database; browsers bind their
  subscription to its public key (advertised as `ISUPPORT VAPID=`), so
  nobody else can push to them. The `subject` contact goes to the push
  services in the signed token.
- **Endpoint checks.** Endpoints must be `https://` URLs of at most 1024
  bytes. When pushing, ferrixd resolves the host and refuses to connect
  unless **every** address is public, and then connects to exactly the
  address it checked, so a registered endpoint cannot reach internal
  services. IPv4 excludes loopback, private, shared (CGNAT), link-local,
  multicast, broadcast, documentation, benchmarking (`198.18.0.0/15`),
  `0.0.0.0/8`, `192.0.0.0/24` and `240.0.0.0/4`. IPv6 accepts only global
  unicast (`2000::/3`) outside the IETF protocol assignments
  (`2001::/23`, which holds Teredo and benchmarking) and the documentation
  ranges (`2001:db8::/32`, `3fff::/20`); NAT64 (`64:ff9b::/96`), 6to4
  (`2002::/16`) and IPv4-mapped addresses are judged by their IPv4
  address.
- **Consistency.** Every subscription change is stored before it takes
  effect, in one order for memory and database; a failed write is
  reported (`INTERNAL_ERROR`) and changes nothing. Clean-ups of expired or
  gone subscriptions never remove a renewal made meanwhile, and deleting
  an account removes its subscriptions even against a concurrent
  `REGISTER`. Each subscription records which account it was made for:
  the creation time of the account the registering session logged in to
  (`0` for an account from the configuration), and a session left over
  from a replaced account cannot register. A subscription made for
  another account of the same name — a deleted one whose clean-up never
  reached the database, or a self-managed account later replaced by a
  configured one — is never used. While a self-managed account holds the
  name it is removed on the next message for that name (should the
  database refuse, it stays unused and removal is tried again); otherwise
  it is skipped until it expires, so the moment a `REHASH` reloads
  accounts never costs a valid subscription. With `[persistence]`, Web
  Push stays off unless the VAPID key is stored, since a key a restart
  would replace invalidates every subscription.
- **Clean-up.** A subscription the push service reports gone (`404`/`410`)
  is dropped; one not renewed for 30 days expires (it is never used
  again) and is deleted from the database at the next start — should
  that deletion fail, it is logged and retried at the following start. Dropping an account removes its
  subscriptions. A browser subscription (endpoint) belongs to one account:
  registering it for another account moves it there.

## Protocol

ferrixd implements the IRCv3 Web Push proposal as `draft/webpush` and
advertises the soju vendor name `soju.im/webpush` as an alias, so existing
clients (goguma, gamja, …) work unchanged. The capability carries no
value; the server's VAPID public key is in `ISUPPORT VAPID=<base64url>`.

```
» WEBPUSH REGISTER https://push.example/abc p256dh=BNc…;auth=tBH…
« :irc.example.org WEBPUSH REGISTER https://push.example/abc
» WEBPUSH UNREGISTER https://push.example/abc
« :irc.example.org WEBPUSH UNREGISTER https://push.example/abc
```

`REGISTER` adds or renews a subscription (`p256dh` and `auth` are
base64url); `UNREGISTER` removes it and succeeds for unknown endpoints.
Errors are standard replies with the subcommand and endpoint as context:
`FAIL WEBPUSH INVALID_PARAMS` (unknown subcommand, wrong arity, a
non-`https://` or over-long endpoint, malformed keys — `p256dh` must be a
valid P-256 point), `ACCOUNT_REQUIRED`, `MAX_REGISTRATIONS` (more than
`max_subscriptions`) and `INTERNAL_ERROR` (the change could not be stored;
nothing changed, try again). A success reply means the change is stored:
with `[persistence]` it survives a restart.

When Web Push is switched on or off while clients are connected, they get
`CAP NEW`/`CAP DEL` and an `RPL_ISUPPORT` with `VAPID=<key>` or `-VAPID`.

## Monitoring

`ferrixd_webpush_total{outcome="delivered|gone|failed|dropped"}` counts
pushes; a rising `failed` count usually means blocked egress, `dropped`
an overloaded or slow push service. See
[Metrics](/reference/metrics#labelled-counters).
