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
  connect, but a closed tab gets nothing until then).
- **HTTPS outbound.** ferrixd posts to the browser's push service over
  `https://` (port 443 normally). Allow egress to the push services your
  users' browsers use.
- **The web client served over HTTPS** (or `localhost`): browsers offer
  push only to secure origins with a service worker.

## What is pushed

| Event | Pushed |
| --- | --- |
| `PRIVMSG` to the account (a direct message), including `/me` | yes |
| `PRIVMSG` to a channel that mentions the account's nick as a whole word (case-insensitive) | yes |
| Other channel messages | no |
| `NOTICE`, CTCP requests other than `ACTION`, `STATUSMSG` (`@#chan`) | no |
| Messages sent by the same account (from another device) | no |
| Messages from federated users | yes — like local ones |

At most `pushes_per_minute` pushes per account are sent per minute; the
rest are skipped (they are still in the history). Each push is sent with
`TTL: 86400` and `Urgency: high`.

The payload is the IRC line as the account would receive it (tags
included), shortened to fit the 4 KiB record: tags other than `msgid` are
dropped first, then the tail of the text. The web client's service worker
shows a notification (sender, channel, the first 200 characters) unless a
ferrix window is focused, and clicking it opens the conversation.

## Turning it on in the web client

Settings → Notifications → **Notify me even when this tab is closed**. The
switch appears when the server offers Web Push, the browser supports it,
and you are logged in. It is **opt-in per browser**; turning it off
unregisters the subscription at the server and at the push service. The
client renews its subscription on every connect.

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
  unless **every** address is public (no loopback, private, link-local or
  otherwise reserved ranges) and then connects to exactly the address it
  checked, so a registered endpoint cannot reach internal services.
- **Clean-up.** A subscription the push service reports gone (`404`/`410`)
  is dropped; one not renewed for 30 days expires. Dropping an account
  removes its subscriptions.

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
non-`https://` or over-long endpoint, malformed keys), `ACCOUNT_REQUIRED`
and `MAX_REGISTRATIONS` (more than `max_subscriptions`).

## Monitoring

`ferrixd_webpush_total{outcome="delivered|gone|failed"}` counts push
requests; a rising `failed` count usually means blocked egress. See
[Metrics](/reference/metrics#labelled-counters).
