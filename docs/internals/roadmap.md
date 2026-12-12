# Roadmap

ferrixd reached **1.0.0** — the first stable release — **1.1.0** extended it
(IRC over WebSockets, WEBIRC, bot-mode, live link management, TLS reload), and
**1.2.0** grew the plugin system into a full extension surface (Plugin ABI v2).
**1.3.0** finished that arc: plugins can *act* — kick, mode, topic, K-Line
and message, each behind its own grant (Plugin ABI v3). **1.4.0** is the
platform release: a web client and admin dashboard, uploads, calls, an E2EE
key directory, multiclient sessions, ACME and Plugin ABI v4. **1.5.0**
completes calls — channel calls, multi-device 1:1 calls, calls across
linked servers, screen sharing and end-to-end encrypted media, all in the
web client — and makes operations verifiable: backups with a stated
recovery point and an isolated restore test, drain progress, and S2S
certificate rotation through overlapping pins. **1.6.0** brings
post-quantum key exchange to every TLS endpoint and to call encryption,
passwordless login with passkeys, account-bound profiles, and voice
messages and screen-share audio in a redesigned web client. **1.7.0**
makes file uploads zero-knowledge: attachments, voice messages and
avatars are end-to-end encrypted in the browser, and the server stores
only ciphertext (see
[below](#since-1-0) and the
[changelog](https://github.com/josunlp/ferrixd/blob/main/CHANGELOG.md)).
This page records what the current release contains, what the stability promise
covers, and what may come next.

## Stability promise (1.x)

Covered by semantic versioning; these will not change incompatibly within 1.x:

| Surface              | Promise                                                                                                         |
| -------------------- | --------------------------------------------------------------------------------------------------------------- |
| Configuration schema | new keys may appear with defaults; existing keys keep their meaning                                             |
| Client protocol      | commands, numerics, and the advertised capability set                                                           |
| CLI                  | subcommands and flags                                                                                           |
| Plugin ABI           | hook signatures and the memory contract ([reference](/reference/plugin-abi))                                    |
| S2S wire protocol    | frames extend only backwards-compatibly; older forms stay parseable, so mixed-version 1.x networks interoperate |

Two deliberate exceptions:

- **Draft IRCv3 capabilities** (`draft/*`) track their upstream specifications
  and change when those do. When a draft is ratified, ferrixd adopts the
  ratified name (and `cap-notify` clients learn about it live).
- **The Rust library APIs** (`ferrixd`, `ferrix-protocol`) are not covered. The
  daemon is the product; the crates are its implementation.

## What ferrixd contains

- **Protocol surface**: the RFC core plus 30 IRCv3 capabilities (34 with
  search, calls, E2EE and Web Push enabled)
  ([list](/reference/capabilities)) — what the server advertises, it enforces —
  plus non-capability features (bot-mode, WEBIRC, UTF8ONLY, network-icon) and
  IRC over WebSockets (`ws://`/`wss://`).
- **Federation**: complete state synchronization across multi-hop link trees
  with loop prevention and TS-based netjoin resolution
  ([protocol](/reference/s2s-protocol)), plus a
  [TS6 bridge](/guide/federation#bridging-to-ts6-ircds) to charybdis-family
  IRCds.
- **Persistence**: message history (with `msgid` continuity), channel
  registrations, and self-registered accounts survive restarts; the write-behind
  queue is drained on graceful shutdown.
- **Security**: zero `unsafe`, a fuzzed parser, TLS-first transport, Argon2id
  credentials, and the DoS controls in [Limits](/reference/limits).
- **Density**: ~100k concurrent connections per node demonstrated.
- **Releases**: prebuilt binaries for 7 targets with a checksum-verifying
  installer ([installation](/guide/installation)).

## Since 1.0

Work that has landed on top of 1.0 — most of it former Horizon items — while
holding the 1.x stability promise:

- **SASL reauthentication.** A registered client that negotiated `sasl` may
  re-run `AUTHENTICATE` mid-session to switch (or add) an account. The new login
  replaces the old on success; a failed attempt leaves the existing login
  untouched.
- **Richer plugin hooks.** The WASM host now also observes and can veto **nick
  changes** (`ferrix_on_nick`) and **topic changes** (`ferrix_on_topic`), on the
  same fail-open ABI as messages and joins
  ([reference](/reference/plugin-abi)).
- **Plugin ABI v2.** The moderation events (part, kick, mode, invite), DM
  filtering (operator-gated), lifecycle hooks (connect/quit/load), message
  **rewriting** (`ferrix.set_text`), custom block reasons, a bounded
  persistent key-value store, read-only world queries, a per-instance
  memory cap, and the first capability-gated action (`ferrix.send_notice`,
  deny-by-default via `[plugins.grants]`) — the sandbox properties are
  unchanged: fail-open, fuel-bounded, no ambient authority.
- **Plugin ABI v3.** Observation became agency. Five more capability-gated
  actions (`send_message`, `kick`, `set_mode`, `set_topic`, `kline`), each
  behind its own grant and applied *as the server* — so a plugin's kick or
  mode change propagates across the link tree instead of stopping at the node
  that ran it. Plus a periodic `ferrix_on_timer` hook, away/account
  observation, richer queries (`server_info`, `channel_info`,
  `user_channels`), CSPRNG bytes, levelled logging, and operator-supplied
  per-plugin settings (`[plugins.config.<name>]`) so one `.wasm` file is
  configured rather than recompiled per site. Old plugins load unchanged.
- **Per-plugin metrics.** `/metrics` reports calls, blocks and traps per
  plugin, so a plugin that starts failing open is alertable rather than
  merely logged.
- **Live link management.** Operators can bring S2S links up and down at
  runtime with `CONNECT <name>` and `SQUIT <server> [:reason]`, beyond the
  config-driven links started at boot.
- **Per-command metric histograms.** `/metrics` now exposes
  `ferrixd_command_duration_seconds`, a per-command handler-latency histogram
  (bounded label cardinality: known verbs plus `other`).
- **TLS reload without restart.** `REHASH` now reloads the certificate and key
  for every TLS listener (client, `wss://`, and S2S) without dropping the
  process or any live connection; a bad reload leaves the previous material
  armed. Outbound links also pick up the reloaded certificate on their next
  (re)connect — the auto-dial reconnect loop included — so certificate rotation
  no longer needs a manual re-link.
- **1.4 — the platform release.** Everything on the previous Horizon, and
  most of the open feature requests, landed together
  ([changelog](https://github.com/josunlp/ferrixd/blob/main/CHANGELOG.md)):
  - a first-party **web client** and **admin dashboard**, served with IRC over
    WebSocket and uploads from one HTTPS port;
  - **file uploads** (`soju.im/FILEHOST`, local or S3), **message search**
    (`soju.im/search`), **1:1 call signalling** and an experimental **E2EE
    key directory**;
  - **multiclient / always-on** sessions, account **self-service** and
    **e-mail verification**, **nick protection**;
  - a **control socket** with `ferrixd ctl` (backup, drain), runtime switches,
    **automatic TLS** (file-watch reload and built-in ACME), **JSON logs** and
    **DNSBL** checks;
  - the remaining **RFC 2811/2812** surface (`&`/`+` channels, `+p/+q/+a`,
    services, `TRACE`, `RESTART`);
  - **Plugin ABI v4**: package manifests checked at load, network-layer
    grants (`gline`, `connect`, `squit`) with an audit trail and revocation,
    an allowlisted HTTP client and bot pseudo-clients;
  - **draft-spec tracking** with a ratified-name alias policy and live
    `CAP NEW`/`CAP DEL`, and the **irctest** suite in CI.
- **1.5 — calls and verifiable operations.**
  - **channel calls** (`CALL START|JOIN|…`) through a peer-to-peer mesh or a
    LiveKit-compatible SFU, with moderation, `+m` and per-channel limits;
    **1:1 calls** that ring every device and survive a short reconnect;
    `CALL PRIVACY`;
  - calls **across linked servers** (`SCALL*` frames), **screen sharing** and
    **end-to-end encrypted media** (ECDH + AES-GCM in the browser, with
    a safety code) — all of it in the **web client**;
  - **backups with a recovery point** (`ferrixd ctl backup` waits for the
    persistence backlog and writes a manifest) and
    **`ferrixd verify-backup`**, an isolated restore test;
  - **drain progress** (`ctl drain --wait`, `drain-status`) with persistence
    metrics, and a history writer that retries transient failures instead of dropping batches;
  - **S2S certificate rotation** with `next_fingerprint`/`rotation_ends`;
  - one documented **visibility rule** for `SEARCH` and `CHATHISTORY`, and
    a `loadtest traffic` mode that measures end-to-end delivery latency.
- **1.6 — post-quantum security and identity.**
  - **post-quantum TLS** (BSI TR-02102): hybrid ML-KEM + ECDHE groups
    (`SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `X25519MLKEM768`) on client,
    WebSocket, HTTPS and S2S endpoints, preferred by default,
    `post_quantum = "require"` to enforce; `WHOIS` and link logs name the
    negotiated group;
  - **post-quantum call encryption**: E2EE call keys agreed with
    ECDH P-384 + ML-KEM-1024, covered by the safety code;
  - **passkeys**: `ACCOUNT PASSKEY` enrolment and the SASL mechanism
    `WEBAUTHN`, plus `ACCOUNT TOKEN` bearer tokens for uploads;
  - account-bound **profiles** (`draft/metadata-2` keys, persisted, synced
    over S2S, shown in `WHOIS`);
  - in the web client: passkey login and management, profiles with
    avatars, **voice messages** with a waveform player, **screen sharing
    with sound**, and a redesigned interface.
- **1.7 — zero-knowledge uploads and Web Push.**
  - **end-to-end encrypted uploads** by default: the web client encrypts
    files, voice messages and avatars (AES-256-GCM, a fresh key per file,
    name and type inside the ciphertext, Padmé padding) and puts the key
    only in the link's `#fragment`;
  - `[filehost] encryption = "required" | "optional"`, advertised as
    `ISUPPORT ferrix.chat/FILEHOST-E2EE`; the server discards client file
    names and serves ciphertext as an opaque attachment;
  - a decrypting **viewer page** for encrypted links opened in any
    browser, so people on other IRC clients can open them too (served
    with the web client, `[web] client = true`);
  - **Web Push** (`draft/webpush`, alias `soju.im/webpush`): mentions and
    direct messages reach a closed tab, encrypted for the browser
    (RFC 8291, VAPID per RFC 8292); opt-in in the web client.

## Horizon

Direction, not commitment:

- **E2EE for messages**: calls can already encrypt their media end to end
  (where enabled — see [Calls & E2EE](/guide/calls-e2ee#end-to-end-encrypted-media));
  for text, ferrixd follows the IRCv3 end-to-end encryption work as it
  stabilises, including group sessions for channels. That would also keep
  the keys of [encrypted uploads](/guide/uploads#end-to-end-encryption),
  which travel inside messages, away from the server.
- **Latency thresholds in CI**: `loadtest traffic` gates only on lost
  deliveries until repeated measurements on a comparable runner allow
  stable latency budgets.
- **Ratified IRCv3 names** as drafts graduate, through the alias window
  described in the [capabilities reference](/reference/capabilities#draft-specifications-and-ratification).

If you want to influence any of this, open an issue —
[GitHub](https://github.com/josunlp/ferrixd/issues).
