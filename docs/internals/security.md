# Security Model

ferrixd assumes it will be attacked — by hostile bytes, hostile clients,
hostile networks, and occasionally hostile plugins. This page maps the
defenses layer by layer.

## Memory safety

- `unsafe_code = "forbid"` — workspace-wide, checked by the compiler. Not
  "minimal unsafe": zero.
- **No `panic!`/`unwrap`/`expect` in the data path** — clippy lints
  promoted to errors in CI. A malformed input is an `Err`, not an abort.
- The parser is **fuzzed** (`cargo-fuzz`) and lives in an isolated crate
  with separate tag/body length budgets, so a pathological frame is
  rejected by arithmetic, not by luck.

## Transport security

- **TLS-first**: the primary listener is TLS; the plaintext listener is
  loopback-only unless explicitly overridden
  ([details](/guide/tls#plaintext-and-why-it-is-caged)).
- **Handshake budget** (`handshake_timeout_secs`) — slow-handshake
  connection-slot exhaustion doesn't work.
- **Post-quantum key exchange**: every TLS endpoint prefers the hybrid
  groups `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` and `X25519MLKEM768`
  (ML-KEM + ECDHE, per BSI TR-02102); `[tls] post_quantum = "require"`
  refuses classical-only peers ([details](/guide/tls#post-quantum-key-exchange)).
- **End-to-end encrypted calls** agree their media keys with a hybrid of
  ECDH P-384 and ML-KEM-1024 between each pair of participants, so the server
  never holds them and recorded media stays secret as long as either half
  holds; the safety code exposes a server swapping keys
  ([details](/guide/calls-e2ee#end-to-end-encrypted-media)).
- **S2S links** are mutual TLS with **pinned certificate fingerprints** on
  both sides plus a shared secret compared in **constant time** — no CA
  trust, no plaintext link mode.

## Credential handling

| Secret              | Storage                                                           | Verification                               |
| ------------------- | ----------------------------------------------------------------- | ------------------------------------------ |
| Account passwords   | Argon2id PHC hashes                                               | constant-time                              |
| Operator passwords  | Argon2id PHC hashes                                               | constant-time                              |
| SCRAM credentials   | derived keys only (salt, 4096 iterations, stored key, server key) | challenge–response; plaintext never stored |
| Link passwords      | config                                                            | constant-time comparison                   |
| Client certificates | SHA-256 fingerprint allow-lists                                   | exact match                                |

Passwords never appear in logs. `ferrixd hash-password` exists so
plaintext never needs to touch a production config.

## Uploads (zero knowledge)

- By default (`[filehost] encryption = "required"`) the server accepts
  only uploads framed as encrypted containers (the `FXE1` prefix and a
  minimum length). It cannot verify that the body really is encrypted:
  the web client encrypts with AES-256-GCM under a fresh random key per
  file, with name, type and exact size inside the ciphertext
  (Padmé-padded), and a third-party client using the format is trusted
  to do the same.
- The key lives in the link fragment, which browsers never transmit to
  the file host, so for encrypted uploads the upload store, its index and
  their backups never hold a key, a file name, a type or content. With
  `encryption = "optional"`, plain uploads have none of this protection:
  their content is stored as is, and the index keeps a sanitized client
  file name and the MIME type. The link itself, key
  included, is part of the chat message (and of message history) and,
  for avatars, of the persisted account profile (`METADATA`).
- The server discards the client file name of an encrypted upload
  (stored as `encrypted`); encrypted files are served as opaque
  `attachment` downloads with `nosniff` and a sandboxing CSP. A browser
  tab navigating to one gets the static viewer page instead — only while
  the web client (`[web] client`) is served with its matching bundle,
  `view.html` included; otherwise it downloads the ciphertext.
- Decrypted content reaches the page only as `blob:` URLs of raster image,
  audio or video types; every other type (HTML, SVG, …) is a download, so
  a malicious encrypted file cannot run script in the server's origin.
- The link (with its key) is part of a chat message: message
  confidentiality against the server needs end-to-end encrypted messages.

## Web Push

- Push payloads are encrypted for the subscribing browser (RFC 8291,
  `aes128gcm`, fresh ephemeral key and salt per push); push services only
  relay ciphertext. Requests are signed with the server's VAPID key
  (RFC 8292), which never leaves the server.
- Registered endpoints are untrusted URLs: only `https://`, at most 1024
  bytes, and at push time every resolved address must be public; the
  connection goes to the checked address, so endpoints cannot be used to
  reach loopback, private or link-local services (SSRF). Concurrency (32)
  and a per-account rate bound the outbound traffic.
- Web Push is opt-in in the web client, per browser.

## Passkeys

- Passkey logins (SASL `WEBAUTHN`) verify an ES256/ES384/EdDSA/RS256
  signature over a single-use, 5-minute challenge, the origin, the RP ID
  hash, the user-presence and (by default) user-verification flags, and a
  sign counter that must increase (a cloned authenticator is refused).
  Only public keys are stored.
- Upload tokens (`ACCOUNT TOKEN`) are 256-bit random, expire after 12 hours,
  at most 8 are live per account (a new one replaces the oldest), and they
  are revoked when the account is dropped, its password changes, a passkey
  or certificate is removed, or `ACCOUNT TOKEN REVOKE` is sent (which ends
  the tokens of the server it is sent to only: upload tokens are not
  synced between linked servers); each is bound to the
  account's creation time, so it never authenticates a later account
  registered under the same name.
- Passkey origins are compared as browsers serialize them (lower-case, no
  default port); `[passkeys] origins` with a path are refused at load.

## DoS controls

Every per-client resource is bounded, and every bound has a defined
consequence and a metric:

| Control             | Bound                                    | Consequence                 | Metric                                |
| ------------------- | ---------------------------------------- | --------------------------- | ------------------------------------- |
| Inbound rate        | token bucket: `recv_burst` / `recv_rate` | disconnect `Excess Flood`   | `ferrixd_flood_disconnects_total`     |
| Outbound queue      | `sendq_lines`                            | disconnect `SendQ exceeded` | `ferrixd_sendq_drops_total`           |
| Registration        | `registration_timeout_secs`              | disconnect                  | `ferrixd_registration_timeouts_total` |
| TLS handshake       | `handshake_timeout_secs`                 | abort                       | —                                     |
| Idle                | `ping_interval_secs` ×2                  | disconnect `Ping timeout`   | —                                     |
| Per-source connections (IPv4 address, IPv6 /64) | `max_clients_per_ip` | refuse | —                         |
| Failed logins (SASL, OPER, VERIFY, admin; web uploads in separate windows) | 10 per tracked source per 10 min (shared by those paths); while the table of 100,000 sources is full, untracked sources share one window of 1,000 — they are not refused one by one at ten, and other untracked sources can use it up; per connection 3 for SASL/OPER, 5 for VERIFY | refuse the source; SASL/OPER close the connection, VERIFY refuses further codes. A check still running counts until it passes: with ten checks from one source in progress (all admitted), a further request gets a temporary refusal (HTTP 429) | — |
| Channels per client | `max_channels`                           | `405`                       | —                                     |
| History memory      | `history_len` × `history_max_targets`    | LRU eviction                | —                                     |
| Frame length        | `max_line_bytes`                         | disconnect                  | —                                     |
| SASL buffer         | 8 KiB                                    | `ERR_SASLTOOLONG`           | —                                     |
| Link mailbox        | 4,096 frames                             | link dropped                | —                                     |

Two structural properties matter as much as the numbers:

- **No lock is held across I/O.** Delivery snapshots recipients, drops
  locks, then sends to bounded queues — a slow client can only hurt
  itself.
- **The write-behind history queue** keeps disk latency out of the message
  path entirely.

D-lines reject banned IPs **at TCP accept**, before any TLS work — the
cheapest possible rejection for volumetric abuse.

DNS blocklists (`[dnsbl]`) add reputation-based refusal at connect time; they
are bounded by per-list timeouts and an in-flight cap and fail open, so an
unreachable list cannot stall admission.

## Configuration as a defense

Config parsing is **fail-closed**: unknown keys are startup errors. The
class of bug where a mistyped security setting silently doesn't apply does
not exist. `ferrixd check` validates config and TLS material offline.

## Identity & spoofing resistance

- **Host cloaks are HMAC-based** — unforgeable without `cloak_key`, stable
  per host (or per account), and K-lines match the *real* host regardless.
- **Account extbans** (`~a:`) bind moderation to authenticated identity
  rather than spoofable masks.
- **S2S origin enforcement**: the first link to announce a SID owns its
  route; every inbound frame is validated against the announcing link. A
  compromised or misconfigured peer cannot inject state for servers it
  doesn't route, cannot spoof your own SID, and collisions resolve
  deterministically. Forged frames are dropped and logged.

## Plugin containment

Plugins are **untrusted code by contract**
([ABI](/reference/plugin-abi)):

- pure-Rust interpreter (no JIT — `MemoryDenyWriteExecute` stays on);
- no ambient authority — the only host import is a logger;
- deterministic **fuel budget** per call — infinite loops trap;
- **fail-open** — a plugin crash degrades to "no filtering", never to an
  outage or a wedged event loop.

## Reporting

If you believe you've found a security issue, please use
[GitHub's private vulnerability reporting](https://github.com/ferrixd/ferrixd/security)
rather than a public issue.
