# Production Deployment

A checklist-driven guide from "it runs on my laptop" to "it serves a
network". Two reference setups: **systemd** on a Linux host, and
**Docker Compose**.

## The shape of a production instance

```
                    ┌──────────────────────────────────────┐
   clients ── TLS ──┤ :6697  ferrixd            [metrics]  ├── 127.0.0.1:9090 ── Prometheus
   browsers ─ HTTPS ┤ :8443  ([web], optional)  [admin]    ├── 127.0.0.1:8080 ── SSH tunnel
                    │        (unprivileged user) [control] ├── /run/ferrixd/ctl.sock ── ferrixd ctl
   peers ── mTLS ───┤ :6666  (link_bind, firewalled)       │
                    └───────────────┬──────────────────────┘
                                    │
                        /var/lib/ferrixd/ferrixd.db   (history, channels, accounts, keys)
                        /var/lib/ferrixd/uploads/     (uploads, if [filehost] is local)
                        /etc/ferrixd/ferrixd.toml     (config, certs)
```

- One static binary, no runtime dependencies. The web client is a separate
  directory of static files (`ferrixd-web.tar.gz` from the release, or
  already inside the container image).
- State: **one SQLite file** (if persistence is enabled) holds history,
  registrations, accounts and E2EE keys. Add the uploads directory (and its
  `index.db`) if you enable local [file uploads](/guide/uploads), the
  `overrides` JSON if you use runtime switches, and the ACME directory if
  ferrixd manages its own certificates.
- Config + certificates under `/etc/ferrixd`.

## systemd

### 1. User, directories, binary

```sh
useradd --system --home /var/lib/ferrixd --shell /usr/sbin/nologin ferrixd
mkdir -p /etc/ferrixd /var/lib/ferrixd
chown ferrixd:ferrixd /var/lib/ferrixd

curl -fsSL https://raw.githubusercontent.com/ferrixd/ferrixd/main/scripts/install.sh | sh
# → /usr/local/bin/ferrixd (running as root)
```

### 2. Config

```sh
cd /etc/ferrixd
ferrixd gen-config -o ferrixd.toml
$EDITOR ferrixd.toml
```

Production essentials in that file:

```toml
[server]
name = "irc.example.org"
network = "examplenet"
tls_bind = "0.0.0.0:6697"

[tls]
cert = "/etc/ferrixd/fullchain.pem"
key  = "/etc/ferrixd/privkey.pem"

[persistence]
path = "/var/lib/ferrixd/ferrixd.db"

[metrics]
bind = "127.0.0.1:9090"

[control]                       # for `ferrixd ctl` (backup, drain, …)
socket = "/run/ferrixd/ctl.sock"
```

Optional, as needed: `[web]` + `[filehost]` for the
[web client and uploads](/guide/web-client), `[admin]` for the dashboard,
`[tls.acme]` instead of certbot ([TLS](/guide/tls)).

Key readable by the service user, then validate:

```sh
chown root:ferrixd /etc/ferrixd/privkey.pem && chmod 640 /etc/ferrixd/privkey.pem
sudo -u ferrixd ferrixd -c /etc/ferrixd/ferrixd.toml check
```

### 3. Unit file

```ini
# /etc/systemd/system/ferrixd.service
[Unit]
Description=ferrixd — Ferrous IRC Daemon
After=network-online.target
Wants=network-online.target

[Service]
User=ferrixd
Group=ferrixd
ExecStart=/usr/local/bin/ferrixd -c /etc/ferrixd/ferrixd.toml
Restart=on-failure
RestartSec=2
# Creates /run/ferrixd (owned by ferrixd) for the [control] socket.
RuntimeDirectory=ferrixd
RuntimeDirectoryMode=0750

# ferrixd needs nothing beyond its config, its state dir, and sockets:
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ferrixd
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectControlGroups=true
# AF_UNIX: the [control] socket (and local logging); AF_INET/6: everything else.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
# Only if [tls.acme] binds port 80 directly:
# AmbientCapabilities=CAP_NET_BIND_SERVICE
# CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

```sh
systemctl daemon-reload
systemctl enable --now ferrixd
journalctl -u ferrixd -f
```

`MemoryDenyWriteExecute=true` works because the WASM host is an
interpreter — no JIT pages needed. The default ports are all above 1024, so
no capabilities are required — unless built-in ACME binds its HTTP-01
responder to port 80 directly (uncomment the two capability lines, or
forward port 80 to an unprivileged `http_bind` instead).

The control socket is created mode `0600` and owned by the service user,
so run `ferrixd ctl` as that user:

```sh
sudo -u ferrixd ferrixd -c /etc/ferrixd/ferrixd.toml ctl status
```

### 4. Certificate renewal

The simplest option is to let ferrixd do it: [`[tls.acme]`](/guide/tls#option-b-built-in-acme-automatic-certificates)
obtains and renews certificates itself.

With certbot (or any other ACME client), ferrixd watches the certificate
and key files (`[tls] reload_interval_secs`, default 60 s) and installs a
renewed pair on its own — no restart, no dropped connections. A deploy hook
only has to put the files in place; `ferrixd ctl reload-certs` makes it
take effect immediately instead of within the minute:

```sh
#!/bin/sh
# /etc/letsencrypt/renewal-hooks/deploy/ferrixd
install -o root -g ferrixd -m 640 \
    /etc/letsencrypt/live/irc.example.org/privkey.pem /etc/ferrixd/privkey.pem
install -o root -g ferrixd -m 644 \
    /etc/letsencrypt/live/irc.example.org/fullchain.pem /etc/ferrixd/fullchain.pem
# Optional — otherwise the file watch picks it up within reload_interval_secs.
sudo -u ferrixd ferrixd -c /etc/ferrixd/ferrixd.toml ctl reload-certs
# A bad PEM fails the reload and leaves the previous certificate armed,
# so the listener never goes dark.
```

An established outbound S2S link keeps the certificate it handshook with until
it reconnects. `REHASH` rebuilds the TLS client configuration for **every**
outbound link, so the reloaded certificate is presented on the next (re)connect
— whether that is the automatic reconnect loop after a drop, an operator
`CONNECT`, or a `SQUIT` + `CONNECT` forcing it immediately.

## Docker Compose

Release images are published to the GitHub Container Registry for
`linux/amd64` and `linux/arm64`, with the web client already inside:

```sh
docker pull ghcr.io/ferrixd/ferrixd:latest   # or a version: :1.8.0, :1.8, :1
```

To use it with the repository's compose file, replace `build: .` with
`image: ghcr.io/ferrixd/ferrixd:1.8.0`. To build locally instead, the
repository's `docker-compose.yml` is production-usable as-is:

```sh
git clone https://github.com/ferrixd/ferrixd && cd ferrixd
docker build -t ferrixd .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/etc/ferrixd ferrixd gen-config
$EDITOR ferrixd.toml           # set [persistence] path = "/var/lib/ferrixd/ferrixd.db"
docker compose up -d
docker compose logs -f
```

What the compose file gives you: the `6697` port mapping, the config
bind-mount (read-only), a named volume on `/var/lib/ferrixd`, a healthcheck,
and graceful shutdown on `docker stop` (SIGTERM = Ctrl-C). Add your real
certificates as extra read-only mounts and reference them from the config.
For the web client, add a `"8443:8443"` port mapping and a `[web]`
section (`bind = "0.0.0.0:8443"`, `client = true`; the image's
`/usr/share/ferrixd/web` is the default `root`). For `ferrixd ctl` inside a
container, use a `[control] socket` on the data volume
(`/var/lib/ferrixd/ctl.sock`) and run
`docker compose exec ferrixd ferrixd ctl status`.

Utility commands run through the same image:

```sh
docker compose exec ferrixd ferrixd check
docker run --rm -it ferrixd hash-password
```

## Firewalling

| Port                     | Who needs it                                          |
| ------------------------ | ----------------------------------------------------- |
| `6697/tcp`               | the world (or your users)                             |
| `8443/tcp` (`[web]`)     | the world, if you serve the web client or uploads     |
| `80/tcp` (`[tls.acme]`)  | the CA's validation servers, if you use built-in ACME |
| `6667/tcp`               | **nobody** — keep plaintext off or loopback-only      |
| `6666/tcp` (`link_bind`) | linked peers only — allowlist their addresses         |
| `9090/tcp` (metrics)     | Prometheus only — bind loopback/private, never public |
| `8080/tcp` (`[admin]`)   | **nobody** — loopback only; reach it over SSH         |

## Backup

Everything durable is the SQLite file. With WAL mode (ferrixd's default),
a consistent online backup is:

```sh
ferrixd ctl backup /backup/ferrixd-$(date +%F).db
```

It first waits until every message the server had accepted when the
command arrived is committed — except writes that had already failed, which
are lost and counted in `failed_before_backup` (see the
[durability promise](/guide/history#durability-promise)), then copies the
database with SQLite's online backup API while the server keeps running.
The copy is self-contained (no `-wal` file) and carries a manifest — also
printed by the command — stating its **recovery point**:

| Field | Meaning |
| --- | --- |
| `guaranteed_through.row` / `.msgid` | every message up to this one is in the backup, except writes that had already failed before it (`failed_before_backup`) |
| `high_water.row` / `.msgid` | the newest message actually in it (≥ guaranteed: messages committed while the copy ran) |
| `messages`, `accounts`, `registered_channels` | counts in the copy |
| `persist_failed_total`, `failed_before_backup` | persistence writes given up on since the server started, and how many of them before this backup — those messages were lost before the copy and are not in it (a failure *while* the backup waits makes it refuse instead) |
| `uploads.status` | `not_included` (local upload directory — back it up separately), `external_reference` (S3: messages point into the bucket, which is not in the backup) or `not_applicable` |

Messages accepted *after* the backup started may or may not be included.
If persistence writes fail while the backup waits for its recovery point,
the command refuses to write a backup rather than claim a recovery point
it does not have.
(`sqlite3 … ".backup …"` from outside works too, but has no manifest, so its
recovery point is unknown.)

### Verify a backup before you need it

```sh
ferrixd verify-backup /backup/ferrixd-2026-12-04.db
```

restores the file into a fresh, empty scratch directory and boots an
**isolated** server on it — no listeners, no links, no plugins, no
uploads; the backup file itself is not modified and nothing outside the
scratch directory is touched. It then checks SQLite integrity, that every
stored account restored and has a usable credential (an account without a
password, SCRAM credentials or certificate fingerprint fails the check),
that every registered channel's founder account exists — or is declared in
the config file's `[[accounts]]` (read from `--config` when present), and that the guaranteed message is retrievable by
its original msgid (it warns when the manifest records writes lost before
the backup). It exits `0` when the restore is sound and `1`
otherwise; `--json` prints the full report, `--keep` keeps the scratch
directory, `--scratch <dir>` places it. Run it before every upgrade.

The config directory (`/etc/ferrixd`) completes the picture, plus:

- the **`[admin] overrides`** file (e.g. `/var/lib/ferrixd/overrides.json`)
  if you use runtime switches — without it, a restored server falls back
  to the config file's values;
- the **uploads directory** if you host files locally. Its `index.db` is a
  live SQLite database in WAL mode, so don't copy it with a plain file
  copy while the server runs: either stop the server and copy the whole
  directory, or take an online backup of the index
  (`sqlite3 /var/lib/ferrixd/uploads/index.db ".backup /backup/uploads-index.db"`)
  and then copy the upload files. End-to-end encrypted uploads are
  ciphertext whose keys are not in the upload store; they live in the
  links inside messages (and, for avatars, in account profiles), so
  restoring files is useful only together with the message history and
  the persistence database. Still protect the uploads backup like any
  other: with `encryption = "optional"`, or uploads from before 1.7,
  plain files sit next to the encrypted ones, and the index records who
  uploaded what and when. Encrypt it or restrict access unless you have
  verified every file is encrypted. The persistence database backup holds
  the links, keys included.

Restore = stop, put everything back, start.

## Upgrades

```sh
curl -fsSL https://raw.githubusercontent.com/ferrixd/ferrixd/main/scripts/install.sh | sh -s -- update
# restarts only if the new version accepts the config
sudo -u ferrixd /usr/local/bin/ferrixd -c /etc/ferrixd/ferrixd.toml check \
  && systemctl restart ferrixd
```

The installer replaces the binary atomically (safe while running), the
restart picks it up. Afterwards, log in to the dashboard once: `check`
validates the configuration, not whether your operator block's `hosts`
admits the address you reach the dashboard from (over an SSH tunnel that
is `127.0.0.1` or `::1`).

For a **rolling restart** of one server in a network, drain it first.

### Graceful drain

```sh
ferrixd ctl drain --wait --timeout 120
```

Draining refuses new connections (they get an `ERROR` asking them to try
another server), tells every connected client the server is restarting,
waits up to `[control] shutdown_grace_secs` for them to leave, disconnects
the rest, then waits until **every operation accepted for persistence up
to that point is committed** — an empty server can still have history
writes in flight — and only then shuts down. Messages a linked server keeps
relaying after that point are not waited for (they are the peer's to keep),
so `persistence.settled` may read `false` while `complete` is `true`. Your service manager then starts the new binary.

With `--wait` the command returns only when it is safe to stop the
process:

| Exit | Meaning |
| --- | --- |
| `0` | no client left and the persistence backlog is committed |
| `3` | the timeout elapsed first; stderr names the open step (`clients` or `persistence`) |
| `4` | the drain finished, but persistence writes failed during it (lost; see the log) |
| `1` | the control endpoint could not be reached or reported an error |

`ferrixd ctl drain-status` answers at any time, machine-readably
(`--json`):

```json
{
  "accepting_connections": false,
  "draining": true,
  "phase": "flushing_persistence",
  "waiting_for": "persistence",
  "clients": 0,
  "persistence": { "enabled": true, "pending": 12, "committed": 48210,
                   "failed": 0, "failed_during_drain": 0, "retrying": true,
                   "writer_stopped": false, "settled": false },
  "complete": false
}
```

`phase` runs `serving` → `disconnecting_clients` → `flushing_persistence`
→ `complete`. The same facts are metrics without per-user labels
(`ferrixd_draining`, `ferrixd_clients`, `ferrixd_persist_pending`).
`writer_stopped: true` means the persistence writer thread has ended: what
it still held counts as `failed_during_drain` (so `--wait` exits `4`), and
`settled` stays `false`.

For Docker: rebuild/pull the image, `docker compose up -d`. Watch `ferrixd_clients` recover and skim the log for anything new.

## Pre-flight checklist

- [ ] `ferrixd check` passes as the service user
- [ ] TLS: real certs, renewal hook refreshes the PEMs and triggers `REHASH`
- [ ] `[persistence]` on, database on durable storage, backup cronjob
      (`ferrixd ctl backup`)
- [ ] `[control]` socket configured, so you can back up and drain
- [ ] `[metrics]` on loopback, Prometheus scraping, an alert or two
- [ ] `[[operators]]` use `password_hash`, one block per human
- [ ] plaintext listener absent (or loopback with a reason)
- [ ] `link_bind` firewalled to peers (if federating)
- [ ] rate limits reviewed for your audience
      ([Limits & Defaults](/reference/limits))
- [ ] `[admin]` (if used) on loopback or with `tls = true`
- [ ] `[web]`/`[filehost]` (if used): `public_url` correct, upload quota and
      retention chosen, storage on durable disk, `encryption` left at
      `required` unless plain uploads from other IRC clients are needed
