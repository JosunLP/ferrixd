# ferrixd load generator

A standalone tool (excluded from the main workspace so it needn't satisfy the
daemon's strict lints) with two modes:

- **density** (below): open many idle connections and measure what they cost;
- **[traffic](#traffic-mode-message-load-and-delivery-latency)**: clients
  that actually write and read, with end-to-end delivery latency per message.

## Density mode

Opens many concurrent IRC connections, registers each, optionally joins a
channel, and holds the connections open so the server's resource use can be
measured.

```sh
cargo run --release -- <host:port> <count> [src_ips] [hold_secs] [chan_bucket]
# e.g. 100k connections across 4 loopback source IPs, held 45s, no channel:
cargo run --release -- 127.0.0.1:6667 100000 4 45 0
```

`src_ips` spreads sockets across `127.0.0.1 … 127.0.0.N`. A single
`(src_ip, dst_ip:port)` pair is limited to the ~28k ephemeral ports in
`/proc/sys/net/ipv4/ip_local_port_range`, so reaching 100k from one machine
requires ≥4 source addresses. `chan_bucket` groups clients into channels of that
size (`0` = don't join); grouping keeps channel fan-out bounded so a density run
doesn't become an O(N²) broadcast storm.

## Results

Measured on an 8-core / 31 GB Linux host, ferrixd release build, **plaintext**
listener, clients from 4 loopback source IPs, `max_clients_per_ip` raised.

| Connections | Server RSS | Per-connection | OS threads |
|------------:|-----------:|---------------:|-----------:|
| 0 (baseline)| 6.0 MB     | —              | 9          |
| 10,000      | 144 MB     | ~13.8 KB       | 9          |
| **99,750**  | **1.38 GB**| **~13.8 KB**   | **9**      |

Observations:

- **Linear memory.** Per-connection cost is identical (~13.8 KB) at 10k and
  100k — no super-linear blow-up from the registries or the channel/nick maps.
  Extrapolating, ~1M connections would need ~14 GB of connection state.
- **Constant thread count.** The daemon stays at 8 worker threads + 1 regardless
  of connection count: it is one async *task* per connection (green-scheduled),
  not one OS thread. This is why memory, not scheduler overhead, is the limit.
- **99.7% registered** (99,739 / 100,000) — the shortfall is a handful of
  duplicate-nick / timing losses in the generator, not server refusals.
- **Establishment ~1,600 conn/s** here, but that is *client*-limited (one
  machine driving both ends); the server never refused or flood-killed a
  connection during the ramp.

## Tuning notes (for a real 100k+ deployment)

- **File descriptors:** `ulimit -n` ≥ connections + headroom (we ran with 1 M).
- **Ephemeral ports / source IPs:** widen `ip_local_port_range` and/or accept on
  several addresses; a single client IP tops out near 28k.
- **Listen backlog:** raise `net.core.somaxconn` for large accept bursts.
- **`max_clients_per_ip`:** the daemon's per-IP throttle must be raised when many
  clients share a source IP (as in this loopback test).
- **TLS:** these figures are for the plaintext listener, which isolates the
  connection-handling cost. Real deployments are TLS-only; rustls session state
  adds on the order of tens of KB per connection, so budget RAM accordingly.

## Traffic mode: message load and delivery latency

Connection density says how many clients fit; it does not say how long a
message takes to reach them when they are busy. `traffic` answers that:

```sh
cargo build --release                       # in loadtest/
ferrixd -c ../ci/loadtest/ferrixd.toml &    # plaintext on 127.0.0.1:16667
./target/release/loadtest traffic 127.0.0.1:16667 --profile large-channel \
    --server-pid $! --server-config ../ci/loadtest/ferrixd.toml --out report.json
```

Every client registers and joins its channel before the clock starts. Senders
then post `PRIVMSG #ltN :lt <sender> <seq> <micros>` at a fixed rate; every
receiver subtracts the embedded send instant (one clock, shared by all clients
of the process) from its arrival time. That is the **end-to-end latency**:
client write → server parse, fan-out, SendQ → client read.

### Profiles

| Profile | Shape | What it stresses |
| --- | --- | --- |
| `small-channels` | 2000 clients in channels of 10, everyone sends 0.5 msg/s | many targets, cheap fan-out |
| `large-channel` | 1000 clients in one channel, 20 senders at 2 msg/s | fan-out (each line → 999 deliveries) |
| `slow-receivers` | `large-channel` + 10 receivers that pause 50 ms after every line | whether a full SendQ only hurts its own connection |
| `reconnect-replay` | 1000 clients in channels of 50; 100 history lines per channel; then 90 % drop and reconnect at once, each replaying `CHATHISTORY LATEST * 100`, while 2 senders per channel keep talking | reconnect burst + history replay beside live traffic |
| `ci` | 60 clients in channels of 6, 5 s | a smoke run small enough for every CI build |

Every number is a flag: `--clients`, `--channel-size` (`0` = one channel),
`--senders` (per channel), `--rate` (msg/s per sender), `--duration`,
`--slow`, `--slow-delay-ms`, `--stable` (non-reconnecting clients per
channel), `--prefill`, `--replay-limit`, `--src-ips`, `--drain`.

### The report

Printed as a summary and, with `--out`, written as JSON:

| Field | Meaning |
| --- | --- |
| `messages_sent` | load lines written by the senders |
| `deliveries.{normal,slow}.expected` | per sent line, the receivers in place in that channel (sender excluded; reconnecting clients excluded) |
| `deliveries.*.received` / `missing` | lines that arrived / `expected − received` — a receiver that was slow, disconnected or starved still counts as expected, so losses never drop out of the result |
| `latency.{normal,slow}` | p50 / p95 / p99 / max end-to-end latency in ms, **per group** — the slow receivers never pollute the normal clients' percentiles |
| `replay` | reconnect-replay only: clients, failures, replayed lines (vs. the minimum expected) and p50/p95/p99 time from reconnect to the end of the replay batch |
| `disconnects` | setup failures (with the first errors), and connections the server closed during the run, per group |
| `server_resources` | with `--server-pid` (Linux `/proc`): peak and final RSS, CPU seconds and average cores over the measured phase |
| `commit`, `server_version` | `--commit`, else `$GITHUB_SHA`, else `git rev-parse HEAD`; the version from the server's `004` |
| `host` | OS, kernel, CPU model and count, memory, `--host-label` |
| `transport`, `server_config` | TLS (the generator always connects in plaintext) and, from `--server-config`, history persistence, `history_len`, search, `sendq_lines` |
| `load` | every load parameter of the run |

`--fail-on-loss` exits `2` when a *normal* receiver missed a delivery or a
client failed to set up — a correctness gate, not a performance one.

### Server settings

The generator's clients share a few loopback addresses, so the server's
per-IP connection limit must be raised (`[limits] max_clients_per_ip`, see
[`ci/loadtest/ferrixd.toml`](../ci/loadtest/ferrixd.toml)). Senders stay
below the default flood limit (10 lines/s). Run the generator on the same
host as the server only for relative comparisons — it competes for the same
CPUs (`host.same_host_as_server`).

### In CI

The `loadtest` job in `.github/workflows/ci.yml` runs the `ci` profile
against a release build on every push and uploads `loadtest-report.json` as
an artifact. It fails only on lost deliveries or setup failures. **No latency
or RSS thresholds are enforced yet:** shared CI runners are too noisy for a
single run to be a baseline. Fixed regression limits should come only after
repeated measurements on a comparable (ideally dedicated) runner have shown
how much the numbers vary.

### Example (illustrative only)

A 4-CPU container, debug build of the server, same host as the generator,
SQLite history on:

| Profile (reduced) | Sent | Normal missing | Normal p50 / p95 / p99 | Slow p99 |
| --- | ---: | ---: | --- | --- |
| `large-channel`, 300 clients, 6 s | 240 | 0 / 71,760 | 1.3 / 1.9 / 2.5 ms | — |
| `slow-receivers`, 200 clients, 8 s | 320 | 0 / 60,800 | 1.3 / 2.0 / 3.4 ms | 13.8 s (652 of 2,880 missing) |
| `reconnect-replay`, 200 clients, 8 s | 128 | 0 / 512 | 0.8 / 1.3 / 16.5 ms | — |

The slow receivers fell seconds behind while everyone else stayed in the
low milliseconds — the SendQ isolates them as intended.
