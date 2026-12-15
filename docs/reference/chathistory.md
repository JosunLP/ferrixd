# CHATHISTORY Reference

The `draft/chathistory` extension, as ferrixd implements it. Conceptual
overview and sizing: [Message History guide](/guide/history).

## Request grammar

```
CHATHISTORY <subcommand> <target> <selector…> <limit>
```

- **`target`** — a channel (membership required) or a nick (DM history —
  the target pair is symmetric, both participants see the same timeline).
- **`selector`** — `*`, `timestamp=<ISO8601 with ms, UTC>`, or
  `msgid=<id>` (`MSGREFTYPES=timestamp,msgid`).
- **`limit`** — messages to return; clamped to **1…100**
  (`CHATHISTORY=100` in ISUPPORT); defaults to **50** when absent or
  unparseable.

## Subcommands

| Subcommand | Form | Returns |
| --- | --- | --- |
| `LATEST` | `LATEST <target> * <limit>` | the most recent messages |
| `LATEST` | `LATEST <target> <sel> <limit>` | messages newer than the selector |
| `BEFORE` | `BEFORE <target> <sel> <limit>` | messages older than the selector |
| `AFTER` | `AFTER <target> <sel> <limit>` | messages newer than the selector |
| `AROUND` | `AROUND <target> <sel> <limit>` | messages surrounding the selector |
| `BETWEEN` | `BETWEEN <target> <sel1> <sel2> <limit>` | messages between two selectors (either order) |
| `TARGETS` | `TARGETS <ts1> <ts2> <limit>` | which targets (channels/DM partners) have activity in the window |

Examples:

```
CHATHISTORY LATEST #forge * 50
CHATHISTORY BEFORE #forge timestamp=2026-07-13T20:00:00.000Z 100
CHATHISTORY AFTER  alice msgid=00000000000004cf 50
CHATHISTORY BETWEEN #forge msgid=00000000000004cf timestamp=2026-07-13T21:00:00.000Z 100
CHATHISTORY TARGETS timestamp=2026-07-13T00:00:00.000Z timestamp=2026-07-13T23:59:59.000Z 20
```

## Response format

With the `batch` capability, results arrive wrapped:

```
« :irc.example.org BATCH +ref chathistory #forge
« @batch=ref;msgid=…;time=… :bob!bob@host PRIVMSG #forge :…
« @batch=ref;msgid=…;time=… :eve!eve@host NOTICE #forge :…
« :irc.example.org BATCH -ref
```

Replayed messages carry the **same `msgid`** they had live, and their
original `time=`. `account=` tags are replayed for clients with
`account-tag`. Without `batch`, messages are sent unwrapped.

Clients that negotiated `draft/event-playback` additionally receive the
stored channel events (`JOIN`, `PART`, `QUIT`, `NICK`, `KICK`, `TOPIC`,
`MODE`) and kept `TAGMSG`s in their original position; everyone else gets
only `PRIVMSG` and `NOTICE`. A `TOPIC` set on this server is replayed with
the same msgid it had live; a topic change that arrived from a linked
server was delivered live without a msgid, so its replayed msgid has no
live counterpart.

## Errors (`standard-replies`)

| Reply | When |
| --- | --- |
| `FAIL CHATHISTORY NEED_MORE_PARAMS` | missing subcommand/target/selector |
| `FAIL CHATHISTORY INVALID_TARGET` | channel you're not a member of, or unknown target |
| `FAIL CHATHISTORY INVALID_PARAMS` | malformed selector, unknown subcommand |

## Storage semantics

- **msgid** — a server-assigned, strictly monotonic 16-hex-digit ID.
  Ordering by msgid equals ordering by arrival. With persistence enabled,
  the counter continues across restarts (no reuse, no regression).
- **Ring buffers** — per-target retention is `history_len` (default 500);
  the number of distinct targets is bounded by `history_max_targets`
  (default 50,000) with least-recently-active eviction.
- **What's recorded** — `PRIVMSG` and `NOTICE` to channels and users;
  channel events (`JOIN`, `PART`,
  `QUIT`, `NICK`, `KICK`, `TOPIC`, `MODE`) for `draft/event-playback`; and
  `TAGMSG`s meant to last — those carrying `+draft/persist` or a
  `+draft/react` reaction (or its `+draft/unreact` withdrawal). Other
  `TAGMSG`s (typing notifications, call signalling) are never recorded,
  and neither are plugin-vetoed messages. Kept `TAGMSG`s relayed from a
  linked server are stored too (for channels and DMs whose history is
  kept), under the origin's msgid and time when the link carries them, and
  replay like local ones.
- **Multiline messages** — a `draft/multiline` batch is recorded as one
  message under the batch's msgid, its lines joined by line feeds (a
  `draft/multiline-concat` line without one). It counts as one message
  against a query's limit and replays as a `draft/multiline` batch nested
  in the `chathistory` (or `SEARCH`) batch; a client without
  `draft/multiline` gets one message per non-blank line, the msgid on the
  first. Batches stored before 1.9.1 replay line by line. A batch from a
  linked server is stored the same way, under the same msgid, when every
  server on its path runs 1.9.1 or later and every hop is a native ferrix
  link (`SMULTI`, see the [S2S protocol](/reference/s2s-protocol)); a TS6
  hop passes the lines on one by one.
- **Redaction** — `REDACT` removes a message from memory and from the
  database (and so from the search index); a multiline message is removed
  whole, by its batch msgid.
- **DM identity** — a direct conversation is filed under its participants'
  identities: a logged-in user's **account**, a guest's session (its
  network-wide UID and the server run). Logging in to an account named
  like a former guest, or taking a guest's nick, does not reveal that
  guest's conversations.
- **Channel lifetime** — an unregistered channel's history lives as long as
  the channel: when it is created again (after its last member left, or
  after a restart), the new channel does not see the earlier channel's
  rows, and their deletion from disk is queued. That deletion is
  asynchronous and is retried, but it can fail for good (a disk that keeps
  failing), leaving those rows in SQLite. A registered channel keeps its
  history.

## Visibility

`CHATHISTORY` and [`SEARCH`](/guide/history#searching-history) reach the
same stored messages by different routes. One rule decides what a
connection may see through either, evaluated **at query time**:

- a **channel message** is visible exactly while the connection is a
  member of that channel;
- a **direct message** is visible exactly to the two parties of the
  conversation, by their *current* [DM identity](#storage-semantics) (the
  logged-in account, else the guest's session).

| Message | Querying connection | Visible? |
| --- | --- | --- |
| public channel | member | ✅ |
| public channel | not a member | ❌ (`CHATHISTORY`: `FAIL … INVALID_TARGET`; `SEARCH in=`: `FAIL … INVALID_PARAMS`; plain `SEARCH`: absent) |
| protected channel (`+s`, `+p`, `+k`, `+i`) | member | ✅ — modes govern *joining*, membership governs history |
| protected channel | not a member | ❌, and neither interface reveals that the channel or its messages exist |
| any channel, sent **before** the connection joined | member now | ✅ — channel history belongs to the channel (a member sees the backlog) |
| an earlier channel of the same name (it emptied, or the server restarted, and the channel was created afresh) | member of the new channel | ❌ — an unregistered channel starts with an empty history; a [registered](/guide/channels) channel keeps its history |
| any channel, sent **after** the connection left | not a member now | ❌ |
| any channel, sent **before** the connection left | not a member now | ❌ — leaving ends access to the whole history until the next join |
| direct message | sender or recipient (current identity) | ✅ |
| direct message | anyone else | ❌ |
| direct message | second device of a party's account ([multiclient](/guide/accounts)) | ✅ — the device *is* that user, with its channels |
| direct message of account A | connection that switched from A to B (SASL re-authentication) | ❌ — only B's conversations; channel access still follows the connection's membership |
| guest (no account) direct message | whoever holds that nick later | ❌ — the guest reaches its conversations only during its session. Disconnecting does not delete them: an account holder it talked to keeps them in its own history (persisted, and found by `SEARCH` without `in=`). To keep a conversation on the guest's side, log in before it starts: logging in afterwards does not move the guest messages to the account's history |

Hidden messages appear neither as results nor in any count: `SEARCH`
returns no totals, and `CHATHISTORY TARGETS` lists only channels you are in
and your own conversations. The rule holds after a restart, from the
persisted history and search index alike.

**Deliberate differences** between the two interfaces:

| | `CHATHISTORY` | `SEARCH` |
| --- | --- | --- |
| Source | the in-memory ring (`history_len` per target, reloaded from disk at start) | the whole persisted table (up to 100,000 rows) |
| Membership events (`JOIN`, `PART`, …) | replayed to `draft/event-playback` clients | never returned |
| Kept `TAGMSG`s (reactions, `+draft/persist`) | replayed | never returned (no text) |
| End-to-end encrypted bodies | replayed as ciphertext | never returned (ciphertext is not searchable) |
| Freshness | immediately | once the write-behind writer commits (milliseconds) |

The rule is pinned by the table-driven integration test
`search_and_chathistory_share_one_visibility_rule`
(`crates/ferrixd/tests/integration.rs`), which checks the same planted
messages through both interfaces as members, uninvolved accounts, after
`PART`, after an account switch, from a second device and after a
restart.

## SQLite schema

With `[persistence]` enabled, history rows are written behind (batches of
up to 256 per transaction, WAL journal) to:

```sql
CREATE TABLE history (
   id      INTEGER PRIMARY KEY AUTOINCREMENT,
   folded  TEXT    NOT NULL,   -- case-folded target (channel or DM pair key)
   msgid   TEXT    NOT NULL,
   time_ms INTEGER NOT NULL,   -- unix milliseconds, UTC
   source  TEXT    NOT NULL,   -- nick!user@host at send time
   account TEXT,               -- sender's account, if logged in
   kind    INTEGER NOT NULL,   -- see below
   target  TEXT    NOT NULL,   -- display form of the target
   body    TEXT    NOT NULL    -- text, event detail, or a TAGMSG's client tags
);
CREATE INDEX idx_history_folded ON history(folded, id);
CREATE INDEX idx_history_time   ON history(time_ms);

-- With search enabled: an external-content FTS5 index over `body`,
-- kept in sync by insert/update/delete triggers.
CREATE VIRTUAL TABLE history_fts USING fts5(
   body, content='history', content_rowid='id',
   tokenize='unicode61 remove_diacritics 2'
);
```

`kind` values: `0` `PRIVMSG`, `1` `NOTICE`, `2` `JOIN`, `3` `PART`,
`4` `QUIT`, `5` `NICK` (body = new nick), `6` `TOPIC` (body = new topic),
`7` `KICK` (body = `<victim> <reason>`), `8` `MODE` (body =
`<flags> [args…]`), `9` `TAGMSG` (body = its client-only tags in wire form).
Readers should treat unknown values as messages, as ferrixd does.

On startup the most recent `load_limit` rows (default 5000) are loaded into
RAM and the msgid counter reseeds past the highest loaded ID. The table is
pruned at startup to the most recent 100,000 rows. The file is a normal
SQLite database — safe to query read-only for archival or analytics (the
same file also holds channel registrations, self-registered accounts, the
channels always-on users rejoin, and the E2EE key directory).
