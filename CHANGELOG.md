# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.9.1] — 2026-12-15

A fix release for multi-line messages. No configuration, CLI or plugin-ABI
changes; a drop-in upgrade from 1.9.0. One new S2S frame (`SMULTI`), which
older servers ignore.

### Fixed

- **Multi-line messages stay whole in the history.** A `draft/multiline`
  batch was stored line by line, so `CHATHISTORY` replayed it as separate
  messages: code blocks, tables and lists fell apart after a reload or when
  joining a channel. The server now stores a batch as one message (its batch
  msgid, its lines joined by line feeds) and replays it as a nested
  `draft/multiline` batch; clients without that capability get one message
  per non-blank line, as live. `SEARCH` results do the same; a page that
  expands to more lines than the client's SendQ holds is streamed as the
  client reads it. Messages stored before this release keep their old form.
- **Multi-line messages can be deleted.** `REDACT` with the msgid clients see
  for a batch answered `UNKNOWN_MSGID`, because the history only knew the
  msgids of the single lines.
- **Multi-line messages cross linked servers whole.** A batch was relayed as
  single lines, so users on other servers got it line by line (code blocks
  and tables broke there even live), their history stored each line, and a
  `REDACT` by the batch msgid did not reach it. The lines now travel inside
  new `SMULTI` frames: a 1.9.1 server delivers them as one
  `draft/multiline` batch with the origin's msgid, stores one message and
  passes the frames on, for channels and private messages alike. Servers
  before 1.9.1 ignore the frames and still show the single lines; a
  `REDACT` of the batch, on whichever server it is made, also names each
  line msgid over the link, so those servers, and 1.9.1 servers behind
  them, remove the lines too, also after a restart: a batch goes over the
  link in the pieces its stored text cuts into, not in the client's
  `draft/multiline-concat` pieces (the text is the same; local recipients
  still get the client's pieces), so the line msgids follow from the
  stored message. The first line carries the batch msgid itself. A batch
  that arrived line by line through a server before 1.9.1 is removed,
  shown and named over the link line by line too. A server waits for room
  on its other links before it passes a whole batch on, and delivers a
  batch whose end never came after 30 seconds.
- **Multi-line messages to `@#channel` stay with their audience.** The
  `BATCH` frames of a STATUSMSG batch reached nobody and its blank lines
  reached every multiline-capable member; both now reach only the members
  with the status, as its other lines do.
- **Each device of a multiclient user gets messages as it negotiated.** A
  line was rendered once for the capabilities of all of the user's
  connections, so a device without `draft/multiline` got `BATCH` frames,
  blank batch lines and `batch` references it could not use (and the same
  for other capability-dependent forms, such as `extended-join`). Each
  connection now gets the line rendered for its own capabilities, and a
  line meant only for some capability reaches only the devices that have it,
  also for a batch the user sends from another device (whose `BATCH` frames
  that device's siblings got only with `echo-message` on the sending one).
  A private message to a user on a linked server now also reaches the
  sender's other devices when the sending one has no `echo-message`, as one
  to a local user does.
- **A multi-line message can't overflow a link's queue.** A batch a local
  user ended went to linked servers at once, however full their queues
  were: a queue that filled up took the link down as stalled. The end now
  waits briefly for room for all of its lines, as a batch passed on from
  another server does, counting each line at the longest text a plugin may
  rewrite it to.
- **Plugins see relayed private messages, as relayed channel messages.**
  With `expose_private_messages` on, a DM from a user on another server
  reached a local recipient without `ferrix_on_private_message`, single
  lines and multi-line messages alike: a block or rewrite applied only on
  the sender's server. The recipient's server now runs it too.
- **A multi-line DM follows its recipient's nick.** Its lines go to linked
  servers once the batch ends, under the nick the recipient had when the
  lines were sent: a nick change in between, with another user taking the
  old nick, could hand them to that user. The relay now finds the recipient
  by its UID, under its nick then; one who left gets nothing. The history
  record names it so too, so a `REDACT` after a restart names the line
  msgids it went out under. A multi-line DM from a linked server is bound to
  its recipient when it starts: if that user leaves before its end, nobody
  gets it, not whoever took the nick.
- **A dropped link's unfinished multi-line messages wait for room.** They
  were all sent on at once when the link went down; each now waits for room
  on the links it goes out on, as one that timed out does. A local `SQUIT`
  ends a wait for room for a relayed batch's end at once.
- **Multi-line messages ending together can't overflow a link.** Each
  waited for room on its links for itself, so two that ended at once could
  both find it free and together fill the queue past its end, which closes
  the link. The room a message finds is now held for it, as queue slots,
  until its lines are queued; another message waits until then, and a link
  relaying other lines meanwhile finds the room taken. A line another
  producer sends while the queue has no room besides (also while the room
  is being taken) waits behind the held room instead of closing the link; the room is for the links a message
  goes out on as it is sent (they are looked at again after the wait, and
  when the wait runs out, what room the links it goes out on then have is
  held); and the wait, its turn included, lasts 10 seconds at most. A `KILL` ends the
  wait of a client's message, which is then not sent, and an operator's
  `SQUIT` takes a link down without waiting again for room for what it
  leaves unfinished.
- **A multi-line message goes to whom it was opened for.** A batch is bound
  to the channel or user its target names when the client opens it, and
  every line goes there under the name it has as the batch ends: a channel
  renamed meanwhile, or a recipient's nick change, no longer hands the
  lines (or some of them) to a channel or user that took the old name; its
  `BATCH` frames, and the room it waits for on linked servers, go there
  too. A recipient that left gets nothing, and the sender a "No such
  nick"; so does a user of a linked server whose uid a restart of that
  server handed to someone else.
- **A multi-line message from a linked server goes to the channel it was
  for.** One whose channel emptied and was created anew while it was
  collected is no longer shown or stored there: the new channel starts
  afresh. A registered channel keeps its messages across such a gap, as it
  keeps its history, while it is the same registration (the one of the
  channel it is bound to, also when the channel is renamed and another
  registered under its name as the message opens). A message whose
  channel or recipient was renamed just before it opened still goes there,
  under the new name, its lines cut to fit that name; a user's, only while
  it is the same user (a uid reused after a restart of its server is
  someone else). A multi-line message to a channel that empties and goes
  while it is relayed is not passed on to the linked members of a channel
  created under its name since.
- **A multi-line message ended in time is not timed out by the server.**
  The 30-second batch limit is judged when its `BATCH -` arrives, not after
  the server waited for room on its links.
- **A redaction under a channel's old name finds it in more cases.** A name
  that two channels were renamed away from routes a `REDACT` from a server
  that missed the renames to the channel holding the message, not to the
  last one renamed; a registered channel whose last members left keeps its
  route, so its history no longer replays the message.
- **A relayed DM is recorded for the user it is delivered to,** not for
  whoever holds that nick once the plugins ran.
- **A multi-line message from a linked server can't overflow a SendQ.** It
  reached each device as one queue entry, rendered for that device, so a
  message of more lines than a client's SendQ (`sendq_lines`) no longer
  disconnects it, and its lines stay together.
- **A deletion can't overtake the message it deletes.** A `REDACT` made
  while a multi-line message was being stored and relayed (on its server or
  on one it passes through) could reach a linked server before the message,
  which then kept it. Storing, delivering and relaying a multi-line message
  and redacting one now happen in order per channel or conversation, also
  across a channel rename or a nick change.
- **A plugin's rewrite of a message fits the line.** A replacement text
  could make a message line longer than 512 bytes for a long sender mask
  or target; it is now cut to fit, as the sender's own text is.
- **Each line of a multi-line message is deleted on older servers, also
  when a plugin changed it on the way.** A deletion made on a server other
  than the author's named the lines as that server's stored copy cut them,
  which a plugin there or on the way could have changed. The author's
  server now names the lines it sent itself when such a deletion reaches
  it (only for the channel the message went to), after a restart too, and
  also once the message left its own history. A multi-line message to a
  channel renamed just before it ended is also stored under the new name.
- **A message to oneself is delivered once per device.** A multi-line
  message a user sent themselves reached their other devices (and, with
  `echo-message`, the sending one) twice inside the same batch. The sending
  device's copy now carries the batch's `label`, and comes with
  `echo-message` even when the user silenced themselves.
- **`draft/multiline-concat` without `message-tags`.** A client reading
  batches without `message-tags` got the pieces of a long line live as
  separate lines; it now gets the marker, as on replay.
- **`draft/multiline` without `batch` gets plain lines.** A client that
  negotiated `draft/multiline` but not `batch` got `BATCH` frames and
  `batch` tags it cannot read; it now gets a multi-line message line by
  line, like a client without either.
- **A multi-line message survives a channel rename at its end.** A rename
  between the delivery of a batch's lines and its end dropped the closing
  `BATCH` and the relay to linked servers; both now go out under the
  channel's new name.  Linked servers get the rename before any message under the new name,
  and a deletion made under the old name on a server that has not seen the
  rename yet removes the message under the new one.
- **A nick change can't strand a multi-line message on linked servers.**
  A nick change on another device of the user while a batch was on its way
  to linked servers made them reject its lines (sent under the old nick);
  the change now waits until the batch has gone out.

### Added

- **Web client Markdown:** the rest of the extended syntax: `==highlight==`,
  subscript (`H~2~O`), superscript (`X^2^`), footnotes (`[^1]` with a
  `[^1]: …` line), definition lists (`: ` lines after a term). Custom heading
  IDs (`{#id}`) are dropped instead of shown.

## [1.9.0] — 2026-12-15

A web client release: a session without an account can register one, richer
Markdown, long messages that are split instead of refused, and a logout that
revokes its tokens for real. On the server, lines inside a `draft/multiline`
batch now cost a tenth of a command against the flood limit (advertised as
`ISUPPORT ferrix.chat/MULTILINE-COST`), so long multi-line messages no longer
disconnect with "Excess Flood". No configuration, CLI, S2S or plugin-ABI
changes; a drop-in upgrade from 1.8.

### Added

- **Web client: a session without an account can become one.** Settings →
  Profile offers a registration form (`draft/account-registration`), or a
  switch to logging in with an existing account. A nick without an account
  can be remembered to reconnect automatically.
- **Web client Markdown:** nested and task lists, tables, horizontal rules,
  heading levels 4–6 and link titles (`[text](url "title")`).

### Fixed

- **Web client Markdown rendering:** lists, quotes and code blocks no longer
  break on indentation or blank lines; replies and notifications show a clean
  plain-text preview. Bare links (including `www.`) are detected the same way
  with and without Markdown, whether logged in or not.
- **Long multi-line messages and joining many channels no longer disconnect
  with "Excess Flood".** Lines inside an open `draft/multiline` batch (within
  its `max-lines` and `max-bytes`) cost a tenth of a token on the server,
  advertised as `ISUPPORT ferrix.chat/MULTILINE-COST`, and the web client
  paces what it sends by it. A text longer than one batch may hold goes out
  as several batches instead of being refused.
- **Logging out revokes for real.** The login token, upload tokens and the
  push subscription count as revoked only once the server confirms it;
  anything unconfirmed is reported. No login token stays in the browser
  after a logout, not even one whose revocation went unconfirmed, nor one
  issued while logging out. Account revocations count as confirmed only from
  a labelled answer, the one way to tell which request it answers.
- **The message list follows new messages again.** After joining a channel
  with history, switching channels, or when messages arrived quickly, the
  view could stay mid-way or at the top. Reconnecting rejoins channels in
  batches, so many channels no longer slow it down.
- **Connecting without an account:** an invalid or taken nickname is reported (or a free
  variant is picked) instead of hanging at "Logging in…".
- **Web client UI:** settings panels, the profile card and the call
  participant list scroll; the call preview and device dialogs fit on small
  screens; call buttons are hidden where calls are not allowed; Enter sends a
  recorded voice message; account settings give feedback for nick and away
  changes; switching the language no longer reloads the page.
- **Long messages from the web client are no longer refused.** A line longer
  than an IRC line allows (512 bytes with the sender's prefix) was sent whole
  and refused with `417 ERR_INPUTTOOLONG`. The client now cuts it on UTF-8
  code point boundaries, at a space where it can and never inside a
  formatting code, sized from its nick, user and host as the server shows
  them. With `draft/multiline` the pieces go in the batch with
  `draft/multiline-concat`, so they rejoin as one line, and batches respect
  the advertised `max-bytes` and `max-lines`; without it each piece is a
  message of its own, as is each piece of a long `/me`, and starts with the
  formatting (bold, colours, …) in effect where the previous one ended.
  A piece still waiting for the send bucket when the nick or host changes
  (`NICK`, `CHGHOST`, `396`) is cut again before it goes out, so the server
  does not cut off its end.
- **Calls no longer break when the browser is refused the microphone or
  camera.** Starting a call (1:1 or in a channel) after refusing access
  ended it at once; now it goes ahead listening only, as joining one
  already did, and the microphone can be switched on once allowed. The
  preview switches the refused devices off, says so, and does not ask the
  browser again. When only one of them is refused, the other stays on: a
  refused microphone no longer costs the camera.

## [1.8.2] — 2026-12-14

Patch release for the web client. No configuration, protocol, CLI, S2S or
plugin-ABI changes; a drop-in upgrade from 1.8.1.

### Fixed

- **Profile pictures set by URL on another site can be shown again.** Since
  1.8.0 the web client loaded avatars only from its own server and file host,
  with no way to load others, so they always fell back to initials. A new
  setting under *Appearance*, "Load images and avatars from other sites
  automatically", loads them (and message previews from other sites) at once.
  It is off by default, since those sites then see the reader's IP address.

## [1.8.1] — 2026-12-14

Maintenance release after the move to the `ferrixd` GitHub organization. No
configuration, protocol, CLI, S2S or plugin-ABI changes; a drop-in upgrade
from 1.8.0.

### Changed

- **The project moved to the `ferrixd` GitHub organization.** Repository,
  documentation (<https://ferrixd.github.io/ferrixd/>), the install scripts and
  the container image (`ghcr.io/ferrixd/ferrixd`) now use the new location.
  Starting with this release, images are published to `ghcr.io/ferrixd/ferrixd`;
  `ghcr.io/josunlp/ferrixd` gets no further updates.
- **Against a classical-only peer, a server now negotiates `secp384r1`
  instead of `X25519`.** This is rustls' new server preference (it ranks
  curves that are not weakened higher). Peers with hybrid post-quantum
  groups are unaffected.

### Fixed

- **S2S links negotiate `SecP384r1MLKEM1024` again.** rustls 0.23.49 names
  that code point and parses it off the wire as its own variant; ferrixd's
  older definition no longer matched it, so links fell back to
  `SecP256r1MLKEM768`. ferrixd now uses the rustls name and requires
  rustls 0.23.49 or newer.

### Dependencies

- rustls 0.23.49, rcgen 0.14.12, ml-kem 0.3.7, rusqlite 0.44, wasmi 2.0.6,
  memchr 2.8.4, getrandom 0.4.4, wat 1.264.
- CI: `actions/setup-python` v7, `crazy-max/ghaction-github-labeler` v7.

## [1.8.0] — 2026-12-12

The security release: the fixes from a five-round audit of the whole
project, "stay logged in" with login tokens instead of a stored password, a
rebuilt admin dashboard, Markdown and an emoji picker in the web client, and
IRCv3 support brought up to the current specifications. Upgrading is
recommended for every public server.

### Upgrading from 1.7

- **Run `ferrixd check` before restarting.** An empty `[[services]]
  password` is now refused at load, so a configuration that started 1.7
  can stop 1.8 from starting.
- **Keep a long control-socket directory private.** The control socket
  is now created through a staging directory. If `control.socket` sits in
  a directory longer than 97 bytes that group or others can open, Linux
  needs `/proc/self/fd` inside the service; `ferrixd check` warns about
  that case. `chmod 0700` the directory (or shorten it) to avoid it.
- **Deploy the new web client together with the server** and reload open
  tabs: the 1.7 web client does not understand the new `draft/metadata-2`
  replies and cannot use login tokens.
- **`draft/metadata-2` replies changed** to follow the current
  specification (766 for unset keys, replies in `metadata` and
  `metadata-subs` batches, 762 is gone; details under Changed). Other
  clients written against the old replies need an update.
- **An unregistered channel starts with an empty history** when it is
  created again, also after a restart. Only registered channels keep their
  history across an empty period.
- **Channel names with invisible or bidi characters** (zero-width, bidi
  overrides and other format characters) are refused for new channels;
  uploaded file names lose them. A channel already registered under such a
  name stays joinable and can be renamed.
- **The dashboard checks the operator block's `hosts` on every request**,
  against the address the request comes from. Reached through an SSH
  tunnel, that is the loopback address: add `127.0.0.1` (and `::1`) to the
  dashboard operator's `hosts`, or connect over TLS from an allowed address.
  `ferrixd check` cannot tell, so log in to the dashboard once after the
  upgrade.
- **`max-password-length` is now 256** in the `draft/account-registration`
  value, so a `REGISTER` line with a typical account name and address fits
  512 bytes. It is an upper bound: the whole line still has to fit, so with
  a very long account name and address the usable password is shorter.
  The same 256-byte limit now applies to new passwords set with `ACCOUNT
  PASSWORD` and `ACCOUNT SET … PASSWORD` (1.7 accepted up to 512); a longer
  password set before still works for login until it is changed.
- **`RENAME` can no longer change a channel's prefix** (a `&` channel stays
  local, a `#` channel stays a network channel; `FAIL RENAME CANNOT_RENAME`),
  and it is refused onto a registered channel's name.
- **Guests lose their direct-message history when they quit.** It is bound
  to the session, not to the nick, so the next user of the nick cannot read
  it. Accounts keep theirs as before.
- **The web client no longer stores passwords.** "Remember me" keeps a
  30-day login token; a password saved by an older version is used once to
  log in and then replaced. It is removed before that login, so if the login
  or the token issue fails, the password has to be entered again. A password
  change ends every login token.
- **`[plugins.http]` entries without a port allow only 443 and 80.** Add the
  port (`"127.0.0.1:11434"`) for a model server or other service on another
  port.
- **The web client loads images and media from other sites only after a
  click**; avatars from other origins show initials. The server's own origin
  and its file host load as before.
- A ban now silences a member (no `PRIVMSG`, `NOTICE` or `TAGMSG` to the
  channel without voice or op), failed logins are throttled (10 per address
  or IPv6 /64 in 10 minutes), `KNOCK` and `SETNAME` are rate-limited, and
  usernames are cut to a safe character set.
- Configuration, CLI and plugin ABI stay compatible; no new configuration
  keys are needed. Links to 1.7 servers keep working, but only 1.8 servers
  accept login tokens, so upgrade every server of a network.

### Added

- **Web client: Markdown in messages.** `**bold**`, `*italic*`,
  `~~strikethrough~~`, `` `code` ``, fenced code blocks, `>` quotes, lists,
  `#` headings and `[links](https://…)`. Rendered as DOM nodes only (raw
  HTML stays text), link targets must be http(s), a labelled link shows its
  real host, and `![images](…)` become links (external images still load
  only on request). mIRC colour and formatting codes keep working, also
  inside Markdown. Can be turned off under Settings → Appearance.
- **Web client: emoji picker** in the composer (search in English and
  German, categories, recently used; Shift+click picks several) and a
  "more reactions" button that reacts with any emoji.
- **Admin dashboard, rebuilt for daily operations.** Side navigation with
  live counts, searchable and sortable tables with filters, bulk actions and
  CSV export, modal dialogs instead of browser prompts (type-to-confirm for
  irreversible actions), a ban dialog that previews which users a mask hits,
  a multi-series live chart, certificate and drain banners, a server tree,
  a new Server section (rehash, certificate reload, log filter,
  announcements, a control console, the command reference), a local
  activity log, bookmarkable views (`#users?q=alice`), keyboard shortcuts,
  auto-refresh, a theme switch and a card layout on phones.
- **`ferrixd ctl notice <nick> <text>` and `announce <text>`**: a server
  NOTICE to one local user or to every local user, also in the dashboard.
- **`ferrixd ctl kill-id <id> [reason]`** disconnects one local connection
  by the `id` that `clients` now reports (a live connection's: once the
  first one closes, a remaining device's; `connections` lists them all;
  other devices of the same user stay), and **`notice-id <id> <text>`** sends that user a notice; the
  dashboard's Disconnect and Notice use them, so a nick that moved on to
  someone else is not the one they reach.
- `ferrixd ctl channels` reports each registered channel's `founder`;
  `channel list` is listed in `ferrixd ctl help`.
- `ACCOUNT TOKEN REVOKE` ends every upload token of the account; the web
  client sends it on logout.
- **Login tokens: `ACCOUNT LOGINTOKEN`.** A 30-day "stay logged in" token,
  used as the SASL `PLAIN` password, revocable one by one
  (`ACCOUNT LOGINTOKEN REVOKE <token|*>`) and ended by a password change.
  Only its hash is stored; it syncs to linked servers with the account (a
  password change on a server without login tokens ends them too). A
  token is only handed out once it is saved (to disk with `[persistence]`;
  without it, tokens end with a restart, like everything else in memory), a
  revocation is confirmed only once it is saved, and removing a passkey or certificate ends the tokens in
  the same write. Accounts keep room for ten tokens in the link sync, so a
  passkey that would leave less is refused. A password that happens to start
  like a token still logs in.
- **IRCv3: every ratified specification and the current drafts, checked
  against the specification repository.** New: `ACCOUNTEXTBAN=a` and
  `NAMELEN=150` in ISUPPORT; `908 RPL_SASLMECHS` for an unknown SASL
  mechanism; the `ISUPPORT` command (also before registration with
  `draft/extended-isupport`) and the `draft/isupport` batch; `netsplit` and
  `netjoin` batches (a split's QUITs and a peer burst's JOINs, for clients
  with `batch`); the `draft/oper-tag` capability (a `draft/oper` tag on what
  IRC operators send, visible to every client that asks for it);
  `draft/chathistory-end` on the last history page; `METADATA … SYNC`; the
  `draft/metadata-2` value `max-subs=20` and `max-password-length=256` in the `draft/account-registration` value;
  the client-batch errors `FAIL BATCH INVALID_REFTAG`, `UNKNOWN_TYPE` and
  `TIMEOUT`.
- **Web client:** `+draft/unreact` (a second click on your own reaction
  takes it back); `netsplit`, `netjoin`, `metadata` and `draft/isupport`
  batches are handled line by line.

### Security

Fixes from a security audit of the whole project. Upgrading is recommended
for every public server.

- **Direct-message history of guests is bound to their session.** A guest's
  conversations were filed under its nick, so whoever took the nick next
  could replay them with `CHATHISTORY` or `SEARCH`. They are now filed under
  the guest's network-wide UID together with a random id of the server run
  (client ids restart with the process, so a guest after a restart cannot
  inherit a persisted conversation) and end with its session; accounts are
  unaffected.
- **Failed logins are throttled.** SASL (`PLAIN`, `SCRAM-SHA-256`,
  `EXTERNAL`, `WEBAUTHN`), `OPER`, `VERIFY`, `ACCOUNT PASSWORD|DROP`, web
  uploads and the admin dashboard share one throttle: 10 failures per IPv4
  address or IPv6 /64 within 10 minutes, after which the source is refused
  without its secret being checked; a SASL or `OPER` connection is closed
  after 3 failures (`VERIFY` refuses further codes after 5, without closing
  the connection). The limit is checked again for each credential (a SASL
  exchange started before the lockout does not get past it), and checks
  that are still running hold their place in the count, so parallel
  connections and HTTP requests cannot overrun it; `SERVICE` logins count
  too. Argon2 verification no longer stalls the other tasks of a runtime
  worker, and at most twice as many password checks as CPUs (at least four)
  run at once (each takes ~19 MiB) with as many waiting; any beyond that
  are refused as busy ("try again", not counted as a failure), so a flood
  of logins from many networks cannot exhaust memory or threads.
- **Uploads authenticate before their body is read.** The HTTP server only
  buffers a body once the route has accepted the credentials in the request
  head, grows the buffer with the bytes that actually arrive, checks the
  account, bearer token or Basic login token again once the body is in (a
  Basic password is checked once, before the body, and the upload is
  refused if the password changed meanwhile), and limits open HTTP connections
  (8,192 per listener; per source 64, plus `max_clients_per_ip` on the web
  listener with `irc = true`, so raising that limit behind a reverse proxy
  covers its WebSocket sessions too).
- **The admin dashboard enforces an operator's `hosts` restriction**, as
  `OPER` does, for every spelling of the operator name, and checks it again
  on every request, so a session follows a changed `hosts` list.
- **WEBIRC clients are throttled by their real address**, not by the
  gateway's, so one abusive user behind a gateway does not lock out the
  others.
- **Login-token revocations sync between servers**, so a token revoked on
  one server cannot come back from a linked server's older copy. A password
  change, a removed passkey or certificate and `REVOKE *` start a new token
  generation, which also ends tokens a linked server issued that this one
  has not seen yet, whatever the servers' clocks say; a certificate removed
  on a 1.7 server ends them too. Tokens issued on either side of a split
  are kept on both when the password is the same.
- **`SEARCH` hides a conversation whose erasure is still pending**, until
  the deletion is committed; `REGISTER` and `RENAME` of such a channel
  wait up to a second for it (without holding a server thread, and checking
  the requester's rights after the wait) and otherwise answer "try again
  later", so an earlier channel's history can never become the new one's.
- **The audit log never shows a password typed into the dashboard
  console**, whatever its capitalization; `account set-password` refuses a
  password that the console split at a space instead of setting its first
  word.
- **`ferrixd ctl` and the dashboard refuse arguments with CR, LF or NUL.**
  Notice and announcement texts, kill and ban reasons and modes go into
  protocol lines to users and linked servers, where a line break would have
  started a line of the caller's choosing.
- **The web client loads media from other sites only on request.** Image,
  audio and video previews and avatars on other origins would have told
  those sites every reader's IP address; previews from them now wait for a
  click and such avatars show initials. The server's own origin and file host
  load as before.
- **Per-source limits count an IPv6 /64 as one source** (`max_clients_per_ip`
  and the login throttle), so one subscriber's prefix cannot bypass them.
- **Upload tokens:** at most 8 per account (a new one replaces the oldest),
  and they are revoked on a password change and when a passkey or
  certificate is removed, also on linked servers that receive the change
  ([#88](https://github.com/ferrixd/ferrixd/issues/88)).
- **No account enumeration through SASL**
  ([#87](https://github.com/ferrixd/ferrixd/issues/87)): `SCRAM-SHA-256`
  answers an unknown account with a plausible salt (the same for every
  spelling of the name; stable across restarts when `[persistence]` keeps a
  secret for them, `cloak_key` is set or the accounts carry configured SCRAM
  credentials, and shaped like an account with the default SCRAM parameters) and fails
  at the end, and
  `PLAIN`/HTTP Basic spend the same hashing time on unknown accounts. Two
  kinds of configured `[[accounts]]` can still be told apart from unknown
  names before the proof: ones whose `scram` credentials use other
  parameters than the default (salt length, iterations), and ones with a
  plaintext `password`, whose salt is derived anew at every start. Give
  such accounts precomputed default-parameter `scram` credentials where
  this matters.
- **The control socket never exists with loose permissions**
  ([#91](https://github.com/ferrixd/ferrixd/issues/91)): it is bound in a
  private `0700` directory and moved into place.
- **Outbound HTTP refuses URLs with spaces or control characters**, and a
  plugin's `[plugins.http]` entry allows the default port only unless it
  names one (`host:port`) ([#92](https://github.com/ferrixd/ferrixd/issues/92)).
- **The web client no longer stores the password**
  ([#89](https://github.com/ferrixd/ferrixd/issues/89)). "Remember me"
  keeps a login token instead, renewed at every login. Logging out forgets
  it and asks the server to revoke it (while offline, the server-side token
  stays valid until it expires or is revoked with `ACCOUNT LOGINTOKEN REVOKE`);
  a password saved by an older version is used once more and then replaced
  (it is removed first: if that login fails, enter the password again).
- Login-failure tables are bounded and pruned, and admin sessions are capped
  (sessions a password change ended do not count)
  ([#90](https://github.com/ferrixd/ferrixd/issues/90)).
- CI runs with a read-only token ([#93](https://github.com/ferrixd/ferrixd/issues/93)).
- **A new channel does not inherit the history of an earlier one with the
  same name.** With persistence, whoever created a channel after its last
  member had left (or after a restart) could read the earlier channel's
  messages with `SEARCH` and `CHATHISTORY`, a `+s`/`+k` channel's included.
  An unregistered channel now starts with an empty history; registered
  channels keep theirs (and `SEARCH` skips the earlier channel's rows while
  their deletion is pending). `RENAME` onto a name clears what an earlier
  channel left there, and is refused for a registered channel's name, also
  when the rename comes from a linked server (it handed the renamer that
  registration and its stored history).
- **Secret and private channels stay hidden from outsiders** in `TOPIC`,
  `MODE` (modes and ban lists) and `METADATA GET|LIST`, which answered with
  the channel's data even though `NAMES` and `WHO` hide it. `KNOCK` refuses
  secret channels; a private one, which `LIST` still shows, can still be
  knocked on.
- **A ban silences a member.** A user matching a `+b` mask (and no `+e`)
  can no longer send `PRIVMSG`, `NOTICE` or `TAGMSG` to the channel unless
  voiced or opped; before, a ban only stopped the next `JOIN`.
- **`KNOCK` is limited to one per channel every 30 seconds**
  (`ERR_TOOMANYKNOCK`), so many connections cannot flood its operators; a
  server also delivers knocks from linked servers to its operators at most
  once per window.
- **The S2S link port bounds unauthenticated connections:** at most 64 may
  be in the TLS handshake at once, for at most 10 seconds each. Silent
  connections used to stay open forever.
- **`REGISTER` hashes the password off the async workers** and through the
  bounded hashing gate, like logins; the per-IP registration limit counts an
  IPv6 /64 as one source; and an empty password is refused
  (`FAIL REGISTER WEAK_PASSWORD`). `ACCOUNT SET PASSWORD` hashes the same
  way.
- A `WEBIRC` host name that is not a plain DNS name (with `!`, `@` or `*`,
  say) is replaced by the client's address instead of going into hostmasks.
- **`WATCH` is held to the watch-list limit.** It shared `MONITOR`'s list
  but not its limit of 100, so one connection could watch any number of
  nicks; it now answers `512` when the list is full.
- **`REDACT` checks who sent a message, not just the nick.** Anyone who later
  took a nick could erase messages its earlier owner had sent. A message is
  now its sender's when it came from the same account, or, without one,
  from the same `nick!user@host`.
- **Usernames cannot shape the hostmask.** `USER` accepted `@`, `!`,
  wildcards and formatting characters (`~x@staff.example@host`); the
  username now keeps letters, digits, `-_.[]{}|^` and backticks, and falls
  back to `user`.
- **Service passwords**: an empty `[[services]] password` is refused at load
  and never matches, and failed `SERVICE` logins count towards the login
  throttle like `OPER` and SASL.
- **Banned members listen in channel calls**: they join muted, as in a
  moderated channel, and cannot start a call.
- **No invisible characters in channel and file names.** Zero-width, bidi
  override and other format characters let `#help` and `#help` + U+200B
  coexist, or an upload `invoice` + U+202E `fdp.exe` pass for
  `invoiceexe.pdf`. Channel names with them are refused; file names lose them.
- **Listeners pause after a failed `accept`.** With all descriptors in use,
  the IRC, link, metrics and ACME listeners retried in a tight loop that
  burned a core and wrote a warning per retry.
- **The metrics endpoint and the ACME HTTP-01 port bound their connections**
  (16 and 64 at once) and the time an exchange may take, so silent
  connections cannot pile up there.
- A malformed reply from the SMTP server, an enormous DNSBL `ban_secs` or
  `filehost.retention_days` no longer panic or wrap (a panic aborts the
  server).
- **Anonymous (`+a`) channels stay anonymous.** `draft/multiline` batch
  frames, `TOPIC`, `MODE` and `REDACT` in a `+a` channel carried the
  sender's mask, account or `draft/oper` tag; they now come from
  `anonymous` like the messages. A `RENAME` there is anonymous too, and the
  resync `NAMES` lists only the member itself.
- **`RENAME` keeps the channel type**: a local `&` channel cannot become a
  network channel or the reverse (`FAIL RENAME CANNOT_RENAME`).
- **Guests on linked servers get a fresh DM identity per introduction**, so
  the next remote guest with the same UID does not inherit a conversation.

### Fixed

- **A `RENAME` that collides on another server is undone** there and on the
  network, instead of leaving the channel under two names.
- **`GLINE` removal ends the network-wide ban** only for a G-line; a local
  K-line on the same mask stays local.
- **A client that keeps too many unfinished batches is disconnected** with
  "Too many unfinished batches" instead of having old batches forgotten.
- **`control.socket` paths longer than the OS limit** are refused at start-up.
- **The dashboard console redacts both passwords** of `account create`.
- **`METADATA SYNC` of a large channel** is streamed when it is larger than
  the room left in the SendQ, instead of disconnecting the requester.
- **`bans purge` removes only the chosen setter's bans**; another setter's
  ban on the same mask stays in force. `bans add dline` refuses a CIDR range
  (the server matches D-lines as wildcards).
- **The dashboard** stops a bulk action, and drops replies and messages,
  when its session ends; selects users afresh after a refresh (a nick may
  belong to someone else by then); reports bans another operator removed
  first; shows whether the server accepts connections while draining; and
  links to the web client's own address.
- **`KNOCK`** answers "passed on" rather than "delivered" when no operator
  is on this server (and `FAIL KNOCK CANNOT_KNOCK` when no operator can be
  reached at all), and a moderator's call mute is told apart from a
  listen-only seat when a participant moves to another server.

- **`SCRAM-SHA-256` works with every GS2 header without channel binding**
  ([#86](https://github.com/ferrixd/ferrixd/issues/86)). The server signed a
  fixed `c=biws`, so clients sending `y,,` (channel-binding capable) or an
  authzid of their own account failed with a correct password (`p=` channel
  binding is still refused). The `c=` attribute is now checked
  against the client's header, escaped user names (`=2C`, `=3D`) are decoded
  and the proof is compared in constant time. An authzid must name the
  account that logs in (no delegated authorization).

### Changed

- **IRCv3 conformance.** Events caused by users on linked servers (QUIT,
  PART, NICK, KICK, TOPIC, MODE, AWAY, ACCOUNT, CHGHOST, SETNAME) now carry
  `time`, `account`, `bot` and `draft/oper` like local ones. `SETNAME`
  refuses an empty or over-long realname (`FAIL SETNAME INVALID_REALNAME`)
  and more than five changes a minute (`CANNOT_CHANGE_REALNAME`); `USER`
  cuts the realname to `NAMELEN`. `draft/multiline` counts the joining line
  feeds towards `max-bytes`, refuses a line to another target
  (`MULTILINE_INVALID_TARGET`) or mixed `PRIVMSG`/`NOTICE`, and needs the
  capability (otherwise `UNKNOWN_TYPE`).
- **`draft/metadata-2` replies follow the current specification.** Clients
  written against the old replies need an update (the bundled web client is
  updated): `GET` answers an unset key with `766 RPL_KEYNOTSET` instead of
  `FAIL METADATA KEY_NOT_SET`; `GET`, `LIST` and `CLEAR` (a 766 per cleared
  key) reply in a `metadata` batch instead of ending with 762, which is
  gone; `SUBS` replies in a `metadata-subs` batch; `SET` without a value
  answers 766, or `FAIL METADATA KEY_NOT_SET` when the key was not set;
  `KEY_INVALID` names only the key and `VALUE_INVALID` nothing; an unknown
  subcommand is `SUBCOMMAND_INVALID`; keys are limited to `a-z0-9_./-`.
  With the capability, the registration burst carries the client's own
  metadata.
- `[plugins.http]` entries without a port allow only 443/80; add the port
  (`"127.0.0.1:11434"`) for a model server on another port.
- SASL `SCRAM-SHA-256` requires the client-final attributes in RFC 5802
  order (`c=`, `r=`, extensions, `p=` last); a reordered message fails.
- Operator `TOPIC` changes and `draft/multiline` batch openers carry
  `draft/oper` (not in `+a` channels). `CHATHISTORY` keeps each target's
  messages in timestamp order, so a late message from a linked server is
  found by its time.
- The dashboard waits at most 30 seconds for a change: a bulk action whose
  item gets no answer stops, reports that item as unconfirmed and the rest
  as not attempted, and refreshes the list (nothing is sent again).

## [1.7.1] — 2026-12-10

Bug-fix release for the web client. No configuration, protocol, CLI, S2S or
plugin-ABI changes; a drop-in upgrade from 1.7.0. Deploy the new web client
bundle (or the new container image) and reload open tabs.

### Fixed

- **Web client: empty profile fields no longer show up as errors**
  ([#84](https://github.com/ferrixd/ferrixd/issues/84)). Opening the
  profile of a user without a display name (a plugin bot, for example)
  fetches the profile with `METADATA <nick> GET`, and the server answers
  `FAIL METADATA KEY_NOT_SET` for every key that is not set, as
  `draft/metadata-2` specifies. The client reported each of these as an
  error — up to nine toasts and red lines per profile card. It now reads
  `KEY_NOT_SET` as "field empty": no toast, no error line, and the key is
  cleared from the cached profile so no stale value stays on the card.
  Other `METADATA` failures are still reported.

## [1.7.0] — 2026-12-10

Zero-knowledge file uploads: everything the web client uploads is end-to-end
encrypted in the browser, and the server stores only ciphertext. Plus Web
Push, so mentions and direct messages reach a closed tab.

### Upgrading from 1.6

- **Uploads are now end-to-end encrypted by default** (`[filehost]
  encryption = "required"`): the server accepts only uploads in the
  encrypted container format (its MIME type, the `FXE1` prefix and a
  minimum length; it cannot check that the content really is encrypted
  and relies on the client for that), so IRC clients that upload plain files (gamja, Goguma,
  senpai …) get `415`. Set `encryption = "optional"` to accept those as
  well. Existing uploads (and avatars) stay readable as they are.
- **Deploy the new web client together with the server** (the bundle adds
  `view.html`, the decrypting viewer) and reload open tabs: a 1.6 tab
  still uploads plain files, which a `required` server refuses.
- Encryption needs a secure context in the browser: serve `[web]` over
  HTTPS (or use it on `localhost`). The web client refuses to upload
  rather than fall back to a plain upload.
- With encryption, `allowed_types` and `voice_max_secs` apply only to plain
  uploads, and `max_bytes` counts the whole encrypted container: Padmé
  padding adds up to ~12 % to the file, plus a small fixed overhead (the
  encrypted name and type, the IV and the authentication tag), so even a
  1-byte `text/plain` file makes a container of several dozen bytes.
- Behind a caching reverse proxy, honour `Vary: Sec-Fetch-Dest` on
  `/files/` (or don't cache it): the same URL serves the viewer to a
  browser tab and the ciphertext to everything else.
- Web Push is off until `[webpush] enabled = true`; it needs
  `[multiclient] always_on` (or another connected device) to reach a closed
  tab, `[persistence]` to keep subscriptions across restarts, and HTTPS
  egress to the browsers' push services.
- Configuration, CLI, S2S protocol and Plugin ABI stay compatible; the new
  keys are `REHASH`-reloadable.

### Added

- **Zero-knowledge file uploads.** The web client encrypts every
  attachment, voice message and avatar in the browser — AES-256-GCM under
  a fresh random key per file, with the real file name and type inside the
  ciphertext and Padmé padding hiding the exact size — and uploads only
  the `application/vnd.ferrix.encrypted` container. The key travels solely
  in the link's `#fragment`, which browsers never send to the file host; the
  server stores and serves opaque bytes under the neutral name
  `encrypted`, so neither the upload store (local or S3), its index nor
  their backups ever hold a key, a file name, a type or content. The
  links themselves — keys included — are part of messages and, for
  avatars, of the account profile, so message history and the
  persistence database do contain them. Images, voice messages and avatars are decrypted inline; other
  files are decrypted on download. A browser tab opening such a link (for
  people on other IRC clients) gets a viewer page that decrypts locally —
  provided the server serves the web client with its matching bundle
  (`view.html` included); otherwise the link downloads the ciphertext.
  New `[filehost] encryption = "required" | "optional"`, advertised as
  `ISUPPORT ferrix.chat/FILEHOST-E2EE` and in `/config.json`.
- Decrypted content is only ever shown inline as a raster image, audio or
  video; HTML, SVG and everything else is offered as a download, so a
  malicious encrypted file cannot run script in the server's origin.
- The container format is documented for other client developers
  ([File Uploads → Implementing the format](https://ferrixd.github.io/ferrixd/guide/uploads#encrypted-upload-format)).
- **Web Push** (`[webpush]`): the `draft/webpush` capability (also
  advertised as `soju.im/webpush`, so goguma and gamja work unchanged),
  `ISUPPORT VAPID` and the `WEBPUSH REGISTER`/`UNREGISTER` command. Direct
  messages and whole-word mentions (one push per multiline batch sent on this server) are
  pushed to every registered browser of the account (not notices, CTCP other than `ACTION`, or the account's
  own messages), encrypted for the browser per RFC 8291 and signed with a
  VAPID key (RFC 8292) the server generates and persists. Endpoints must be
  `https://` and resolve to public addresses only (SSRF protection);
  gone subscriptions are dropped, idle ones expire after 30 days; limits
  `max_subscriptions` and `pushes_per_minute`; at most 256 pending pushes
  (more are dropped, never delaying chat traffic); metric
  `ferrixd_webpush_total{outcome}`
  ([guide](https://ferrixd.github.io/ferrixd/guide/web-push)).
- The web client offers opt-in push notifications (Settings →
  Notifications), per account; logging out turns them off (unregistering
  at the server, then dropping the browser's subscription), so a shared
  browser stops showing that account's messages. Should both fail (no
  connection and no push service), the subscription stays until the next
  login on that browser removes it — see
  [Web Push → shared browsers](https://ferrixd.github.io/ferrixd/guide/web-push). Its service worker
  shows them when no ferrix window is focused and opens the conversation
  on click.

### Changed

- `CAP LS 302` and `CAP LIST` replies longer than one IRC line continue
  over several lines (`CAP * LS * :…`), and ISUPPORT lines are split by
  size, so every line stays within 512 bytes; an ISUPPORT token too long
  for any line (an oversized `draft/ICON` URL) is left out and logged.
  Clients without CAP 302 still get one line.
- The address check used for DNSBL lookups and outbound requests also
  treats multicast, `0.0.0.0/8`, `192.0.0.0/24`, benchmarking
  (`198.18.0.0/15`) and `240.0.0.0/4` as non-public. For IPv6 only global
  unicast (`2000::/3`) counts as public, minus the IETF protocol
  assignments (`2001::/23`: Teredo, benchmarking, ORCHID, …) and the
  documentation ranges; NAT64 and 6to4 addresses are judged by their
  embedded IPv4 address.

- `Accept-Post` on `/upload` lists only `application/vnd.ferrix.encrypted`
  while encryption is required.
- `ferrixd check` shows the upload encryption mode.

## [1.6.0] — 2026-12-08

Post-quantum transport security, passwordless login, profiles and voice
messages. Every new server feature is opt-in except post-quantum key
exchange, which is preferred by default and falls back to classical ECDHE.

### Upgrading from 1.5

- TLS endpoints now **prefer hybrid post-quantum key exchange**. Clients
  without it negotiate classical ECDHE as before; set
  `[tls] post_quantum = "off"` to restore the old behaviour exactly.
- **End-to-end encrypted calls use a new key format** (hybrid P-384 +
  ML-KEM-1024). Web clients from 1.5 cannot take part in encrypted calls
  with updated ones; reload open tabs after upgrading. Unencrypted calls
  are unaffected.
- The account store gains an `extra` column (passkeys, profile); the
  migration runs automatically. Linked servers on 1.5 ignore the new
  `SACCT` fields, so passkeys and profiles sync only between upgraded
  servers.
- Configuration, CLI, client protocol and Plugin ABI stay compatible;
  `[tls] post_quantum` and `[passkeys]` are both `REHASH`-reloadable.

### Added

- **Post-quantum TLS (BSI TR-02102).** Hybrid ML-KEM + ECDHE key exchange
  — `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `X25519MLKEM768` — on client
  listeners, WebSocket, HTTPS and both directions of S2S links, with
  `[tls] post_quantum = "prefer" | "require" | "off"`. `WHOIS` names the
  negotiated group; links log it. Interoperability tested against
  OpenSSL 3.5 in both directions.
- **Post-quantum call encryption.** End-to-end encrypted calls agree their
  keys with a hybrid of ECDH P-384 and ML-KEM-1024 (FIPS 203): each pair of
  participants combines the ECDH secret with one ML-KEM secret encapsulated
  by each side, so call media stays secret as long as either holds. The
  announced public key commits to the ML-KEM key, so the safety code covers
  both; ML-KEM keys and ciphertexts travel in chunked call frames.
- **Passkeys (WebAuthn).** `[passkeys]` enables passkey enrolment
  (`ACCOUNT PASSKEY CHALLENGE|DATA|ADD|LIST|DEL|RENAME`) and passwordless
  login with the SASL mechanism `WEBAUTHN` (ES256, ES384, EdDSA, RS256;
  discoverable credentials; user verification required by default; sign
  counters checked). `ACCOUNT TOKEN` issues a 12-hour bearer token for
  uploads to sessions logged in without a password; `/upload` and
  `DELETE /files/<id>` accept it as `Authorization: Bearer`, and
  `/config.json` reports whether passkeys are enabled.
- **Profiles.** The `draft/metadata-2` keys `display-name`, `pronouns`,
  `status`, `bio`, `homepage`, `location`, `timezone`, `avatar` and `color`
  are validated, saved on the account, restored at login, synced across
  linked servers (new `SACCT` fields `pk`, `uh`, `pf`), and shown in
  `WHOIS`; invalid values fail with `FAIL METADATA VALUE_INVALID`.
- **Web client**
  - Passkey login on the login screen; passkey management and a
    connection-security panel (post-quantum or classical) under
    Settings → Security.
  - Profiles: avatars in messages and the member list, profile cards with
    local time, and a profile editor with avatar upload (cropped to a
    256 px square).
  - Voice messages: recording bar with timer, live waveform, discard and
    send; a player with seekable waveform, duration and 1×/1.5×/2× speed;
    duration and waveform travel in the `+ferrix.chat/voice` client tag.
  - Screen sharing transmits the sound of the shared tab, window or screen
    (unprocessed stereo, 48 kHz, up to 128 kbit/s) as its own track in
    1:1, mesh and SFU calls; viewers can mute it, and the sharer is told
    when no sound is shared.
  - A redesigned interface: new design tokens and typography, a settings
    dialog with tabs (profile, appearance, notifications, calls, security),
    a compact density option, reply jumps, own-reaction highlighting,
    presence dots, refreshed login screen and admin dashboard.

### Fixed

- Shared screens from other participants played no sound: the screen
  video element was always muted.
- `METADATA * CLEAR` removed profile keys only from the current
  connection: they stayed on the account, on its other sessions and on
  linked servers, and came back at the next login. It now clears them on
  the account, like `METADATA * SET <key>` without a value.
- `WHOIS` for a user on a linked server now shows that user's profile
  fields (`320`), as it does for local users.
- Passkeys and profiles on linked servers: an account record from a 1.5
  peer no longer wipes the passkeys, WebAuthn user handle and profile its
  receiver holds; a stale record is never written over a newer one in the
  database; an account whose record with another passkey would exceed one
  link line refuses that passkey (`TOO_MANY_PASSKEYS`) instead of no longer
  syncing.
- Passkey enrolment: a passkey that could not be saved is not reported as
  added; a challenge can be completed only by the account that asked for it
  (not after switching accounts); two concurrent challenges no longer race
  for the account's WebAuthn user handle.
- `[passkeys] origins` (and the default from `[web] public_url`) are
  compared as browsers send them, so `https://host:443` matches; an origin
  with a path is refused at load.
- `ACCOUNT TOKEN` bearer tokens work only while their account exists and is
  verified, and never for a later account registered under the same name.
- Metadata in quiet (`+q`) and anonymous (`+a`) channels: members' metadata
  is no longer revealed to each other at `JOIN` or on a change.
- Profile keys: switching accounts no longer copies the old account's
  profile into the new one, and a logout drops them from the connection;
  they no longer count against the 20-key metadata limit, so a connection
  at the limit still gets its profile at login. A key refused at the limit
  now fails with `FAIL METADATA LIMIT_REACHED` instead of being reported as
  set.
- Passkey removal and renaming are acknowledged only once stored (a failed
  database write restores the passkey, so the command can be retried), and
  a passkey added while a `REHASH` replaced the account store is no longer
  reported as saved.
- A passkey challenge is bound to the login and to the account's
  incarnation and WebAuthn user handle: it is cleared on every login and
  logout, and a challenge whose handle a linked server replaced must be
  requested again instead of enrolling a passkey that could never log in.
- An `ACCOUNT TOKEN` is issued only for the account the connection logged
  in to (not a later account of the same name), and clients without
  `standard-replies` now receive the token in the notice text.
- A legacy (1.5) account record keeps the receiver's passkeys and profile
  only for the same account, not for one registered again under its name.
- `[passkeys] origins` with a zero-padded default port (`:0443`) are
  canonicalized too.
- The account record keeps enough room for a profile at every limit even
  when every character needs escaping, so it always fits one link line.
- Logging in to the same account again refreshes the connection's profile
  keys from the account; channel metadata still counts profile-named keys
  against its 20-key limit.
- A certificate reload (file watch, ACME) running alongside `REHASH`, or two
  `REHASH`es, can no longer reinstall a TLS policy from an older read of the
  configuration.
- Passkey removal and renaming are refused for a login to an earlier
  account of the same name, and a failed save undoes only that change
  (never a concurrent one).
- A profile key that cannot be saved on the account fails with
  `FAIL METADATA TEMPORARILY_UNAVAILABLE` and changes nothing, instead of
  being acknowledged and lost at the next restart.
- Profile values are limited in characters, as documented, not in bytes: a
  bio of 300 emoji is accepted.
- A passkey rename that would make the account record too large for one
  `SACCT` link line fails with `PASSKEY_TOO_LONG` and keeps the old name,
  instead of being saved but never reaching linked servers.
- A profile save that fails only takes back its own write, never one a
  concurrent save stored in the meantime (even of the same value).
- Profile changes apply only to the account registration the connection
  logged in to: after a linked server replaced the account with a new
  registration of the same name, they (and `METADATA * CLEAR`) fail instead
  of editing it, and the new registration's profile is no longer copied to
  a session still logged in to the old one. `METADATA * CLEAR` removes the
  profile from the account before clearing the connection, and changes
  nothing when that fails.
- Local profile saves are serialized (including their copies to the
  account's other sessions, a failed save's recovery, the whole of
  `METADATA * SET` and `METADATA * CLEAR` on a profile key, and the
  profile reconciliation at login; a guest's keys that cannot be saved to
  the account at login leave the connection and are reported with
  `FAIL METADATA TEMPORARILY_UNAVAILABLE`), a session that switches accounts is never handed the
  previous account's profile, and a linked
  server's newer profile
  is never undone by a failed local save; deleted accounts leave no
  bookkeeping behind.
- The web client keeps a refused or unanswered profile edit (and puts a
  refused one's old value back) so Save can retry it, and reports the
  failure instead of "Profile saved" (a missing confirmation is reported as
  such, not as a refusal); an edit made while a save is pending is not lost
  when that save is confirmed, and an uploaded avatar whose save was not
  confirmed stays in the editor to save again. A refused save goes back to
  the value the server last confirmed, never to another unconfirmed edit,
  and an avatar upload that finishes after the avatar was removed or edited
  no longer brings the old picture back. Resetting the profile colour is
  saved as "no colour" (retried by Save if it fails), never as the picker's
  default colour.
- `[passkeys] origins` ports are compared by number (`:08443` is `:8443`).
- Web client: an avatar URL typed into the profile editor is saved again,
  and a refused one shows why.
- Web client: passkey changes are reported done only when the server
  confirms them; the profile editor saves only the fields edited in it; a
  moderator's mute silences the participant's screen-share sound too;
  screen-share sound is sent again after a moderator's unmute and stopped
  when a call ends; a share that loses its sound keeps playing; Enter on
  the voice message's discard button discards it.

## [1.5.0] — 2026-12-07

Calls are complete, and operations become verifiable. Channel calls,
multi-device 1:1 calls, calls across linked servers, screen sharing and
end-to-end encrypted media arrive together with a call UI in the web
client; backups state their recovery point and can be restore-tested in
isolation, a drain reports its progress, and S2S certificates rotate
through an overlap of two pins. Every new feature is **off by default**.

### Upgrading from 1.4

- Run `ferrixd check` with your configuration before switching binaries:
  `[[links]]` pins are now validated at load (64 lowercase hex digits, no
  certificate pinned by two links), and one invalid block fails the whole
  load or `REHASH`. Such a pin could never match before, so the link was
  already broken; it now fails loudly.
- `ferrix.chat/calls` is advertised as `version=2`. Call frames are now
  delivered only to connections that negotiated the capability, and call
  `TAGMSG`s to channels are dropped — channel calls use `CALL`. Update
  third-party call clients accordingly; the bundled web client already is.
- Channel calls are opt-in: set `group_calls = true` in `[calls]`. A
  `turn_secret_env` that is set must not be empty, and `relay_only` is
  rejected together with `require_account = false` (guests get no TURN
  credentials, so their media would not be relayed).
- Channel calls between servers need both sides on 1.5 (older peers ignore
  the new `SCALL*` frames, so their users simply do not see those calls).
- Configuration, database, CLI and Plugin ABI stay compatible; no
  migration step is needed.

### Added

- **Backups with a stated recovery point** (#60). `ferrixd ctl backup`
  first waits until every message accepted before it started is committed
  (writes that had already failed are lost and counted in
  `failed_before_backup`), then copies; the copy carries a manifest
  (`guaranteed_through`, `high_water`, counts, and whether uploads are `not_included` or an
  `external_reference`). The durability promise — *accepted*, *committed*,
  *failed* — is documented in the history guide.
- **`ferrixd verify-backup <file>`** (#60): an isolated restore test. The
  backup is restored into an empty scratch directory and booted without
  listeners, links or plugins; integrity, accounts, channel founders and
  the guaranteed msgid are checked. The backup file is never written.
- **Drain progress** (#64). A drain now waits for the persistence backlog
  after the clients are gone. `ferrixd ctl drain-status` reports whether
  connections are accepted, how many clients remain and whether persistence
  has settled, with the open step. `ferrixd ctl drain --wait [--timeout]`
  exits `0` when it is safe to stop the process, `3` on a timeout (naming
  the open step) and `4` if writes were lost. New label-free metrics:
  `ferrixd_draining`, `ferrixd_persist_{enqueued,committed,failed}_total`,
  `ferrixd_persist_pending`.
- **S2S certificate rotation with overlapping pins** (#63):
  `[[links]] next_fingerprint` and `rotation_ends`. Both pins are accepted
  until the end, only the successor afterwards. Planned rotation and
  emergency revocation are documented separately.
- **`loadtest traffic`** (#62): active message load with p50/p95/p99
  end-to-end latency, separate accounting of expected, received and missing
  deliveries, and per-group latency for slow receivers. Profiles:
  `small-channels`, `large-channel`, `slow-receivers`, `reconnect-replay` and
  `ci`. A new CI job runs the `ci` profile.
- **One visibility rule for `SEARCH` and `CHATHISTORY`** (#61), with a
  decision table in the CHATHISTORY reference and a table-driven
  integration test that also covers restarts, second devices and account
  switches.
- **Channel calls and a complete call experience** (`ferrix.chat/calls`,
  now `version=2`; #58). Channels get audio/video calls with the new
  `CALL START|JOIN|LEAVE|STATE|LIST|WHO|INVITE` subcommands: one call per
  channel, visible to and joinable by members only. Media goes through a
  [LiveKit](https://livekit.io)-compatible SFU (`[calls.sfu]`; the server
  mints join tokens and enforces moderation through the room-service API)
  or, for small calls, a peer-to-peer mesh (`group_media`,
  `mesh_max_participants`). Moderators (`moderate_level`) can
  `MUTE`/`UNMUTE`, `KICK`, `BAN`/`UNBAN` participants and `END` a call;
  `start_level` limits who may start one; `+m` channels let only voiced
  users speak. Ban decisions replicate across linked servers and converge
  (the latest per identity wins); a call's merged ban list holds 1.5 MiB,
  room for 256 servers' full lists. Past that the oldest decisions drop
  out and nothing as old comes back (a burst passes that floor on as
  `SCALLMOD … FLOOR`), so every server keeps the same newest decisions
  whatever order they arrive in, across splits too. Each server's
  moderators can add 6 KiB of identities per call, however many bans
  other servers replicated; a ban decided while the merged list is full
  of newer decisions is recorded just after what it pushes out, so it
  holds. Links accept every identity a server can ban locally, nicks
  with `\` included.
- **1:1 calls across several devices.** An offer rings every
  calls-capable connection of the callee; the first to answer takes the
  call and the others stop ringing (`answered-elsewhere`). The call is bound
  to the two answering devices, and survives a short disconnect
  (`reconnect_grace_secs`) on the same user's next connection. The server
  ends calls that ring too long (`ring_timeout_secs`, `unanswered`).
- **Who may call you:** `CALL PRIVACY all|accounts|channels|none`; a
  `SILENCE`d user cannot ring you. Refusals look like an offline callee
  (`CALL_UNAVAILABLE`).
- New `[calls]` settings: `relay_only` (TURN only for 1:1 and mesh calls,
  hides IP addresses; needs `require_account`), `invites_per_minute`,
  `ring_timeout_secs`, `reconnect_grace_secs`, `group_calls` (channel calls,
  off by default), `max_participants` (2–1000), `max_concurrent_calls`,
  `max_bitrate_kbps`, `group_media`, `mesh_max_participants`, `start_level`,
  `moderate_level`, `[calls.sfu]`. `CALL INFO` tells clients what the server
  supports.
- New call frame kinds `media` (camera/microphone state) and `part`
  (payload chunks, since SDP exceeds the client-tag limit), and new `FAIL`
  codes `CALL_UNAVAILABLE`, `CALL_ENDED`, `NO_SUCH_CALL`, `CALL_LIMIT`.
- **Calls across linked servers.** Channel calls are replicated over S2S
  (new `SCALL`, `SCALLP`, `SCALLEND`, `SCALLMOD`, `SCALLINV` frames): members
  on every server of a network see, join, invite and moderate the same call;
  each server stays authoritative for its own participants, conflicts
  resolve the same way everywhere, and a netsplit removes the participants
  behind it (`split`). 1:1 calls to users on another server are tracked and
  device-bound there too.
- **End-to-end encrypted call media** (`[calls] e2ee = off|optional|required`).
  Participants exchange ECDH P-256 public keys through the signalling
  (`key` in 1:1 offers/answers, `key=` on `CALL START`/`JOIN`, a new `key`
  frame kind for SFU media keys) and encrypt every media frame with
  AES-GCM in the browser; the server, the SFU and TURN relays only see
  ciphertext. SFU media keys change when someone leaves. A safety code over
  all public keys lets participants rule out a man in the middle.
  `CALL START … e2ee` starts an encrypted channel call; joining one without
  a key fails with `E2EE_REQUIRED`.
- **Screen sharing** in 1:1, mesh and SFU calls (`[calls] screen_share`,
  `CALL STATE … screen=on|off`, `screen=<stream id>` in `media` frames).
- **Web client:** voice and video calls — 1:1 and in channels, with a
  device preview, mute/camera controls (Alt+M/Alt+V), device and speaker
  selection, speaking indicators, connection quality, invitations,
  moderation, ringing on every device with notifications, automatic rejoin
  after a reconnect and a privacy setting. The LiveKit client is loaded only
  when an SFU call starts. Calls can be end-to-end encrypted — when the
  server's `[calls] e2ee` policy permits it, encryption is chosen for the
  call (or required by the server) and every participant's browser can do
  it (a lock with the safety code in the call
  header; a switch when starting a channel call), and a screen can be
  shared and is shown whole above the participants.

### Changed

- The history writer no longer drops a batch on the first SQLite error. It
  waits on locks (5 s busy timeout) and retries with back-off for about a
  minute before it gives up and counts the batch as failed. Errors retrying
  cannot fix (a corrupt file) fail the batch at once.
- `[[links]]` pins are now validated when the config is loaded. Each pin
  must be 64 lowercase hex digits, and no two links may pin the same
  certificate. One invalid block fails the whole `REHASH`.
- Call frames are only delivered to connections that negotiated
  `ferrix.chat/calls`, and call `TAGMSG`s to channels are dropped.

### Fixed

- `serde_json` is updated to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650:
  a stack overflow on deeply nested untrusted JSON, and `RawValue`
  deserialization from a map skipping validation).
- Link lines longer than a classic 512-byte IRC line (a `STAGMSG` with a
  long client tag, a large call state) were silently dropped by the
  receiving server; links now parse lines up to their 16 KiB line limit.
  TS6 links keep a 4 KiB budget, so a message relayed from one (which gains
  a source, msgid and time) still fits the next native link, and a line
  over the limit is dropped (and logged) on send instead of breaking the
  receiving link.
- A link's burst no longer competes for the bounded send queue: on a large
  network the end of a burst (later users, channels, call ban decisions,
  the end-of-burst marker) could be dropped silently. The burst is now
  written whole before anything queued for the new peer, and a link whose
  send queue still overflows is closed (as documented) instead of silently
  losing lines; the peer resynchronises when it relinks. A dropped link's
  writer gets 5 seconds to flush (a parting `SQUIT`), then is stopped, so a
  peer that stopped reading cannot keep the connection open. A peer's
  burst is forwarded to the other links with backpressure, so a large
  netjoin can no longer overflow (and close) a slower but healthy link;
  a TS6 `SJOIN` holds room for every member it forwards on every other
  link before its members join, and joins and relays them in one step
  that a `KICK` relayed from another link waits for, so no `KICK` can
  overtake the `SJOIN` that adds its member. Waiting for room holds no queue slots, so the link's
  other lines still fit meanwhile.
- Channel-call state from a linked server is checked before use: a call's
  display name or starter containing line breaks or spaces is refused, and
  so is a call whose display name names a different channel than the one
  it is in (membership is checked against that name).
- A guest (no account) who changes nick during a call keeps its seat in a
  channel call and its side of a 1:1 call: its call identity is re-keyed to
  the new nick at once, so switching calls or reconnecting under the new
  nick still finds it. A user on another server who changes nick during a
  1:1 call keeps the call too.
- Turning the camera off while an SFU call is still connecting, then hanging
  up, no longer brings the ended call's media state back.
- The traffic load test asks for at most the server's `CHATHISTORY` limit
  (100) and counts only lines of the history batch as replayed.
- The irctest controller starts the server again when it exits before it
  listens itself, up to three times. Only the TLS port the controller picks
  is picked afresh, so a test no longer fails because another process took
  that port; a port irctest picked is retried as it is, and the test still
  fails if it stays taken. On Linux, another process's listener on the port
  does not pass for the server.
- A server that links while a TS6 `SJOIN` waits for room on a slower link
  gets that `SJOIN` too: its burst was taken before the members joined.
- Room a TS6 `SJOIN` takes on several links and gives back (because one
  of them filled up meanwhile) no longer makes another line sent at that
  moment find the queue full and close a healthy link, even when several
  such give-backs follow one another.
- A federated call `KICK`, `MUTE` or `UNMUTE` acts only on the participant
  its target user names, and a `BAN` on the one holding the banned
  identity, the same network-wide; a record whose user and identity named
  different participants could act on either (by roster order, or on both
  when they sat on different servers). A kick or (un)mute, local or
  federated, follows its target user through a nick change made while it
  was being applied, and no longer lands on someone who took that user's
  old nick.
- A local call ban on a full ban list that had to outlive the newest
  decision it evicts compared times only: at the newest time peers accept,
  an identity that sorts after the evicted one (same time) was refused.

## [1.4.1] — 2026-12-03

Bug-fix release. No configuration, protocol, CLI, S2S or plugin-ABI
changes; a drop-in upgrade from 1.4.0.

### Fixed

- **`REHASH` now governs inbound S2S links.** The link listener
  (`link_bind`) looks each connecting peer's certificate fingerprint up in
  the current `[[links]]` definitions instead of the list captured at
  startup. A peer added to the config can link in after a `REHASH` without
  restarting the accepting server, and a removed peer — or one whose
  fingerprint or password changed — can no longer connect in with its old
  settings. Links that are already up are not dropped by a `REHASH`.
- **Dependencies:** `pin-project-lite` 0.2.18, pinned in 1.4.0's lockfile,
  was yanked upstream; the lockfile now uses 0.2.19. (This is what made
  `cargo deny` fail.)
- **Tests:** the integration suite matched numerics such as `318` as
  substrings, so a Unix timestamp containing the same digits (for example
  in `317 RPL_WHOISIDLE`) ended a read early. Two tests failed for about
  17 minutes at a time; numerics are now matched as the line's command.

### Documentation

- "What is ferrixd?" no longer claims there is no built-in web client.
  Also corrected: the capability count (32), the client tag budget
  (4094 bytes), `OPER` numerics, the `REHASH` tables, what chathistory
  records, the toolchain and MSRV, and anchor links into the
  configuration reference that VitePress had broken.
- The example systemd unit now allows `AF_UNIX` and creates
  `/run/ferrixd`, so the `[control]` socket works under it. Update your
  unit if you copied the one from 1.4.0.
- New and extended guides for every 1.4 configuration section, the
  container image on ghcr.io, the web client bundle, running behind a
  reverse proxy, backups and certificate renewal.

## [1.4.0] — 2026-12-02

The biggest release since 1.0: a first-party web client and admin
dashboard, file uploads, calls, an E2EE key directory, multiclient
sessions, built-in ACME, a control socket, message search, account
self-service, Plugin ABI v4 and the remaining RFC 2811/2812 surface.
Every new feature is **off by default**; an existing 1.3 configuration,
database and network keep working unchanged (new S2S frames are optional
and ignored by older peers).

### Added

**Clients and the web**

- **Web client** ([guide](https://ferrixd.github.io/ferrixd/guide/web-client))
  — a self-hostable TypeScript/bQuery client served by the new `[web]`
  listener (`client = true`), also released as `ferrixd-web.tar.gz` and
  bundled in the container image. Guest, SASL (SCRAM-SHA-256 with PLAIN
  fallback) or in-client registration with e-mail verification; channels,
  DMs, members, history with infinite scroll, read markers synced across
  devices, multiline, replies, reactions, typing, redaction, uploads and
  voice messages with inline previews. Mobile-first, installable PWA,
  light/dark, English/German, accessibility-audited in CI. (#37)
- **One HTTPS port** for the web: `[web]` serves the client, IRC over
  WebSocket at `/irc` and uploads, with the IRC listeners' certificate.
- **File uploads** via `soju.im/FILEHOST` (`[filehost]`): authenticated
  uploads to a local directory or any S3-compatible store (AWS SigV4),
  MIME allow-list, size limit, per-account quota and hourly rate,
  retention, Ogg/Opus voice-message duration cap, safe downloads
  (`nosniff`, sandboxing CSP). (#47)
- **Message search** with `soju.im/search` over an SQLite FTS5 index,
  scoped in SQL to the caller's channels and DMs. (#48)
- **1:1 call signalling** (`ferrix.chat/calls`, `[calls]`): WebRTC offers
  and answers over `TAGMSG` client tags, policed by the server (1:1 only,
  only the two parties may signal on a call id, account requirement, offer
  rate limit, maximum duration), and `CALL ICE`
  with short-lived coturn REST TURN credentials. (#49)
- **E2EE key directory** (`ferrix.chat/e2ee`, experimental, `[e2ee]`):
  a blind Signal/OMEMO-style prekey broker (`KEYS PUBLISH|PREKEYS|DEVICES|
  FETCH|REMOVE`), persisted and synced over S2S; ciphertext never enters
  the search index. (#50)
- **Multiclient / always-on** (`[multiclient]`): several connections per
  account share one user; optional always-on presence with auto-away and
  channel rejoin on login. (#40)

**Accounts**

- **Self-service** with `ACCOUNT PASSWORD|CERT|EMAIL|INFO|DROP` (DROP
  erases registrations, read markers and authored DMs) and operator
  `ACCOUNT SET`. Self-registered accounts are now network state, synced
  with the new `SACCT`/`SACCTDEL` S2S frames. (#39)
- **E-mail verification** for `REGISTER` (`verification = "smtp" |
  "command"`, `VERIFY <account> <code>`), with a built-in SMTP client,
  hashed single-use codes and per-IP registration limits. (#38)
- **Nick protection** (`[nicks]`): RFC 2811 nick delay after netsplits and
  ping timeouts (`SNICKHOLD` hint over S2S) and account nick reservation
  with a grace period. (#41)

**Operations**

- **Admin dashboard** (`[admin]`, loopback unless TLS): operator login,
  live stats, busiest commands, runtime switches, and management of users,
  channels, accounts, bans, links and plugins. HttpOnly/SameSite=Strict
  sessions, login lockout, CSRF-proof API. (#45)
- **Control socket and `ferrixd ctl`** (`[control]`): status, rehash,
  reload-certs, log level, kill, links, accounts, channels, bans, online
  **backup** and graceful **drain** for rolling upgrades; Unix socket
  (0600) or token-protected loopback TCP. (#44)
- **Runtime switches**: `ferrixd ctl settings` / `set <key> on|off|default`
  for registration, calls, E2EE and multiclient; they override the file
  across `REHASH` and persist to `[admin] overrides`. Account registration
  can now be closed.
- **Automatic TLS**: certificate files are reloaded when they change
  (`reload_interval_secs`), and built-in **ACME** (`[tls.acme]`, HTTP-01)
  obtains and renews certificates itself; new
  `ferrixd_tls_cert_not_after_seconds` metric. (#46)
- **JSON logs** (`--log-format json`, `[logging]`) with stable `event`
  fields for log shippers; OPER and REHASH outcomes are now logged. (#43)
- **DNSBL checks** at connect (`[dnsbl]`): parallel lookups with timeouts,
  reject/mark/ban actions, caching, per-zone metrics. (#42)

**Protocol**

- **RFC 2811 channels**: `&` server-local and `+` modeless channels
  (`server.chantypes`), and the `+p` private, `+q` quiet and `+a`
  anonymous modes. (#52)
- **RFC 2812 commands**: `SERVICE`/`SERVLIST`/`SQUERY` with `[[services]]`
  (network-wide via the new `SVC`/`SVCQUIT` frames), `TRACE`, `RESTART`
  (graceful re-exec); `SUMMON`/`USERS` answer 445/446. (#53)
- **Live capability changes**: runtime switches and `REHASH` send
  `CAP NEW`/`CAP DEL` to `cap-notify` connections.
- **Draft spec tracking**: `ci/ircv3-drafts.toml` pins every implemented
  IRCv3 draft; a weekly workflow reports upstream changes and likely
  ratifications, and ratified names get a documented alias window in which
  both names are advertised and accepted. (#34)

**Plugins — ABI v4**

- **Packages**: a TOML manifest (sidecar or embedded) with version, ABI,
  capabilities, config defaults and checksum, checked against the grants
  at load (`on_missing_grants = "refuse" | "degrade"`); `ferrixd plugin
  inspect`. Bare `.wasm` modules load as before. (#36)
- **Network grants** `gline`, `connect`, `squit` with their own budget,
  an audit trail (log, metric, operator notice) and live revocation;
  grants are re-applied to running plugins on `REHASH`. (#35)
- **HTTP and bots**: an allowlisted async `http` grant and `bot`
  pseudo-clients, used by the new `examples/plugins/llm-assistant` — an
  assistant answering mentions through any OpenAI-compatible API. (#51)

**Quality**

- CI runs the **irctest** conformance suite with ferrixd's controller
  against an expected-failures baseline (#54), builds and tests the web
  client, builds the example plugin for wasm32, and checks the MSRV on
  exactly the advertised toolchain.

### Changed

- **MSRV is now Rust 1.95** (it was advertised as 1.90 but `parking_lot`
  0.13 already required 1.95).
- All dependencies refreshed to their latest releases; new: `webpki-roots`
  (compiled-in Mozilla roots for the outbound SMTP/ACME/S3/HTTP clients),
  `ring` (already in the tree via rustls) and `serde_json`. The docs
  toolchain pins a patched Vite.
- The capability set grew past 32 entries; capabilities that depend on
  configuration (search, calls, E2EE) are only advertised — and only
  grantable — when enabled.
- Container images expose port 8443 for the optional web listener.
- `[server] description` (default: the network name) is shown in `LINKS`
  and `WHOIS` (which showed the version) and sent to linked servers.
- Replies use the ratified IRCv3 `+reply` client tag (the web client and
  plugin bots send it together with `+draft/reply` for older clients, and
  read either). All tracked IRCv3 drafts are pinned to their current
  upstream revision.
- The irctest conformance job now actually runs ferrixd (the controller
  bound the cleartext port on `0.0.0.0`, which ferrixd rightly refused) with
  WebSocket, built-in services, multiclient and libfaketime support — and
  ferrixd passes the whole default selection with no expected failures
  (only `ServicesLinksTestCase`, which needs an external services server,
  is deselected).
- **Direct-message history is filed by identity**: a logged-in user's
  conversations belong to its account, a guest's to its nick. Registering
  (or logging in to) an account named like a former guest no longer
  reveals that guest's private messages — and, conversely, DM history from
  1.3 that was filed under a logged-in user's nick is not shown to that
  account any more.
- Client tag data is capped at the IRCv3 client limit of 4094 bytes
  (`[limits] max_tag_bytes`, was 8191); longer input is refused with
  `417 ERR_INPUTTOOLONG`.

### Fixed

IRC conformance (found with irctest):

- `LUSERS` counted connections still registering as users and reported the
  current count as the maximum.
- `PING` without a token, `USER` with an empty username or realname and an
  empty `PRIVMSG` were accepted; over-long lines and tags were silently
  dropped (now `417`); non-UTF-8 input was dropped silently (now
  `FAIL <cmd> INVALID_UTF8`, as `UTF8ONLY` promises); command tokens with
  digits or `_` got no `421`.
- `+k`/`+l` accepted invalid keys and limits (now `696
  ERR_INVALIDMODEPARAM`); `CAP LS` without `302` listed capability values.
- Joining while away did not tell `away-notify` members; `TAGMSG` had no
  `msgid`; relayed messages could exceed the 512-byte frame.
- SASL: a line over 400 bytes, bad base64 and an oversized payload got the
  wrong numerics.
- `draft/multiline`: the msgid, time, label and client tags belong on the
  batch start; fallback recipients get the batch msgid on their first line
  and no blank lines; the concat tag is `draft/multiline-concat` (no client
  prefix) and is refused on a blank line.
- `draft/read-marker`: every `JOIN` (and a multiclient attach) is followed
  by the channel's `MARKREAD`; a marker set on one device reaches the
  user's other devices.
- `CHATHISTORY BETWEEN` backwards returned the wrong end of the range;
  `CHATHISTORY TARGETS` was not batched, newest-first, limited before
  filtering, and listed targets whose latest message was outside the
  window; `TOPIC` changes in event playback did not match their live
  msgid; `TAGMSG`s with `+draft/persist` or reactions are now kept in
  history (replayed with `draft/event-playback`).
- `REGISTER` could claim a name another user is using as their nick; it is
  now refused like an existing account. `[account_registration]
  before_connect` can turn pre-connection registration off.
- Commands that exist only in `FAIL`-based IRCv3 specs (`REGISTER`,
  `VERIFY`, client `BATCH`, `REDACT`, `MARKREAD`, `CHATHISTORY`, `RENAME`,
  `METADATA`, `SEARCH`) always answer errors with `FAIL`.

- `REGISTER` was refused before connection registration even though the
  capability advertised `before-connect`.

## [1.3.1] — 2026-11-17

Maintenance release: dependency, toolchain and container refresh. No
configuration, protocol, CLI, S2S or plugin-ABI changes; a drop-in upgrade
from 1.3.0.

### Changed

- **Dependencies refreshed.** `rusqlite` 0.43 (bundled SQLite 3.54.1, from
  3.53.2) and `wasmi` 2.0 for the plugin host, plus the latest compatible
  releases across the tree: `tokio` 1.54.1, `rustls` 0.23.46 /
  `rustls-webpki` 0.103.17, `tokio-rustls` 0.26.6, `clap` 4.6.8, `toml`
  1.2.1, `sha2` 0.11.1, `wat`/`wasm-encoder` 263, `thiserror` 2.0.21.
  Existing databases and plugins keep working unchanged. The minimum
  supported Rust version stays at 1.90.
- **Container images** are now based on Alpine 3.24 (from 3.22). The
  binary inside is the same static musl build as the release tarballs.
- The documentation site builds on Node 24 LTS.

## [1.3.0] — 2026-08-31

### Added

- **Plugin ABI v3 — plugins that act.** The grants model from v2 grows from
  one capability into six, and the read-only surface roughly doubles
  ([reference](https://ferrixd.github.io/ferrixd/reference/plugin-abi)).
  Every sandbox property is unchanged: fail-open, fuel- and memory-bounded,
  no ambient authority, deny-by-default.
  - **Capability-gated actions**: `ferrix.send_message` (server PRIVMSG),
    `ferrix.kick`, `ferrix.set_mode`, `ferrix.set_topic` and
    `ferrix.kline`, joining `ferrix.send_notice`. Each needs its own grant
    in `[plugins.grants]` (`send_message`, `kick`, `mode`, `topic`,
    `kline`); an ungranted call refuses and logs. Actions stay budgeted at
    4 per hook call and 120 per rolling minute, execute host-side after the
    sandboxed call returns, and are discarded wholesale if that call traps.
  - Actions are applied **as the server** and propagate over S2S: a
    plugin's kick, mode change or topic reaches the whole network, not just
    the node that ran it. Channel notices and messages are relayed to the
    peers holding members. K-Lines stay node-local, exactly like the
    `KLINE` command they mirror.
  - A mode string is parsed and bounded host-side (one flag word, at most 8
    arguments); `o`/`v` nicks are translated to network UIDs, and a nick
    that resolves to nobody cancels the **whole** change rather than
    applying half of it.
  - **New hooks**: `ferrix_on_away` and `ferrix_on_account` (observe-only,
    both with nullable payload fields), plus `ferrix_on_timer` — a periodic
    tick driven by the new `[plugins].tick_secs`, for cooldown expiry and
    scheduled announcements. The ticker is only spawned when a plugin
    actually exports the hook.
  - **New queries** (no grant needed): `ferrix.server_info`,
    `ferrix.channel_info` (the `+k` key is never reported),
    `ferrix.user_channels`, and `ferrix.random_bytes` — a sandbox has no
    entropy of its own, and nonces rolled from `now_ms` are guessable.
  - **Operator settings**: `[plugins.config.<plugin>]` is a plain string
    table a plugin reads back through `ferrix.config_get`, so one `.wasm`
    file ships to every network and is configured rather than recompiled.
  - **Levelled logging**: `ferrix.log_at` picks debug/info/warn/error.
  - Backwards-compatible: every new hook is an optional export and every
    new host function an optional import, so ABI 1 and 2 plugins load and
    run unchanged. `ferrix_on_load` now reports `"api":3`.
- **Per-plugin metrics.** `/metrics` exposes `ferrixd_plugin_calls_total`,
  `ferrixd_plugin_blocks_total` and `ferrixd_plugin_traps_total`, labelled by
  plugin. The trap counter is the one to alert on: the host fails open, so a
  trapping plugin stops enforcing its policy without anything else breaking.
  Cardinality is bounded by the number of `.wasm` files loaded.

### Changed

- A linked server may now be the **source** of relayed state — a channel or
  private message, and the mode, topic and kick frames — authorised like one
  of its own users (the route must lead back to the peer the frame arrived
  on). A source is read as a server only when it is a bare name: user frames
  always carry the full `nick!user@host` mask, and nothing stops a nick from
  colliding with a dotless server name. This is what carries plugin-originated
  output across the network, attributed to the node whose plugin produced it.
- **Dependencies refreshed across the tree.** The crypto stack moves onto the
  `digest` 0.11 generation — `argon2` 0.6 (with `password-hash` 0.6),
  `sha1` 0.11, and `base64` 0.23 — which retires the last duplicate
  `digest` 0.10 / `generic-array` / `rand_core` 0.6 copies from the
  dependency graph. `tokio` 1.53, `rustls` 0.23.43, `clap` 4.6.6,
  `rusqlite` 0.40.2, `wat`/`wasm-encoder` 258, `thiserror` 2.0.20, and the
  remaining crates move to their latest compatible releases. Stored Argon2id
  PHC hashes stay valid — no operator action is required.
- **Rust edition 2024.** The workspace moves from edition 2021 to 2024; the
  minimum supported toolchain is unchanged (`rust-version = "1.90"`). Purely
  internal — no configuration, protocol, CLI, or plugin-ABI surface changes.

## [1.2.0] — 2026-07-18

### Added

- **Plugin ABI v2** — the WASM plugin system grows from "observe and veto"
  into a full extension surface, without loosening the sandbox
  ([reference](https://ferrixd.github.io/ferrixd/reference/plugin-abi)):
  - **New veto hooks**: `ferrix_on_part`, `ferrix_on_kick`,
    `ferrix_on_mode` (channel modes, after the op check),
    `ferrix_on_invite` (local and remote-target), and
    `ferrix_on_private_message` — the latter only when the operator opts in
    via `plugins.expose_private_messages` (DM privacy stays the operator's
    call, never the plugin author's).
  - **Lifecycle hooks** (observe-only): `ferrix_on_connect`,
    `ferrix_on_quit`, and `ferrix_on_load` (reports the plugin's granted
    capabilities at startup).
  - **Message rewriting**: `ferrix.set_text` lets a message hook replace
    the text (censoring, formatting, expansion); the rewrite reaches echo,
    history, later plugins in the chain, and the S2S relay. Host-side
    sanitization strips CR/LF/NUL and caps the length, so a plugin can
    never inject protocol frames.
  - **Custom block reasons**: `ferrix.set_reason` customizes the `FAIL`
    reply of a veto.
  - **Bounded per-plugin key-value store**: `ferrix.kv_get`/`kv_set`
    (256 keys / 64 KiB per plugin), optionally persisted to
    `plugins.state_dir` by the host — plugins still never touch the
    filesystem.
  - **Read-only world queries**: `ferrix.channel_members`,
    `ferrix.user_info`, and `ferrix.now_ms` for cooldowns and rate limits.
  - **Capability-gated actions**: `ferrix.send_notice` sends server
    NOTICEs to nicks or channels — only with a per-plugin
    `[plugins.grants]` entry (deny-by-default), budgeted (4 per hook call,
    120/minute), and executed after the sandboxed call returns;
    server-originated notices do not re-enter the hooks.
  - **Per-instance memory cap** (`plugins.max_memory`, default 16 MiB):
    fuel already bounded CPU; `memory.grow` is now bounded too.
  - **Per-plugin stats** (calls, blocks, traps) tracked by the host.
  - Everything is backwards-compatible: all new hooks are optional
    exports, all new host functions optional imports — 1.1 plugins load
    and run unchanged.

## [1.1.0] — 2026-07-18

### Added

- **IRC over WebSockets** — new `ws://` (`ws_bind`) and `wss://` (`wss_bind`)
  listeners, negotiating the `text.ircv3.net` and `binary.ircv3.net`
  subprotocols. Each IRC line is one WebSocket message (no CRLF on the wire);
  TLS is terminated before the handshake and the byte stream reuses the existing
  framing, rate-limiting, and SASL EXTERNAL path.
- **WEBIRC** — trusted web/IRC gateways (`[[webirc]]` blocks) may rewrite a
  client's apparent host and IP. A gateway must present the shared secret
  (compared in constant time) **and** connect from an allow-listed source
  address; the spoofed IP is re-checked against D-lines. `REHASH`-reloadable.
- **Bot mode** (IRCv3) — user mode `+B`, advertised as `ISUPPORT BOT=B`, shown
  in `WHOIS` (`RPL_WHOISBOT`, 335) and the `WHO` flags, and added as a bare
  `@bot` message tag on a bot's messages. Synced across S2S links.
- **`no-implicit-names`** capability — suppresses the automatic `NAMES` burst on
  `JOIN` (explicit `NAMES` still replies).
- **`draft/pre-away`** capability — accept `AWAY` before registration completes.
- **`draft/extended-isupport`** capability — deliver `RPL_ISUPPORT` during CAP
  negotiation, before `RPL_WELCOME`.
- **`draft/network-icon`** — advertise a network icon URL as the `draft/ICON`
  ISUPPORT token (`server.icon`).
- **SASL reauthentication** — a registered client that negotiated `sasl` may
  re-run `AUTHENTICATE` mid-session to switch to (or add) an account. The new
  login replaces the old on success; a failed attempt leaves the existing login
  untouched (IRCv3 SASL 3.2).
- **Live link management** — operator `CONNECT <name>` dials a configured S2S
  peer at runtime, and `SQUIT <server> [:reason]` tears a directly-linked peer
  (and its subtree) down through the usual netsplit path. A `SQUIT` also stops
  the peer's boot-time auto-dial loop until a `CONNECT` clears it, and the
  auto-dial loops pick up `REHASH`ed link edits (and stop for removed links)
  on their next attempt.
- **Per-command metric histograms** — `/metrics` now exposes
  `ferrixd_command_duration_seconds`, a per-command handler-latency histogram.
  Label cardinality is bounded to the known command verbs plus `other`.
- **TLS reload without restart** — `REHASH` reloads the certificate and key for
  every TLS listener (client, `wss://`, and the S2S link listener) without
  dropping the process or any live connection; a failed reload keeps the
  previous material armed. The outbound-link client TLS is now attached
  unconditionally and rebuilt on every `REHASH`, so operator `CONNECT` works for
  links added after startup and every outbound (re)connect — the auto-dial loop
  included — presents the reloaded certificate instead of the one captured when
  the loop was first spawned.
- **`EXTBAN=~,a` ISUPPORT token** — the account extban (`~a:`, honoured in
  `+b`/`+e`/`+I` since 1.0) is now advertised to clients in `RPL_ISUPPORT`.
- **Plugin hooks for nick and topic changes** — the WASM host gains
  `ferrix_on_nick` and `ferrix_on_topic`, which can observe and veto those
  moderation events on the same fail-open ABI as messages and joins.

The negotiable capability set grows from 26 to 29. `UTF8ONLY` remains enforced
by the UTF-8-validating parser (non-UTF-8 content is never relayed).

## [1.0.0] — 2026-07-16

The first stable release. ferrixd is a from-scratch, memory-safe, IRCv3
IRC server: TLS-first, federated over mutual TLS, with persistent message
history and a sandboxed WebAssembly plugin host.

### Stability promise

From 1.0.0 on, the following are covered by semantic versioning and will not
change incompatibly within the 1.x series:

- the **configuration schema** (`ferrixd.toml`) — new keys may be added with
  defaults, existing keys keep their meaning;
- the **client-facing protocol** — commands, numerics, and the advertised
  capability set (draft capabilities track their upstream specifications and
  may change with them; see [Compatibility](docs/reference/capabilities.md));
- the **CLI** — subcommands and flags;
- the **plugin ABI** (`crates/ferrixd/src/plugin.rs`);
- the **S2S wire protocol** stays compatible across 1.x: frames are extended
  only in backwards-compatible ways, and older forms remain parseable, so
  servers of different 1.x versions interoperate.

The Rust library APIs (`ferrixd`, `ferrix-protocol`) are **not** covered: the
daemon is the product, the crates are its implementation.

### Server

- Full client protocol: registration, channels (`+o +v +i +m +n +s +t +k +l`
  plus `+b`/`+e`/`+I` lists with `~a:` account extbans), messaging, `WHO`
  (mask + WHOX), `WHOIS`, `WHOWAS`, `MONITOR`/`WATCH`, `SILENCE`, `LIST`
  (ELIST filters), `KNOCK`, `MAP`, `HELP`, `STATS`, `LINKS`.
- 26 negotiable IRCv3 capabilities, including `sasl`, `message-tags`,
  `server-time`, `echo-message`, `labeled-response`, `batch`,
  `extended-monitor`, `draft/chathistory`, `draft/multiline`,
  `draft/metadata-2`, `draft/read-marker`, `draft/event-playback`,
  `draft/message-redaction`, `draft/channel-rename` — plus `sts`, advertised
  per connection but not itself negotiable.
- SASL `PLAIN`, `EXTERNAL`, and `SCRAM-SHA-256` over Argon2id-hashed accounts,
  verified in constant time; account self-registration (`REGISTER`).

### Federation

- Authenticated S2S mesh: mutual-TLS certificate-fingerprint pinning plus a
  shared `PASS` token; full state burst on link-up with an end-of-burst marker.
- Multi-hop routing with topology propagation and **loop prevention** (the
  network is enforced as a tree); deterministic nick-collision resolution;
  TS6-style channel-timestamp resolution on netjoin (the older channel wins).
- A **TS6 bridge** (`protocol = "ts6"`) to charybdis-family IRCds (solanum, …).

### Durability & operations

- Message history with `msgid` continuity, backed by SQLite write-behind
  persistence; the queue is drained on graceful shutdown.
- Registered channels retain founder, topic, and modes across restarts.
- `REHASH` reloads accounts, operators, bans, MOTD, and the connection
  password without dropping connections.
- Prometheus `/metrics`, structured tracing, and a load-tested density of
  ~100k concurrent connections per node.

### Security

- Zero `unsafe` code (`unsafe_code = "forbid"` workspace-wide); the parser is
  fuzzed in its own crate and never panics on hostile input.
- TLS is the primary transport; a plaintext listener is loopback-only unless
  explicitly opted into.
- Bounded SendQ, token-bucket rate limits, per-IP connection throttling, ping
  timeouts, K/D/G-lines, and HMAC host cloaking.

[Unreleased]: https://github.com/ferrixd/ferrixd/compare/v1.9.1...HEAD
[1.9.1]: https://github.com/ferrixd/ferrixd/releases/tag/v1.9.1
[1.9.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.9.0
[1.8.2]: https://github.com/ferrixd/ferrixd/releases/tag/v1.8.2
[1.8.1]: https://github.com/ferrixd/ferrixd/releases/tag/v1.8.1
[1.8.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.8.0
[1.7.1]: https://github.com/ferrixd/ferrixd/releases/tag/v1.7.1
[1.7.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.7.0
[1.6.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.6.0
[1.5.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.5.0
[1.4.1]: https://github.com/ferrixd/ferrixd/releases/tag/v1.4.1
[1.4.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.4.0
[1.3.1]: https://github.com/ferrixd/ferrixd/releases/tag/v1.3.1
[1.3.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.3.0
[1.2.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.2.0
[1.1.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.1.0
[1.0.0]: https://github.com/ferrixd/ferrixd/releases/tag/v1.0.0
