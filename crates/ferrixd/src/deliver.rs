//! Per-recipient message delivery with IRCv3 message tags.
//!
//! A propagated event (PRIVMSG, JOIN, QUIT, …) has a fixed body but may carry
//! tags that only *some* recipients have negotiated — `@time` for `server-time`,
//! `@account` for `account-tag`. Rather than serialize once and send the same
//! bytes to everyone, an [`Event`] is rendered per recipient according to their
//! capabilities, with results cached by the tag-relevant cap bits so a large
//! channel still does O(distinct cap profiles) work, not O(members).

use bytes::Bytes;
use smallvec::SmallVec;

use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::Arc;

use crate::cap::{Cap, CapSet};
use crate::state::{ChannelEntry, ClientEntry};
use crate::wire::Line;

/// A server-initiated `netsplit` or `netjoin` batch (IRCv3 batch types):
/// opened lazily for each local connection with `batch` that receives one of
/// its QUITs or JOINs, and closed for all of them at the end.
///
/// Opening, delivery through the batch and closing all happen under one
/// lock, so a batch closed by its safety timer while a JOIN is on its way
/// cannot leave a client with an end before the start, or a tagged JOIN
/// after the end: once closed, events go out plain.
#[derive(Debug)]
pub struct NetBatch {
    /// The batch reference tag.
    pub reference: String,
    kind: &'static str,
    server: String,
    state: parking_lot::Mutex<NetBatchState>,
}

#[derive(Debug, Default)]
struct NetBatchState {
    /// Connection ids the batch was opened on.
    opened: HashSet<u64>,
    /// Those connections, to close the batch on.
    connections: Vec<Arc<ClientEntry>>,
    closed: bool,
}

impl NetBatch {
    /// A `netsplit` (`*.net *.split`) or `netjoin` (`*.net *.join`) batch;
    /// links are hidden, so the server names are the conventional masks.
    #[must_use]
    pub fn new(reference: String, kind: &'static str, server: &str) -> Arc<Self> {
        Arc::new(Self {
            reference,
            kind,
            server: server.to_owned(),
            state: parking_lot::Mutex::new(NetBatchState::default()),
        })
    }

    /// The second parameter of the batch: `*.split` or `*.join`.
    fn tail(&self) -> &'static str {
        if self.kind == "netsplit" {
            "*.split"
        } else {
            "*.join"
        }
    }

    /// Deliver `event` (without a batch tag) to `entry`: inside the batch on
    /// each of its connections that negotiated `batch` (opening it there
    /// first), plain on the others and once the batch is closed. A
    /// multiclient user's connections are judged one by one, since a batch
    /// marker is not a tag that a connection without `batch` could drop.
    pub fn deliver(&self, entry: &Arc<ClientEntry>, event: &Event) {
        let mut state = self.state.lock();
        if state.closed {
            drop(state);
            to_client(entry, event);
            return;
        }
        let batched = event.clone().with_batch(Cap::Batch, self.reference.clone());
        for conn in entry.connections() {
            let caps = conn.own_caps();
            if !caps.has(Cap::Batch) {
                conn.send_direct(event.render_for(caps));
                continue;
            }
            if state.opened.insert(conn.id) {
                state.connections.push(conn.clone());
                conn.send_direct(
                    Line::server(&self.server)
                        .command("BATCH")
                        .param(&format!("+{}", self.reference))
                        .param(self.kind)
                        .param("*.net")
                        .param(self.tail())
                        .build(),
                );
            }
            conn.send_direct(batched.render_for(caps));
        }
    }

    /// Close the batch on every connection it was opened on; later events
    /// are delivered plain.
    pub fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        let connections = std::mem::take(&mut state.connections);
        let line = Line::server(&self.server)
            .command("BATCH")
            .param(&format!("-{}", self.reference))
            .build();
        for conn in connections {
            conn.send_direct(line.clone());
        }
    }
}

thread_local! {
    static NET_BATCH: RefCell<Option<Arc<NetBatch>>> = const { RefCell::new(None) };
}

/// The netsplit batch the current (synchronous) split runs in, if any.
#[must_use]
pub fn current_net_batch() -> Option<Arc<NetBatch>> {
    NET_BATCH.with(|b| b.borrow().clone())
}

/// Run `f` with `batch` as the current netsplit batch.
pub fn with_net_batch<R>(batch: &Arc<NetBatch>, f: impl FnOnce() -> R) -> R {
    let previous = NET_BATCH.with(|b| b.replace(Some(batch.clone())));
    let result = f();
    NET_BATCH.with(|b| *b.borrow_mut() = previous);
    result
}

/// A message whose leading tags — and optionally a body suffix — depend on the
/// recipient's capabilities.
#[derive(Debug, Clone)]
pub struct Event {
    /// The fixed line body: `:source COMMAND params [:trailing]` (no CRLF).
    body: String,
    /// `server-time` value, attached for recipients with that cap.
    time: Option<String>,
    /// `account-tag` value (the source's account), attached for recipients with
    /// that cap.
    account: Option<String>,
    /// `msgid` value, attached for recipients with `message-tags`.
    msgid: Option<String>,
    /// Client-only tags to forward verbatim (already `key=value;key2` form, no
    /// leading `@`), shown to recipients with `message-tags` — used by `TAGMSG`.
    client_tags: Option<String>,
    /// A body suffix appended only for recipients that have a given cap (used by
    /// `extended-join`: ` <account> :<realname>`).
    suffix: Option<(Cap, String)>,
    /// A `batch` reference attached only for recipients holding a given cap —
    /// `draft/multiline` clients see the lines grouped in a batch, everyone else
    /// gets plain messages (the spec's fallback).
    batch: Option<(Cap, String)>,
    /// With `batch` set: the client tags shown *instead of* `client_tags` to
    /// recipients without the batch's capability (multiline fallback).
    fallback_tags: Option<String>,
    /// IRCv3 bot-mode: when the source is a bot (`+B`), a bare `@bot` tag is
    /// added for recipients with `message-tags`.
    bot: bool,
    /// IRCv3 `draft/oper-tag`: when the source is an IRC operator, a bare
    /// `@draft/oper` tag is added for recipients with that capability.
    oper: bool,
}

impl Event {
    /// Create an event from a rendered body (see [`crate::wire::Line::body`]).
    #[must_use]
    pub fn new(body: String) -> Self {
        Self {
            body,
            time: None,
            account: None,
            msgid: None,
            client_tags: None,
            suffix: None,
            batch: None,
            fallback_tags: None,
            bot: false,
            oper: false,
        }
    }

    /// Mark this event as originating from a bot (`+B`), so a bare `@bot` tag is
    /// shown to recipients with `message-tags`.
    #[must_use]
    pub fn with_bot(mut self, bot: bool) -> Self {
        self.bot = bot;
        self
    }

    /// Mark this event as sent by an IRC operator (`draft/oper-tag`).
    #[must_use]
    pub fn with_oper(mut self, oper: bool) -> Self {
        self.oper = oper;
        self
    }

    /// Group this event into `reference` for recipients that have `cap`.
    #[must_use]
    pub fn with_batch(mut self, cap: Cap, reference: String) -> Self {
        self.batch = Some((cap, reference));
        self
    }

    /// With a batch: the client tags recipients outside the batch see.
    #[must_use]
    pub fn with_fallback_tags(mut self, tags: Option<String>) -> Self {
        self.fallback_tags = tags;
        self
    }

    /// Attach client-only tags (shown to `message-tags` recipients).
    #[must_use]
    pub fn with_client_tags(mut self, tags: String) -> Self {
        self.client_tags = Some(tags);
        self
    }

    /// Attach a `msgid` (shown to `message-tags` recipients).
    #[must_use]
    pub fn with_msgid(mut self, msgid: String) -> Self {
        self.msgid = Some(msgid);
        self
    }

    /// Attach a `server-time` timestamp (shown to `server-time` recipients).
    #[must_use]
    pub fn with_time(mut self, time: String) -> Self {
        self.time = Some(time);
        self
    }

    /// Attach the source's account name (shown to `account-tag` recipients).
    #[must_use]
    pub fn with_account(mut self, account: Option<String>) -> Self {
        self.account = account;
        self
    }

    /// Append `suffix` to the body for recipients that have `cap`.
    #[must_use]
    pub fn with_suffix(mut self, cap: Cap, suffix: String) -> Self {
        self.suffix = Some((cap, suffix));
        self
    }

    /// The cap bits that affect this event's rendered form.
    fn variant_mask(&self) -> u64 {
        let mut mask = 0;
        if self.time.is_some() {
            mask |= Cap::ServerTime.bit();
        }
        if self.account.is_some() {
            mask |= Cap::AccountTag.bit();
        }
        if self.msgid.is_some()
            || self.client_tags.is_some()
            || self.fallback_tags.is_some()
            || self.bot
        {
            mask |= Cap::MessageTags.bit();
        }
        if self.oper {
            mask |= Cap::OperTag.bit();
        }
        if let Some((cap, _)) = &self.suffix {
            mask |= cap.bit();
        }
        if let Some((cap, _)) = &self.batch {
            // `admits` reads `batch` alongside `draft/multiline`.
            mask |= cap.bit() | Cap::Batch.bit();
        }
        mask
    }

    /// Render the line for a recipient with the given capabilities.
    #[must_use]
    pub fn render_for(&self, caps: CapSet) -> Bytes {
        let mut out = String::with_capacity(self.body.len() + 64);
        let mut wrote_tag = false;
        let sep = |out: &mut String, wrote: &mut bool| {
            out.push(if *wrote { ';' } else { '@' });
            *wrote = true;
        };
        // A line of a batch: recipients with the batch's capability see the
        // batch tag and the line's own tags (the msgid is on the batch start);
        // the others get it as a plain message with the fallback tags.
        let in_batch = self
            .batch
            .as_ref()
            .is_some_and(|(cap, _)| caps.admits(*cap));
        if let Some((_, reference)) = &self.batch
            && in_batch
        {
            sep(&mut out, &mut wrote_tag);
            out.push_str("batch=");
            out.push_str(reference);
        }
        let client_tags = if self.batch.is_some() && !in_batch {
            &self.fallback_tags
        } else {
            &self.client_tags
        };
        if let Some(tags) = client_tags {
            if caps.has(Cap::MessageTags) {
                sep(&mut out, &mut wrote_tag);
                out.push_str(tags);
            } else if in_batch && tags.split(';').any(|tag| tag == "draft/multiline-concat") {
                // Part of the multiline framing, not a client tag: a batch
                // reader gets it without message-tags too, as on replay.
                sep(&mut out, &mut wrote_tag);
                out.push_str("draft/multiline-concat");
            }
        }
        if let Some(time) = &self.time
            && caps.has(Cap::ServerTime)
        {
            sep(&mut out, &mut wrote_tag);
            out.push_str("time=");
            out.push_str(time);
        }
        if let Some(msgid) = &self.msgid
            && caps.has(Cap::MessageTags)
            && !in_batch
        {
            sep(&mut out, &mut wrote_tag);
            out.push_str("msgid=");
            out.push_str(msgid);
        }
        if let Some(account) = &self.account
            && caps.has(Cap::AccountTag)
        {
            sep(&mut out, &mut wrote_tag);
            out.push_str("account=");
            out.push_str(account);
        }
        if self.bot && caps.has(Cap::MessageTags) {
            sep(&mut out, &mut wrote_tag);
            out.push_str("bot");
        }
        if self.oper && caps.has(Cap::OperTag) {
            sep(&mut out, &mut wrote_tag);
            out.push_str("draft/oper");
        }
        if wrote_tag {
            out.push(' ');
        }
        out.push_str(&self.body);
        if let Some((cap, suffix)) = &self.suffix
            && caps.has(*cap)
        {
            out.push_str(suffix);
        }
        out.push_str("\r\n");
        Bytes::from(out)
    }
}

/// Deliver an event to a single client, tailored to its capabilities.
pub fn to_client(entry: &ClientEntry, event: &Event) {
    if entry.has_attached() {
        to_connections(entry, event, None);
    } else {
        entry.send(event.render_for(entry.caps()));
    }
}

/// [`to_client`], only to the user's connections that negotiated `required`
/// themselves: of a multiclient user, a device without it gets nothing,
/// even when another one has it.
pub fn to_client_capped(entry: &ClientEntry, event: &Event, required: Cap) {
    to_connections(entry, event, Some(required));
}

/// Render `event` for each of the user's connections with the capabilities
/// that connection negotiated, and queue it there (if it has `required`).
/// A multiclient user's line is not rendered once for the union of its
/// devices' caps: what a cap decides beyond a tag (a `batch` reference, the
/// multiline fallback tags, an `extended-join` suffix, whether the line is
/// sent at all) must follow each device's own caps.
fn to_connections(entry: &ClientEntry, event: &Event, required: Option<Cap>) {
    let mask = event.variant_mask() | required.map_or(0, |cap| cap.bit() | Cap::Batch.bit());
    let mut cache: SmallVec<[(u64, Bytes); 2]> = SmallVec::new();
    entry.for_each_connection(|conn| {
        let caps = conn.own_caps();
        if required.is_some_and(|cap| !caps.admits(cap)) {
            return;
        }
        let key = caps.masked(mask).bits();
        let bytes = match cache.iter().find(|(k, _)| *k == key) {
            Some((_, bytes)) => bytes.clone(),
            None => {
                let bytes = event.render_for(caps);
                cache.push((key, bytes.clone()));
                bytes
            }
        };
        conn.send_direct(bytes);
    });
}

/// Deliver an event to every member of a channel, optionally skipping one
/// client id. Results are cached by the variant-relevant cap bits.
pub fn to_channel(channel: &ChannelEntry, event: &Event, except: Option<u64>) {
    to_channel_filtered(channel, event, except, None, None);
}

/// Like [`to_channel`], but only to members that have `required` (used by
/// `away-notify`, `account-notify`, `chghost`, `invite-notify`).
pub fn to_channel_capped(
    channel: &ChannelEntry,
    event: &Event,
    required: Cap,
    except: Option<u64>,
) {
    to_channel_filtered(channel, event, except, Some(required), None);
}

/// Like [`to_channel`], but only to members holding a channel status: ops for
/// `op_only`, ops or voiced otherwise (STATUSMSG `@#chan` / `+#chan`).
pub fn to_channel_status(
    channel: &ChannelEntry,
    event: &Event,
    op_only: bool,
    except: Option<u64>,
) {
    to_channel_filtered(channel, event, except, None, Some(op_only));
}

/// [`to_channel_capped`] limited to a STATUSMSG audience (`status`, see
/// [`to_channel_status`]) when there is one: the frames and blank lines of a
/// `draft/multiline` batch to `@#chan` reach only the members its lines do.
pub fn to_channel_capped_status(
    channel: &ChannelEntry,
    event: &Event,
    required: Cap,
    status: Option<bool>,
    except: Option<u64>,
) {
    to_channel_filtered(channel, event, except, Some(required), status);
}

fn to_channel_filtered(
    channel: &ChannelEntry,
    event: &Event,
    except: Option<u64>,
    required: Option<Cap>,
    status: Option<bool>,
) {
    let mask = event.variant_mask();
    let data = channel.data.lock();
    // Cache rendered bytes per distinct cap-profile. A channel typically has
    // only a handful of distinct profiles, so a small linear-scanned vector
    // beats a HashMap here — no hashing and no heap allocation in the common
    // case (this sits directly on the message fan-out path).
    let mut cache: SmallVec<[(u64, Bytes); 4]> = SmallVec::new();
    for member in data.members.values() {
        if Some(member.entry.id) == except {
            continue;
        }
        let caps = member.entry.caps();
        if required.is_some_and(|cap| !caps.admits(cap)) {
            continue;
        }
        if let Some(op_only) = status
            && !member.prefix.op
            && (op_only || !member.prefix.voice)
        {
            continue;
        }
        // A multiclient member: each device as it negotiated.
        if member.entry.has_attached() {
            to_connections(&member.entry, event, required);
            continue;
        }
        let key = caps.masked(mask).bits();
        let bytes = match cache.iter().find(|(k, _)| *k == key) {
            Some((_, bytes)) => bytes.clone(),
            None => {
                let bytes = event.render_for(caps);
                cache.push((key, bytes.clone()));
                bytes
            }
        };
        member.entry.send(bytes);
    }
}

/// Reduce an already-rendered line's IRCv3 tags to those a connection with
/// `caps` negotiated (multiclient fan-out: the user's line is rendered once
/// for the union of its connections' caps, then trimmed per connection).
#[must_use]
pub fn filter_tags(line: &Bytes, caps: CapSet) -> Bytes {
    let Some(rest) = line.strip_prefix(b"@") else {
        return line.clone();
    };
    let Some(space) = rest.iter().position(|b| *b == b' ') else {
        return line.clone();
    };
    let (tags, body) = (&rest[..space], &rest[space + 1..]);
    let allowed = |key: &[u8]| -> bool {
        match key {
            b"time" => caps.has(Cap::ServerTime),
            b"account" => caps.has(Cap::AccountTag),
            b"batch" => caps.has(Cap::Batch),
            b"label" => caps.has(Cap::LabeledResponse),
            b"draft/oper" => caps.has(Cap::OperTag),
            _ => caps.has(Cap::MessageTags),
        }
    };
    let kept: Vec<&[u8]> = tags
        .split(|b| *b == b';')
        .filter(|tag| {
            let key = tag.split(|b| *b == b'=').next().unwrap_or(tag);
            allowed(key)
        })
        .collect();
    if kept.len() == tags.split(|b| *b == b';').count() {
        return line.clone();
    }
    let mut out = Vec::with_capacity(line.len());
    if !kept.is_empty() {
        out.push(b'@');
        out.extend_from_slice(&kept.join(&b';'));
        out.push(b' ');
    }
    out.extend_from_slice(body);
    Bytes::from(out)
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    #[test]
    fn the_oper_tag_follows_its_own_cap() {
        let line = Bytes::from_static(b"@draft/oper;msgid=1 :n!u@h PRIVMSG #c :hi\r\n");
        let mut oper_only = CapSet::default();
        oper_only.insert(Cap::OperTag);
        assert_eq!(
            filter_tags(&line, oper_only),
            Bytes::from_static(b"@draft/oper :n!u@h PRIVMSG #c :hi\r\n")
        );
        let mut tags_only = CapSet::default();
        tags_only.insert(Cap::MessageTags);
        assert_eq!(
            filter_tags(&line, tags_only),
            Bytes::from_static(b"@msgid=1 :n!u@h PRIVMSG #c :hi\r\n")
        );
    }

    #[test]
    fn a_batch_reader_gets_the_concat_marker_without_message_tags() {
        let event = Event::new(":n!u@h PRIVMSG #c :piece".to_owned())
            .with_batch(Cap::Multiline, "r".to_owned())
            .with_client_tags("+x=1;draft/multiline-concat".to_owned());
        let mut reader = CapSet::empty();
        reader.insert(Cap::Batch);
        reader.insert(Cap::Multiline);
        assert_eq!(
            &event.render_for(reader)[..],
            b"@batch=r;draft/multiline-concat :n!u@h PRIVMSG #c :piece\r\n"
        );
        let mut tagged = reader;
        tagged.insert(Cap::MessageTags);
        assert_eq!(
            &event.render_for(tagged)[..],
            b"@batch=r;+x=1;draft/multiline-concat :n!u@h PRIVMSG #c :piece\r\n"
        );
        // Outside the batch the piece is a line of its own: no marker.
        assert_eq!(
            &event.render_for(CapSet::empty())[..],
            b":n!u@h PRIVMSG #c :piece\r\n"
        );
    }

    #[test]
    fn tags_are_trimmed_to_the_connection_caps() {
        let line = Bytes::from_static(
            b"@time=2026-01-01T00:00:00.000Z;msgid=1;account=a :n!u@h PRIVMSG #c :hi\r\n",
        );
        let none = filter_tags(&line, CapSet::empty());
        assert_eq!(&none[..], b":n!u@h PRIVMSG #c :hi\r\n");
        let mut time_only = CapSet::empty();
        time_only.insert(Cap::ServerTime);
        let trimmed = filter_tags(&line, time_only);
        assert_eq!(
            &trimmed[..],
            b"@time=2026-01-01T00:00:00.000Z :n!u@h PRIVMSG #c :hi\r\n"
        );
        let plain = Bytes::from_static(b":n!u@h PRIVMSG #c :hi\r\n");
        assert_eq!(filter_tags(&plain, time_only), plain);
    }
}
