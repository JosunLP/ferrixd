//! `SEARCH` — server-side message search (`soju.im/search`).
//!
//! `SEARCH <attrs>` where `attrs` is a message-tags-style list
//! (`in=#chan;from=nick;after=<time>;before=<time>;text=words;limit=n`).
//! Results come back oldest-first in a `soju.im/search` batch, rendered like
//! history playback. A search only ever covers the channels the caller is in
//! and its own direct-message conversations; see [`crate::search`].

use super::*;
use crate::search::Query;

impl Session {
    pub(super) fn cmd_search(&mut self, params: &[&str]) {
        let Some(index) = self.server.search_index().cloned() else {
            self.numeric(ERR_UNKNOWNCOMMAND, &["SEARCH"], Some("Unknown command"));
            return;
        };
        let Some(&attrs) = params.first() else {
            self.fail(
                "SEARCH",
                "NEED_MORE_PARAMS",
                &[],
                "Missing search attributes",
            );
            return;
        };

        let my_channels = self.entry.data.lock().channels.clone();
        // Direct messages are filed by identity (account, else nick).
        let my_identity = self.server.dm_identity(&self.entry.nick());
        let mut query = Query {
            limit: index.max_results(),
            ..Query::default()
        };
        let mut target: Option<String> = None;
        for part in attrs.split(';').filter(|p| !p.is_empty()) {
            let (key, raw) = part.split_once('=').unwrap_or((part, ""));
            let value = ferrix_protocol::tags::unescape_value(raw).into_owned();
            let parsed = match key {
                "in" => {
                    target = Some(value);
                    true
                }
                "from" => {
                    query.from = Some(value);
                    true
                }
                "text" => {
                    query.text = Some(value);
                    true
                }
                "after" => state::parse_server_time(&value)
                    .map(|t| query.after_ms = Some(t))
                    .is_some(),
                "before" => state::parse_server_time(&value)
                    .map(|t| query.before_ms = Some(t))
                    .is_some(),
                "limit" => value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .map(|n| query.limit = n.min(index.max_results()))
                    .is_some(),
                _ => false,
            };
            if !parsed {
                self.fail(
                    "SEARCH",
                    "INVALID_PARAMS",
                    &[key],
                    "Invalid search attribute",
                );
                return;
            }
        }

        match target {
            Some(name) if self.server.is_channel(&name) => {
                let folded = self.server.fold(&name);
                if !my_channels.contains(&folded) {
                    self.fail(
                        "SEARCH",
                        "INVALID_PARAMS",
                        &["in", &name],
                        "You are not on that channel",
                    );
                    return;
                }
                query.targets = vec![folded];
            }
            Some(nick) => {
                query.targets = vec![crate::history::pair_key(
                    &my_identity,
                    &self.server.dm_identity_lookup(&nick),
                )];
            }
            None => {
                query.targets = my_channels.into_iter().collect();
                query.dm_party = Some(my_identity);
            }
        }

        // Rows an earlier, unregistered channel of the same name left behind
        // are being deleted; until that commits, they are not this one's.
        for folded in query.targets.clone() {
            if self.server.is_channel(&folded)
                && !self.server.is_channel_registered(&folded)
                && let Some(channel) = self.server.find_channel(&folded)
            {
                let since = channel.data.lock().lifetime_ms;
                query.not_before.push((folded, since));
            }
        }
        let results = match index.search(&query) {
            Ok(results) => results,
            Err(err) => {
                tracing::warn!(%err, "message search failed");
                self.fail("SEARCH", "INTERNAL_ERROR", &[], "Search failed");
                return;
            }
        };

        let caps = self.caps();
        let use_batch = caps.has(Cap::Batch);
        let reference = self.server.history.next_msgid();
        if use_batch {
            self.send(
                Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("+{reference}"))
                    .param("soju.im/search"),
            );
        }
        for message in &results {
            self.send_bytes(render_stored(
                message,
                caps,
                use_batch.then_some(reference.as_str()),
            ));
        }
        if use_batch {
            self.send(
                Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("-{reference}")),
            );
        }
    }
}
