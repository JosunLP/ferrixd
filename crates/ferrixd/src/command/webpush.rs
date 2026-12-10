//! `WEBPUSH` — Web Push subscriptions (`draft/webpush`, `soju.im/webpush`).
//!
//! - `WEBPUSH REGISTER <endpoint> <keys>` — register (or renew) this
//!   account's push subscription; `<keys>` is `p256dh=…;auth=…` (base64url).
//!   Answered with `WEBPUSH REGISTER <endpoint>`.
//! - `WEBPUSH UNREGISTER <endpoint>` — remove it (silently succeeds for an
//!   unknown endpoint); echoed back.
//!
//! Errors are standard replies: `FAIL WEBPUSH INVALID_PARAMS`,
//! `MAX_REGISTRATIONS`, `ACCOUNT_REQUIRED` and `INTERNAL_ERROR` (the change
//! could not be stored; nothing changed), each with the subcommand and
//! endpoint as context. See [`crate::webpush`].

use super::*;
use crate::webpush::RegisterError;

impl Session {
    pub(super) fn cmd_webpush(&mut self, params: &[&str]) {
        if !self.server.cap_available(Cap::WebPush) {
            self.numeric(ERR_UNKNOWNCOMMAND, &["WEBPUSH"], Some("Unknown command"));
            return;
        }
        let sub = params
            .first()
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_default();
        let endpoint = params.get(1).copied().unwrap_or("*");
        // Echoed as middle parameters: each must be one token.
        let token = |p: &str| !p.is_empty() && !p.starts_with(':') && !p.contains(' ');
        // An endpoint whose echo would not fit a reply line cannot be a
        // subscription either: the confirmation must carry it whole.
        let fits = endpoint.len() <= self.max_echoed_endpoint();
        let echoed = if token(endpoint) && fits {
            endpoint
        } else {
            "*"
        };
        let arity = match sub.as_str() {
            "REGISTER" => 3,
            "UNREGISTER" => 2,
            _ => {
                self.webpush_fail(
                    "INVALID_PARAMS",
                    &[
                        if token(&sub) && sub.len() <= 32 {
                            &sub
                        } else {
                            "*"
                        },
                        echoed,
                    ],
                    "Unknown WEBPUSH subcommand",
                );
                return;
            }
        };
        if params.len() != arity || echoed == "*" {
            self.webpush_fail(
                "INVALID_PARAMS",
                &[&sub, echoed],
                "Wrong number of parameters or malformed endpoint",
            );
            return;
        }
        let Some(account) = self.account().map(|a| self.server.fold(&a)) else {
            self.webpush_fail(
                "ACCOUNT_REQUIRED",
                &[&sub, endpoint],
                "You must be logged in to receive push notifications",
            );
            return;
        };
        match sub.as_str() {
            "REGISTER" => {
                let keys = params.get(2).copied().unwrap_or_default();
                match self.server.register_push(&self.entry, endpoint, keys) {
                    Ok(account) => {
                        tracing::info!(event = "webpush.register", %account, "push subscription registered");
                        self.webpush_reply("REGISTER", endpoint);
                    }
                    Err(RegisterError::Invalid) => self.webpush_fail(
                        "INVALID_PARAMS",
                        &["REGISTER", endpoint],
                        "The endpoint must be an https:// URL and the keys p256dh (a P-256 point) and auth (base64url)",
                    ),
                    Err(RegisterError::TooMany) => self.webpush_fail(
                        "MAX_REGISTRATIONS",
                        &["REGISTER", endpoint],
                        "Too many push subscriptions for this account",
                    ),
                    Err(RegisterError::NoAccount) => self.webpush_fail(
                        "ACCOUNT_REQUIRED",
                        &["REGISTER", endpoint],
                        "You must be logged in to receive push notifications",
                    ),
                    Err(RegisterError::Storage) => self.webpush_fail(
                        "INTERNAL_ERROR",
                        &["REGISTER", endpoint],
                        "The subscription could not be stored; try again later",
                    ),
                }
            }
            _ => match self.server.unregister_push(&self.entry, endpoint) {
                Ok(true) => self.webpush_reply("UNREGISTER", endpoint),
                Ok(false) => self.webpush_fail(
                    "ACCOUNT_REQUIRED",
                    &["UNREGISTER", endpoint],
                    "You must be logged in to receive push notifications",
                ),
                Err(err) => {
                    tracing::warn!(%err, %account, "webpush: deleting a push subscription failed");
                    self.webpush_fail(
                        "INTERNAL_ERROR",
                        &["UNREGISTER", endpoint],
                        "The subscription could not be removed; try again later",
                    );
                }
            },
        }
    }

    /// The longest endpoint every reply can carry within the 512-byte line
    /// (CRLF included): the longest is
    /// `:<server> FAIL WEBPUSH MAX_REGISTRATIONS UNREGISTER <endpoint> :<text>`
    /// with at least a word of description.
    fn max_echoed_endpoint(&self) -> usize {
        512usize.saturating_sub(
            1 + self.server_name().len()
                + " FAIL WEBPUSH MAX_REGISTRATIONS UNREGISTER ".len()
                + " :".len()
                + 16
                + 2,
        )
    }

    /// `FAIL WEBPUSH <code> <sub> <endpoint> :<text>`, the description cut
    /// to what is left of the 512-byte line; the context is never altered.
    fn webpush_fail(&self, code: &str, context: &[&str], text: &str) {
        let fixed = 1
            + self.server_name().len()
            + " FAIL WEBPUSH ".len()
            + code.len()
            + context.iter().map(|c| c.len() + 1).sum::<usize>()
            + " :".len()
            + 2;
        let room = 512usize.saturating_sub(fixed).max(1);
        let mut end = text.len().min(room);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let text = if end == 0 { "-" } else { &text[..end] };
        self.fail("WEBPUSH", code, context, text);
    }

    fn webpush_reply(&self, verb: &str, endpoint: &str) {
        self.send(
            Line::server(self.server_name())
                .command("WEBPUSH")
                .param(verb)
                .param(endpoint),
        );
    }
}
