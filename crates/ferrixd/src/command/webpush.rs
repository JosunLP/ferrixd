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
        // The endpoint is echoed as a middle parameter: it must be one token.
        let echoed = if endpoint.is_empty() || endpoint.starts_with(':') || endpoint.contains(' ') {
            "*"
        } else {
            endpoint
        };
        let arity = match sub.as_str() {
            "REGISTER" => 3,
            "UNREGISTER" => 2,
            _ => {
                self.fail(
                    "WEBPUSH",
                    "INVALID_PARAMS",
                    &[if sub.is_empty() { "*" } else { &sub }, echoed],
                    "Unknown WEBPUSH subcommand",
                );
                return;
            }
        };
        if params.len() != arity || echoed == "*" {
            self.fail(
                "WEBPUSH",
                "INVALID_PARAMS",
                &[&sub, echoed],
                "Wrong number of parameters or malformed endpoint",
            );
            return;
        }
        let Some(account) = self.account().map(|a| self.server.fold(&a)) else {
            self.fail(
                "WEBPUSH",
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
                    Err(RegisterError::Invalid) => self.fail(
                        "WEBPUSH",
                        "INVALID_PARAMS",
                        &["REGISTER", endpoint],
                        "The endpoint must be an https:// URL and the keys p256dh (a P-256 point) and auth (base64url)",
                    ),
                    Err(RegisterError::TooMany) => self.fail(
                        "WEBPUSH",
                        "MAX_REGISTRATIONS",
                        &["REGISTER", endpoint],
                        "Too many push subscriptions for this account",
                    ),
                    Err(RegisterError::NoAccount) => self.fail(
                        "WEBPUSH",
                        "ACCOUNT_REQUIRED",
                        &["REGISTER", endpoint],
                        "You must be logged in to receive push notifications",
                    ),
                    Err(RegisterError::Storage) => self.fail(
                        "WEBPUSH",
                        "INTERNAL_ERROR",
                        &["REGISTER", endpoint],
                        "The subscription could not be stored; try again later",
                    ),
                }
            }
            _ => match self.server.unregister_push(&account, endpoint) {
                Ok(()) => self.webpush_reply("UNREGISTER", endpoint),
                Err(err) => {
                    tracing::warn!(%err, %account, "webpush: deleting a push subscription failed");
                    self.fail(
                        "WEBPUSH",
                        "INTERNAL_ERROR",
                        &["UNREGISTER", endpoint],
                        "The subscription could not be removed; try again later",
                    );
                }
            },
        }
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
