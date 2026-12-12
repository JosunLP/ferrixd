//! The admin dashboard backend (`[admin]`): a small authenticated JSON API
//! over [`crate::control::execute`] plus the dashboard's static files.
//!
//! - Login with IRC operator credentials (`[[operators]]`) at
//!   `POST /api/login`; the session lives in an `HttpOnly`,
//!   `SameSite=Strict` cookie (`Secure` with TLS). The operator block's
//!   `hosts` restriction applies; failed logins count towards the shared
//!   throttle ([`crate::authlimit`]), which locks the source network out.
//! - Every state-changing request must carry `X-Ferrixd-Admin: 1`: a custom
//!   header cannot be sent cross-site without a CORS preflight, which this
//!   API never grants — together with `SameSite=Strict` that rules out CSRF.
//! - Login and `GET /api/session` return a non-secret `session` id; a change
//!   that sends it back as `X-Ferrixd-Session` is refused (409) when the
//!   cookie now belongs to another session (a login in another tab).
//! - The listener is loopback-only unless `tls = true`.
//!
//! | Route | |
//! | --- | --- |
//! | `POST /api/login` `{"name","password"}` | start a session |
//! | `POST /api/logout` | end it |
//! | `GET /api/session` | who is logged in |
//! | `GET /api/overview` | status, settings, per-command latency |
//! | `POST /api/control` `{"cmd","args":[…]}` | any `ferrixd ctl` operation |

use std::path::PathBuf;
use std::sync::Arc;

use dashmap::DashMap;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::httpd::{BoxFuture, Request, Response, Service};
use crate::state::Server;

/// Most dashboard sessions open at once.
const MAX_SESSIONS: usize = 1024;
/// The session cookie.
const COOKIE: &str = "ferrixd_admin";
/// Largest accepted API body.
const MAX_BODY: usize = 64 * 1024;

#[derive(Debug, Clone)]
struct AdminSession {
    name: String,
    /// The operator's password hash at login: a removed operator or a
    /// changed password (REHASH) ends the session.
    password_hash: Option<String>,
    /// The address the session logged in from: a session the operator's
    /// current `hosts` would no longer admit does not hold a place.
    login_ip: String,
    expires_ms: u64,
}

/// The admin application.
#[derive(Debug)]
pub struct AdminService {
    server: Arc<Server>,
    root: PathBuf,
    secure: bool,
    session_ms: u64,
    /// The web client's address (`[web]` with `client = true`), for the
    /// dashboard's link to it.
    web_client: Option<String>,
    sessions: DashMap<String, AdminSession>,
    /// Serialises the session cap check with the insertion it admits.
    admission: parking_lot::Mutex<()>,
}

impl AdminService {
    /// Build the application.
    #[must_use]
    pub fn new(
        server: Arc<Server>,
        root: PathBuf,
        secure: bool,
        session_secs: u64,
        web_client: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            server,
            root,
            secure,
            session_ms: session_secs.max(60).saturating_mul(1000),
            web_client,
            sessions: DashMap::new(),
            admission: parking_lot::Mutex::new(()),
        })
    }

    /// Whether `session` still stands: unexpired, and its operator still
    /// exists with the password it logged in with.
    fn still_valid(&self, session: &AdminSession, now: u64) -> bool {
        session.expires_ms > now
            && self.server.opers.exists(&session.name)
            && self.server.opers.password_hash(&session.name) == session.password_hash
            && self.server.oper_host_allowed(
                &session.name,
                &format!("*!*@{}", session.login_ip),
                &session.login_ip,
            )
    }

    /// The session behind the request's cookie.
    fn session(&self, request: &Request) -> Option<AdminSession> {
        let token = request.cookie(COOKIE)?;
        let now = crate::state::now_millis();
        let session = self.sessions.get(token)?.clone();
        // The operator's `hosts` as configured now (a REHASH may have
        // narrowed them since the login).
        let peer_ip = request.peer.ip().to_string();
        let host_ok =
            self.server
                .oper_host_allowed(&session.name, &format!("*!*@{peer_ip}"), &peer_ip);
        if !host_ok {
            return None;
        }
        if !self.still_valid(&session, now) {
            self.sessions.remove(token);
            return None;
        }
        Some(session)
    }

    fn cookie(&self, token: &str, max_age_secs: u64) -> String {
        format!(
            "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}{}",
            if self.secure { "; Secure" } else { "" }
        )
    }

    async fn route(self: Arc<Self>, request: Request) -> Response {
        let response = if request.path.starts_with("/api/") {
            self.api(request).await
        } else if matches!(request.method.as_str(), "GET" | "HEAD") {
            let path = if request.path == "/" {
                "/admin.html"
            } else {
                request.path.as_str()
            };
            crate::httpd::static_file(&self.root, path, "admin.html", Some("admin.html"))
                .await
                .unwrap_or_else(|| Response::text(404, "not found"))
        } else {
            Response::text(405, "method not allowed")
        };
        security_headers(response)
    }

    async fn api(&self, request: Request) -> Response {
        let state_changing = request.method != "GET" && request.method != "HEAD";
        if state_changing && request.header("x-ferrixd-admin") != Some("1") {
            return Response::json(403, &json!({"error": "missing X-Ferrixd-Admin header"}));
        }
        if request.path == "/api/login" && request.method == "POST" {
            return self.login(&request);
        }
        // Logging out needs no valid session: a cookie whose host is no
        // longer allowed can still be ended.
        if request.path == "/api/logout" && request.method == "POST" {
            // A tab ends only the session it was shown: if another tab
            // logged in meanwhile, that newer session stays.
            if let Some(token) = request.cookie(COOKIE) {
                if request
                    .header("x-ferrixd-session")
                    .is_some_and(|claimed| claimed != session_id(token))
                {
                    return Response::json(
                        409,
                        &json!({"error": "the session changed in another tab; reload the dashboard"}),
                    );
                }
                self.sessions.remove(token);
            }
            // No cookie deletion: if another tab logged in while this
            // request was on its way, the browser already holds that newer
            // cookie, and clearing it would log that tab out. The ended
            // session's cookie is simply invalid now; the next login
            // replaces it.
            return Response::json(200, &json!({"ok": true}));
        }
        let Some(session) = self.session(&request) else {
            return Response::json(401, &json!({"error": "not logged in"}));
        };
        let current = request.cookie(COOKIE).map(session_id).unwrap_or_default();
        // A dashboard names the session it acts for: if another tab of the
        // browser logged in meanwhile (the cookie is shared), its requests
        // must not run as that other session.
        if state_changing
            && let Some(claimed) = request.header("x-ferrixd-session")
            && claimed != current
        {
            return Response::json(
                409,
                &json!({"error": "the session changed in another tab; reload the dashboard"}),
            );
        }
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/api/session") => Response::json(
                200,
                &json!({"name": session.name, "web_client": self.web_client, "session": current}),
            ),
            ("GET", "/api/overview") => Response::json(200, &self.overview()),
            ("POST", "/api/control") => self.control(&request, &session).await,
            _ => Response::json(404, &json!({"error": "no such endpoint"})),
        }
    }

    fn login(&self, request: &Request) -> Response {
        let ip = request.peer.ip();
        // The attempt holds its place in the failure window while the
        // password is checked, so parallel requests cannot overrun it.
        let Some(attempt) = self.server.auth_throttle.begin(ip) else {
            return Response::json(429, &json!({"error": "too many failed logins, try later"}));
        };
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let (Some(name), Some(password)) = (body["name"].as_str(), body["password"].as_str())
        else {
            attempt.passed();
            return Response::json(400, &json!({"error": "name and password required"}));
        };
        // The operator block's host restriction applies here as it does to
        // `OPER`: the dashboard only knows the peer address, so a mask that
        // names a nick or user cannot match and the login is refused.
        let peer_ip = ip.to_string();
        if !self
            .server
            .oper_host_allowed(name, &format!("*!*@{peer_ip}"), &peer_ip)
        {
            drop(attempt);
            warn!(event = "admin.login_failed", peer = %request.peer, name = %name.escape_debug(), "admin login from a host outside the operator's allowlist");
            return Response::json(401, &json!({"error": "invalid credentials"}));
        }
        let opers = &self.server.opers;
        // The hash the password is checked against is the one the session
        // keeps: a REHASH that changes it meanwhile leaves no valid session.
        let checked_hash = opers.password_hash(name);
        let Ok(checked) = crate::authlimit::blocking(|| opers.verify_password(name, password))
        else {
            // Too many password checks at once: not a failed login.
            attempt.passed();
            return Response::json(503, &json!({"error": "busy, try again shortly"}));
        };
        if checked.is_err() || opers.password_hash(name) != checked_hash {
            drop(attempt);
            warn!(event = "admin.login_failed", peer = %request.peer, name = %name.escape_debug(), "failed admin login");
            return Response::json(401, &json!({"error": "invalid credentials"}));
        }
        attempt.passed();
        // A REHASH while the password was checked may have taken this host
        // off the operator's allowlist.
        if !self
            .server
            .oper_host_allowed(name, &format!("*!*@{peer_ip}"), &peer_ip)
        {
            warn!(event = "admin.login_failed", peer = %request.peer, name = %name.escape_debug(), "admin login from a host outside the operator's allowlist");
            return Response::json(401, &json!({"error": "invalid credentials"}));
        }
        let Some(token) = random_token() else {
            return Response::json(503, &json!({"error": "no entropy for a session token"}));
        };
        // Pruning, the cap check and the insertion happen under one lock, so
        // parallel logins cannot overrun the cap; sessions a password change
        // or a removed operator invalidated do not hold a place.
        let _admission = self.admission.lock();
        let now = crate::state::now_millis();
        self.sessions.retain(|_, s| self.still_valid(s, now));
        // A login from a browser that already holds a valid session of the
        // same operator replaces it (the cookie is overwritten below): its
        // place is the one the new session takes.
        let replaced = request
            .cookie(COOKIE)
            // The same operator however the name was spelled (operator
            // names fold like account names).
            .filter(|old| {
                self.sessions
                    .get(*old)
                    .is_some_and(|s| self.server.fold(&s.name) == self.server.fold(name))
            })
            .map(str::to_owned);
        if self
            .sessions
            .len()
            .saturating_sub(usize::from(replaced.is_some()))
            >= MAX_SESSIONS
        {
            return Response::json(503, &json!({"error": "too many open sessions, try later"}));
        }
        let session = AdminSession {
            name: name.to_owned(),
            password_hash: checked_hash,
            login_ip: peer_ip,
            expires_ms: now.saturating_add(self.session_ms),
        };
        // Checked as every request will check it: a REHASH during the
        // password check (a new hash, a narrowed host list) admits nothing.
        if !self.still_valid(&session, now) {
            warn!(event = "admin.login_failed", peer = %request.peer, name = %name.escape_debug(), "operator changed during the admin login");
            return Response::json(401, &json!({"error": "invalid credentials"}));
        }
        if let Some(old) = replaced {
            self.sessions.remove(&old);
        }
        self.sessions.insert(token.clone(), session);
        info!(event = "admin.login", peer = %request.peer, %name, "admin logged in");
        Response::json(200, &json!({"name": name, "session": session_id(&token)}))
            .with("Set-Cookie", &self.cookie(&token, self.session_ms / 1000))
    }

    fn overview(&self) -> Value {
        let commands: Vec<Value> = self
            .server
            .metrics
            .commands
            .summary()
            .into_iter()
            .take(25)
            .map(|(command, count, mean_us)| json!({"command": command, "count": count, "mean_us": mean_us}))
            .collect();
        json!({
            "status": crate::control::status(&self.server),
            "settings": self.server.settings(),
            "commands": commands,
            "time_ms": crate::state::now_millis(),
        })
    }

    async fn control(&self, request: &Request, session: &AdminSession) -> Response {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let Some(cmd) = body["cmd"].as_str() else {
            return Response::json(400, &json!({"error": "cmd required"}));
        };
        // Destructive process-level operations stay on the local control
        // socket, where file permissions guard them.
        if matches!(cmd, "drain" | "backup") {
            return Response::json(
                403,
                &json!({"error": format!("{cmd} is only available through `ferrixd ctl`")}),
            );
        }
        let args: Vec<String> = body["args"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        info!(event = "admin.command", admin = %session.name, %cmd, "admin dashboard command");
        match crate::control::execute(&self.server, cmd, &args, crate::control::Options::default())
            .await
        {
            Ok(data) => Response::json(200, &json!({"ok": true, "data": data})),
            Err(error) => Response::json(200, &json!({"ok": false, "error": error})),
        }
    }
}

impl Service for AdminService {
    fn body_limit(&self, method: &str, path: &str) -> usize {
        if method == "POST" && path.starts_with("/api/") {
            MAX_BODY
        } else {
            0
        }
    }

    fn handle(self: Arc<Self>, request: Request) -> BoxFuture {
        Box::pin(self.route(request))
    }
}

fn security_headers(response: Response) -> Response {
    response
        .with(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        .with("X-Frame-Options", "DENY")
        .with("Referrer-Policy", "no-referrer")
        .with("X-Content-Type-Options", "nosniff")
        .with("Cache-Control", "no-store")
}

/// A 256-bit session token; `None` without entropy (fail closed).
fn random_token() -> Option<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// A non-secret name for the session behind cookie `token` (the dashboard
/// sends it back with every change, see `X-Ferrixd-Session`).
fn session_id(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
