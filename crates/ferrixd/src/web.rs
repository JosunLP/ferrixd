//! The `[web]` HTTP(S) application: the first-party web client, IRC over
//! WebSocket, and file uploads (`soju.im/FILEHOST`). See [`crate::httpd`]
//! for the server and [`crate::filehost`] for storage and policy.
//!
//! | Route | |
//! | --- | --- |
//! | `GET /irc` (`Upgrade: websocket`) | IRC over WebSocket (`[web] irc`) |
//! | `GET /config.json` | what the web client needs to know about this server |
//! | `GET /…` | the web client's files from `[web] root` (`[web] client`) |
//! | `POST /upload` | upload (HTTP Basic auth with account credentials) → `201` + `Location` |
//! | `HEAD`/`OPTIONS /upload` | discovery: `Accept-Post` lists the accepted types |
//! | `GET`/`HEAD /files/<id>[/<name>]` | download (an encrypted upload opened in a browser tab gets the decrypting viewer) |
//! | `DELETE /files/<id>` | delete your own upload |
//!
//! Downloads are served with `X-Content-Type-Options: nosniff` and a
//! sandboxing CSP, inline only for images, audio, video and PDF, so an
//! uploaded file can never run script in the server's origin.
//!
//! Uploads are end-to-end encrypted by default (see [`crate::filehost`]):
//! the key is in the link's fragment, which never reaches this server. A
//! browser *navigating* to such a link (`Sec-Fetch-Dest: document`) is
//! given the web client's `view.html`, which reads the key from the
//! fragment, fetches the ciphertext and decrypts it locally — so links work
//! for people on other IRC clients too.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;

use serde_json::json;

use crate::config::WebConfig;
use crate::connection::ConnContext;
use crate::httpd::{BoxFuture, Request, Response, Service, Upgraded};
use crate::state::Server;

/// Time allowed for the WebSocket handshake.
const WS_HANDSHAKE: Duration = Duration::from_secs(15);

/// The web application.
#[derive(Debug)]
pub struct WebService {
    server: Arc<Server>,
    ctx: ConnContext,
    config: WebConfig,
}

impl WebService {
    /// Build the application for the connection context `ctx`.
    #[must_use]
    pub fn new(ctx: ConnContext, config: WebConfig) -> Arc<Self> {
        Arc::new(Self {
            server: ctx.server.clone(),
            ctx,
            config,
        })
    }

    /// `/config.json`: discovery for the web client.
    fn client_config(&self) -> Response {
        let info = &self.server.info;
        Response::json(
            200,
            &json!({
                "network": info.network,
                "server": info.name,
                "version": info.version,
                "websocket_path": self.config.irc.then_some("/irc"),
                "filehost": self.server.filehost.get().map(|h| h.upload_url()),
                "filehost_encryption": self
                    .server
                    .filehost
                    .get()
                    .map(|h| h.config().encryption.as_str()),
                "registration": self.server.registration_open(),
                "calls": self.server.cap_available(crate::cap::Cap::Calls),
                "e2ee": self.server.cap_available(crate::cap::Cap::E2ee),
                "passkeys": self.server.passkeys.rp().is_some(),
            }),
        )
        .with("Cache-Control", "no-cache")
    }

    async fn client_file(&self, path: &str) -> Response {
        self.client_file_or(path, Some("index.html")).await
    }

    /// A web-client file with the page security headers; `fallback` is the
    /// single-page-app fallback for unknown paths.
    async fn client_file_or(&self, path: &str, fallback: Option<&str>) -> Response {
        let root = PathBuf::from(&self.config.root);
        match crate::httpd::static_file(&root, path, "index.html", fallback).await {
            Some(response) => {
                let html = response
                    .headers
                    .iter()
                    .any(|(_, v)| v.starts_with("text/html"));
                if html {
                    response
                        .with(
                            "Content-Security-Policy",
                            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
                             connect-src 'self' wss: ws: https:; img-src 'self' data: blob: https:; \
                             media-src 'self' blob: https:; worker-src 'self'; manifest-src 'self'; \
                             frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                        )
                        .with("X-Frame-Options", "DENY")
                        .with("Referrer-Policy", "no-referrer")
                        .with("Permissions-Policy", "camera=(self), microphone=(self), geolocation=()")
                } else {
                    response
                }
            }
            None => Response::text(404, "not found"),
        }
    }

    /// Authenticate HTTP Basic credentials or a bearer upload token.
    /// `Ok((folded account, its creation time))`, or the error response to
    /// send.
    /// Check the request's credentials: the (folded) account, its
    /// `created_ms`, and a stamp of the credential that was checked (see
    /// [`Self::still_authorized`]).
    fn authenticate(&self, request: &Request) -> Result<(String, u64, String), Response> {
        let ip = request.peer.ip();
        let unauthorized = || challenge(cors(Response::text(401, "authentication required")));
        // A bearer upload token (`ACCOUNT TOKEN`), for sessions that logged
        // in without a password (passkeys, client certificates).
        // A request without credentials (a browser's first try) checks
        // nothing and counts nothing.
        if request.header("authorization").is_none() {
            return Err(unauthorized());
        }
        // The attempt holds its place in the failure window while the secret
        // is checked, so parallel requests cannot overrun it.
        // Uploads have their own failure windows: behind the documented
        // reverse proxy every HTTP request comes from the proxy's address,
        // and failed uploads there must not lock IRC logins (which may come
        // from the same address) out of the shared window.
        let Some(attempt) = self.server.web_auth_throttle.begin(ip) else {
            return Err(cors(Response::text(429, "too many failed logins")));
        };
        let busy = || cors(Response::text(503, "busy, try again shortly"));
        if let Some(token) = request.header("authorization").and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        }) {
            // The token is good only while its account is: still there,
            // still verified, and the same account (not a later one
            // registered under the same name).
            let live =
                self.server
                    .web_tokens
                    .check(token.trim())
                    .filter(|(account, created_ms)| {
                        self.server
                            .accounts
                            .info(account)
                            .is_some_and(|i| i.verified && i.created_ms == *created_ms)
                    });
            return match live {
                Some((account, created_ms)) => {
                    attempt.passed();
                    Ok((self.server.fold(&account), created_ms, String::new()))
                }
                None => Err(unauthorized()),
            };
        }
        let Some(encoded) = request.header("authorization").and_then(|v| {
            v.strip_prefix("Basic ")
                .or_else(|| v.strip_prefix("basic "))
        }) else {
            // An unsupported scheme checks no secret: not a failed login.
            attempt.passed();
            return Err(unauthorized());
        };
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        let Some((user, password)) = decoded.as_deref().and_then(|d| d.split_once(':')) else {
            // Malformed credentials check no secret either.
            attempt.passed();
            return Err(unauthorized());
        };
        let accounts = &self.server.accounts;
        // A live login token needs no password check (and is stamped as one).
        if password.starts_with(crate::account::LOGIN_TOKEN_PREFIX)
            && let Some(account) = accounts.login_token_holder(user, password)
        {
            attempt.passed();
            let created_ms = accounts.info(&account).map_or(0, |i| i.created_ms);
            return Ok((
                self.server.fold(&account),
                created_ms,
                TOKEN_STAMP.to_owned(),
            ));
        }
        // The stamp is of the hash the password was checked against (as the
        // verifier returns it): a change during the check fails it rather
        // than stamping the new one.
        let Ok(checked) =
            crate::authlimit::blocking(|| accounts.verify_password_hash(user, password))
        else {
            // Too many password checks at once: not a failed login.
            attempt.passed();
            return Err(busy());
        };
        match checked {
            Ok((account, checked_hash))
                if accounts.password_hash(&account).as_deref() == Some(checked_hash.as_str()) =>
            {
                attempt.passed();
                let created_ms = accounts.info(&account).map_or(0, |i| i.created_ms);
                let stamp = password_stamp(&checked_hash);
                Ok((self.server.fold(&account), created_ms, stamp))
            }
            Ok(_) => {
                // The password changed while it was checked.
                attempt.passed();
                Err(unauthorized())
            }
            Err(_) => {
                drop(attempt);
                tracing::warn!(event = "web.auth_failed", peer = %request.peer, "failed web login");
                Err(unauthorized())
            }
        }
    }

    /// Whether credentials checked earlier for `account` (created at
    /// `created_ms`) still hold: the same account is still there and
    /// verified, and the credential that was checked (`stamp`) still stands:
    /// a bearer token not revoked (empty stamp), a login token given as the
    /// Basic password still live ([`TOKEN_STAMP`]), or a Basic password still
    /// the account's (a stamp of its hash). Nothing here checks a password
    /// again, so a busy password gate cannot fail an upload.
    fn still_authorized(
        &self,
        request: &Request,
        account: &str,
        created_ms: u64,
        stamp: &str,
    ) -> bool {
        held_credential(request, stamp)
            .is_some_and(|held| credential_holds(&self.server, account, created_ms, &held))
    }

    async fn route(self: Arc<Self>, request: Request) -> Response {
        let path = request.path.clone();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (request.method.as_str(), segments.as_slice()) {
            (_, ["upload"]) => self.upload_route(request).await,
            ("OPTIONS", ["files", ..]) => preflight("GET, HEAD, DELETE, OPTIONS"),
            ("GET" | "HEAD", ["files", id] | ["files", id, _]) => self.download(&request, id).await,
            ("DELETE", ["files", id]) => self.delete(&request, id).await,
            (_, ["files", ..]) => Response::text(405, "method not allowed"),
            ("GET" | "HEAD", ["config.json"]) => self.client_config(),
            ("GET" | "HEAD", _) if self.config.client => self.client_file(&path).await,
            _ => Response::text(404, "not found"),
        }
    }

    async fn upload_route(&self, request: Request) -> Response {
        let Some(host) = self.server.filehost.get().cloned() else {
            return Response::text(404, "not found");
        };
        let accept_post = host.accepted_types().join(", ");
        match request.method.as_str() {
            "OPTIONS" => preflight("POST, HEAD, OPTIONS").with("Accept-Post", &accept_post),
            "HEAD" => cors(Response::empty(200)).with("Accept-Post", &accept_post),
            "POST" => {
                let authenticated = match request.principal.as_deref().and_then(parse_principal) {
                    Some(principal) => Ok(principal),
                    None => self.authenticate(&request),
                };
                let (account, created_ms, stamp) = match authenticated {
                    Ok(principal) => principal,
                    Err(response) => return response,
                };
                // The body can arrive long after the credentials were checked:
                // the token or the account may have ended meanwhile (and its
                // files been purged), so check again before storing.
                if !self.still_authorized(&request, &account, created_ms, &stamp) {
                    return challenge(cors(Response::text(401, "authentication required")));
                }
                let Some(mime) = request.header("content-type").map(str::to_owned) else {
                    return cors(Response::text(415, "Content-Type required"));
                };
                let filename = request
                    .header("content-disposition")
                    .and_then(crate::filehost::disposition_filename)
                    .unwrap_or_default();
                // Published only while the same registration still exists
                // (see `FileHost::upload_for`): an account dropped during
                // the storage write keeps no upload.
                // The credential the request was admitted with must still
                // stand then too (a revoked token or a changed password
                // publishes nothing; the staged object is removed).
                let server = self.server.clone();
                let (owner, registration) = (account.clone(), created_ms);
                let held = held_credential(&request, &stamp);
                let owner_live = move || {
                    held.as_ref()
                        .is_some_and(|held| credential_holds(&server, &owner, registration, held))
                };
                match host
                    .upload_for(&account, &filename, &mime, request.body, &owner_live)
                    .await
                {
                    Ok(upload) => {
                        let url = host.file_url(&upload);
                        cors(Response::text(201, &url)).with("Location", &url)
                    }
                    Err(err) => {
                        let (status, text) = err.status();
                        let response = cors(Response::text(status, &text));
                        // Every 401 names the scheme to retry with.
                        if status == 401 {
                            challenge(response)
                        } else {
                            response
                        }
                    }
                }
            }
            _ => Response::text(405, "method not allowed").with("Allow", "POST, HEAD, OPTIONS"),
        }
    }

    async fn download(&self, request: &Request, id: &str) -> Response {
        let Some(host) = self.server.filehost.get().cloned() else {
            return Response::text(404, "not found");
        };
        // A browser tab opening an encrypted link gets the viewer, chosen
        // from the index alone: the viewer fetches the ciphertext itself.
        if host
            .find(id)
            .is_some_and(|u| u.mime == crate::filehost::ENCRYPTED_MIME)
            && let Some(viewer) = self.encrypted_viewer(request).await
        {
            return viewer;
        }
        let Some((upload, body)) = host.get(id).await else {
            return cors(Response::text(404, "not found"));
        };
        if upload.mime == crate::filehost::ENCRYPTED_MIME {
            return encrypted_download(body);
        }
        let inline = inline_type(&upload.mime);
        let content_type = if upload.mime.starts_with("text/") {
            format!("{}; charset=utf-8", upload.mime)
        } else {
            upload.mime.clone()
        };
        let disposition = format!(
            "{}; filename*=UTF-8''{}",
            if inline { "inline" } else { "attachment" },
            crate::httpd::percent_encode(&upload.name)
        );
        cors(Response::new(200, &content_type, body))
            .with("Content-Disposition", &disposition)
            .with("X-Content-Type-Options", "nosniff")
            .with(
                "Content-Security-Policy",
                "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; sandbox",
            )
            .with("Cache-Control", "public, max-age=31536000, immutable")
            .with("Cross-Origin-Resource-Policy", "cross-origin")
    }

    /// The decrypting viewer, for a browser tab navigating to an encrypted
    /// upload (`Sec-Fetch-Dest: document`) while the web client is served.
    /// `None` for everything else (`fetch`, other clients) and for a web
    /// root without the viewer: those get the ciphertext.
    async fn encrypted_viewer(&self, request: &Request) -> Option<Response> {
        let navigation = request
            .header("sec-fetch-dest")
            .is_some_and(|v| v.eq_ignore_ascii_case("document"));
        if !navigation || !self.config.client {
            return None;
        }
        let viewer = self.client_file_or("/view.html", None).await;
        (viewer.status == 200).then(|| {
            viewer
                .with("Cache-Control", "no-cache")
                .with("Vary", "Sec-Fetch-Dest")
        })
    }

    async fn delete(&self, request: &Request, id: &str) -> Response {
        let Some(host) = self.server.filehost.get().cloned() else {
            return Response::text(404, "not found");
        };
        let account = match self.authenticate(request) {
            Ok((account, _, _)) => account,
            Err(response) => return response,
        };
        match host.delete(id, &account, false).await {
            crate::filehost::DeleteOutcome::Deleted => cors(Response::empty(204)),
            crate::filehost::DeleteOutcome::NotFound => cors(Response::text(404, "not found")),
            // Still listed: the owner can try again.
            crate::filehost::DeleteOutcome::Failed => cors(Response::text(
                503,
                "could not delete the file; try again later",
            )),
        }
    }
}

impl Service for WebService {
    fn body_limit(&self, method: &str, path: &str) -> usize {
        match (method, path) {
            ("POST", "/upload") => self
                .server
                .filehost
                .get()
                .map_or(0, |h| h.config().max_bytes),
            _ => 0,
        }
    }

    fn authorize_body(&self, request: &Request) -> Result<Option<String>, Response> {
        // Only uploads carry a body; check the credentials before reading it.
        if request.method == "POST" && request.path == "/upload" {
            if self.server.filehost.get().is_none() {
                return Err(Response::text(404, "not found"));
            }
            return self
                .authenticate(request)
                .map(|(account, created_ms, stamp)| {
                    Some(format!("{created_ms}:{stamp}:{account}"))
                });
        }
        Ok(None)
    }

    fn handle(self: Arc<Self>, request: Request) -> BoxFuture {
        Box::pin(self.route(request))
    }

    fn max_connections_per_source(&self) -> usize {
        // WebSocket sessions hold their connection: room for as many as one
        // source may keep (`max_clients_per_ip`, raised behind a reverse
        // proxy) plus the default for page loads and uploads beside them.
        let sessions = usize::try_from(self.ctx.max_clients_per_ip).unwrap_or(usize::MAX);
        if self.config.irc {
            sessions.saturating_add(crate::httpd::MAX_CONNECTIONS_PER_SOURCE)
        } else {
            crate::httpd::MAX_CONNECTIONS_PER_SOURCE
        }
    }

    fn wants_upgrade(&self, request: &Request) -> bool {
        self.config.irc
            && request.method == "GET"
            && request.path == "/irc"
            && request
                .header("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    }

    fn upgrade(
        self: Arc<Self>,
        request: Request,
        stream: Upgraded,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            let peer = request.peer;
            let ws = match tokio::time::timeout(
                WS_HANDSHAKE,
                crate::websocket::accept(stream, self.ctx.max_line),
            )
            .await
            {
                Ok(Ok(ws)) => ws,
                _ => {
                    tracing::debug!(%peer, "web: WebSocket handshake failed");
                    return;
                }
            };
            use tracing::Instrument;
            crate::connection::serve(
                ws,
                peer,
                self.ctx.clone(),
                None,
                request.secure,
                request.kx.clone(),
            )
            .instrument(tracing::info_span!("conn", %peer))
            .await;
        })
    }
}

/// Whether a type may be displayed inline (never script-capable types).
fn inline_type(mime: &str) -> bool {
    (mime.starts_with("image/") && mime != "image/svg+xml")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || mime == "application/pdf"
        || mime == "text/plain"
}

/// Allow cross-origin web clients (credentials travel in `Authorization`,
/// never cookies, so a wildcard origin is safe).
/// Add the upload endpoint's `WWW-Authenticate` challenge to a 401.
fn challenge(response: Response) -> Response {
    response.with(
        "WWW-Authenticate",
        "Basic realm=\"ferrixd\", charset=\"UTF-8\"",
    )
}

fn cors(response: Response) -> Response {
    response
        .with("Access-Control-Allow-Origin", "*")
        .with("Access-Control-Expose-Headers", "Location")
}

fn preflight(methods: &str) -> Response {
    cors(Response::empty(204))
        .with("Allow", methods)
        .with("Access-Control-Allow-Methods", methods)
        .with(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, Content-Disposition",
        )
        .with("Access-Control-Max-Age", "86400")
}

/// An encrypted upload as opaque ciphertext.
fn encrypted_download(body: Vec<u8>) -> Response {
    cors(Response::new(200, crate::filehost::ENCRYPTED_MIME, body))
        .with(
            "Content-Disposition",
            "attachment; filename=\"encrypted.fxe\"",
        )
        .with("X-Content-Type-Options", "nosniff")
        .with("Content-Security-Policy", "default-src 'none'; sandbox")
        .with("Cache-Control", "public, max-age=31536000, immutable")
        .with("Vary", "Sec-Fetch-Dest")
        .with("Cross-Origin-Resource-Policy", "cross-origin")
}

/// Split the principal [`WebService::authorize_body`] recorded:
/// `<created_ms>:<credential stamp>:<folded account>`.
/// The stamp of Basic credentials that were a live login token.
const TOKEN_STAMP: &str = "t";

/// A short digest of a password hash: the stamp of Basic credentials that
/// were checked against it (a password change changes it).
fn password_stamp(hash: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(hash.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// The credential a web request was admitted with, as far as it can be
/// checked again later without hashing a password (see
/// [`credential_holds`]).
#[derive(Debug, Clone)]
enum HeldCredential {
    /// An `ACCOUNT TOKEN` bearer token.
    Bearer(String),
    /// A login token given as the Basic password.
    LoginToken { user: String, secret: String },
    /// A Basic password: a stamp of the hash it was checked against.
    Password(String),
}

/// What `request` was admitted with, by the `stamp` its check left.
fn held_credential(request: &Request, stamp: &str) -> Option<HeldCredential> {
    match stamp {
        "" => request
            .header("authorization")
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(|token| HeldCredential::Bearer(token.trim().to_owned())),
        TOKEN_STAMP => basic_credentials(request)
            .map(|(user, secret)| HeldCredential::LoginToken { user, secret }),
        stamp => Some(HeldCredential::Password(stamp.to_owned())),
    }
}

/// Whether a credential checked earlier for `account` (created at
/// `created_ms`) still holds: the same registration is still there and
/// verified, and the credential is not revoked (a token) or replaced (a
/// password). Nothing here hashes a password.
fn credential_holds(
    server: &Server,
    account: &str,
    created_ms: u64,
    held: &HeldCredential,
) -> bool {
    let accounts = &server.accounts;
    if !accounts
        .info(account)
        .is_some_and(|i| i.verified && i.created_ms == created_ms)
    {
        return false;
    }
    match held {
        HeldCredential::Bearer(token) => server
            .web_tokens
            .check(token)
            .is_some_and(|(a, c)| server.fold(&a) == account && c == created_ms),
        HeldCredential::LoginToken { user, secret } => accounts
            .login_token_holder(user, secret)
            .is_some_and(|holder| server.fold(&holder) == account),
        HeldCredential::Password(stamp) => accounts
            .password_hash(account)
            .is_some_and(|hash| password_stamp(&hash) == *stamp),
    }
}

/// The user and secret of a request's Basic credentials.
fn basic_credentials(request: &Request) -> Option<(String, String)> {
    let encoded = request.header("authorization").and_then(|v| {
        v.strip_prefix("Basic ")
            .or_else(|| v.strip_prefix("basic "))
    })?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())?;
    let (user, secret) = decoded.split_once(':')?;
    Some((user.to_owned(), secret.to_owned()))
}

fn parse_principal(principal: &str) -> Option<(String, u64, String)> {
    let (created_ms, rest) = principal.split_once(':')?;
    let (stamp, account) = rest.split_once(':')?;
    Some((
        account.to_owned(),
        created_ms.parse().ok()?,
        stamp.to_owned(),
    ))
}
