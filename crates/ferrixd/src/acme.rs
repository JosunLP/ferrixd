//! Certificate lifecycle: reload-on-change and built-in ACME (RFC 8555).
//!
//! [`watch_material`] polls the served certificate/key files and installs a
//! changed, valid pair through the same staging as `REHASH` (a broken pair is
//! logged and the old one stays armed) — so renewals by certbot, lego or
//! anything else need no deploy hook.
//!
//! [`run`] is an ACME client for `[tls.acme]`: it keeps an account key in
//! `acme.dir`, orders a certificate for the configured domains, proves control
//! with the **HTTP-01** challenge on a small built-in HTTP listener, and
//! renews `renew_before_days` before expiry. The new pair is written
//! atomically to `acme.dir/{cert,key}.pem` and installed immediately.
//!
//! TLS-ALPN-01 is deliberately not offered: it would need the `acme-tls/1`
//! ALPN protocol on the TLS listeners, and rustls refuses handshakes whose
//! client ALPN list does not overlap the server's — which would break browser
//! `wss://` clients that offer `http/1.1`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use dashmap::DashMap;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::config::AcmeConfig;
use crate::netclient::{self, Limits, Response};
use crate::state::Server;

// ---------------------------------------------------------------------------
// Reload on change
// ---------------------------------------------------------------------------

/// A content signature of the certificate and key files (`None` while either
/// is missing).
async fn signature(cert: &Path, key: &Path) -> Option<[u8; 32]> {
    let cert = tokio::fs::read(cert).await.ok()?;
    let key = tokio::fs::read(key).await.ok()?;
    let mut hasher = Sha256::new();
    hasher.update((cert.len() as u64).to_be_bytes());
    hasher.update(&cert);
    hasher.update(&key);
    Some(hasher.finalize().into())
}

/// Poll `cert`/`key` every `interval` and install a changed pair. A pair that
/// fails to load is reported once and not retried until the files change
/// again.
pub async fn watch_material(server: Arc<Server>, cert: PathBuf, key: PathBuf, interval: Duration) {
    let mut current = signature(&cert, &key).await;
    let mut rejected: Option<[u8; 32]> = None;
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    timer.tick().await;
    loop {
        timer.tick().await;
        let Some(seen) = signature(&cert, &key).await else {
            continue; // mid-rotation (one file replaced, the other not yet)
        };
        if Some(seen) == current || Some(seen) == rejected {
            continue;
        }
        match server.reload_tls_material() {
            Ok(()) => {
                info!(event = "tls.reload", cause = "file_change", cert = %cert.display(), "certificate files changed; reloaded");
                current = Some(seen);
                rejected = None;
            }
            Err(err) => {
                warn!(event = "tls.reload_failed", cert = %cert.display(), %err, "changed certificate files do not load; keeping the current ones");
                rejected = Some(seen);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP-01 responder
// ---------------------------------------------------------------------------

/// Pending HTTP-01 challenges: token → key authorization.
#[derive(Debug, Default)]
pub struct Http01 {
    tokens: DashMap<String, String>,
}

impl Http01 {
    /// Publish a challenge response.
    pub fn insert(&self, token: &str, key_authorization: &str) {
        self.tokens
            .insert(token.to_owned(), key_authorization.to_owned());
    }

    /// Withdraw a challenge response.
    pub fn remove(&self, token: &str) {
        self.tokens.remove(token);
    }

    /// The key authorization for `path`, if it is a pending challenge URL.
    #[must_use]
    pub fn answer(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix("/.well-known/acme-challenge/")?;
        self.tokens.get(token).map(|v| v.clone())
    }
}

/// Serve HTTP-01 challenges on `listener` until the task is dropped. Anything
/// but a pending challenge URL gets a 404; requests are size- and
/// time-bounded.
pub async fn serve_http01(listener: TcpListener, responder: Arc<Http01>) {
    // Port 80 is public by necessity: bound the requests in flight, so silent
    // connections cannot pile up tasks and descriptors (which the IRC
    // listeners share). A CA validates with a handful of requests.
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_HTTP01_CONNECTIONS));
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(crate::listener::ACCEPT_ERROR_PAUSE).await;
                continue;
            }
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            debug!(%peer, "too many HTTP-01 connections; dropping one");
            continue;
        };
        let responder = responder.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let mut buf = vec![0u8; 4096];
            let mut used = 0;
            let read = tokio::time::timeout(Duration::from_secs(10), async {
                while used < buf.len() {
                    let n = stream.read(&mut buf[used..]).await.ok()?;
                    if n == 0 {
                        break;
                    }
                    used += n;
                    if buf[..used].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Some(())
            })
            .await;
            if read.is_err() {
                return;
            }
            let head = String::from_utf8_lossy(&buf[..used]);
            let mut parts = head.lines().next().unwrap_or("").split(' ');
            let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let reply = match (method, responder.answer(path)) {
                ("GET" | "HEAD", Some(body)) => {
                    debug!(%peer, "answered an HTTP-01 challenge");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        if method == "GET" { body.as_str() } else { "" }
                    )
                }
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned(),
            };
            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            })
            .await;
        });
    }
}

/// HTTP-01 requests served at once (see [`serve_http01`]).
const MAX_HTTP01_CONNECTIONS: usize = 64;

// ---------------------------------------------------------------------------
// ACME client
// ---------------------------------------------------------------------------

/// Run the certificate manager for `[tls.acme]` forever: bind the HTTP-01
/// responder, then issue/renew whenever the served certificate is missing or
/// close to expiry.
///
/// # Errors
///
/// Returns an error only for unrecoverable setup failures (the data
/// directory, the HTTP listener); issuance failures are retried with backoff.
pub async fn run(config: AcmeConfig, server: Arc<Server>) -> Result<()> {
    create_private_dir(&config.dir)?;
    let responder = Arc::new(Http01::default());
    let listener = TcpListener::bind(config.http_bind)
        .await
        .with_context(|| format!("binding the ACME HTTP-01 listener on {}", config.http_bind))?;
    info!(addr = %config.http_bind, "ACME HTTP-01 responder listening");
    tokio::spawn(serve_http01(listener, responder.clone()));

    let mut backoff = Duration::from_secs(300);
    loop {
        if renewal_due(&config) {
            match issue(&config, &responder).await {
                Ok(()) => {
                    info!(event = "tls.acme_issued", domains = ?config.domains, "certificate issued");
                    if let Err(err) = server.reload_tls_material() {
                        warn!(event = "tls.reload_failed", %err, "the issued certificate does not load");
                    }
                    backoff = Duration::from_secs(300);
                }
                Err(err) => {
                    warn!(event = "tls.acme_failed", err = %format!("{err:#}"), retry_secs = backoff.as_secs(), "certificate issuance failed");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(6 * 3600));
                    continue;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
    }
}

/// Whether the certificate in `acme.dir` is missing, unreadable, or expires
/// within `renew_before_days`.
#[must_use]
pub fn renewal_due(config: &AcmeConfig) -> bool {
    let Ok(pem) = std::fs::read(config.dir.join("cert.pem")) else {
        return true;
    };
    let Some(der) = rustls::pki_types::CertificateDer::pem_slice_iter(&pem).next() else {
        return true;
    };
    let Some(not_after) = der
        .ok()
        .and_then(|d| crate::tls::cert_not_after(d.as_ref()))
    else {
        return true;
    };
    let margin = config.renew_before_days.saturating_mul(86_400);
    not_after.saturating_sub(margin) <= crate::state::now_unix()
}

fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    Ok(())
}

/// Write `data` to `path` atomically (temp file + rename), mode 0600 when
/// `private`.
fn write_atomic(path: &Path, data: &[u8], private: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    std::fs::rename(&tmp, path).with_context(|| format!("installing {}", path.display()))?;
    Ok(())
}

/// One certificate order, start to finish.
async fn issue(config: &AcmeConfig, responder: &Http01) -> Result<()> {
    let mut client = Client::connect(config).await?;
    client.ensure_account(&config.contact).await?;

    let identifiers: Vec<Value> = config
        .domains
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    let new_order = client.directory.new_order.clone();
    let resp = client
        .post(&new_order, Some(&json!({ "identifiers": identifiers })))
        .await?;
    let order_url = resp
        .header("location")
        .context("newOrder response without Location")?
        .to_owned();
    let order: Value = serde_json::from_slice(&resp.body)?;

    for authz_url in order["authorizations"]
        .as_array()
        .context("order without authorizations")?
    {
        let authz_url = authz_url.as_str().context("bad authorization URL")?;
        client.authorize(authz_url, responder).await?;
    }

    // Finalize with a fresh key and CSR.
    let key_pair = rcgen::KeyPair::generate().context("generating the certificate key")?;
    let csr = rcgen::CertificateParams::new(config.domains.clone())
        .context("building the CSR")?
        .serialize_request(&key_pair)
        .context("signing the CSR")?;
    let finalize = order["finalize"]
        .as_str()
        .context("order without finalize URL")?;
    client
        .post(finalize, Some(&json!({ "csr": B64.encode(csr.der()) })))
        .await?;

    let certificate_url = client.poll_order(&order_url).await?;
    let resp = client
        .post_with_accept(&certificate_url, "application/pem-certificate-chain")
        .await?;
    let chain = String::from_utf8(resp.body).context("certificate chain is not PEM text")?;
    if !chain.contains("BEGIN CERTIFICATE") {
        bail!("the CA returned no certificate");
    }
    // Key first: a watcher seeing the new cert must find its key already there.
    write_atomic(
        &config.dir.join("key.pem"),
        key_pair.serialize_pem().as_bytes(),
        true,
    )?;
    write_atomic(&config.dir.join("cert.pem"), chain.as_bytes(), false)?;
    Ok(())
}

/// The URLs an ACME directory names.
#[derive(Debug, Clone)]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

/// An ACME session: directory, account key, account URL and the running nonce.
struct Client {
    directory: Directory,
    key: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
    kid: Option<String>,
    nonce: Option<String>,
    rng: SystemRandom,
}

fn limits() -> Limits {
    Limits {
        timeout: Duration::from_secs(30),
        max_body: 1024 * 1024,
    }
}

/// An ACME problem document as an error.
fn problem(resp: &Response) -> anyhow::Error {
    let detail = serde_json::from_slice::<Value>(&resp.body)
        .ok()
        .map(|v| {
            format!(
                "{} {}",
                v["type"].as_str().unwrap_or(""),
                v["detail"].as_str().unwrap_or("")
            )
        })
        .unwrap_or_else(|| String::from_utf8_lossy(&resp.body).into_owned());
    anyhow!("ACME server answered {}: {}", resp.status, detail.trim())
}

impl Client {
    async fn connect(config: &AcmeConfig) -> Result<Self> {
        let resp = netclient::request("GET", &config.directory, &[], None, limits()).await?;
        if !resp.is_success() {
            return Err(problem(&resp));
        }
        let dir: Value =
            serde_json::from_slice(&resp.body).context("parsing the ACME directory")?;
        let url = |k: &str| -> Result<String> {
            Ok(dir[k]
                .as_str()
                .with_context(|| format!("directory lacks {k}"))?
                .to_owned())
        };
        let directory = Directory {
            new_nonce: url("newNonce")?,
            new_account: url("newAccount")?,
            new_order: url("newOrder")?,
        };

        let rng = SystemRandom::new();
        let key_path = config.dir.join("account.key");
        let pkcs8 = match std::fs::read(&key_path) {
            Ok(bytes) => bytes,
            Err(_) => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| anyhow!("generating the ACME account key"))?;
                write_atomic(&key_path, doc.as_ref(), true)?;
                doc.as_ref().to_vec()
            }
        };
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
            .map_err(|_| anyhow!("{} is not a P-256 PKCS#8 key", key_path.display()))?;
        let (jwk, thumbprint) = jwk_of(&key)?;
        Ok(Self {
            directory,
            key,
            jwk,
            thumbprint,
            kid: None,
            nonce: None,
            rng,
        })
    }

    async fn fresh_nonce(&mut self) -> Result<String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        let resp =
            netclient::request("HEAD", &self.directory.new_nonce, &[], None, limits()).await?;
        resp.header("replay-nonce")
            .map(str::to_owned)
            .context("newNonce returned no Replay-Nonce")
    }

    /// A JWS-signed POST; `payload = None` is POST-as-GET.
    async fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Response> {
        self.post_inner(url, payload, None).await
    }

    async fn post_with_accept(&mut self, url: &str, accept: &str) -> Result<Response> {
        self.post_inner(url, None, Some(accept)).await
    }

    async fn post_inner(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        accept: Option<&str>,
    ) -> Result<Response> {
        for attempt in 0..2 {
            let nonce = self.fresh_nonce().await?;
            let body = self.sign(url, &nonce, payload)?;
            let mut headers = vec![("Content-Type", "application/jose+json")];
            if let Some(accept) = accept {
                headers.push(("Accept", accept));
            }
            let resp =
                netclient::request("POST", url, &headers, Some(body.as_bytes()), limits()).await?;
            self.nonce = resp.header("replay-nonce").map(str::to_owned);
            if resp.is_success() {
                return Ok(resp);
            }
            let bad_nonce = serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .is_some_and(|v| v["type"] == "urn:ietf:params:acme:error:badNonce");
            if !(bad_nonce && attempt == 0) {
                return Err(problem(&resp));
            }
        }
        bail!("ACME server kept rejecting our nonce")
    }

    /// The flattened JWS JSON for one request.
    fn sign(&self, url: &str, nonce: &str, payload: Option<&Value>) -> Result<String> {
        let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
        match &self.kid {
            Some(kid) => protected["kid"] = json!(kid),
            None => protected["jwk"] = self.jwk.clone(),
        }
        let protected = B64.encode(serde_json::to_vec(&protected)?);
        let payload = match payload {
            Some(p) => B64.encode(serde_json::to_vec(p)?),
            None => String::new(),
        };
        let signature = self
            .key
            .sign(&self.rng, format!("{protected}.{payload}").as_bytes())
            .map_err(|_| anyhow!("signing the ACME request"))?;
        Ok(serde_json::to_string(&json!({
            "protected": protected,
            "payload": payload,
            "signature": B64.encode(signature.as_ref()),
        }))?)
    }

    async fn ensure_account(&mut self, contact: &[String]) -> Result<()> {
        let url = self.directory.new_account.clone();
        let resp = self
            .post(
                &url,
                Some(&json!({ "termsOfServiceAgreed": true, "contact": contact })),
            )
            .await?;
        self.kid = Some(
            resp.header("location")
                .context("newAccount response without Location")?
                .to_owned(),
        );
        Ok(())
    }

    /// Complete one authorization with HTTP-01.
    async fn authorize(&mut self, authz_url: &str, responder: &Http01) -> Result<()> {
        let authz: Value = serde_json::from_slice(&self.post(authz_url, None).await?.body)?;
        if authz["status"] == "valid" {
            return Ok(());
        }
        let challenge = authz["challenges"]
            .as_array()
            .and_then(|cs| cs.iter().find(|c| c["type"] == "http-01"))
            .context("the CA offers no http-01 challenge")?;
        let token = challenge["token"]
            .as_str()
            .context("challenge without token")?
            .to_owned();
        let challenge_url = challenge["url"]
            .as_str()
            .context("challenge without URL")?
            .to_owned();
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!("malformed challenge token");
        }
        responder.insert(&token, &format!("{token}.{}", self.thumbprint));
        let outcome = async {
            self.post(&challenge_url, Some(&json!({}))).await?;
            for _ in 0..60 {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let authz: Value = serde_json::from_slice(&self.post(authz_url, None).await?.body)?;
                match authz["status"].as_str() {
                    Some("valid") => return Ok(()),
                    Some("pending" | "processing") => {}
                    _ => bail!(
                        "authorization for {} failed: {}",
                        authz["identifier"]["value"],
                        authz["challenges"]
                    ),
                }
            }
            bail!("authorization did not complete in time")
        }
        .await;
        responder.remove(&token);
        outcome
    }

    /// Poll the order until it is valid; returns the certificate URL.
    async fn poll_order(&mut self, order_url: &str) -> Result<String> {
        for _ in 0..60 {
            let order: Value = serde_json::from_slice(&self.post(order_url, None).await?.body)?;
            match order["status"].as_str() {
                Some("valid") => {
                    return order["certificate"]
                        .as_str()
                        .map(str::to_owned)
                        .context("valid order without certificate URL");
                }
                Some("pending" | "ready" | "processing") => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                _ => bail!("order failed: {}", order["error"]),
            }
        }
        bail!("order did not complete in time")
    }
}

/// The account key's JWK and its RFC 7638 thumbprint.
fn jwk_of(key: &EcdsaKeyPair) -> Result<(Value, String)> {
    let point = key.public_key().as_ref(); // 0x04 || X || Y
    if point.len() != 65 || point[0] != 4 {
        bail!("unexpected P-256 public key encoding");
    }
    let (x, y) = (B64.encode(&point[1..33]), B64.encode(&point[33..65]));
    // RFC 7638: required members only, lexicographic order, no whitespace.
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let thumbprint = B64.encode(Sha256::digest(canonical.as_bytes()));
    Ok((
        json!({ "crv": "P-256", "kty": "EC", "x": x, "y": y }),
        thumbprint,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn silent_connections_cannot_pile_up_on_the_http01_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let responder = Arc::new(Http01::default());
        responder
            .tokens
            .insert("tok".to_owned(), "tok.key".to_owned());
        tokio::spawn(serve_http01(listener, responder));
        let mut silent = Vec::new();
        for _ in 0..MAX_HTTP01_CONNECTIONS {
            silent.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut extra = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut buf))
            .await
            .expect("an over-limit connection must be closed, not held")
            .unwrap_or(0);
        assert_eq!(n, 0);
        drop(silent);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut ca = tokio::net::TcpStream::connect(addr).await.unwrap();
        ca.write_all(b"GET /.well-known/acme-challenge/tok HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        ca.read_to_string(&mut out).await.unwrap();
        assert!(
            out.starts_with("HTTP/1.1 200") && out.ends_with("tok.key"),
            "{out}"
        );
    }

    #[test]
    fn jwk_thumbprint_is_canonical() {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let (jwk, thumb) = jwk_of(&key).unwrap();
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap()
        );
        assert_eq!(thumb, B64.encode(Sha256::digest(canonical.as_bytes())));
        assert_eq!(thumb.len(), 43);
    }

    #[test]
    fn http01_answers_only_pending_tokens() {
        let r = Http01::default();
        r.insert("tok", "tok.thumb");
        assert_eq!(
            r.answer("/.well-known/acme-challenge/tok").as_deref(),
            Some("tok.thumb")
        );
        assert_eq!(r.answer("/.well-known/acme-challenge/other"), None);
        assert_eq!(r.answer("/tok"), None);
        r.remove("tok");
        assert_eq!(r.answer("/.well-known/acme-challenge/tok"), None);
    }

    /// A miniature ACME CA over plain HTTP: enough of RFC 8555 to drive the
    /// whole client (account, order, HTTP-01 validation against our
    /// responder, finalize, download). It checks the JWS envelope shape and
    /// the key authorization, but not signatures.
    async fn fake_ca(
        validate_against: std::net::SocketAddr,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let state = Arc::new(parking_lot::Mutex::new((
            String::new(),
            String::new(),
            false,
        )));
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let base = format!("http://{addr}");
                let state = state.clone();
                let mut buf = vec![0u8; 65536];
                let mut used = 0;
                loop {
                    let n = stream.read(&mut buf[used..]).await.unwrap();
                    used += n;
                    let text = String::from_utf8_lossy(&buf[..used]).into_owned();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len = text
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        if used >= i + 4 + len || n == 0 {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf[..used]).into_owned();
                let mut first = text.lines().next().unwrap_or("").split(' ');
                let (method, path) = (
                    first.next().unwrap_or(""),
                    first.next().unwrap_or("").to_owned(),
                );
                let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
                let payload = serde_json::from_str::<Value>(body)
                    .ok()
                    .and_then(|jws| jws["payload"].as_str().map(str::to_owned))
                    .map(|p| String::from_utf8(B64.decode(p).unwrap()).unwrap())
                    .unwrap_or_default();
                let (status, headers, reply): (u16, Vec<(String, String)>, String) = match (method, path.as_str()) {
                    ("GET", "/dir") => (
                        200,
                        vec![],
                        json!({"newNonce": format!("{base}/nonce"), "newAccount": format!("{base}/acct"), "newOrder": format!("{base}/order")}).to_string(),
                    ),
                    ("HEAD", "/nonce") => (200, vec![], String::new()),
                    ("POST", "/acct") => {
                        assert!(payload.contains("termsOfServiceAgreed"));
                        (201, vec![("Location".into(), format!("{base}/acct/1"))], "{}".into())
                    }
                    ("POST", "/order") => (
                        201,
                        vec![("Location".into(), format!("{base}/order/1"))],
                        json!({"status": "pending", "authorizations": [format!("{base}/authz/1")], "finalize": format!("{base}/finalize")}).to_string(),
                    ),
                    ("POST", "/authz/1") => {
                        let valid = state.lock().2;
                        (200, vec![], json!({
                            "status": if valid { "valid" } else { "pending" },
                            "identifier": {"type": "dns", "value": "irc.test"},
                            "challenges": [{"type": "http-01", "url": format!("{base}/chall/1"), "token": "tok_123"}]
                        }).to_string())
                    }
                    ("POST", "/chall/1") => {
                        // Validate: fetch the key authorization from the client's responder.
                        let resp = netclient::request(
                            "GET",
                            &format!("http://{validate_against}/.well-known/acme-challenge/tok_123"),
                            &[],
                            None,
                            limits(),
                        )
                        .await
                        .unwrap();
                        let key_auth = String::from_utf8(resp.body).unwrap();
                        assert!(key_auth.starts_with("tok_123."), "{key_auth}");
                        state.lock().2 = true;
                        (200, vec![], json!({"status": "valid"}).to_string())
                    }
                    ("POST", "/finalize") => {
                        assert!(payload.contains("\"csr\""));
                        state.lock().0 = "finalized".into();
                        (200, vec![], json!({"status": "processing"}).to_string())
                    }
                    ("POST", "/order/1") => (200, vec![], json!({"status": "valid", "certificate": format!("{base}/cert")}).to_string()),
                    ("POST", "/cert") => {
                        let cert = rcgen::generate_simple_self_signed(vec!["irc.test".to_owned()]).unwrap();
                        (200, vec![], cert.cert.pem())
                    }
                    other => panic!("unexpected request {other:?}"),
                };
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\nReplay-Nonce: n{used}\r\nContent-Length: {}\r\n",
                    reply.len()
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (format!("{base}/dir"), task)
    }

    #[tokio::test]
    async fn changed_files_are_reloaded_and_broken_ones_ignored() {
        let dir = std::env::temp_dir().join(format!("ferrixd-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        let write = |year: i32| {
            let (c, k) = crate::tls::tests::cert_expiring(year, 1, 1);
            std::fs::write(&key, k).unwrap();
            std::fs::write(&cert, c).unwrap();
        };
        write(2030);
        let config = crate::config::Config::from_toml(&format!(
            "[server]\nname = \"t\"\ntls_bind = \"127.0.0.1:0\"\n[tls]\ncert = {:?}\nkey = {:?}\n",
            cert.display().to_string(),
            key.display().to_string()
        ))
        .unwrap();
        let server = crate::state::Server::new(crate::state::ServerInfo {
            name: "t".into(),
            sid: "1AA".into(),
            network: "n".into(),
            description: "test server".into(),
            icon: None,
            version: "v".into(),
            created: "c".into(),
            casemapping: crate::casemap::CaseMapping::Ascii,
            chantypes: "#".into(),
            motd: vec![],
            history_len: 10,
            history_max_targets: 10,
            max_channels: 10,
            cloak_key: None,
            sts: None,
        });
        server.apply_config(&config).unwrap();
        server.attach_tls(crate::tls::SharedServerTls::new(
            crate::tls::build_server_config(&config.tls).unwrap(),
        ));
        server.note_tls_material(&config.tls);
        let expiry = || {
            server
                .metrics
                .tls_cert_not_after
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        assert_eq!(expiry(), 1_893_456_000);

        let watcher = tokio::spawn(watch_material(
            server.clone(),
            cert.clone(),
            key.clone(),
            Duration::from_millis(50),
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;
        write(2031);
        let mut reloaded = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if expiry() == 1_924_992_000 {
                reloaded = true;
                break;
            }
        }
        assert!(reloaded, "the renewed certificate was not installed");
        // A broken pair keeps the current certificate.
        std::fs::write(&cert, "garbage").unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(expiry(), 1_924_992_000);
        watcher.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn issues_a_certificate_end_to_end_against_a_fake_ca() {
        let dir = std::env::temp_dir().join(format!("ferrixd-acme-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        create_private_dir(&dir).unwrap();

        let responder = Arc::new(Http01::default());
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http.local_addr().unwrap();
        tokio::spawn(serve_http01(http, responder.clone()));
        let (directory, ca) = fake_ca(http_addr).await;

        let config = AcmeConfig {
            directory,
            domains: vec!["irc.test".to_owned()],
            contact: vec!["mailto:ops@irc.test".to_owned()],
            dir: dir.clone(),
            http_bind: http_addr,
            accept_terms: true,
            renew_before_days: 30,
        };
        assert!(renewal_due(&config));
        // The fake CA's validation polls every 2 s; allow a few rounds.
        tokio::time::timeout(Duration::from_secs(30), issue(&config, &responder))
            .await
            .expect("issuance finished")
            .expect("issuance succeeded");
        assert!(dir.join("cert.pem").exists() && dir.join("key.pem").exists());
        assert!(dir.join("account.key").exists());
        assert!(!renewal_due(&config), "a fresh certificate is not due");
        ca.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
