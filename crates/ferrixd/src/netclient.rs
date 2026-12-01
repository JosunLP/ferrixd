//! Outbound TLS for the daemon's own clients (SMTP, ACME, object storage,
//! plugin HTTP): one shared `rustls` client configuration verifying servers
//! against the compiled-in Mozilla root store, so behaviour does not depend on
//! the host's CA bundle.

use std::sync::{Arc, OnceLock};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// The shared client configuration (built once, then cached).
///
/// # Errors
///
/// Returns an error if the TLS provider rejects the default protocol set
/// (never the case for the compiled-in `ring` provider).
pub fn client_config() -> std::io::Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(std::io::Error::other)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// Wrap `stream` in TLS to `host`, verifying its certificate chain and name.
///
/// # Errors
///
/// Returns an I/O error if `host` is not a valid server name or the handshake
/// fails (including certificate verification).
pub async fn connect_tls<S>(host: &str, stream: S) -> std::io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(host.to_owned())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    TlsConnector::from(client_config()?)
        .connect(name, stream)
        .await
}
