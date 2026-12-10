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
    // Hybrid post-quantum groups first (see `crate::pqtls`); servers without
    // them negotiate classical ECDHE as before.
    let config = rustls::ClientConfig::builder_with_provider(crate::pqtls::provider_arc(
        crate::pqtls::PostQuantum::Prefer,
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

// ---------------------------------------------------------------------------
// A minimal HTTP/1.1 client
// ---------------------------------------------------------------------------

/// An HTTP response.
#[derive(Debug, Clone)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Headers, names lower-cased, in arrival order.
    pub headers: Vec<(String, String)>,
    /// The (de-chunked) body.
    pub body: Vec<u8>,
}

impl Response {
    /// The first header named `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Whether the status is 2xx.
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A parsed `http://` or `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// `true` for https.
    pub tls: bool,
    /// Host name or address (IPv6 without brackets).
    pub host: String,
    /// Port (default 80/443).
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

impl Url {
    /// Parse an absolute http(s) URL.
    ///
    /// # Errors
    ///
    /// Returns an error for other schemes or a malformed authority.
    pub fn parse(url: &str) -> std::io::Result<Self> {
        let bad = |what: &str| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{what}: {url}"))
        };
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(bad("unsupported URL scheme"));
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_owned()),
            Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
            None => (rest, "/".to_owned()),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(bad("invalid URL authority"));
        }
        // The path goes into the request line verbatim: no whitespace, no
        // control characters (a CR/LF would start a new header or request).
        if path.bytes().any(|b| b <= b' ' || b == 0x7f)
            || authority.bytes().any(|b| b <= b' ' || b == 0x7f)
        {
            return Err(bad("invalid character in URL"));
        }
        let default_port = if tls { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6
                .split_once(']')
                .ok_or_else(|| bad("invalid IPv6 literal"))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| bad("invalid port"))?,
                None => default_port,
            };
            (host.to_owned(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), p.parse().map_err(|_| bad("invalid port"))?),
                None => (authority.to_owned(), default_port),
            }
        };
        Ok(Self {
            tls,
            host,
            port,
            path,
        })
    }

    /// The `Host:` header value.
    #[must_use]
    pub fn host_header(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Limits for one request.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Whole-exchange timeout.
    pub timeout: std::time::Duration,
    /// Largest accepted response body.
    pub max_body: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: std::time::Duration::from_secs(30),
            max_body: 4 * 1024 * 1024,
        }
    }
}

/// Perform one HTTP/1.1 request (`Connection: close`).
///
/// # Errors
///
/// Returns an I/O error on connect/TLS/protocol failure, timeout, or an
/// oversized response.
pub async fn request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    limits: Limits,
) -> std::io::Result<Response> {
    let url = Url::parse(url)?;
    tokio::time::timeout(limits.timeout, async {
        let tcp = tokio::net::TcpStream::connect((url.host.as_str(), url.port)).await?;
        if url.tls {
            let tls = connect_tls(&url.host, tcp).await?;
            exchange(tls, method, &url, headers, body, limits.max_body).await
        } else {
            exchange(tcp, method, &url, headers, body, limits.max_body).await
        }
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP request timed out"))?
}

/// Like [`request`], for a URL a user supplied (Web Push endpoints): only
/// `https://`, and only to a host that resolves exclusively to public
/// addresses — never loopback, private, link-local or CGNAT space. The
/// connection goes to the address that was checked, so a DNS answer cannot
/// change between the check and the connect.
///
/// # Errors
///
/// Returns an error for a non-https URL, a host with a non-public address,
/// or any failure of [`request`].
pub async fn request_public(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    limits: Limits,
) -> std::io::Result<Response> {
    let parsed = Url::parse(url)?;
    let refused =
        |what: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, what.to_owned());
    if !parsed.tls {
        return Err(refused("only https:// URLs are allowed"));
    }
    tokio::time::timeout(limits.timeout, async {
        let addrs: Vec<std::net::SocketAddr> =
            tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
                .await?
                .collect();
        if addrs.is_empty() || !addrs.iter().all(|a| crate::dnsbl::is_public(a.ip())) {
            return Err(refused(
                "the host does not resolve to public addresses only",
            ));
        }
        let tcp = tokio::net::TcpStream::connect(addrs.as_slice()).await?;
        let tls = connect_tls(&parsed.host, tcp).await?;
        exchange(tls, method, &parsed, headers, body, limits.max_body).await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP request timed out"))?
}

/// Run one request over an established stream (also the test entry point).
///
/// # Errors
///
/// Returns an I/O error on protocol failure or an oversized response.
pub async fn exchange<S>(
    mut stream: S,
    method: &str,
    url: &Url,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    max_body: usize,
) -> std::io::Result<Response>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let invalid =
        |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: ferrixd/{}\r\n",
        url.path,
        url.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    for (name, value) in headers {
        if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            return Err(invalid("line break in an HTTP header"));
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if let Some(body) = body {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    // Read everything (the server closes); bound the total size.
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > max_body + 64 * 1024 {
            return Err(invalid("HTTP response too large"));
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| invalid("truncated HTTP response head"))?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| invalid("non-UTF-8 HTTP head"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("malformed HTTP status line"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        body = dechunk(&body).ok_or_else(|| invalid("malformed chunked body"))?;
    } else if let Some(len) = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        // A connection cut short must not pass for a complete body (an
        // object-store download would otherwise be served truncated).
        let bodiless =
            method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304);
        if body.len() < len && !bodiless {
            return Err(invalid("truncated HTTP response body"));
        }
        body.truncate(len);
    }
    if body.len() > max_body {
        return Err(invalid("HTTP response too large"));
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}

/// Decode a `Transfer-Encoding: chunked` body.
fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(data.get(..size)?);
        data = data.get(size + 2..)?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn public_requests_refuse_plain_http_and_private_addresses() {
        let limits = Limits {
            timeout: std::time::Duration::from_secs(2),
            max_body: 1024,
        };
        for url in [
            "http://push.example/x",
            "https://127.0.0.1:9/x",
            "https://[::1]:9/x",
            "https://10.0.0.1/x",
            "https://localhost:9/x",
        ] {
            let err = request_public("POST", url, &[], None, limits)
                .await
                .unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{url}: {err}"
            );
        }
    }

    #[test]
    fn urls_parse_with_defaults_and_v6() {
        let u = Url::parse("https://acme.example/dir?x=1").unwrap();
        assert_eq!(
            (u.tls, u.host.as_str(), u.port, u.path.as_str()),
            (true, "acme.example", 443, "/dir?x=1")
        );
        let u = Url::parse("http://[::1]:8080").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("::1", 8080, "/")
        );
        assert_eq!(u.host_header(), "[::1]:8080");
        assert!(Url::parse("ftp://x").is_err());
        assert!(Url::parse("http://user@host/").is_err());
    }

    #[tokio::test]
    async fn exchange_decodes_chunked_bodies() {
        let (client, mut server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            server
                .write_all(b"HTTP/1.1 201 Created\r\nReplay-Nonce: abc\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
                .await
                .unwrap();
            request
        });
        let url = Url::parse("http://h.test/p").unwrap();
        let resp = exchange(
            client,
            "POST",
            &url,
            &[("Content-Type", "text/plain")],
            Some(b"hi"),
            1024,
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 201);
        assert_eq!(resp.header("replay-nonce"), Some("abc"));
        assert_eq!(resp.body, b"hello world");
        let request = task.await.unwrap();
        assert!(
            request.starts_with("POST /p HTTP/1.1\r\nHost: h.test\r\n"),
            "{request}"
        );
        assert!(request.contains("Content-Length: 2\r\n\r\nhi"), "{request}");
    }

    #[tokio::test]
    async fn a_truncated_body_is_an_error() {
        let (client, mut server) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let _ = server.read(&mut buf).await.unwrap();
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
                .await
                .unwrap();
        });
        let url = Url::parse("http://h.test/").unwrap();
        let err = exchange(client, "GET", &url, &[], None, 1024)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn urls_with_line_breaks_or_spaces_are_refused() {
        assert!(Url::parse("https://h/x HTTP/1.1\r\nX-Evil: 1").is_err());
        assert!(Url::parse("https://h/a b").is_err());
        assert!(Url::parse("https://h\r\n/").is_err());
        assert!(Url::parse("https://h/%0D%0A").is_ok(), "escaped is fine");
    }

    #[tokio::test]
    async fn header_injection_is_refused() {
        let (client, _server) = tokio::io::duplex(64);
        let url = Url::parse("http://h.test/").unwrap();
        let err = exchange(client, "GET", &url, &[("X", "a\r\nEvil: 1")], None, 64)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
