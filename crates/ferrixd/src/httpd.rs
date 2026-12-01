//! A small, strict HTTP/1.1 server for ferrixd's own endpoints (file
//! uploads, the web client, the admin API).
//!
//! Deliberately minimal: one request per connection (`Connection: close`),
//! bodies only with `Content-Length` (no chunked uploads), bounded header
//! size, per-route body limits checked *before* the body is read, timeouts
//! on every phase, and `Expect: 100-continue` support for `curl`-style
//! uploaders. TLS reuses the IRC listeners' hot-reloadable certificate.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::debug;

use crate::tls::SharedServerTls;

/// Longest accepted request head (request line + headers).
const MAX_HEAD: usize = 16 * 1024;
/// Time allowed for the TLS handshake and the request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Time allowed for the request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(300);
/// Time allowed for writing the response.
const WRITE_TIMEOUT: Duration = Duration::from_secs(300);

/// A parsed request.
#[derive(Debug, Clone)]
pub struct Request {
    /// Upper-case method.
    pub method: String,
    /// Path without the query string (not percent-decoded).
    pub path: String,
    /// Raw query string (without `?`).
    pub query: String,
    /// Headers, names lower-cased.
    pub headers: Vec<(String, String)>,
    /// The body (empty without `Content-Length`).
    pub body: Vec<u8>,
    /// The peer.
    pub peer: SocketAddr,
    /// Whether the connection was TLS.
    pub secure: bool,
}

impl Request {
    /// The first header named `name` (lower-case).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// A query parameter (not percent-decoded).
    #[must_use]
    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }

    /// A cookie value.
    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k == "cookie")
            .flat_map(|(_, v)| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
}

/// A response.
#[derive(Debug, Clone)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Headers.
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
}

impl Response {
    /// A response with a body and content type.
    #[must_use]
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
            body: body.into(),
        }
    }

    /// A plain-text response.
    #[must_use]
    pub fn text(status: u16, text: &str) -> Self {
        Self::new(status, "text/plain; charset=utf-8", format!("{text}\n"))
    }

    /// A JSON response.
    #[must_use]
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self::new(status, "application/json", value.to_string())
    }

    /// An empty response.
    #[must_use]
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Add a header.
    #[must_use]
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn head_bytes(&self, head_only: bool) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status));
        for (name, value) in &self.headers {
            // Headers are built by us, but never let a value split the head.
            if !name.contains(['\r', '\n', ':']) && !value.contains(['\r', '\n']) {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        if !head_only || !self.body.is_empty() {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");
        head.into_bytes()
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// A boxed response future.
pub type BoxFuture = Pin<Box<dyn Future<Output = Response> + Send>>;

/// An HTTP application.
pub trait Service: Send + Sync + 'static {
    /// The largest body accepted for `method path` (0 = none), checked
    /// before the body is read.
    fn body_limit(&self, method: &str, path: &str) -> usize;
    /// Handle one request.
    fn handle(self: Arc<Self>, request: Request) -> BoxFuture;
}

/// Accept connections on `listener` forever, over TLS when `tls` is given.
///
/// # Errors
///
/// Never returns normally; errors on individual connections are logged.
pub async fn serve<S: Service>(
    listener: TcpListener,
    tls: Option<Arc<SharedServerTls>>,
    service: Arc<S>,
) -> Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                debug!(%err, "http accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let service = service.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            match tls {
                Some(tls) => {
                    let acceptor = tls.acceptor();
                    match tokio::time::timeout(HEAD_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => connection(stream, peer, true, service).await,
                        _ => debug!(%peer, "http TLS handshake failed"),
                    }
                }
                None => connection(stream, peer, false, service).await,
            }
        });
    }
}

/// Serve one request on an established stream (also the test entry point).
pub async fn connection<St, S>(mut stream: St, peer: SocketAddr, secure: bool, service: Arc<S>)
where
    St: AsyncRead + AsyncWrite + Unpin,
    S: Service,
{
    let mut head_only = false;
    let response = match read_request(&mut stream, peer, secure, &*service).await {
        Ok(request) => {
            head_only = request.method == "HEAD";
            service.handle(request).await
        }
        Err(Some(response)) => response,
        Err(None) => return,
    };
    let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(&response.head_bytes(head_only)).await?;
        if !head_only {
            stream.write_all(&response.body).await?;
        }
        stream.flush().await?;
        stream.shutdown().await
    })
    .await;
}

/// Read and parse one request. `Err(Some)` is an error response to send,
/// `Err(None)` means drop the connection.
async fn read_request<St, S>(
    stream: &mut St,
    peer: SocketAddr,
    secure: bool,
    service: &S,
) -> Result<Request, Option<Response>>
where
    St: AsyncRead + AsyncWrite + Unpin,
    S: Service,
{
    let mut buf = Vec::with_capacity(2048);
    let head_end = tokio::time::timeout(HEAD_TIMEOUT, async {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(pos) = memchr::memmem::find(&buf, b"\r\n\r\n") {
                return Ok(pos);
            }
            if buf.len() > MAX_HEAD {
                return Err(Some(Response::text(431, "request head too large")));
            }
            let n = stream.read(&mut chunk).await.map_err(|_| None)?;
            if n == 0 {
                return Err(None);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| None)??;

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| Some(Response::text(400, "bad request")))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(Some(Response::text(400, "bad request line")));
    };
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return Err(Some(Response::text(400, "bad request line")));
    }
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Some(Response::text(400, "bad header")));
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.to_owned(), String::new()),
    };
    let method = method.to_ascii_uppercase();
    let mut request = Request {
        method,
        path,
        query,
        headers,
        body: Vec::new(),
        peer,
        secure,
    };

    if request
        .header("transfer-encoding")
        .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
    {
        return Err(Some(Response::text(
            411,
            "chunked bodies are not supported; send Content-Length",
        )));
    }
    let length = match request.header("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| Some(Response::text(400, "bad Content-Length")))?,
        None => 0,
    };
    if length > 0 {
        let limit = service.body_limit(&request.method, &request.path);
        if length > limit {
            return Err(Some(Response::text(413, "body too large")));
        }
        if request
            .header("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(|_| None)?;
        }
        let mut body = buf[head_end + 4..].to_vec();
        if body.len() > length {
            body.truncate(length);
        }
        let need = length - body.len();
        if need > 0 {
            let start = body.len();
            body.resize(length, 0);
            tokio::time::timeout(BODY_TIMEOUT, stream.read_exact(&mut body[start..]))
                .await
                .map_err(|_| None)?
                .map_err(|_| None)?;
        }
        request.body = body;
    }
    Ok(request)
}

/// Percent-decode a URL component (`+` is left alone). `None` on invalid
/// escapes or non-UTF-8 output.
#[must_use]
pub fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Percent-encode everything but RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    struct Echo;

    impl Service for Echo {
        fn body_limit(&self, _method: &str, path: &str) -> usize {
            if path == "/small" { 4 } else { 1024 }
        }
        fn handle(self: Arc<Self>, request: Request) -> BoxFuture {
            Box::pin(async move {
                Response::text(
                    200,
                    &format!(
                        "{} {} q={} body={}",
                        request.method,
                        request.path,
                        request.query,
                        String::from_utf8_lossy(&request.body)
                    ),
                )
            })
        }
    }

    async fn roundtrip(raw: &[u8]) -> String {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let task = tokio::spawn(connection(server, peer, false, Arc::new(Echo)));
        client.write_all(raw).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn requests_are_parsed_and_bounded() {
        let ok =
            roundtrip(b"POST /x?a=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.ends_with("POST /x q=a=1 body=hello\n"), "{ok}");

        let big = roundtrip(b"POST /small HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello").await;
        assert!(big.starts_with("HTTP/1.1 413"), "{big}");

        let chunked = roundtrip(
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        assert!(chunked.starts_with("HTTP/1.1 411"), "{chunked}");

        let cont =
            roundtrip(b"PUT /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi")
                .await;
        assert!(
            cont.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200"),
            "{cont}"
        );

        let head = roundtrip(b"HEAD /x HTTP/1.1\r\n\r\n").await;
        assert!(head.ends_with("\r\n\r\n"), "no body for HEAD: {head}");

        let junk = roundtrip(b"GARBAGE\r\n\r\n").await;
        assert!(junk.starts_with("HTTP/1.1 400"), "{junk}");
    }

    #[test]
    fn percent_coding_roundtrips() {
        assert_eq!(percent_encode("a b/ä"), "a%20b%2F%C3%A4");
        assert_eq!(percent_decode("a%20b%2F%C3%A4").as_deref(), Some("a b/ä"));
        assert_eq!(percent_decode("%zz"), None);
    }
}
