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
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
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
    /// The TLS key exchange group, when TLS.
    pub kx: Option<String>,
    /// Who [`Service::authorize_body`] authenticated, if anyone.
    pub principal: Option<String>,
    /// The raw bytes read so far (head and any body), for upgrades.
    raw: Vec<u8>,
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

    /// Set a header, replacing one of the same name.
    #[must_use]
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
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

/// A byte stream a connection can be handed over as.
pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

/// A connection taken over by [`Service::upgrade`]: the bytes already read
/// (the request head) are replayed before the rest of the stream, so a
/// protocol handler can parse the request itself.
pub struct Upgraded {
    prefix: Vec<u8>,
    pos: usize,
    inner: Box<dyn IoStream>,
}

impl std::fmt::Debug for Upgraded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upgraded")
            .field("prefix", &self.prefix.len())
            .finish_non_exhaustive()
    }
}

impl AsyncRead for Upgraded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.pos);
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Upgraded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// An HTTP application.
pub trait Service: Send + Sync + 'static {
    /// The largest body accepted for `method path` (0 = none), checked
    /// before the body is read.
    fn body_limit(&self, method: &str, path: &str) -> usize;
    /// Decide, from the request head alone, whether its body may be read:
    /// `Ok(principal)` (who authenticated, if the route needs it) or the
    /// response to send instead. Runs before `100 Continue` and before any
    /// body byte is buffered, so a route that needs credentials never
    /// buffers a body for an unauthenticated peer.
    fn authorize_body(&self, _request: &Request) -> Result<Option<String>, Response> {
        Ok(None)
    }
    /// Handle one request.
    fn handle(self: Arc<Self>, request: Request) -> BoxFuture;
    /// Whether this request switches protocols (e.g. a WebSocket upgrade)
    /// and should be handed to [`Service::upgrade`] instead.
    fn wants_upgrade(&self, _request: &Request) -> bool {
        false
    }
    /// Open connections one source network may hold. A service whose
    /// connections are long-lived sessions (WebSocket IRC) raises it with
    /// its own per-source session limit, so one reverse proxy carrying many
    /// users is not cut off below that limit.
    fn max_connections_per_source(&self) -> usize {
        MAX_CONNECTIONS_PER_SOURCE
    }
    /// Take over the connection; the request head is replayed first.
    fn upgrade(
        self: Arc<Self>,
        _request: Request,
        _stream: Upgraded,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async {})
    }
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
    let slots = Arc::new(Slots::default());
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                debug!(%err, "http accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let per_source = service.max_connections_per_source();
        let Some(slot) = ConnectionSlot::take(&slots, peer, per_source) else {
            debug!(%peer, "http connection refused: too many open connections");
            continue;
        };
        let _ = stream.set_nodelay(true);
        let service = service.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _slot = slot;
            match tls {
                Some(tls) => {
                    let acceptor = tls.acceptor();
                    match tokio::time::timeout(HEAD_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => {
                            let kx = crate::tls::kx_group(stream.get_ref().1);
                            connection_kx(stream, peer, true, kx, service).await;
                        }
                        _ => debug!(%peer, "http TLS handshake failed"),
                    }
                }
                None => connection(stream, peer, false, service).await,
            }
        });
    }
}

/// Open connections one source network may hold by default (see
/// [`Service::max_connections_per_source`]).
pub const MAX_CONNECTIONS_PER_SOURCE: usize = 64;
/// Open connections the listener holds in total.
const MAX_CONNECTIONS: usize = 8192;

/// Open-connection counts of one listener.
#[derive(Debug, Default)]
struct Slots {
    total: std::sync::atomic::AtomicUsize,
    per_source: dashmap::DashMap<std::net::IpAddr, usize>,
}

/// One accepted connection's place in [`Slots`], released on drop.
#[derive(Debug)]
struct ConnectionSlot {
    slots: Arc<Slots>,
    source: std::net::IpAddr,
}

impl ConnectionSlot {
    fn take(slots: &Arc<Slots>, peer: SocketAddr, per_source: usize) -> Option<Self> {
        use std::sync::atomic::Ordering;
        let source = crate::authlimit::source_key(peer.ip());
        {
            let mut count = slots.per_source.entry(source).or_insert(0);
            if *count >= per_source {
                return None;
            }
            if slots.total.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                slots.total.fetch_sub(1, Ordering::AcqRel);
                drop(count);
                slots.per_source.remove_if(&source, |_, &n| n == 0);
                return None;
            }
            *count += 1;
        }
        Some(Self {
            slots: slots.clone(),
            source,
        })
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.slots
            .total
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        if let Some(mut count) = self.slots.per_source.get_mut(&self.source) {
            *count = count.saturating_sub(1);
        }
        self.slots
            .per_source
            .remove_if(&self.source, |_, &n| n == 0);
    }
}

/// Serve one request on an established stream (also the test entry point).
pub async fn connection<St, S>(stream: St, peer: SocketAddr, secure: bool, service: Arc<S>)
where
    St: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Service,
{
    connection_kx(stream, peer, secure, None, service).await;
}

/// [`connection`], recording the TLS key exchange group.
async fn connection_kx<St, S>(
    mut stream: St,
    peer: SocketAddr,
    secure: bool,
    kx: Option<String>,
    service: Arc<S>,
) where
    St: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Service,
{
    let mut head_only = false;
    let response = match read_request(&mut stream, peer, secure, kx, &*service).await {
        Ok(mut request) if service.wants_upgrade(&request) => {
            let upgraded = Upgraded {
                prefix: std::mem::take(&mut request.raw),
                pos: 0,
                inner: Box::new(stream),
            };
            service.upgrade(request, upgraded).await;
            return;
        }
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
    kx: Option<String>,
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
        kx,
        principal: None,
        raw: Vec::new(),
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
        request.principal = service.authorize_body(&request).map_err(Some)?;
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
            // Grow with the bytes that actually arrive: a declared length is
            // not an allocation a peer can make us do up front.
            tokio::time::timeout(
                BODY_TIMEOUT,
                (&mut *stream).take(need as u64).read_to_end(&mut body),
            )
            .await
            .map_err(|_| None)?
            .map_err(|_| None)?;
            if body.len() != length {
                return Err(None);
            }
        }
        request.body = body;
    } else {
        request.raw = buf;
    }
    Ok(request)
}

/// The content type for a file extension.
#[must_use]
pub fn content_type(path: &str) -> &'static str {
    let ext = path
        .rsplit_once('.')
        .map_or("", |(_, e)| e)
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Serve a file below `root` for the URL path `url_path` (`/` →
/// `index`). Paths that do not name a file with an extension fall back to
/// `fallback` (single-page apps). `None` when nothing matches. Traversal
/// (`..`, backslashes, NUL, hidden files) is refused.
pub async fn static_file(
    root: &std::path::Path,
    url_path: &str,
    index: &str,
    fallback: Option<&str>,
) -> Option<Response> {
    let decoded = percent_decode(url_path)?;
    let relative = decoded.trim_start_matches('/');
    let relative = if relative.is_empty() { index } else { relative };
    if relative.contains(['\\', '\0'])
        || relative
            .split('/')
            .any(|seg| seg.is_empty() || seg.starts_with('.'))
    {
        return None;
    }
    let (name, body) = match tokio::fs::read(root.join(relative)).await {
        Ok(body) => (relative.to_owned(), body),
        Err(_) => {
            let last = relative.rsplit('/').next().unwrap_or_default();
            let fallback = fallback.filter(|_| !last.contains('.'))?;
            (
                fallback.to_owned(),
                tokio::fs::read(root.join(fallback)).await.ok()?,
            )
        }
    };
    let cache = if name.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Some(
        Response::new(200, content_type(&name), body)
            .with("Cache-Control", cache)
            .with("X-Content-Type-Options", "nosniff"),
    )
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
            // `from_str_radix` would also accept a sign (`%+1`).
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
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

    struct Guarded;

    impl Service for Guarded {
        fn body_limit(&self, _method: &str, _path: &str) -> usize {
            1 << 30
        }
        fn authorize_body(&self, request: &Request) -> Result<Option<String>, Response> {
            match request.header("authorization") {
                Some(who) => Ok(Some(who.to_owned())),
                None => Err(Response::text(401, "authentication required")),
            }
        }
        fn handle(self: Arc<Self>, request: Request) -> BoxFuture {
            Box::pin(async move {
                Response::text(
                    200,
                    &format!("{:?} {}", request.principal, request.body.len()),
                )
            })
        }
    }

    #[tokio::test]
    async fn bodies_are_refused_before_authentication() {
        // A 1 GiB declaration without credentials is answered at once: no
        // body is awaited, nothing is buffered, no `100 Continue` is sent.
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let task = tokio::spawn(connection(server, peer, false, Arc::new(Guarded)));
        client
            .write_all(b"POST /upload HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1073741824\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        task.await.unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("HTTP/1.1 401"), "{out}");

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(connection(server, peer, false, Arc::new(Guarded)));
        client
            .write_all(
                b"POST /upload HTTP/1.1\r\nAuthorization: alice\r\nContent-Length: 3\r\n\r\nabc",
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.ends_with("Some(\"alice\") 3\n"), "{out}");
    }

    #[test]
    fn connection_slots_are_bounded_per_source() {
        let slots = Arc::new(Slots::default());
        let a: SocketAddr = "[2001:db8::1]:1".parse().unwrap();
        let b: SocketAddr = "[2001:db8::2]:1".parse().unwrap();
        let held: Vec<_> = (0..MAX_CONNECTIONS_PER_SOURCE)
            .map(|_| ConnectionSlot::take(&slots, a, MAX_CONNECTIONS_PER_SOURCE).unwrap())
            .collect();
        assert!(
            ConnectionSlot::take(&slots, b, MAX_CONNECTIONS_PER_SOURCE).is_none(),
            "same /64"
        );
        drop(held);
        assert!(slots.per_source.is_empty());
        assert!(ConnectionSlot::take(&slots, b, MAX_CONNECTIONS_PER_SOURCE).is_some());
    }

    #[tokio::test]
    async fn static_files_refuse_traversal() {
        let dir = std::env::temp_dir().join(format!("ferrixd-static-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), "<p>hi").unwrap();
        std::fs::write(dir.join("assets/app.js"), "x").unwrap();
        let get = |p: &'static str| {
            let dir = dir.clone();
            async move { static_file(&dir, p, "index.html", Some("index.html")).await }
        };
        assert_eq!(get("/").await.unwrap().body, b"<p>hi");
        let js = get("/assets/app.js").await.unwrap();
        assert!(
            js.headers
                .iter()
                .any(|(k, v)| k == "Cache-Control" && v.contains("immutable"))
        );
        assert_eq!(
            get("/channel/foo").await.unwrap().body,
            b"<p>hi",
            "SPA fallback"
        );
        assert!(get("/missing.js").await.is_none());
        assert!(get("/../etc/passwd").await.is_none());
        assert!(get("/%2e%2e/etc/passwd").await.is_none());
        assert!(get("/.git/config").await.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn percent_coding_roundtrips() {
        assert_eq!(percent_encode("a b/ä"), "a%20b%2F%C3%A4");
        assert_eq!(percent_decode("a%20b%2F%C3%A4").as_deref(), Some("a b/ä"));
        assert_eq!(percent_decode("%zz"), None);
        assert_eq!(percent_decode("%+1"), None, "no sign in an escape");
    }
}
