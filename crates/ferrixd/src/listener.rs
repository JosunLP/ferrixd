//! Listener layer: accept, TLS-terminate, and spawn a task per client.
//!
//! Sockets are bound by the caller and handed in already-bound, so binding
//! failures surface at startup and tests can listen on an ephemeral port.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tracing::{Instrument, debug, info, info_span, warn};

use crate::connection::{self, ConnContext};
use crate::tls::SharedServerTls;

/// How long a listener pauses after a failed `accept`. The usual cause is
/// descriptor exhaustion (`EMFILE`), and the listening socket then stays
/// readable: retrying at once spins a core and writes a warning per spin
/// until the disk is full, while the pause lets connections close.
pub(crate) const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(50);

/// Log a failed `accept` and pause before the next one.
pub(crate) async fn accept_failed(addr: SocketAddr, err: &std::io::Error) {
    warn!(%addr, %err, "accept failed");
    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
}

/// Accept TLS connections forever, terminating TLS before handing off. The
/// acceptor is rebuilt per connection from `tls`, so a `REHASH`-triggered
/// certificate swap takes effect for new handshakes without a restart.
pub async fn run_tls(
    listener: TcpListener,
    tls: Arc<SharedServerTls>,
    params: ConnContext,
    handshake_timeout: Duration,
) -> Result<()> {
    let addr = listener
        .local_addr()
        .context("reading TLS listener local address")?;
    info!(%addr, "TLS listener accepting");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                // Transient accept errors (e.g. fd exhaustion) must not kill the
                // listener.
                accept_failed(addr, &err).await;
                continue;
            }
        };
        prepare(&stream, peer);

        let acceptor = tls.acceptor();
        let params = params.clone();
        tokio::spawn(async move {
            // A stalled TLS handshake must not pin a task/fd: bound it in time
            // (connection throttling / handshake CPU protection).
            let tls = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(err)) => {
                    debug!(%peer, %err, "TLS handshake failed");
                    return;
                }
                Err(_elapsed) => {
                    debug!(%peer, "TLS handshake timed out");
                    return;
                }
            };
            // Extract the client certificate fingerprint for SASL EXTERNAL.
            let cert_fp = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(<[_]>::first)
                .map(crate::tls::cert_fingerprint);
            let kx = crate::tls::kx_group(tls.get_ref().1);
            connection::serve(tls, peer, params, cert_fp, true, kx)
                .instrument(info_span!("conn", %peer))
                .await;
        });
    }
}

/// Accept plaintext connections forever. Intended for local testing only; the
/// configuration layer refuses a non-loopback plaintext bind by default.
pub async fn run_plain(listener: TcpListener, params: ConnContext) -> Result<()> {
    let addr = listener
        .local_addr()
        .context("reading plaintext listener local address")?;
    warn!(%addr, "PLAINTEXT listener accepting — traffic on this port is unencrypted");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                accept_failed(addr, &err).await;
                continue;
            }
        };
        prepare(&stream, peer);

        let params = params.clone();
        tokio::spawn(async move {
            connection::serve(stream, peer, params, None, false, None)
                .instrument(info_span!("conn", %peer))
                .await;
        });
    }
}

/// Accept plaintext WebSocket (`ws://`) connections forever. Loopback-only by
/// default (the config layer refuses a non-loopback plaintext bind); put a TLS
/// terminating proxy in front, or use [`run_wss`], for anything public.
pub async fn run_ws(
    listener: TcpListener,
    params: ConnContext,
    handshake_timeout: Duration,
) -> Result<()> {
    let addr = listener
        .local_addr()
        .context("reading WebSocket listener local address")?;
    warn!(%addr, "PLAINTEXT WebSocket listener accepting — traffic on this port is unencrypted");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                accept_failed(addr, &err).await;
                continue;
            }
        };
        prepare(&stream, peer);

        let params = params.clone();
        tokio::spawn(async move {
            // A stalled upgrade handshake must not pin a task/fd.
            let max_line = params.max_line;
            let ws = match tokio::time::timeout(
                handshake_timeout,
                crate::websocket::accept(stream, max_line),
            )
            .await
            {
                Ok(Ok(ws)) => ws,
                Ok(Err(err)) => {
                    debug!(%peer, %err, "WebSocket handshake failed");
                    return;
                }
                Err(_elapsed) => {
                    debug!(%peer, "WebSocket handshake timed out");
                    return;
                }
            };
            connection::serve(ws, peer, params, None, false, None)
                .instrument(info_span!("conn", %peer))
                .await;
        });
    }
}

/// Accept secure WebSocket (`wss://`) connections forever: terminate TLS, then
/// perform the WebSocket handshake, then hand the byte stream to the connection
/// layer (marked secure, with any client-certificate fingerprint for SASL
/// EXTERNAL).
pub async fn run_wss(
    listener: TcpListener,
    tls: Arc<SharedServerTls>,
    params: ConnContext,
    handshake_timeout: Duration,
) -> Result<()> {
    let addr = listener
        .local_addr()
        .context("reading secure WebSocket listener local address")?;
    info!(%addr, "TLS WebSocket listener accepting");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                accept_failed(addr, &err).await;
                continue;
            }
        };
        prepare(&stream, peer);

        let acceptor = tls.acceptor();
        let params = params.clone();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(err)) => {
                    debug!(%peer, %err, "TLS handshake failed");
                    return;
                }
                Err(_elapsed) => {
                    debug!(%peer, "TLS handshake timed out");
                    return;
                }
            };
            let cert_fp = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(<[_]>::first)
                .map(crate::tls::cert_fingerprint);
            let kx = crate::tls::kx_group(tls.get_ref().1);
            let max_line = params.max_line;
            let ws = match tokio::time::timeout(
                handshake_timeout,
                crate::websocket::accept(tls, max_line),
            )
            .await
            {
                Ok(Ok(ws)) => ws,
                Ok(Err(err)) => {
                    debug!(%peer, %err, "WebSocket handshake failed");
                    return;
                }
                Err(_elapsed) => {
                    debug!(%peer, "WebSocket handshake timed out");
                    return;
                }
            };
            connection::serve(ws, peer, params, cert_fp, true, kx)
                .instrument(info_span!("conn", %peer))
                .await;
        });
    }
}

/// Common per-socket setup and logging.
fn prepare(stream: &TcpStream, peer: SocketAddr) {
    // Disable Nagle: IRC is latency-sensitive and messages are small.
    if let Err(err) = stream.set_nodelay(true) {
        debug!(%peer, %err, "set_nodelay failed");
    }
    debug!(event = "connection.accepted", %peer, "accepted connection");
}
