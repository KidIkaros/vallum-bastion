// SPDX-License-Identifier: Apache-2.0

//! Bounded-concurrency, handshake-timeout-hardened bastion accept loop.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use vallum_protocol::{StaticIdentity, Suite};

use crate::auth::LiveAuthorizer;
use crate::transport::{BastionStream, TransportError};
use crate::{current_unix_secs, hex_encode};

/// Wall-clock time source for bastion grant validity checks.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> Result<u64, String> + Send + Sync>);

impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Clock(..)")
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::system()
    }
}

impl Clock {
    /// Uses the host system clock (`current_unix_secs`).
    #[must_use]
    pub fn system() -> Self {
        Self(Arc::new(current_unix_secs))
    }

    /// Always returns a fixed UNIX timestamp (useful for deterministic expiry tests).
    #[must_use]
    pub fn fixed(unix_secs: u64) -> Self {
        Self(Arc::new(move || Ok(unix_secs)))
    }

    /// Injects a custom clock callback.
    #[must_use]
    pub fn custom<F>(f: F) -> Self
    where
        F: Fn() -> Result<u64, String> + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }

    /// Reads the current UNIX timestamp in seconds.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string if the underlying clock fails.
    pub fn now_unix(&self) -> Result<u64, String> {
        (self.0)()
    }
}

/// Configuration for [`serve_on_listener`].
#[derive(Debug, Clone)]
pub struct ServeConfig {
    /// Upstream TCP address (e.g. `127.0.0.1:2222`).
    pub upstream_addr: String,
    /// Cipher suite enforced by this listener.
    pub suite: Suite,
    /// Responder's static identity.
    pub local: Arc<StaticIdentity>,
    /// Peer authorization engine (revocations + CA grants + pinned keys).
    pub authorizer: LiveAuthorizer,
    /// Clock source used when checking grant validity windows.
    pub clock: Clock,
    /// Maximum allowed time for the 3-message handshake before closing.
    pub handshake_timeout: Duration,
    /// Maximum concurrent in-flight handshakes (guards CPU/KEM work).
    pub max_pending_handshakes: usize,
    /// Maximum total concurrent active + handshaking TCP connections.
    pub max_connections: usize,
    /// Require valid pre-KEM `MAC1` on `InitHello`.
    pub require_mac1: bool,
}

/// Runs the hardened bastion accept loop on `listener` until `shutdown` resolves.
///
/// # Errors
///
/// Returns [`io::Error`] on listener accept failure or invalid semaphore bounds.
pub async fn serve_on_listener(
    listener: TcpListener,
    config: ServeConfig,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let conn_limiter = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let hs_limiter = Arc::new(Semaphore::new(config.max_pending_handshakes.max(1)));
    let config = Arc::new(config);

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                eprintln!("vallum-bastion shutting down cleanly");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (tcp, remote) = accepted?;
                let Ok(conn_permit) = Arc::clone(&conn_limiter).try_acquire_owned() else {
                    eprintln!("vallum-bastion [{remote}] dropped: max_connections reached");
                    drop(tcp);
                    continue;
                };
                let Ok(hs_permit) = Arc::clone(&hs_limiter).try_acquire_owned() else {
                    eprintln!("vallum-bastion [{remote}] dropped: max_pending_handshakes reached");
                    drop(conn_permit);
                    drop(tcp);
                    continue;
                };
                let cfg = Arc::clone(&config);
                tokio::spawn(async move {
                    let _conn_guard = conn_permit;
                    if let Err(err) = handle_connection(tcp, remote, cfg, hs_permit).await {
                        eprintln!("vallum-bastion [{remote}] rejected/closed: {err}");
                    }
                });
            }
        }
    }
}

async fn handle_connection(
    tcp: TcpStream,
    remote: SocketAddr,
    config: Arc<ServeConfig>,
    hs_permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _ = tcp.set_nodelay(true);
    let now_unix = config.clock.now_unix().map_err(io::Error::other)?;
    let client_id = remote.ip().to_string();

    let accept_fut = BastionStream::accept_with_authorizer(
        tcp,
        config.suite,
        &config.local,
        &config.authorizer,
        client_id.as_bytes(),
        config.require_mac1,
        now_unix,
    );

    let result = tokio::time::timeout(config.handshake_timeout, accept_fut).await;
    // Release the handshake slot immediately once handshake completes or fails so
    // long-lived SSH sessions never consume pending-handshake capacity.
    drop(hs_permit);

    let (mut stream, session) = match result {
        Ok(res) => res?,
        Err(_) => {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("handshake exceeded {:?}", config.handshake_timeout),
            ))
            .into());
        }
    };

    let tr_prefix = hex_encode(&session.transcript[..8]);
    let hint_hex = hex_encode(&session.peer_hint);
    eprintln!(
        "vallum-bastion [{remote}] authenticated suite=0x{:04x} label={} peer_hint={hint_hex} transcript={tr_prefix}",
        session.suite_id,
        session.label,
    );

    let mut upstream = TcpStream::connect(&config.upstream_addr).await?;
    let _ = upstream.set_nodelay(true);
    let (from_client, to_client) =
        tokio::io::copy_bidirectional_with_sizes(&mut stream, &mut upstream, 64 * 1024, 64 * 1024)
            .await?;
    eprintln!(
        "vallum-bastion [{remote}] closed transcript={tr_prefix} rx={from_client}B tx={to_client}B"
    );
    Ok(())
}
