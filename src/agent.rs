// SPDX-License-Identifier: Apache-2.0

//! Local memory-resident key agent over a `0600` Unix domain socket (`VAGENT1`).
//!
//! Unlocks an `orgb2:` passphrase-protected identity once in memory and dials
//! bastion handshakes on behalf of short-lived OpenSSH `ProxyCommand` invocations.

use std::fs;
use std::future::Future;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use vallum_protocol::{PeerIdentity, StaticIdentity, Suite};

use crate::hex_encode;
use crate::transport::{dial_bastion, ConnectOptions, DialConfig};

const AGENT_PROTO_TAG: &str = "VAGENT1";
const MAX_AGENT_HEADER: usize = 16 * 1024;
const MAX_AGENT_REPLY: usize = 512;

/// Request sent by `vallum-bastion proxy/probe --agent-socket` to the local key agent.
#[derive(Debug, Clone)]
pub struct AgentRequest {
    /// Remote bastion endpoint (`host:port`).
    pub remote: String,
    /// Responder's `vallum1:` public line.
    pub server_pub_line: String,
    /// Wrap outbound TCP in TLS (for Caddy `:443`).
    pub tls: bool,
    /// Optional TLS SNI override.
    pub tls_sni: Option<String>,
    /// Optional `Host` header for `HTTP/1.1 Upgrade: vallum`.
    pub http_upgrade_host: Option<String>,
    /// Attach pre-KEM `MAC1` tag to `InitHello`.
    pub require_mac1: bool,
}

/// Handshake metadata returned by the local key agent before switching to raw forwarding.
#[derive(Debug, Clone)]
pub struct AgentConnected {
    /// Negotiated cipher suite ID.
    pub suite_id: u16,
    /// First 8 bytes of the transcript hash rendered as 16 hex chars.
    pub transcript_prefix: String,
}

/// Runtime configuration for [`serve_agent_on_listener`].
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Cipher suite matching `local`.
    pub suite: Suite,
    /// Unlocked static identity held in memory for the agent lifetime.
    pub local: Arc<StaticIdentity>,
    /// Maximum concurrent proxied sessions served by this agent.
    pub max_connections: usize,
}

/// Binds a Unix domain socket at `path` with strict `0600` permissions.
///
/// Creates parent directories with `0700` if absent and removes any stale socket file first.
///
/// # Errors
///
/// Returns [`io::Error`] if directory creation, cleanup, bind, or chmod fails.
pub fn bind_agent_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let existed = parent.exists();
        fs::create_dir_all(parent)?;
        if !existed {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    if path.exists() {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serves `VAGENT1` proxy dial requests on `listener` until `shutdown` resolves.
///
/// # Errors
///
/// Returns [`io::Error`] on listener accept failure.
pub async fn serve_agent_on_listener(
    listener: UnixListener,
    config: AgentConfig,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let limiter = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let config = Arc::new(config);

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                eprintln!("vallum-bastion agent shutting down cleanly");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (unix, _addr) = accepted?;
                let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
                    drop(unix);
                    continue;
                };
                let cfg = Arc::clone(&config);
                tokio::spawn(async move {
                    let _guard = permit;
                    if let Err(err) = handle_agent_client(unix, cfg).await {
                        eprintln!("vallum-bastion agent session error: {err}");
                    }
                });
            }
        }
    }
}

/// Connects to a running local agent at `socket_path` and requests a dialed bastion stream.
///
/// Reads only up to the first `\n` reply line so subsequent raw stream bytes (such as the
/// upstream SSH banner) remain unread on the returned [`UnixStream`].
///
/// # Errors
///
/// Returns [`io::Error`] if connecting, writing the request, or agent dialing fails.
pub async fn connect_via_agent(
    socket_path: &Path,
    req: &AgentRequest,
) -> io::Result<(UnixStream, AgentConnected)> {
    let header = serialize_request(req)?;
    let mut unix = UnixStream::connect(socket_path).await?;
    unix.write_all(header.as_bytes()).await?;
    unix.flush().await?;

    let reply = read_line_exact(&mut unix, MAX_AGENT_REPLY).await?;
    let trimmed = reply.trim_end_matches(&['\r', '\n'][..]);
    if let Some(rest) = trimmed.strip_prefix("OK ") {
        let mut parts = rest.split_whitespace();
        let suite_hex = parts
            .next()
            .ok_or_else(|| io::Error::other("malformed agent OK suite"))?;
        let tr_prefix = parts
            .next()
            .ok_or_else(|| io::Error::other("malformed agent OK transcript"))?;
        let suite_id = u16::from_str_radix(suite_hex, 16)
            .map_err(|err| io::Error::other(format!("invalid agent suite hex: {err}")))?;
        return Ok((
            unix,
            AgentConnected {
                suite_id,
                transcript_prefix: tr_prefix.to_owned(),
            },
        ));
    }
    if let Some(reason) = trimmed.strip_prefix("ERR ") {
        return Err(io::Error::other(reason.to_owned()));
    }
    Err(io::Error::other(format!(
        "unexpected agent reply: {trimmed}"
    )))
}

async fn handle_agent_client(mut unix: UnixStream, config: Arc<AgentConfig>) -> io::Result<()> {
    let req = match read_request(&mut unix).await {
        Ok(r) => r,
        Err(err) => {
            let _ = write_agent_err(&mut unix, &err.to_string()).await;
            return Err(err);
        }
    };

    let (suite_id, server_peer) = match PeerIdentity::from_public_line(&req.server_pub_line) {
        Ok(parsed) => parsed,
        Err(err) => {
            let msg = format!("invalid server public key: {err}");
            let _ = write_agent_err(&mut unix, &msg).await;
            return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
        }
    };
    if suite_id != config.suite.id() {
        let msg = format!(
            "suite mismatch: agent holds 0x{:04x}, server requires 0x{suite_id:04x}",
            config.suite.id()
        );
        let _ = write_agent_err(&mut unix, &msg).await;
        return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
    }

    let mut connect_opts = ConnectOptions::default().with_require_mac1(req.require_mac1);
    if let Some(host) = req.http_upgrade_host.clone() {
        connect_opts = connect_opts.with_http_upgrade_host(host);
    }
    let dial_cfg = DialConfig {
        remote: req.remote,
        tls: req.tls,
        tls_sni: req.tls_sni,
        connect_options: connect_opts,
    };

    let mut bastion = match dial_bastion(&dial_cfg, config.suite, &config.local, &server_peer).await
    {
        Ok(stream) => stream,
        Err(err) => {
            let msg = format!("{err}");
            let _ = write_agent_err(&mut unix, &msg).await;
            return Err(io::Error::other(msg));
        }
    };

    let tr_prefix = hex_encode(&bastion.channel().transcript()[..8]);
    let ok_line = format!("OK {:04x} {tr_prefix}\n", config.suite.id());
    unix.write_all(ok_line.as_bytes()).await?;
    unix.flush().await?;

    let _ = tokio::io::copy_bidirectional_with_sizes(&mut unix, &mut bastion, 64 * 1024, 64 * 1024)
        .await?;
    Ok(())
}

async fn write_agent_err(unix: &mut UnixStream, msg: &str) -> io::Result<()> {
    let single_line: String = msg
        .chars()
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .collect();
    let line = format!("ERR {single_line}\n");
    unix.write_all(line.as_bytes()).await?;
    unix.flush().await
}

fn serialize_request(req: &AgentRequest) -> io::Result<String> {
    validate_single_line("remote", &req.remote)?;
    validate_single_line("server_pub", &req.server_pub_line)?;
    if let Some(sni) = &req.tls_sni {
        validate_single_line("tls_sni", sni)?;
    }
    if let Some(host) = &req.http_upgrade_host {
        validate_single_line("http_upgrade_host", host)?;
    }
    let mut out = format!(
        "{AGENT_PROTO_TAG}\nremote={}\nserver_pub={}\ntls={}\nrequire_mac1={}\n",
        req.remote,
        req.server_pub_line,
        u8::from(req.tls),
        u8::from(req.require_mac1),
    );
    if let Some(sni) = &req.tls_sni {
        out.push_str(&format!("tls_sni={sni}\n"));
    }
    if let Some(host) = &req.http_upgrade_host {
        out.push_str(&format!("http_upgrade_host={host}\n"));
    }
    out.push('\n');
    if out.len() > MAX_AGENT_HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agent header exceeds maximum size",
        ));
    }
    Ok(out)
}

fn validate_single_line(field: &str, value: &str) -> io::Result<()> {
    if value.contains('\r') || value.contains('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("agent field `{field}` must not contain newlines"),
        ));
    }
    Ok(())
}

async fn read_request(unix: &mut UnixStream) -> io::Result<AgentRequest> {
    // Read byte-by-byte until `\n\n` so payload bytes after the header are never over-read.
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = unix.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading agent header",
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\n\n") {
            break;
        }
        if buf.len() >= MAX_AGENT_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "agent header exceeded 16 KiB limit",
            ));
        }
    }

    let text = std::str::from_utf8(&buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 agent header"))?;
    let mut lines = text.lines();
    let proto = lines.next().unwrap_or_default();
    if proto != AGENT_PROTO_TAG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected `{AGENT_PROTO_TAG}` header, got `{proto}`"),
        ));
    }

    let mut remote: Option<String> = None;
    let mut server_pub_line: Option<String> = None;
    let mut tls = false;
    let mut tls_sni: Option<String> = None;
    let mut http_upgrade_host: Option<String> = None;
    let mut require_mac1 = true;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let (key, val) = line.split_once('=').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed agent header line")
        })?;
        match key {
            "remote" => remote = Some(val.to_owned()),
            "server_pub" => server_pub_line = Some(val.to_owned()),
            "tls" => tls = val == "1",
            "tls_sni" => tls_sni = Some(val.to_owned()),
            "http_upgrade_host" => http_upgrade_host = Some(val.to_owned()),
            "require_mac1" => require_mac1 = val != "0",
            _ => {}
        }
    }

    Ok(AgentRequest {
        remote: remote.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing `remote` in agent request",
            )
        })?,
        server_pub_line: server_pub_line.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing `server_pub` in agent request",
            )
        })?,
        tls,
        tls_sni,
        http_upgrade_host,
        require_mac1,
    })
}

async fn read_line_exact(unix: &mut UnixStream, max_len: usize) -> io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let n = unix.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF waiting for agent reply",
            ));
        }
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() >= max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "agent reply line too long",
            ));
        }
    }
    String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 agent reply"))
}
