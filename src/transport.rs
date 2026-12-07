// SPDX-License-Identifier: Apache-2.0

//! Hardened `BastionStream<T>` transport with pre-KEM `MAC1` flood admission and
//! optional `HTTP/1.1 Upgrade: vallum` reverse-proxy traversal.

use core::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{ready, Context, Poll};

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use vallum_protocol::carrier::stream::{
    frame, upgrade_request, FrameError, FrameReader, MAX_HTTP_PRELUDE,
};
use vallum_protocol::sans_io::core::cookie::{admit_handshake, sign_with_cookies, Admission};
use vallum_protocol::sans_io::core::handshake::PEER_HINT_SIZE;
use vallum_protocol::sans_io::core::{Message, MessageBuilder};
use vallum_protocol::{
    Channel, Error as ProtocolError, HandshakeConfig, Initiator, PeerIdentity, Responder,
    StaticIdentity, Suite,
};

use crate::auth::{AuthError, AuthorizePeer};

/// Maximum plaintext bytes sealed into a single encrypted frame by [`AsyncWrite`].
pub const MAX_STREAM_CHUNK: usize = 14 * 1024;

/// Size of the stream read scratch buffer (`16 KiB`) so a full chunk reads in one syscall.
const STREAM_READ_SCRATCH_SIZE: usize = 16 * 1024;

/// Options controlling outbound bastion stream negotiation.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConnectOptions {
    /// If `Some(host)`, writes an `HTTP/1.1 Upgrade: vallum` request prelude before `InitHello`.
    pub http_upgrade_host: Option<String>,
    /// Attach WireGuard-style `MAC1` admission tag to `InitHello` (enabled by default).
    pub require_mac1: bool,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            http_upgrade_host: None,
            require_mac1: true,
        }
    }
}

impl ConnectOptions {
    /// Sets the `Host` header for sending an `HTTP/1.1 Upgrade: vallum` prelude before handshake.
    #[must_use]
    pub fn with_http_upgrade_host(mut self, host: impl Into<String>) -> Self {
        self.http_upgrade_host = Some(host.into());
        self
    }

    /// Configures whether the client attaches a pre-KEM `MAC1` tag on `InitHello`.
    #[must_use]
    pub fn with_require_mac1(mut self, require: bool) -> Self {
        self.require_mac1 = require;
        self
    }
}

/// Outbound TCP or TLS-wrapped carrier socket used by [`dial_bastion`].
#[derive(Debug)]
pub enum ClientSocket {
    /// Direct plaintext TCP transport (Bastion still encrypts end-to-end with Vallum).
    Tcp(TcpStream),
    /// Outer TLS 1.3/1.2 transport for traversing HTTPS `:443` reverse proxies (Caddy/Nginx).
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for ClientSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// Pre-built TLS client connectors cached for outbound `:443` Caddy traversal.
#[derive(Clone)]
pub struct TlsConnectors {
    default: tokio_rustls::TlsConnector,
    http11: tokio_rustls::TlsConnector,
}

impl fmt::Debug for TlsConnectors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsConnectors { webpki_roots: true }")
    }
}

impl TlsConnectors {
    /// Builds default (`h2` + `http/1.1`) and HTTP/1.1-ALPN TLS client connectors from `webpki_roots`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the underlying TLS configuration fails to initialize.
    pub fn webpki_default() -> Result<Self, io::Error> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Outer TLS is strictly stealth carrier framing for Caddy; Vallum handles PQ security inside.
        #[allow(deprecated)]
        let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
        let base_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| io::Error::other(format!("TLS config error: {err}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let mut http11_cfg = base_cfg.clone();
        // HTTP/1.1 Upgrade: vallum requires ALPN http/1.1 rather than h2.
        http11_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            default: tokio_rustls::TlsConnector::from(Arc::new(base_cfg)),
            http11: tokio_rustls::TlsConnector::from(Arc::new(http11_cfg)),
        })
    }

    fn for_upgrade(&self, use_http11: bool) -> &tokio_rustls::TlsConnector {
        if use_http11 {
            &self.http11
        } else {
            &self.default
        }
    }
}

fn shared_webpki_connectors() -> Result<&'static TlsConnectors, io::Error> {
    static CACHE: OnceLock<TlsConnectors> = OnceLock::new();
    if let Some(existing) = CACHE.get() {
        return Ok(existing);
    }
    let created = TlsConnectors::webpki_default()?;
    Ok(CACHE.get_or_init(|| created))
}

/// Dialer configuration for connecting to a remote Vallum bastion endpoint.
#[derive(Debug, Clone)]
pub struct DialConfig {
    /// Remote host and port (`host:port` or `[ipv6]:port`).
    pub remote: String,
    /// Wrap TCP in outer TLS before sending HTTP Upgrade / Vallum handshake.
    pub tls: bool,
    /// Override TLS SNI server name (defaults to `http_upgrade_host` or `remote` host).
    pub tls_sni: Option<String>,
    /// Optional pre-built TLS connectors injected by the composition root.
    pub tls_connectors: Option<TlsConnectors>,
    /// Handshake and HTTP Upgrade options passed to [`BastionStream::connect`].
    pub connect_options: ConnectOptions,
}

/// Extracts the hostname portion from `host:port` or `[ipv6]:port` for TLS SNI.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `remote` does not contain a valid host part.
pub fn extract_host_from_remote(remote: &str) -> Result<String, io::Error> {
    if let Some(rest) = remote.strip_prefix('[') {
        let (host, _) = rest.split_once(']').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("malformed bracketed remote address `{remote}`"),
            )
        })?;
        if !host.is_empty() {
            return Ok(host.to_owned());
        }
    }
    if let Some((host, _port)) = remote.rsplit_once(':') {
        if !host.is_empty() {
            return Ok(host.to_owned());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("cannot extract TLS SNI hostname from `{remote}`"),
    ))
}

/// Dials a remote bastion endpoint over TCP or TLS and completes the authenticated Vallum handshake.
///
/// # Errors
///
/// Returns [`TransportError`] if TCP connect, TLS negotiation, HTTP Upgrade, or Vallum handshake fails.
pub async fn dial_bastion(
    dial: &DialConfig,
    suite: Suite,
    local: &StaticIdentity,
    server_peer: &PeerIdentity,
) -> Result<BastionStream<ClientSocket>, TransportError> {
    let tcp = TcpStream::connect(&dial.remote).await?;
    let _ = tcp.set_nodelay(true);

    let socket = if dial.tls {
        let sni = match (&dial.tls_sni, &dial.connect_options.http_upgrade_host) {
            (Some(s), _) => s.clone(),
            (None, Some(host)) => host.clone(),
            (None, None) => extract_host_from_remote(&dial.remote)?,
        };
        let connectors = match &dial.tls_connectors {
            Some(injected) => injected,
            None => shared_webpki_connectors()?,
        };
        let connector = connectors.for_upgrade(dial.connect_options.http_upgrade_host.is_some());
        let server_name = ServerName::try_from(sni).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS SNI server name: {err}"),
            )
        })?;
        let tls_stream = connector.connect(server_name, tcp).await?;
        ClientSocket::Tls(Box::new(tls_stream))
    } else {
        ClientSocket::Tcp(tcp)
    };

    BastionStream::connect(
        socket,
        suite,
        HandshakeConfig::new(suite, local, server_peer),
        &dial.connect_options,
    )
    .await
}

/// Metadata recorded once an inbound peer authenticates cleanly.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    /// Negotiated cipher suite ID.
    pub suite_id: u16,
    /// Human-readable peer label from grant or pinned peer list.
    pub label: String,
    /// 8-byte peer hint resolved from `InitHello`.
    pub peer_hint: [u8; PEER_HINT_SIZE],
    /// 32-byte committed handshake transcript hash.
    pub transcript: [u8; 32],
}

/// Errors produced by [`BastionStream`] handshake, `MAC1` admission, framing, or I/O.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// A protocol, handshake, or AEAD error from `vallum-protocol`.
    Protocol(ProtocolError),
    /// Peer failed authorization (revoked, expired grant, or unknown peer hint).
    Auth(AuthError),
    /// A stream framing or HTTP Upgrade error.
    Frame(FrameError),
    /// An underlying async I/O error.
    Io(io::Error),
    /// `InitHello` lacked a valid `MAC1` tag (rejected pre-KEM).
    AdmissionRejected(Admission),
    /// Responder's configured suite did not match `InitHello`.
    SuiteMismatch {
        /// Server's configured suite ID.
        expected: u16,
        /// Suite ID claimed in `InitHello`.
        found: u16,
    },
    /// The underlying transport hit EOF mid-handshake or mid-frame.
    UnexpectedEof,
}

impl TransportError {
    fn into_io_error(self) -> io::Error {
        match self {
            Self::Io(err) => err,
            Self::UnexpectedEof => {
                io::Error::new(io::ErrorKind::UnexpectedEof, Self::UnexpectedEof)
            }
            other => io::Error::other(other),
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(err) => fmt::Display::fmt(err, f),
            Self::Auth(err) => fmt::Display::fmt(err, f),
            Self::Frame(err) => fmt::Display::fmt(err, f),
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::AdmissionRejected(reason) => write!(f, "pre-KEM MAC1 rejected ({reason:?})"),
            Self::SuiteMismatch { expected, found } => {
                write!(
                    f,
                    "suite mismatch: expected 0x{expected:04x}, got 0x{found:04x}"
                )
            }
            Self::UnexpectedEof => f.write_str("unexpected EOF on bastion stream"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(err) => Some(err),
            Self::Auth(err) => Some(err),
            Self::Frame(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ProtocolError> for TransportError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl From<AuthError> for TransportError {
    fn from(err: AuthError) -> Self {
        Self::Auth(err)
    }
}

impl From<FrameError> for TransportError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<io::Error> for TransportError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Attaches a responder-keyed `MAC1` admission tag to an `InitHello` wire packet.
///
/// Preserves exact TLV ordering so `TR1` verification inside `Responder::accept_identified`
/// stays identical.
///
/// # Errors
///
/// Returns [`TransportError::Protocol`] if message parsing or MAC computation fails.
pub fn attach_mac1(
    suite: &Suite,
    init_hello: &[u8],
    responder_kem_pk: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let parsed = Message::parse(init_hello)
        .map_err(|err| TransportError::Protocol(ProtocolError::Handshake(err)))?;
    let mut builder = MessageBuilder::new(parsed.header());
    for tag in parsed.tags() {
        if let Some(value) = parsed.get(tag) {
            builder
                .field(tag, value)
                .map_err(|err| TransportError::Protocol(ProtocolError::Handshake(err)))?;
        }
    }
    sign_with_cookies(suite, &mut builder, responder_kem_pk, None)
        .map_err(|err| TransportError::Protocol(ProtocolError::Handshake(err)))?;
    builder
        .finish()
        .map_err(|err| TransportError::Protocol(ProtocolError::Handshake(err)))
}

/// Verifies `InitHello` carries a valid `MAC1` bound to `local_kem_pk` **before any KEM work**.
///
/// # Errors
///
/// Returns [`TransportError::AdmissionRejected`] if `MAC1` is absent or invalid.
pub fn verify_mac1(
    suite: &Suite,
    init_hello: &[u8],
    local_kem_pk: &[u8],
    client_id: &[u8],
) -> Result<(), TransportError> {
    let msg = Message::parse(init_hello)
        .map_err(|err| TransportError::Protocol(ProtocolError::Handshake(err)))?;
    let admission = admit_handshake(suite, &msg, local_kem_pk, client_id, false, None)
        .map_err(|err| TransportError::Protocol(ProtocolError::Handshake(err.into())))?;
    match admission {
        Admission::Accept => Ok(()),
        other => Err(TransportError::AdmissionRejected(other)),
    }
}

/// Authenticated, encrypted async bastion stream wrapping `T`.
#[derive(Debug)]
pub struct BastionStream<T> {
    inner: T,
    channel: Channel,
    reader: FrameReader,
    read_scratch: Box<[u8; STREAM_READ_SCRATCH_SIZE]>,
    decrypted_buf: Vec<u8>,
    decrypted_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<T: AsyncRead + AsyncWrite + Unpin> BastionStream<T> {
    fn from_parts(inner: T, channel: Channel, reader: FrameReader) -> Self {
        Self {
            inner,
            channel,
            reader,
            read_scratch: Box::new([0u8; STREAM_READ_SCRATCH_SIZE]),
            decrypted_buf: Vec::new(),
            decrypted_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    /// Runs the 3-message handshake as initiator with optional HTTP Upgrade prelude and `MAC1`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if entropy, handshake negotiation, framing, or I/O fails.
    pub async fn connect(
        mut inner: T,
        suite: Suite,
        config: HandshakeConfig<'_>,
        opts: &ConnectOptions,
    ) -> Result<Self, TransportError> {
        let mut reader = FrameReader::new();
        if let Some(host) = &opts.http_upgrade_host {
            let prelude = upgrade_request(host);
            inner.write_all(&prelude).await?;
            inner.flush().await?;
            read_http_upgrade_101(&mut inner, &mut reader).await?;
        }
        let responder_pk = config.peer.kem().as_bytes().to_vec();
        let (initiator, init_hello) = Initiator::start(config)?;
        let outbound_hello = if opts.require_mac1 {
            attach_mac1(&suite, &init_hello, &responder_pk)?
        } else {
            init_hello
        };
        finish_initiator_stream(inner, reader, initiator, &outbound_hello).await
    }

    /// Accepts an inbound connection, enforcing `MAC1` (before KEM!), `PEER_HINT`
    /// resolution, CA grant expiry/revocation checks, and 3-message P3 confirmation.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if admission, authorization, handshake, framing, or I/O fails.
    pub async fn accept_with_authorizer<A: AuthorizePeer + ?Sized>(
        mut inner: T,
        suite: Suite,
        local: &StaticIdentity,
        authorizer: &A,
        client_id: &[u8],
        require_mac1: bool,
        now_unix: u64,
    ) -> Result<(Self, AuthenticatedSession), TransportError> {
        let mut reader = FrameReader::new();
        let init_hello = read_required_frame(&mut inner, &mut reader).await?;

        if require_mac1 {
            verify_mac1(&suite, &init_hello, local.public().as_bytes(), client_id)?;
        }

        let info = Responder::identify(&suite, local, &init_hello)?;
        if info.suite_id() != suite.id() {
            return Err(TransportError::SuiteMismatch {
                expected: suite.id(),
                found: info.suite_id(),
            });
        }

        let hint = *info.peer_hint();
        let authorized = authorizer.authorize_peer(&hint, now_unix)?;

        let (responder, resp_hello) = Responder::accept_identified(
            HandshakeConfig::new(suite, local, &authorized.identity),
            &info,
        )?;
        let stream = finish_responder_stream(inner, reader, responder, &resp_hello).await?;
        let session = AuthenticatedSession {
            suite_id: suite.id(),
            label: authorized.label,
            peer_hint: hint,
            transcript: *stream.channel.transcript(),
        };
        Ok((stream, session))
    }

    /// Flushes any pending encrypted bytes and shuts down the underlying stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on flush or shutdown I/O failure.
    pub async fn shutdown(&mut self) -> Result<(), TransportError> {
        self.flush_pending_writes().await?;
        self.inner.shutdown().await?;
        Ok(())
    }

    async fn flush_pending_writes(&mut self) -> Result<(), TransportError> {
        if self.write_pos < self.write_buf.len() {
            self.inner
                .write_all(&self.write_buf[self.write_pos..])
                .await?;
            self.write_buf.clear();
            self.write_pos = 0;
            self.inner.flush().await?;
        }
        Ok(())
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "underlying stream wrote zero bytes",
                )));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T> BastionStream<T> {
    /// Returns a shared reference to the underlying [`Channel`].
    #[must_use]
    pub fn channel(&self) -> &Channel {
        &self.channel
    }

    /// Consumes the [`BastionStream`] and returns the inner async transport.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for BastionStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        loop {
            if me.decrypted_pos < me.decrypted_buf.len() {
                let remaining = me.decrypted_buf.len() - me.decrypted_pos;
                let to_copy = remaining.min(buf.remaining());
                buf.put_slice(&me.decrypted_buf[me.decrypted_pos..me.decrypted_pos + to_copy]);
                me.decrypted_pos += to_copy;
                if me.decrypted_pos == me.decrypted_buf.len() {
                    me.decrypted_buf.clear();
                    me.decrypted_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match me
                .reader
                .next_frame()
                .map_err(|err| TransportError::from(err).into_io_error())?
            {
                Some(packet) => {
                    let plain = me
                        .channel
                        .open(&packet)
                        .map_err(|err| TransportError::from(err).into_io_error())?;
                    if plain.is_empty() {
                        continue;
                    }
                    me.decrypted_buf = plain;
                    me.decrypted_pos = 0;
                }
                None => {
                    let mut read_buf = ReadBuf::new(&mut *me.read_scratch);
                    ready!(Pin::new(&mut me.inner).poll_read(cx, &mut read_buf))?;
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        if me.reader.pending() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(TransportError::UnexpectedEof.into_io_error()));
                    }
                    me.reader.push(filled);
                }
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for BastionStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain_write_buf(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_STREAM_CHUNK);
        let packet = self
            .channel
            .seal(&buf[..chunk_len])
            .map_err(|err| TransportError::from(err).into_io_error())?;
        self.write_buf = frame(&packet).map_err(|err| TransportError::from(err).into_io_error())?;
        self.write_pos = 0;

        if let Poll::Ready(Err(err)) = self.poll_drain_write_buf(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write_buf(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write_buf(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn read_http_upgrade_101<T: AsyncRead + Unpin>(
    inner: &mut T,
    reader: &mut FrameReader,
) -> Result<(), TransportError> {
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = core::str::from_utf8(&buf[..pos])
                .map_err(|_| TransportError::Frame(FrameError::BadUpgrade))?;
            let first_line = head
                .split("\r\n")
                .next()
                .ok_or(TransportError::Frame(FrameError::BadUpgrade))?;
            if !first_line.starts_with("HTTP/1.1 101") && !first_line.starts_with("HTTP/1.0 101") {
                return Err(TransportError::Io(io::Error::other(format!(
                    "HTTP upgrade rejected: {first_line}"
                ))));
            }
            let body_start = pos + 4;
            if body_start < buf.len() {
                reader.push(&buf[body_start..]);
            }
            return Ok(());
        }
        if buf.len() >= MAX_HTTP_PRELUDE {
            return Err(TransportError::Frame(FrameError::BadUpgrade));
        }
        let n = inner.read(&mut tmp).await?;
        if n == 0 {
            return Err(TransportError::UnexpectedEof);
        }
        let allowed = MAX_HTTP_PRELUDE - buf.len();
        if n > allowed {
            return Err(TransportError::Frame(FrameError::BadUpgrade));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn finish_initiator_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
    mut reader: FrameReader,
    initiator: Initiator<'_>,
    init_hello: &[u8],
) -> Result<BastionStream<T>, TransportError> {
    write_framed(&mut inner, init_hello).await?;
    let resp_hello = read_required_frame(&mut inner, &mut reader).await?;
    let (channel, init_conf) = initiator.finish(&resp_hello)?;
    write_framed(&mut inner, &init_conf).await?;
    Ok(BastionStream::from_parts(inner, channel, reader))
}

async fn finish_responder_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
    mut reader: FrameReader,
    responder: Responder,
    resp_hello: &[u8],
) -> Result<BastionStream<T>, TransportError> {
    write_framed(&mut inner, resp_hello).await?;
    let init_conf = read_required_frame(&mut inner, &mut reader).await?;
    let channel = responder.finish(&init_conf)?;
    Ok(BastionStream::from_parts(inner, channel, reader))
}

async fn write_framed<T: AsyncWrite + Unpin>(
    inner: &mut T,
    packet: &[u8],
) -> Result<(), TransportError> {
    let framed = frame(packet)?;
    inner.write_all(&framed).await?;
    inner.flush().await?;
    Ok(())
}

async fn read_required_frame<T: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut T,
    reader: &mut FrameReader,
) -> Result<Vec<u8>, TransportError> {
    read_frame(inner, reader)
        .await?
        .ok_or(TransportError::UnexpectedEof)
}

async fn read_frame<T: AsyncRead + AsyncWrite + Unpin>(
    inner: &mut T,
    reader: &mut FrameReader,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut chunk = vec![0u8; STREAM_READ_SCRATCH_SIZE];
    loop {
        let packet_opt = reader.next_frame()?;
        if let Some(reply) = reader.take_upgrade_reply() {
            inner.write_all(reply).await?;
            inner.flush().await?;
        }
        if let Some(packet) = packet_opt {
            return Ok(Some(packet));
        }
        let n = inner.read(&mut chunk).await?;
        if n == 0 {
            return if reader.pending() == 0 {
                Ok(None)
            } else {
                Err(TransportError::UnexpectedEof)
            };
        }
        reader.push(&chunk[..n]);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn http_upgrade_101_accepts_and_preserves_trailing_bytes() {
        let (mut client, mut server) = duplex(8192);
        let framed_tail = frame(b"hello").expect("frame");
        let mut payload =
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: vallum\r\n\r\n"
                .to_vec();
        payload.extend_from_slice(&framed_tail);

        tokio::spawn(async move {
            let _ = server.write_all(&payload).await;
        });

        let mut reader = FrameReader::new();
        read_http_upgrade_101(&mut client, &mut reader)
            .await
            .expect("101 upgrade succeeds");
        let recovered = reader
            .next_frame()
            .expect("valid frame")
            .expect("pipelined frame preserved");
        assert_eq!(recovered, b"hello");
    }

    #[tokio::test]
    async fn http_upgrade_rejects_non_101_oversized_and_eof() {
        // 1) Non-101 HTTP response rejected cleanly
        let (mut c1, mut s1) = duplex(1024);
        tokio::spawn(async move {
            let _ = s1
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let mut r1 = FrameReader::new();
        let err = read_http_upgrade_101(&mut c1, &mut r1)
            .await
            .expect_err("502 must fail");
        assert!(err.to_string().contains("502"), "unexpected error: {err}");

        // 2) Oversized prelude rejected with FrameError::BadUpgrade
        let (mut c2, mut s2) = duplex(8192);
        tokio::spawn(async move {
            let oversized = vec![b'A'; MAX_HTTP_PRELUDE + 32];
            let _ = s2.write_all(&oversized).await;
        });
        let mut r2 = FrameReader::new();
        let err = read_http_upgrade_101(&mut c2, &mut r2)
            .await
            .expect_err("oversized prelude must fail");
        assert!(
            matches!(err, TransportError::Frame(FrameError::BadUpgrade)),
            "expected BadUpgrade, got {err:?}"
        );

        // 3) Premature EOF before \r\n\r\n returns UnexpectedEof
        let (mut c3, mut s3) = duplex(1024);
        tokio::spawn(async move {
            let _ = s3.write_all(b"HTTP/1.1 101 Switching").await;
            let _ = s3.shutdown().await;
        });
        let mut r3 = FrameReader::new();
        let err = read_http_upgrade_101(&mut c3, &mut r3)
            .await
            .expect_err("partial EOF must fail");
        assert!(
            matches!(err, TransportError::UnexpectedEof),
            "expected UnexpectedEof, got {err:?}"
        );
    }
}
