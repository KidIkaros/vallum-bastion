// SPDX-License-Identifier: Apache-2.0

//! Post-RSA Ephemeral Access Bastion built on `vallum-protocol` and `origin-crypto-sdk`.
//!
//! Modules:
//! - [`vault`]: encrypted `"ORGB"` v2 (`orgb2:`) and headless `0600` seed custody.
//! - [`auth`]: CA-issued ephemeral `vgrant1:` grants (`IdentityDocument`), revocation lists,
//!   and pinned `vallum1:` peers.
//! - [`transport`]: [`BastionStream`] with pre-KEM `MAC1` flood admission and optional
//!   `HTTP/1.1 Upgrade: vallum` traversal.
//! - [`server`]: bounded-concurrency, handshake-timeout-hardened TCP relay loop.
//! - [`agent`] *(Unix)*: memory-resident key agent over a `0600` Unix domain socket.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(unix)]
pub mod agent;
pub mod auth;
pub mod server;
pub mod transport;
pub mod vault;

use std::time::{SystemTime, UNIX_EPOCH};

pub use auth::{
    issue_grant, verify_grant_token, AuthError, AuthorizePeer, AuthorizedPeer, LiveAuthorizer,
    PeerAuthorizer, PolicyPaths,
};
pub use server::{serve_on_listener, Clock, ServeConfig};
pub use transport::{
    attach_mac1, dial_bastion, verify_mac1, AuthenticatedSession, BastionStream, ClientSocket,
    ConnectOptions, DialConfig, TlsConnectors, TransportError, MAX_STREAM_CHUNK,
};
pub use vallum_protocol::Suite;

/// Parses a 16-bit hex suite identifier such as `0006` or `0x0007`.
///
/// # Errors
///
/// Returns a descriptive error string if the hex syntax or suite ID is unsupported.
pub fn parse_suite(spec: &str) -> Result<Suite, String> {
    let trimmed = spec
        .trim()
        .strip_prefix("0x")
        .or_else(|| spec.trim().strip_prefix("0X"))
        .unwrap_or(spec.trim());
    let id =
        u16::from_str_radix(trimmed, 16).map_err(|err| format!("invalid suite `{spec}`: {err}"))?;
    Suite::from_id(id).map_err(|err| format!("unsupported suite 0x{id:04x}: {err}"))
}

/// Current host UNIX timestamp in seconds.
///
/// # Errors
///
/// Returns a descriptive error string if the system clock precedes the UNIX epoch.
pub fn current_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|err| format!("system clock precedes UNIX epoch: {err}"))
}

/// Encodes `bytes` as lowercase hex.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
