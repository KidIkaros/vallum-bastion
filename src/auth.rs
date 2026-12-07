// SPDX-License-Identifier: Apache-2.0

//! Ephemeral CA-issued `IdentityDocument` grants (`vgrant1:`), revocation lists,
//! and pinned `vallum1:` peer authorization.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use vallum_protocol::sans_io::core::handshake::{peer_hint, PEER_HINT_SIZE};
use vallum_protocol::sans_io::crypto::SignPublicKey;
use vallum_protocol::{IdentityDocument, PeerIdentity, StaticIdentity, Suite, Validity};

use crate::{hex_decode, hex_encode};

/// Wire prefix for Bastion ephemeral authorization tokens (`vgrant1:<suite_hex>:<doc_hex>`).
pub const GRANT_TAG: &str = "vgrant1";

/// An authorized peer resolved from a grant or pinned peer list.
#[derive(Debug, Clone)]
pub struct AuthorizedPeer {
    /// Human-readable label (e.g. `"laptop"` or `"pinned-1"`).
    pub label: String,
    /// Decoded Vallum peer credentials (KEM + optional P3 signing key).
    pub identity: PeerIdentity,
    /// Validity window when backed by an ephemeral CA grant (`None` for pinned keys).
    pub validity: Option<Validity>,
}

#[derive(Debug, Clone)]
struct GrantEntry {
    label: String,
    document: IdentityDocument,
}

/// Fail-closed authorizer resolving inbound `PEER_HINT` values against revocations,
/// CA-signed ephemeral grants, and pinned `vallum1:` public keys.
#[derive(Debug, Clone)]
pub struct PeerAuthorizer {
    suite: Suite,
    ca_pub: Option<SignPublicKey>,
    pinned: HashMap<[u8; PEER_HINT_SIZE], AuthorizedPeer>,
    grants: HashMap<[u8; PEER_HINT_SIZE], GrantEntry>,
    revoked: HashSet<[u8; PEER_HINT_SIZE]>,
}

/// Errors raised while issuing, loading, verifying, or enforcing peer authorization.
#[derive(Debug)]
#[non_exhaustive]
pub enum AuthError {
    /// Underlying I/O error reading peer, grant, or revocation files.
    Io(io::Error),
    /// Malformed `vallum1:`, `vgrant1:`, or revocation line.
    Malformed(String),
    /// Grant or peer key did not match the server's configured suite.
    SuiteMismatch {
        /// Expected suite ID.
        expected: u16,
        /// Suite ID present in the credential.
        found: u16,
    },
    /// Operation required a signing key or CA public key that was not configured.
    MissingSigningKey(String),
    /// Grant signature failed against the configured CA public key.
    InvalidSignature,
    /// Grant validity window has not started yet.
    NotYetValid,
    /// Grant has expired (`now_unix >= not_after`).
    Expired,
    /// Peer hint appears on the fail-closed revocation list.
    Revoked,
    /// Peer hint is neither a valid grant nor in the pinned peer set.
    UnknownPeer,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "auth I/O error: {err}"),
            Self::Malformed(msg) => write!(f, "malformed credential: {msg}"),
            Self::SuiteMismatch { expected, found } => {
                write!(
                    f,
                    "suite mismatch: expected 0x{expected:04x}, found 0x{found:04x}"
                )
            }
            Self::MissingSigningKey(msg) => write!(f, "missing signing key: {msg}"),
            Self::InvalidSignature => f.write_str("grant signature verification failed"),
            Self::NotYetValid => f.write_str("ephemeral grant is not yet valid"),
            Self::Expired => f.write_str("ephemeral grant has expired"),
            Self::Revoked => f.write_str("peer credential has been revoked"),
            Self::UnknownPeer => f.write_str("unknown peer hint"),
        }
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for AuthError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl PeerAuthorizer {
    /// Creates an empty authorizer bound to `suite`.
    #[must_use]
    pub fn new(suite: Suite) -> Self {
        Self {
            suite,
            ca_pub: None,
            pinned: HashMap::new(),
            grants: HashMap::new(),
            revoked: HashSet::new(),
        }
    }

    /// Configures the trusted CA signing public key used to verify `vgrant1:` tokens.
    #[must_use]
    pub fn with_ca_pub(mut self, ca_pub: SignPublicKey) -> Self {
        self.ca_pub = Some(ca_pub);
        self
    }

    /// Configures the CA signing public key from a `vallum1:` public line.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if the public line is malformed, mismatched, or lacks a signing key.
    pub fn with_ca_public_line(self, line: &str) -> Result<Self, AuthError> {
        let ca_pk = parse_ca_public_line(line, self.suite.id())?;
        Ok(self.with_ca_pub(ca_pk))
    }

    /// Registers a pinned `vallum1:` public line (supports both P3-signed and KEM-only peers).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if `line` is invalid or carries a different suite ID.
    pub fn add_pinned_line(
        &mut self,
        label: impl Into<String>,
        line: &str,
    ) -> Result<[u8; PEER_HINT_SIZE], AuthError> {
        let (suite_id, peer) = PeerIdentity::from_public_line(line)
            .map_err(|err| AuthError::Malformed(err.to_string()))?;
        if suite_id != self.suite.id() {
            return Err(AuthError::SuiteMismatch {
                expected: self.suite.id(),
                found: suite_id,
            });
        }
        let hint = peer_hint(&self.suite, peer.kem());
        self.pinned.insert(
            hint,
            AuthorizedPeer {
                label: label.into(),
                identity: peer,
                validity: None,
            },
        );
        Ok(hint)
    }

    /// Loads newline-delimited `vallum1:` public lines from `path` (ignoring blanks and `#` comments).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if reading fails or any non-comment line is invalid.
    pub fn load_pinned_file(&mut self, path: &Path) -> Result<usize, AuthError> {
        let text = fs::read_to_string(path)?;
        let mut added = 0usize;
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            self.add_pinned_line(format!("pinned-{}", idx + 1), line)?;
            added += 1;
        }
        Ok(added)
    }

    /// Validates and registers one `vgrant1:` token using the configured CA public key at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if no CA key is set, the token fails verification, or it is outside its window.
    pub fn add_grant_token(
        &mut self,
        token: &str,
        now_unix: u64,
    ) -> Result<[u8; PEER_HINT_SIZE], AuthError> {
        let ca_pub = self
            .ca_pub
            .as_ref()
            .ok_or_else(|| AuthError::MissingSigningKey("CA public key not configured".into()))?;
        let doc = decode_grant_document(token, self.suite.id())?;
        let peer = doc
            .to_peer(&self.suite, ca_pub, now_unix)
            .map_err(map_doc_err)?;
        let label = String::from_utf8_lossy(doc.label()).into_owned();
        let hint = peer_hint(&self.suite, peer.kem());
        self.grants.insert(
            hint,
            GrantEntry {
                label,
                document: doc,
            },
        );
        Ok(hint)
    }

    /// Loads all grant files in `dir`, verifying each token's CA signature at load time.
    ///
    /// Hidden/temporary entries (`.name`) are skipped; malformed or forged tokens fail loudly,
    /// while expired grants remain registered so `authorize` reports [`AuthError::Expired`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] on I/O errors, missing CA public key, malformed tokens, or bad signatures.
    pub fn load_grants_dir(&mut self, dir: &Path) -> Result<usize, AuthError> {
        let ca_pub = self
            .ca_pub
            .as_ref()
            .ok_or_else(|| AuthError::MissingSigningKey("CA public key not configured".into()))?
            .clone();
        let mut count = 0usize;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with('.'))
            {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            for raw in text.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let doc = decode_grant_document(line, self.suite.id())?;
                if !doc.is_valid(&self.suite, &ca_pub) {
                    return Err(AuthError::InvalidSignature);
                }
                let hint = peer_hint(&self.suite, doc.kem());
                let label = String::from_utf8_lossy(doc.label()).into_owned();
                self.grants.insert(
                    hint,
                    GrantEntry {
                        label,
                        document: doc,
                    },
                );
                count += 1;
            }
        }
        Ok(count)
    }

    /// Adds a raw 8-byte `peer_hint` to the fail-closed revocation set.
    pub fn revoke_hint(&mut self, hint: [u8; PEER_HINT_SIZE]) {
        self.revoked.insert(hint);
    }

    /// Loads revocations from `path` (each non-comment line is either 16-hex `peer_hint` or a `vallum1:` public line).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] on I/O failure or malformed revocation entry.
    pub fn load_revocations_file(&mut self, path: &Path) -> Result<usize, AuthError> {
        let text = fs::read_to_string(path)?;
        let mut count = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let hint = parse_revocation_entry(&self.suite, line)?;
            self.revoked.insert(hint);
            count += 1;
        }
        Ok(count)
    }

    /// Number of currently loaded pinned peers + registered grants.
    #[must_use]
    pub fn configured_count(&self) -> usize {
        self.pinned.len() + self.grants.len()
    }

    /// Checks whether `hint` is authorized at `now_unix`, enforcing revocations first,
    /// then CA-signed grant signatures + validity windows, then pinned `vallum1:` entries.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Revoked`], [`AuthError::Expired`], [`AuthError::NotYetValid`],
    /// [`AuthError::InvalidSignature`], or [`AuthError::UnknownPeer`].
    pub fn authorize(
        &self,
        hint: &[u8; PEER_HINT_SIZE],
        now_unix: u64,
    ) -> Result<AuthorizedPeer, AuthError> {
        if self.revoked.contains(hint) {
            return Err(AuthError::Revoked);
        }
        if let Some(grant) = self.grants.get(hint) {
            let ca_pub = self.ca_pub.as_ref().ok_or_else(|| {
                AuthError::MissingSigningKey("CA public key not configured".into())
            })?;
            let peer = grant
                .document
                .to_peer(&self.suite, ca_pub, now_unix)
                .map_err(map_doc_err)?;
            return Ok(AuthorizedPeer {
                label: grant.label.clone(),
                identity: peer,
                validity: Some(grant.document.validity()),
            });
        }
        if let Some(pinned) = self.pinned.get(hint) {
            return Ok(pinned.clone());
        }
        Err(AuthError::UnknownPeer)
    }
}

/// Abstract peer authorization lookup supporting static and live-reloaded policy sources.
pub trait AuthorizePeer: Send + Sync {
    /// Checks whether `hint` is authorized at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if the peer is revoked, expired, invalid, or unknown.
    fn authorize_peer(
        &self,
        hint: &[u8; PEER_HINT_SIZE],
        now_unix: u64,
    ) -> Result<AuthorizedPeer, AuthError>;
}

impl AuthorizePeer for PeerAuthorizer {
    fn authorize_peer(
        &self,
        hint: &[u8; PEER_HINT_SIZE],
        now_unix: u64,
    ) -> Result<AuthorizedPeer, AuthError> {
        self.authorize(hint, now_unix)
    }
}

/// Filesystem paths used to reload bastion authorization policy on each handshake.
#[derive(Debug, Clone)]
pub struct PolicyPaths {
    /// Cipher suite enforced for loaded CA keys, grants, and pinned peers.
    pub suite: Suite,
    /// Optional CA `vallum1:` public file for validating ephemeral grants.
    pub ca_pub: Option<PathBuf>,
    /// Optional pinned `vallum1:` peers file.
    pub peers: Option<PathBuf>,
    /// Optional directory containing `vgrant1:` grant files.
    pub grants_dir: Option<PathBuf>,
    /// Optional newline-delimited revocations file.
    pub revocations: Option<PathBuf>,
}

impl PolicyPaths {
    /// Loads a fresh [`PeerAuthorizer`] snapshot from disk, failing closed on errors.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if reading or parsing any configured policy file fails.
    pub fn load(&self) -> Result<PeerAuthorizer, AuthError> {
        let mut authorizer = PeerAuthorizer::new(self.suite);
        if let Some(ca_pub_path) = &self.ca_pub {
            let ca_line = fs::read_to_string(ca_pub_path)?;
            authorizer = authorizer.with_ca_public_line(&ca_line)?;
        }
        if let Some(peers_path) = &self.peers {
            authorizer.load_pinned_file(peers_path)?;
        }
        if let Some(grants_dir) = &self.grants_dir {
            authorizer.load_grants_dir(grants_dir)?;
        }
        if let Some(rev_path) = &self.revocations {
            if rev_path.exists() {
                authorizer.load_revocations_file(rev_path)?;
            }
        }
        Ok(authorizer)
    }

    fn fingerprint(&self) -> Result<PolicyFingerprint, AuthError> {
        let mut entries = Vec::new();
        if let Some(ca_pub_path) = &self.ca_pub {
            entries.push((ca_pub_path.clone(), stamp_path(ca_pub_path)?));
        }
        if let Some(peers_path) = &self.peers {
            entries.push((peers_path.clone(), stamp_path(peers_path)?));
        }
        if let Some(grants_dir) = &self.grants_dir {
            let mut grant_entries = Vec::new();
            for entry in fs::read_dir(grants_dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with('.'))
                {
                    continue;
                }
                grant_entries.push((path.clone(), stamp_path(&path)?));
            }
            grant_entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.extend(grant_entries);
        }
        if let Some(rev_path) = &self.revocations {
            if rev_path.exists() {
                entries.push((rev_path.clone(), stamp_path(rev_path)?));
            } else {
                entries.push((rev_path.clone(), FileStamp::Missing));
            }
        }
        Ok(entries)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FileStamp {
    Missing,
    #[cfg(unix)]
    Unix {
        dev: u64,
        ino: u64,
        size: u64,
        mtime: i64,
        mtime_nsec: i64,
        ctime: i64,
        ctime_nsec: i64,
    },
    #[cfg(not(unix))]
    Generic {
        size: u64,
        modified: Option<std::time::SystemTime>,
    },
}

fn stamp_path(path: &Path) -> Result<FileStamp, AuthError> {
    let meta = fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(FileStamp::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(FileStamp::Generic {
            size: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

type PolicyFingerprint = Vec<(PathBuf, FileStamp)>;

#[derive(Debug)]
struct CachedSnapshot {
    fingerprint: PolicyFingerprint,
    authorizer: Arc<PeerAuthorizer>,
}

/// Stat-cached disk policy store backing [`LiveAuthorizer::Dynamic`].
#[derive(Debug)]
pub struct CachedPolicy {
    paths: PolicyPaths,
    cache: Mutex<Option<CachedSnapshot>>,
}

/// Authorizer backing either an immutable in-memory table or a stat-cached filesystem store.
#[derive(Debug, Clone)]
pub enum LiveAuthorizer {
    /// Immutable in-memory authorizer (useful for tests or static embeds).
    Static(Arc<PeerAuthorizer>),
    /// Reloads policy files from disk only when file metadata changes.
    Dynamic(Arc<CachedPolicy>),
}

impl From<Arc<PeerAuthorizer>> for LiveAuthorizer {
    fn from(authorizer: Arc<PeerAuthorizer>) -> Self {
        Self::Static(authorizer)
    }
}

impl From<PeerAuthorizer> for LiveAuthorizer {
    fn from(authorizer: PeerAuthorizer) -> Self {
        Self::Static(Arc::new(authorizer))
    }
}

impl LiveAuthorizer {
    /// Constructs a dynamic stat-cached authorizer backed by `paths`.
    #[must_use]
    pub fn dynamic(paths: PolicyPaths) -> Self {
        Self::Dynamic(Arc::new(CachedPolicy {
            paths,
            cache: Mutex::new(None),
        }))
    }

    /// Resolves a current [`PeerAuthorizer`] snapshot, reloading disk policy when metadata changes.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if dynamic policy inspection or loading fails.
    pub fn snapshot(&self) -> Result<Arc<PeerAuthorizer>, AuthError> {
        match self {
            Self::Static(authorizer) => Ok(Arc::clone(authorizer)),
            Self::Dynamic(cached) => {
                let fp = cached.paths.fingerprint()?;
                let mut guard = cached
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(snapshot) = &*guard {
                    if snapshot.fingerprint == fp {
                        return Ok(Arc::clone(&snapshot.authorizer));
                    }
                }
                let loaded = Arc::new(cached.paths.load()?);
                *guard = Some(CachedSnapshot {
                    fingerprint: fp,
                    authorizer: Arc::clone(&loaded),
                });
                Ok(loaded)
            }
        }
    }
}

impl AuthorizePeer for LiveAuthorizer {
    fn authorize_peer(
        &self,
        hint: &[u8; PEER_HINT_SIZE],
        now_unix: u64,
    ) -> Result<AuthorizedPeer, AuthError> {
        self.snapshot()?.authorize(hint, now_unix)
    }
}

/// Parses a `vallum1:` public line for the CA and returns its P3 signing public key.
///
/// # Errors
///
/// Returns [`AuthError`] if malformed, mismatched suite, or lacking a signing key.
pub fn parse_ca_public_line(
    line: &str,
    expected_suite_id: u16,
) -> Result<SignPublicKey, AuthError> {
    let first = line
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| AuthError::Malformed("empty CA public line".into()))?;
    let (suite_id, peer) = PeerIdentity::from_public_line(first)
        .map_err(|err| AuthError::Malformed(err.to_string()))?;
    if suite_id != expected_suite_id {
        return Err(AuthError::SuiteMismatch {
            expected: expected_suite_id,
            found: suite_id,
        });
    }
    peer.signing().cloned().ok_or_else(|| {
        AuthError::MissingSigningKey("CA public identity must include a P3 signing key".into())
    })
}

/// Issues a signed `vgrant1:<suite_hex>:<doc_hex>` ephemeral authorization token for `subject`.
///
/// # Errors
///
/// Returns [`AuthError`] if the CA or subject lacks a P3 signing key, `ttl_secs == 0`, or signing fails.
pub fn issue_grant(
    suite: &Suite,
    ca: &StaticIdentity,
    subject: &PeerIdentity,
    label: &str,
    ttl_secs: u64,
    now_unix: u64,
) -> Result<String, AuthError> {
    if ttl_secs == 0 {
        return Err(AuthError::Malformed("grant ttl_secs must be > 0".into()));
    }
    let ca_signing = ca.signing().ok_or_else(|| {
        AuthError::MissingSigningKey("CA identity must have a P3 signing key".into())
    })?;
    let subject_signing = subject.signing().ok_or_else(|| {
        AuthError::MissingSigningKey("grant subject must have a P3 signing key".into())
    })?;
    let not_after = now_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| AuthError::Malformed("grant expiry timestamp overflow".into()))?;
    let validity = Validity::new(now_unix, not_after);
    let doc = IdentityDocument::issue(
        suite,
        label.as_bytes(),
        subject.kem().clone(),
        subject_signing.clone(),
        validity,
        ca_signing.secret(),
    )
    .map_err(|err| AuthError::Malformed(err.to_string()))?;
    let encoded = doc
        .encode(suite.id())
        .map_err(|err| AuthError::Malformed(err.to_string()))?;
    Ok(format!(
        "{GRANT_TAG}:{:04x}:{}",
        suite.id(),
        hex_encode(&encoded)
    ))
}

/// Verifies a `vgrant1:` token against `ca_pub` at `now_unix`, returning `(label, peer, validity)`.
///
/// # Errors
///
/// Returns [`AuthError`] if malformed, wrong suite, invalid signature, or outside its validity window.
pub fn verify_grant_token(
    token: &str,
    expected_suite: &Suite,
    ca_pub: &SignPublicKey,
    now_unix: u64,
) -> Result<(String, PeerIdentity, Validity), AuthError> {
    let doc = decode_grant_document(token, expected_suite.id())?;
    let peer = doc
        .to_peer(expected_suite, ca_pub, now_unix)
        .map_err(map_doc_err)?;
    let label = String::from_utf8_lossy(doc.label()).into_owned();
    Ok((label, peer, doc.validity()))
}

/// Computes the 8-byte `peer_hint` hex fingerprint for a `vallum1:` public line.
///
/// # Errors
///
/// Returns [`AuthError`] if the public line or suite ID is invalid.
pub fn hint_hex_from_public_line(line: &str) -> Result<String, AuthError> {
    let (suite_id, peer) = PeerIdentity::from_public_line(line)
        .map_err(|err| AuthError::Malformed(err.to_string()))?;
    let suite = Suite::from_id(suite_id).map_err(|err| AuthError::Malformed(err.to_string()))?;
    Ok(hex_encode(&peer_hint(&suite, peer.kem())))
}

fn decode_grant_document(
    token: &str,
    expected_suite_id: u16,
) -> Result<IdentityDocument, AuthError> {
    let compact: String = token.chars().filter(|c| !c.is_whitespace()).collect();
    let fields: Vec<&str> = compact.split(':').collect();
    if fields.len() != 3 {
        return Err(AuthError::Malformed(format!(
            "grant token has {} fields, expected 3 (`{GRANT_TAG}:<suite>:<doc_hex>`)",
            fields.len()
        )));
    }
    if fields[0] != GRANT_TAG {
        return Err(AuthError::Malformed(format!(
            "expected `{GRANT_TAG}` prefix, found `{}`",
            fields[0]
        )));
    }
    let suite_id = u16::from_str_radix(fields[1], 16)
        .map_err(|err| AuthError::Malformed(format!("invalid grant suite hex: {err}")))?;
    if suite_id != expected_suite_id {
        return Err(AuthError::SuiteMismatch {
            expected: expected_suite_id,
            found: suite_id,
        });
    }
    let doc_bytes = hex_decode(fields[2])
        .ok_or_else(|| AuthError::Malformed("grant document payload is not valid hex".into()))?;
    IdentityDocument::decode(&doc_bytes)
        .map_err(|err| AuthError::Malformed(format!("invalid IdentityDocument encoding: {err}")))
}

fn parse_revocation_entry(suite: &Suite, line: &str) -> Result<[u8; PEER_HINT_SIZE], AuthError> {
    if line.starts_with("vallum1:") {
        let (suite_id, peer) = PeerIdentity::from_public_line(line)
            .map_err(|err| AuthError::Malformed(err.to_string()))?;
        if suite_id != suite.id() {
            return Err(AuthError::SuiteMismatch {
                expected: suite.id(),
                found: suite_id,
            });
        }
        return Ok(peer_hint(suite, peer.kem()));
    }
    let bytes = hex_decode(line).ok_or_else(|| {
        AuthError::Malformed(format!(
            "revocation entry must be 16 hex chars or a vallum1: line, got `{line}`"
        ))
    })?;
    bytes.try_into().map_err(|_| {
        AuthError::Malformed(format!(
            "revocation peer_hint must decode to {PEER_HINT_SIZE} bytes"
        ))
    })
}

fn map_doc_err(err: vallum_protocol::sans_io::core::HandshakeError) -> AuthError {
    use vallum_protocol::sans_io::core::HandshakeError;
    match err {
        HandshakeError::IdentityInvalid => AuthError::InvalidSignature,
        HandshakeError::IdentityNotYetValid => AuthError::NotYetValid,
        HandshakeError::IdentityExpired => AuthError::Expired,
        other => AuthError::Malformed(other.to_string()),
    }
}
