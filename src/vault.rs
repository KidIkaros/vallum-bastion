// SPDX-License-Identifier: Apache-2.0

//! Encrypted `"ORGB"` v2 (`orgb2:`) and headless `0600` master seed custody.

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

use origin_crypto_sdk::blob::{create_blob, recover_seed, BLOB_MAGIC};
use origin_crypto_sdk::prelude::MemoryTier;
use vallum_protocol::{OsRng, StaticIdentity, Suite};

use crate::{hex_decode, hex_encode};

/// Textual envelope prefix for hex-encoded `"ORGB"` v2 encrypted seed blobs.
pub const ORGB_TEXT_TAG: &str = "orgb2:";

/// Detected on-disk format of a bastion key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedFormat {
    /// Textual `orgb2:<hex>` wrapping an authenticated Argon2id `"ORGB"` v2 blob.
    OrgbV2Text,
    /// Raw 94-byte binary `"ORGB"` v2 blob.
    OrgbV2Binary,
    /// Unencrypted 64-char hex seed (intended for headless server operation under `0600`).
    RawHex,
}

/// Errors produced during seed generation, encryption, loading, or key derivation.
#[derive(Debug)]
#[non_exhaustive]
pub enum VaultError {
    /// Underlying file I/O failure.
    Io(io::Error),
    /// Operating-system entropy acquisition failure.
    Entropy(String),
    /// Passphrase is required to unlock an encrypted `"ORGB"` blob.
    PassphraseRequired,
    /// Blob encryption or Argon2id/AEAD decryption failure.
    Crypto(String),
    /// Unrecognized or malformed seed file contents.
    MalformedSeed(String),
    /// Key derivation from seed failed for the selected suite.
    Derive(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "vault I/O error: {err}"),
            Self::Entropy(msg) => write!(f, "OS entropy failure: {msg}"),
            Self::PassphraseRequired => {
                f.write_str("passphrase required to unlock encrypted orgb2 key blob")
            }
            Self::Crypto(msg) => write!(f, "seed blob crypto failure: {msg}"),
            Self::MalformedSeed(msg) => write!(f, "malformed seed file: {msg}"),
            Self::Derive(msg) => write!(f, "identity derivation failed: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for VaultError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Generates a fresh 32-byte seed from operating-system entropy.
///
/// # Errors
///
/// Returns [`VaultError::Entropy`] if OS randomness fails.
pub fn generate_seed() -> Result<[u8; 32], VaultError> {
    OsRng::seed().map_err(|err| VaultError::Entropy(err.to_string()))
}

/// Encrypts `seed` into an `"ORGB"` v2 blob (`Argon2id` + `XChaCha20-Poly1305`) and writes
/// `orgb2:<hex>` to `path` with mode `0o600` on Unix.
///
/// # Errors
///
/// Returns [`VaultError`] on encryption or file creation failure.
pub fn save_encrypted_seed(
    path: &Path,
    seed: &[u8; 32],
    passphrase: &[u8],
) -> Result<(), VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::PassphraseRequired);
    }
    let blob = create_blob(passphrase, MemoryTier::Standard, Some(seed))
        .map_err(|err| VaultError::Crypto(err.to_string()))?;
    let line = format!("{ORGB_TEXT_TAG}{}\n", hex_encode(&blob));
    write_secret_file(path, line.as_bytes())
}

/// Writes an unencrypted 32-byte `seed` as 64 hex characters with mode `0o600` on Unix.
///
/// # Errors
///
/// Returns [`VaultError::Io`] on write failure.
pub fn save_raw_seed(path: &Path, seed: &[u8; 32]) -> Result<(), VaultError> {
    let mut line = hex_encode(seed);
    line.push('\n');
    let res = write_secret_file(path, line.as_bytes());
    scrub_string(&mut line);
    res
}

/// Loads a 32-byte seed from `path`, auto-detecting `orgb2:` text, binary `"ORGB"` v2, or raw hex.
///
/// Encrypted blobs fail closed when `passphrase` is `None` or incorrect.
///
/// # Errors
///
/// Returns [`VaultError`] if the file cannot be read, parsed, or decrypted.
pub fn load_seed(path: &Path, passphrase: Option<&[u8]>) -> Result<[u8; 32], VaultError> {
    let raw = fs::read(path)?;
    load_seed_bytes(&raw, passphrase)
}

/// Parses and optionally decrypts in-memory seed bytes.
///
/// # Errors
///
/// Returns [`VaultError`] on malformed format, missing passphrase, or failed authentication tag.
pub fn load_seed_bytes(raw: &[u8], passphrase: Option<&[u8]>) -> Result<[u8; 32], VaultError> {
    match detect_format(raw)? {
        SeedFormat::OrgbV2Binary => {
            let pw = passphrase.ok_or(VaultError::PassphraseRequired)?;
            recover_seed(raw, pw, MemoryTier::Standard)
                .map_err(|err| VaultError::Crypto(err.to_string()))
        }
        SeedFormat::OrgbV2Text => {
            let pw = passphrase.ok_or(VaultError::PassphraseRequired)?;
            let text = std::str::from_utf8(raw)
                .map_err(|_| VaultError::MalformedSeed("invalid UTF-8 in orgb2 seed".into()))?;
            let hex_part = text
                .trim()
                .strip_prefix(ORGB_TEXT_TAG)
                .ok_or_else(|| VaultError::MalformedSeed("missing orgb2: prefix".into()))?;
            let blob = hex_decode(hex_part).ok_or_else(|| {
                VaultError::MalformedSeed("invalid hex inside orgb2: blob".into())
            })?;
            recover_seed(&blob, pw, MemoryTier::Standard)
                .map_err(|err| VaultError::Crypto(err.to_string()))
        }
        SeedFormat::RawHex => {
            let mut text = std::str::from_utf8(raw)
                .map_err(|_| {
                    VaultError::MalformedSeed("seed file is neither ORGB nor UTF-8 hex".into())
                })?
                .trim()
                .to_owned();
            let decoded = hex_decode(&text).ok_or_else(|| {
                VaultError::MalformedSeed("raw seed must contain 64 hex chars".into())
            });
            scrub_string(&mut text);
            let mut bytes = decoded?;
            let res: Result<[u8; 32], VaultError> = bytes
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::MalformedSeed("raw seed must decode to 32 bytes".into()));
            scrub_bytes(&mut bytes);
            res
        }
    }
}

/// Inspects `raw` bytes to classify the on-disk seed encoding.
///
/// # Errors
///
/// Returns [`VaultError::MalformedSeed`] if `raw` is empty.
pub fn detect_format(raw: &[u8]) -> Result<SeedFormat, VaultError> {
    if raw.is_empty() {
        return Err(VaultError::MalformedSeed("seed input is empty".into()));
    }
    if raw.len() >= BLOB_MAGIC.len() && &raw[..BLOB_MAGIC.len()] == BLOB_MAGIC {
        return Ok(SeedFormat::OrgbV2Binary);
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        if text.trim().starts_with(ORGB_TEXT_TAG) {
            return Ok(SeedFormat::OrgbV2Text);
        }
    }
    Ok(SeedFormat::RawHex)
}

/// Derives a [`StaticIdentity`] for `suite` from `seed` (either P3-signed or KEM-only).
///
/// # Errors
///
/// Returns [`VaultError::Derive`] if suite key generation fails.
pub fn derive_identity(
    suite: &Suite,
    seed: &[u8; 32],
    kem_only: bool,
) -> Result<StaticIdentity, VaultError> {
    if kem_only {
        StaticIdentity::generate(suite, seed).map_err(|err| VaultError::Derive(err.to_string()))
    } else {
        StaticIdentity::generate_with_signing(suite, seed)
            .map_err(|err| VaultError::Derive(err.to_string()))
    }
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Best-effort scrub for short-lived stack/heap secret buffers without `unsafe`.
pub fn scrub_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(buf);
}

fn scrub_string(s: &mut String) {
    // Clearing before dropping ensures the heap backing does not retain hex nibbles
    // if overwritten cleanly across bytes.
    let len = s.len();
    s.clear();
    for _ in 0..len {
        s.push('0');
    }
    core::hint::black_box(s.as_bytes());
    s.clear();
}
