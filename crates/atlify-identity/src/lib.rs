//! Ed25519 identity, unified `atlify1_` signed tickets, and XChaCha20-Poly1305 E2E helpers (RFC-0002).

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

/// Prefix for all canonical Atlify pairing & workspace invite tickets.
pub const TICKET_PREFIX: &str = "atlify1_";

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid key length: expected 32 bytes")]
    InvalidKeyLength,
    #[error("invalid ticket prefix (expected '{TICKET_PREFIX}')")]
    InvalidTicketPrefix,
    #[error("malformed ticket encoding: {0}")]
    MalformedTicket(String),
    #[error("ticket signature verification failed")]
    InvalidSignature,
    #[error("ticket expired at {0} ms")]
    TicketExpired(u64),
    #[error("AEAD encryption or decryption failed")]
    CryptoFailure,
    #[error("key derivation failed: {0}")]
    KdfFailure(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Persistent Ed25519 node/user identity.
#[derive(Clone)]
pub struct IdentityKeypair {
    signing: SigningKey,
}

impl IdentityKeypair {
    /// Generates a fresh Ed25519 keypair using OS randomness.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *seed);
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// Constructs from a 32-byte Ed25519 seed.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// Loads an existing 32-byte Ed25519 seed from disk, or generates and saves one (`0600`).
    pub fn load_or_create(path: &Path) -> Result<Self, IdentityError> {
        // Publish a complete private seed without ever truncating an existing
        // identity. Two first launches may race to initialize the same path.
        let read = || {
            let bytes = Zeroizing::new(fs::read(path)?);
            let seed = bytes
                .as_slice()
                .try_into()
                .map_err(|_| IdentityError::InvalidKeyLength)?;
            Ok(Self::from_bytes(seed))
        };
        match read() {
            Err(IdentityError::Io(e)) if e.kind() == ErrorKind::NotFound => {}
            result => return result,
        }
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let kp = Self::generate();
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(kp.signing.as_bytes())?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(path) {
            Ok(_) => Ok(kp),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => read(),
            Err(e) => Err(e.error.into()),
        }
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// Exports this identity key encrypted under a passphrase using Argon2id + XChaCha20-Poly1305.
    pub fn export_encrypted_backup(&self, passphrase: &str) -> Result<Vec<u8>, IdentityError> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce);

        let key = derive_passphrase_key(passphrase.as_bytes(), &salt)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &self.to_bytes(),
                    aad: b"atlify-identity-backup-v1",
                },
            )
            .map_err(|_| IdentityError::CryptoFailure)?;

        let mut out = Vec::with_capacity(1 + 16 + 24 + ct.len());
        out.push(1u8); // backup format v1
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Restores an encrypted identity backup created by [`Self::export_encrypted_backup`].
    pub fn import_encrypted_backup(backup: &[u8], passphrase: &str) -> Result<Self, IdentityError> {
        if backup.len() < 1 + 16 + 24 + 16 || backup[0] != 1 {
            return Err(IdentityError::CryptoFailure);
        }
        let salt = &backup[1..17];
        let nonce = &backup[17..41];
        let ct = &backup[41..];

        let key = derive_passphrase_key(passphrase.as_bytes(), salt)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ct,
                        aad: b"atlify-identity-backup-v1",
                    },
                )
                .map_err(|_| IdentityError::CryptoFailure)?,
        );
        let seed: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidKeyLength)?;
        Ok(Self::from_bytes(&seed))
    }
}

fn derive_passphrase_key(
    passphrase: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|e| IdentityError::KdfFailure(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|e| IdentityError::KdfFailure(e.to_string()))?;
    Ok(out)
}

/// Distinguishes 1:1 device pairing tickets from multi-peer workspace invite tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketKind {
    DevicePair,
    WorkspaceInvite,
}

/// Unsigned payload signed inside an `atlify1_...` ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketPayload {
    pub app: String,
    pub kind: TicketKind,
    pub endpoint_id: [u8; 32],
    pub relay_hint: Option<String>,
    pub secret: Vec<u8>,
    pub expires_at_ms: u64,
}

/// Signed Atlify pairing / workspace invite ticket (`atlify1_...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlifyTicket {
    pub payload: TicketPayload,
    pub signature: Vec<u8>,
}

impl AtlifyTicket {
    /// Signs a [`TicketPayload`] with the issuer's Ed25519 identity.
    pub fn issue(issuer: &IdentityKeypair, payload: TicketPayload) -> Result<Self, IdentityError> {
        let mut payload_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut payload_bytes)
            .map_err(|e| IdentityError::MalformedTicket(e.to_string()))?;
        let sig = issuer.sign(&payload_bytes);
        Ok(Self {
            payload,
            signature: sig.to_vec(),
        })
    }

    /// Encodes as an `atlify1_<base64url>` string suitable for QR codes or CLI copy-paste.
    pub fn encode(&self) -> Result<String, IdentityError> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes)
            .map_err(|e| IdentityError::MalformedTicket(e.to_string()))?;
        Ok(format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Decodes and cryptographically verifies signature + expiration against `now_ms`.
    pub fn decode_and_verify(raw: &str, now_ms: u64) -> Result<Self, IdentityError> {
        let encoded = raw
            .trim()
            .strip_prefix(TICKET_PREFIX)
            .ok_or(IdentityError::InvalidTicketPrefix)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| IdentityError::MalformedTicket(e.to_string()))?;
        let ticket: Self = ciborium::from_reader(bytes.as_slice())
            .map_err(|e| IdentityError::MalformedTicket(e.to_string()))?;

        let vk = VerifyingKey::from_bytes(&ticket.payload.endpoint_id)
            .map_err(|_| IdentityError::InvalidSignature)?;
        let sig_arr: [u8; 64] = ticket
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);

        let mut payload_bytes = Vec::new();
        ciborium::into_writer(&ticket.payload, &mut payload_bytes)
            .map_err(|e| IdentityError::MalformedTicket(e.to_string()))?;

        vk.verify(&payload_bytes, &sig)
            .map_err(|_| IdentityError::InvalidSignature)?;

        if ticket.payload.expires_at_ms > 0 && now_ms > ticket.payload.expires_at_ms {
            return Err(IdentityError::TicketExpired(ticket.payload.expires_at_ms));
        }

        Ok(ticket)
    }
}

/// Returns current UTC epoch time in milliseconds.
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Context-bound `XChaCha20-Poly1305` + `HKDF-SHA256` application-layer AEAD helper.
pub struct E2eCipher {
    key: Zeroizing<[u8; 32]>,
}

impl E2eCipher {
    /// Derives a domain-separated 32-byte AEAD key via HKDF-SHA256.
    pub fn derive(
        master_secret: &[u8],
        salt: &[u8],
        context: &[u8],
    ) -> Result<Self, IdentityError> {
        let hk = Hkdf::<Sha256>::new(Some(salt), master_secret);
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(context, &mut *key)
            .map_err(|e| IdentityError::KdfFailure(e.to_string()))?;
        Ok(Self { key })
    }

    /// Encrypts `plaintext` with a random 24-byte nonce and associated data `aad`.
    /// Output format: `[24-byte nonce || ciphertext+tag]`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let mut nonce = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| IdentityError::CryptoFailure)?;
        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts `[24-byte nonce || ciphertext+tag]` produced by [`Self::seal`].
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, IdentityError> {
        if sealed.len() < 24 + 16 {
            return Err(IdentityError::CryptoFailure);
        }
        let (nonce, ct) = sealed.split_at(24);
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
            .map_err(|_| IdentityError::CryptoFailure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_initialization_preserves_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/node.key");
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        IdentityKeypair::load_or_create(&path)
                            .unwrap()
                            .public_key_bytes()
                    })
                })
                .collect();
            let ids: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(ids.iter().all(|id| *id == ids[0]));
        });
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn malformed_identity_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        fs::write(&path, b"invalid").unwrap();
        assert!(matches!(
            IdentityKeypair::load_or_create(&path),
            Err(IdentityError::InvalidKeyLength)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"invalid");
    }

    #[test]
    fn ticket_roundtrip_and_tamper_detection() {
        let id = IdentityKeypair::generate();
        let ticket = AtlifyTicket::issue(
            &id,
            TicketPayload {
                app: "skriv".into(),
                kind: TicketKind::DevicePair,
                endpoint_id: id.public_key_bytes(),
                relay_hint: Some("https://relay-us-west.atlify.com".into()),
                secret: vec![1, 2, 3, 4],
                expires_at_ms: 2_000_000,
            },
        )
        .unwrap();

        let encoded = ticket.encode().unwrap();
        assert!(encoded.starts_with(TICKET_PREFIX));

        let verified = AtlifyTicket::decode_and_verify(&encoded, 1_500_000).unwrap();
        assert_eq!(verified.payload.app, "skriv");

        // Expired ticket must fail
        let expired = AtlifyTicket::decode_and_verify(&encoded, 2_500_000).unwrap_err();
        assert!(matches!(expired, IdentityError::TicketExpired(2_000_000)));

        // Tampered ticket must fail
        let mut tampered = ticket.clone();
        tampered.payload.app = "evil".into();
        let tampered_str = tampered.encode().unwrap();
        assert!(matches!(
            AtlifyTicket::decode_and_verify(&tampered_str, 1_500_000),
            Err(IdentityError::InvalidSignature)
        ));
    }

    #[test]
    fn encrypted_key_backup_roundtrip() {
        let kp = IdentityKeypair::generate();
        let blob = kp
            .export_encrypted_backup("correct horse battery staple")
            .unwrap();
        let restored =
            IdentityKeypair::import_encrypted_backup(&blob, "correct horse battery staple")
                .unwrap();
        assert_eq!(kp.public_key_bytes(), restored.public_key_bytes());
        assert!(IdentityKeypair::import_encrypted_backup(&blob, "wrong").is_err());
    }

    #[test]
    fn e2e_cipher_roundtrip() {
        let cipher = E2eCipher::derive(b"shared-secret", b"salt", b"atlify/tavle/v1").unwrap();
        let ct = cipher.seal(b"hello humans", b"chan-1").unwrap();
        let pt = cipher.open(&ct, b"chan-1").unwrap();
        assert_eq!(pt, b"hello humans");
        assert!(cipher.open(&ct, b"chan-2").is_err());
    }
}
