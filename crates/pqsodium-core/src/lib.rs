pub mod envelope;
pub mod error;
pub mod keys;
pub mod suite_v1;

pub use error::{CryptoError, Result};
pub use keys::{
    EncryptionKeyPair, EncryptionPublicKey, EncryptionSecretKey, KeyRing, SigningKeyPair,
    SigningPublicKey, SigningSecretKey,
};
pub use suite_v1::{generate_encryption_keypair, generate_signing_keypair};

use envelope::{EnvelopeHeader, FLAG_ENCRYPTED, FLAG_SIGNED, HEADER_LEN, SUITE_V1, VERSION_V1};

/// Encrypt `plaintext` for `recipient_pk` using safe hybrid defaults
/// (Suite v1: X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM) with a
/// versioned, authenticated envelope header.
pub fn encrypt(
    plaintext: &[u8],
    recipient_pk: &EncryptionPublicKey,
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    suite_v1::encrypt_v1(plaintext, recipient_pk, associated_data)
}

/// Decrypt `ciphertext` using a single `EncryptionSecretKey`.
/// Automatically inspects the versioned envelope header for crypto-agility.
pub fn decrypt(
    ciphertext: &[u8],
    recipient_sk: &EncryptionSecretKey,
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    let (header, payload) = EnvelopeHeader::decode(ciphertext)?;
    if header.flags & FLAG_ENCRYPTED == 0 {
        return Err(CryptoError::InvalidInput);
    }
    let header_bytes = header.encode();
    match (header.version, header.suite_id) {
        (VERSION_V1, SUITE_V1) => {
            suite_v1::decrypt_v1(&header_bytes, payload, recipient_sk, associated_data)
        }
        (v, _) if v != VERSION_V1 => Err(CryptoError::UnsupportedVersion(v)),
        (_, s) => Err(CryptoError::UnsupportedSuite(s)),
    }
}

/// Decrypt `ciphertext` using a `KeyRing` for transparent key rotation.
pub fn decrypt_with_keyring(
    ciphertext: &[u8],
    keyring: &KeyRing,
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    let (header, payload) = EnvelopeHeader::decode(ciphertext)?;
    if header.flags & FLAG_ENCRYPTED == 0 {
        return Err(CryptoError::InvalidInput);
    }
    let header_bytes: [u8; HEADER_LEN] = header.encode();
    let candidates = keyring.candidates(&header.key_id);
    if candidates.is_empty() {
        return Err(CryptoError::KeyNotFound);
    }

    for sk in candidates {
        let res = match (header.version, header.suite_id) {
            (VERSION_V1, SUITE_V1) => {
                suite_v1::decrypt_v1(&header_bytes, payload, sk, associated_data)
            }
            (v, _) if v != VERSION_V1 => return Err(CryptoError::UnsupportedVersion(v)),
            (_, s) => return Err(CryptoError::UnsupportedSuite(s)),
        };
        if let Ok(pt) = res {
            return Ok(pt);
        }
    }

    Err(CryptoError::AuthenticationFailed)
}

/// Sign `message` using safe hybrid defaults
/// (Suite v1: Ed25519 + ML-DSA-65) wrapped in a versioned envelope.
pub fn sign(message: &[u8], signing_sk: &SigningSecretKey) -> Result<Vec<u8>> {
    suite_v1::sign_v1(message, signing_sk)
}

/// Verify `signature` over `message` against `verifying_pk`.
/// Both classical (Ed25519) and post-quantum (ML-DSA-65) signatures must pass.
pub fn verify(
    message: &[u8],
    signature: &[u8],
    verifying_pk: &SigningPublicKey,
) -> Result<()> {
    let (header, payload) = EnvelopeHeader::decode(signature)?;
    if header.flags & FLAG_SIGNED == 0 {
        return Err(CryptoError::InvalidInput);
    }
    let header_bytes = header.encode();
    match (header.version, header.suite_id) {
        (VERSION_V1, SUITE_V1) => {
            suite_v1::verify_v1(&header_bytes, payload, message, verifying_pk)
        }
        (v, _) if v != VERSION_V1 => Err(CryptoError::UnsupportedVersion(v)),
        (_, s) => Err(CryptoError::UnsupportedSuite(s)),
    }
}
