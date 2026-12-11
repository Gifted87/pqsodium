use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CryptoError, Result};

pub const X25519_KEY_LEN: usize = 32;
pub const MLKEM768_PK_LEN: usize = 1184;
pub const MLKEM768_SK_LEN: usize = 2400;
pub const ENCRYPTION_PK_LEN: usize = X25519_KEY_LEN + MLKEM768_PK_LEN; // 1216 bytes
pub const ENCRYPTION_SK_LEN: usize = X25519_KEY_LEN + MLKEM768_SK_LEN; // 2432 bytes

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SK_LEN: usize = 32;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SK_LEN: usize = 4032;
pub const SIGNING_PK_LEN: usize = ED25519_PK_LEN + MLDSA65_PK_LEN; // 1984 bytes
pub const SIGNING_SK_LEN: usize = ED25519_SK_LEN + MLDSA65_SK_LEN; // 4064 bytes

/// Compute an 8-byte key identifier from serialized public key bytes.
pub fn compute_key_id(public_key_bytes: &[u8]) -> [u8; 8] {
    let digest = Sha256::digest(public_key_bytes);
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest[..8]);
    id
}

/// Hybrid public key for encryption (X25519 + ML-KEM-768).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionPublicKey {
    bytes: Vec<u8>,
}

impl EncryptionPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ENCRYPTION_PK_LEN {
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn key_id(&self) -> [u8; 8] {
        compute_key_id(&self.bytes)
    }

    pub(crate) fn x25519_bytes(&self) -> [u8; X25519_KEY_LEN] {
        let mut out = [0u8; X25519_KEY_LEN];
        out.copy_from_slice(&self.bytes[..X25519_KEY_LEN]);
        out
    }

    pub(crate) fn mlkem_bytes(&self) -> &[u8] {
        &self.bytes[X25519_KEY_LEN..]
    }
}

/// Hybrid secret key for decryption (X25519 + ML-KEM-768).
/// Automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptionSecretKey {
    bytes: Vec<u8>,
    #[zeroize(skip)]
    key_id: Option<[u8; 8]>,
}

impl EncryptionSecretKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ENCRYPTION_SK_LEN {
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            key_id: None,
        })
    }

    pub fn with_key_id(mut self, key_id: [u8; 8]) -> Self {
        self.key_id = Some(key_id);
        self
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn key_id(&self) -> Option<[u8; 8]> {
        self.key_id
    }

    pub(crate) fn x25519_bytes(&self) -> [u8; X25519_KEY_LEN] {
        let mut out = [0u8; X25519_KEY_LEN];
        out.copy_from_slice(&self.bytes[..X25519_KEY_LEN]);
        out
    }

    pub(crate) fn mlkem_bytes(&self) -> &[u8] {
        &self.bytes[X25519_KEY_LEN..]
    }
}

/// Hybrid encryption keypair.
pub struct EncryptionKeyPair {
    pub public: EncryptionPublicKey,
    pub secret: EncryptionSecretKey,
}

/// Hybrid public key for signature verification (Ed25519 + ML-DSA-65).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningPublicKey {
    bytes: Vec<u8>,
}

impl SigningPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIGNING_PK_LEN {
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn key_id(&self) -> [u8; 8] {
        compute_key_id(&self.bytes)
    }

    pub(crate) fn ed25519_bytes(&self) -> [u8; ED25519_PK_LEN] {
        let mut out = [0u8; ED25519_PK_LEN];
        out.copy_from_slice(&self.bytes[..ED25519_PK_LEN]);
        out
    }

    pub(crate) fn mldsa_bytes(&self) -> &[u8] {
        &self.bytes[ED25519_PK_LEN..]
    }
}

/// Hybrid secret key for signing (Ed25519 + ML-DSA-65).
/// Automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningSecretKey {
    bytes: Vec<u8>,
    #[zeroize(skip)]
    key_id: [u8; 8],
}

impl SigningSecretKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIGNING_SK_LEN {
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            key_id: [0u8; 8],
        })
    }

    pub fn with_key_id(mut self, key_id: [u8; 8]) -> Self {
        self.key_id = key_id;
        self
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    pub(crate) fn ed25519_bytes(&self) -> [u8; ED25519_SK_LEN] {
        let mut out = [0u8; ED25519_SK_LEN];
        out.copy_from_slice(&self.bytes[..ED25519_SK_LEN]);
        out
    }

    pub(crate) fn mldsa_bytes(&self) -> &[u8] {
        &self.bytes[ED25519_SK_LEN..]
    }
}

/// Hybrid signing keypair.
pub struct SigningKeyPair {
    pub public: SigningPublicKey,
    pub secret: SigningSecretKey,
}

/// A keyring of encryption secret keys supporting transparent key rotation.
#[derive(Default)]
pub struct KeyRing {
    keys: Vec<EncryptionSecretKey>,
}

impl KeyRing {
    pub fn new() -> Self {
        Self { keys: Vec::new() }
    }

    pub fn add_key(&mut self, key: EncryptionSecretKey) {
        self.keys.push(key);
    }

    pub fn add_keypair(&mut self, pair: &EncryptionKeyPair) {
        self.keys
            .push(pair.secret.clone().with_key_id(pair.public.key_id()));
    }

    /// Find candidate keys matching `key_id` first, falling back to all keys if
    /// no key_id metadata was attached.
    pub(crate) fn candidates(&self, key_id: &[u8; 8]) -> Vec<&EncryptionSecretKey> {
        let mut exact: Vec<&EncryptionSecretKey> = self
            .keys
            .iter()
            .filter(|k| k.key_id() == Some(*key_id))
            .collect();
        if exact.is_empty() {
            exact.extend(self.keys.iter());
        }
        exact
    }
}
