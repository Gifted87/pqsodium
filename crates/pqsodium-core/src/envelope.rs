use crate::error::{CryptoError, Result};

/// 4-byte magic prefix identifying a pqsodium envelope ("PQSD").
pub const MAGIC: [u8; 4] = *b"PQSD";

/// Current envelope format version.
pub const VERSION_V1: u8 = 0x01;

/// Suite v1:
/// - Encryption: X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM
/// - Signatures: Ed25519 + ML-DSA-65
pub const SUITE_V1: u8 = 0x01;

/// Envelope header flags.
pub const FLAG_ENCRYPTED: u8 = 0x01;
pub const FLAG_SIGNED: u8 = 0x02;

/// Fixed size of the versioned envelope header in bytes:
/// magic(4) + version(1) + suite_id(1) + flags(1) + key_id(8) = 15 bytes.
pub const HEADER_LEN: usize = 15;

/// Self-describing versioned envelope header for crypto-agility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub version: u8,
    pub suite_id: u8,
    pub flags: u8,
    pub key_id: [u8; 8],
}

impl EnvelopeHeader {
    pub fn new(version: u8, suite_id: u8, flags: u8, key_id: [u8; 8]) -> Self {
        Self {
            version,
            suite_id,
            flags,
            key_id,
        }
    }

    /// Encode the header into a 15-byte array.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4] = self.version;
        buf[5] = self.suite_id;
        buf[6] = self.flags;
        buf[7..15].copy_from_slice(&self.key_id);
        buf
    }

    /// Parse and validate the header from the start of an envelope.
    /// Returns the parsed header and the remaining payload slice.
    pub fn decode(data: &[u8]) -> Result<(Self, &[u8])> {
        if data.len() < HEADER_LEN {
            return Err(CryptoError::InvalidInput);
        }
        if data[0..4] != MAGIC {
            return Err(CryptoError::InvalidInput);
        }
        let version = data[4];
        let suite_id = data[5];
        let flags = data[6];
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&data[7..15]);

        Ok((
            Self {
                version,
                suite_id,
                flags,
                key_id,
            },
            &data[HEADER_LEN..],
        ))
    }
}
