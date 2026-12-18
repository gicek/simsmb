//! SMB 2/3 cryptography ([MS-SMB2] 3.1.4): key derivation, pre-authentication integrity, message signing and
//! message encryption.
//!
//! Every function works on complete, unframed messages. Nothing here panics on peer-controlled input: lengths are
//! checked before any field is read, and every failed check is an error.

mod keys;
mod signing;
mod transform;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub(crate) use keys::{CipherKey, PreauthHash, SessionKeys};
pub(crate) use signing::{sign, verify};
#[cfg(any(test, feature = "testing"))]
pub(crate) use transform::TransformHeader;
pub(crate) use transform::{NonceSequence, TRANSFORM_HEADER_SIZE, TRANSFORM_PROTOCOL_ID, decrypt, encrypt};

use crate::Dialect;

/// The side that sent a message. AES-GMAC signatures bind it into the nonce ([MS-SMB2] 3.1.4.1), and it selects
/// the direction-specific encryption key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Role {
    Client,
    Server,
}

impl Role {
    pub(crate) const fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// Message signing algorithm ([MS-SMB2] 2.2.3.1.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(unreachable_pub)] // Re-exported from the crate root.
pub enum SigningAlgorithm {
    /// HMAC-SHA256 truncated to 16 bytes: the only algorithm for 2.0.2 and 2.1.
    HmacSha256,
    /// AES-128-CMAC: 3.0, 3.0.2, and 3.1.1 when no signing algorithm was negotiated.
    AesCmac,
    /// AES-128-GMAC: 3.1.1 with the SMB2_SIGNING_CAPABILITIES negotiate context.
    AesGmac,
}

impl SigningAlgorithm {
    /// Wire identifier in SMB2_SIGNING_CAPABILITIES.
    pub(crate) const fn id(self) -> u16 {
        match self {
            Self::HmacSha256 => 0,
            Self::AesCmac => 1,
            Self::AesGmac => 2,
        }
    }

    pub(crate) const fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            0 => Self::HmacSha256,
            1 => Self::AesCmac,
            2 => Self::AesGmac,
            _ => return None,
        })
    }

    /// Algorithm used when none was negotiated ([MS-SMB2] 3.1.4.1): HMAC-SHA256 for 2.x, AES-128-CMAC for 3.x.
    pub(crate) const fn default_for(dialect: Dialect) -> Self {
        if dialect.is_smb3() { Self::AesCmac } else { Self::HmacSha256 }
    }
}

/// Encryption cipher ([MS-SMB2] 2.2.3.1.2). Dialects 3.0 and 3.0.2 always use AES-128-CCM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(unreachable_pub)] // Re-exported from the crate root.
pub enum Cipher {
    /// AES-128-CCM: 3.0, 3.0.2 and 3.1.1.
    Aes128Ccm,
    /// AES-128-GCM: 3.1.1.
    Aes128Gcm,
    /// AES-256-CCM: 3.1.1.
    Aes256Ccm,
    /// AES-256-GCM: 3.1.1.
    Aes256Gcm,
}

impl Cipher {
    /// Every cipher, in wire-id order.
    pub(crate) const ALL: [Self; 4] = [Self::Aes128Ccm, Self::Aes128Gcm, Self::Aes256Ccm, Self::Aes256Gcm];

    /// Wire identifier in SMB2_ENCRYPTION_CAPABILITIES.
    pub(crate) const fn id(self) -> u16 {
        match self {
            Self::Aes128Ccm => 1,
            Self::Aes128Gcm => 2,
            Self::Aes256Ccm => 3,
            Self::Aes256Gcm => 4,
        }
    }

    pub(crate) const fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            1 => Self::Aes128Ccm,
            2 => Self::Aes128Gcm,
            3 => Self::Aes256Ccm,
            4 => Self::Aes256Gcm,
            _ => return None,
        })
    }

    /// Key length in bytes ([MS-SMB2] 3.1.4.2: L = 128 or 256).
    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::Aes128Ccm | Self::Aes128Gcm => 16,
            Self::Aes256Ccm | Self::Aes256Gcm => 32,
        }
    }

    /// Length of the AES nonce taken from the start of the transform header's Nonce field ([MS-SMB2] 2.2.41).
    pub(crate) const fn nonce_len(self) -> usize {
        if self.is_gcm() { 12 } else { 11 }
    }

    pub(crate) const fn is_gcm(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}
