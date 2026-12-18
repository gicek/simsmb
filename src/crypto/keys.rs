//! SP800-108 key derivation, the 3.1.1 pre-authentication integrity hash, and per-session keys.

use super::{Cipher, Role};
use crate::{Dialect, Error, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use zeroize::Zeroizing;

/// SP800-108 KDF in counter mode with HMAC-SHA256 and r = 32 ([MS-SMB2] 3.1.4.2), filling `out` (L = `out.len()` × 8).
///
/// Each block is `HMAC(key, [i]₃₂ ‖ label ‖ 0x00 ‖ context ‖ [L]₃₂)`. The MS-SMB2 labels and the 3.0 contexts already
/// end in their own NUL terminator (e.g. `b"SMBSigningKey\0"`, 14 bytes); the 0x00 separator of SP800-108 5.1 is
/// added after it, so two zero bytes follow every label. The published Microsoft vectors confirm this layout.
///
/// # Errors
/// `Error::InvalidArgument` if L = 8 × `out.len()` does not fit in 32 bits.
pub(crate) fn kdf(key: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
    let bits = out.len().checked_mul(8).and_then(|bits| u32::try_from(bits).ok()).ok_or(Error::InvalidArgument("KDF output too long"))?;
    let prf = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::InvalidArgument("invalid KDF key"))?;
    for (i, chunk) in (1u32..).zip(out.chunks_mut(32)) {
        let mut mac = prf.clone();
        for part in [&i.to_be_bytes()[..], label, &[0], context, &bits.to_be_bytes()] {
            mac.update(part);
        }
        // Read the output in place: `CtOutput` is wiped on drop (`digest` feature `zeroize`).
        chunk.copy_from_slice(&mac.finalize().as_bytes()[..chunk.len()]);
    }
    Ok(())
}

/// SMB 3.1.1 pre-authentication integrity hash value ([MS-SMB2] 3.2.5.2, 3.2.5.3.1, 3.3.5.4, 3.3.5.5): SHA-512,
/// starting from 64 zero bytes, chained as `H = SHA-512(H ‖ message)` over NEGOTIATE request and response and every
/// SESSION_SETUP request and non-final response.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PreauthHash([u8; 64]);

impl PreauthHash {
    pub(crate) const fn new() -> Self {
        Self([0; 64])
    }

    /// Fold one complete SMB2 message (header included) into the hash.
    pub(crate) fn update(&mut self, message: &[u8]) {
        self.0 = Sha512::new().chain_update(self.0).chain_update(message).finalize().into();
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl Default for PreauthHash {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PreauthHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreauthHash(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

/// An encryption key bound to its cipher. Zeroized on drop, redacted in `Debug`.
#[derive(Clone)]
pub(crate) struct CipherKey {
    cipher: Cipher,
    bytes: Zeroizing<[u8; 32]>,
}

impl CipherKey {
    /// # Errors
    /// `Error::InvalidArgument` if `key` is not `cipher.key_len()` bytes long.
    pub(crate) fn new(cipher: Cipher, key: &[u8]) -> Result<Self> {
        if key.len() != cipher.key_len() {
            return Err(Error::InvalidArgument("wrong key length for cipher"));
        }
        let mut bytes = Zeroizing::new([0; 32]);
        bytes[..key.len()].copy_from_slice(key);
        Ok(Self { cipher, bytes })
    }

    pub(crate) const fn cipher(&self) -> Cipher {
        self.cipher
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.cipher.key_len()]
    }
}

impl fmt::Debug for CipherKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CipherKey").field("cipher", &self.cipher).field("key", &"<redacted>").finish()
    }
}

impl PartialEq for CipherKey {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.cipher == other.cipher && bool::from(self.as_bytes().ct_eq(other.as_bytes()))
    }
}

impl Eq for CipherKey {}

/// Keys of one authenticated session ([MS-SMB2] 3.2.5.3.1 for the client, 3.3.5.5.3 for the server).
///
/// Both sides derive the same values; [`Self::sealing_key`] and [`Self::opening_key`] pick the direction, so the
/// client's encryption key is the server's decryption key and vice versa.
#[derive(Clone)]
pub(crate) struct SessionKeys {
    signing: Zeroizing<[u8; 16]>,
    application: Option<Zeroizing<[u8; 16]>>,
    /// Client → server (Session.EncryptionKey on the client, Session.DecryptionKey on the server).
    client_to_server: Option<CipherKey>,
    /// Server → client.
    server_to_client: Option<CipherKey>,
}

impl SessionKeys {
    /// Derive the keys of a session from the GSS session key (for NTLM, the exported session key).
    ///
    /// * 2.0.2 / 2.1: the signing key is Session.SessionKey; there is no application key and no encryption, so
    ///   `preauth` and `cipher` must be `None`.
    /// * 3.0 / 3.0.2: fixed labels and contexts; `preauth` must be `None` and `cipher`, if any, AES-128-CCM.
    /// * 3.1.1: `preauth` (Session.PreauthIntegrityHashValue) is the context and is required.
    ///
    /// Session.SessionKey is the first 16 bytes of `session_key`, right-padded with zeros. With a 256-bit cipher
    /// on 3.1.1 the cipher keys are derived with L = 256 from the full key (Session.FullSessionKey). Signing and
    /// application keys always use L = 128. Encryption keys are derived only when `cipher` is `Some`.
    ///
    /// # Errors
    /// `Error::InvalidArgument` for an empty session key or a `preauth`/`cipher` combination the dialect forbids.
    pub(crate) fn derive(dialect: Dialect, session_key: &[u8], preauth: Option<&PreauthHash>, cipher: Option<Cipher>) -> Result<Self> {
        if session_key.is_empty() {
            return Err(Error::InvalidArgument("empty session key"));
        }
        let mut key16 = Zeroizing::new([0; 16]);
        let n = session_key.len().min(16);
        key16[..n].copy_from_slice(&session_key[..n]);

        // (label, context) for the signing, application, client→server and server→client keys.
        let [sign, app, c2s, s2c]: [(&[u8], &[u8]); 4] = match (dialect, preauth) {
            (Dialect::Smb202 | Dialect::Smb210, None) if cipher.is_none() => {
                return Ok(Self { signing: key16, application: None, client_to_server: None, server_to_client: None });
            }
            (Dialect::Smb202 | Dialect::Smb210, _) => {
                return Err(Error::InvalidArgument("SMB 2.x has no pre-authentication hash or encryption"));
            }
            (Dialect::Smb300 | Dialect::Smb302, Some(_)) => {
                return Err(Error::InvalidArgument("pre-authentication hash requires SMB 3.1.1"));
            }
            (Dialect::Smb300 | Dialect::Smb302, None) if cipher.is_some_and(|c| c != Cipher::Aes128Ccm) => {
                return Err(Error::InvalidArgument("SMB 3.0 and 3.0.2 only encrypt with AES-128-CCM"));
            }
            (Dialect::Smb300 | Dialect::Smb302, None) => [
                (b"SMB2AESCMAC\0", b"SmbSign\0"),
                (b"SMB2APP\0", b"SmbRpc\0"),
                (b"SMB2AESCCM\0", b"ServerIn \0"),
                (b"SMB2AESCCM\0", b"ServerOut\0"),
            ],
            (Dialect::Smb311, Some(hash)) => {
                let ctx = hash.as_bytes().as_slice();
                [(b"SMBSigningKey\0", ctx), (b"SMBAppKey\0", ctx), (b"SMBC2SCipherKey\0", ctx), (b"SMBS2CCipherKey\0", ctx)]
            }
            (Dialect::Smb311, None) => return Err(Error::InvalidArgument("SMB 3.1.1 key derivation needs the pre-authentication hash")),
        };

        let mut signing = Zeroizing::new([0; 16]);
        kdf(key16.as_slice(), sign.0, sign.1, signing.as_mut_slice())?;
        let mut application = Zeroizing::new([0; 16]);
        kdf(key16.as_slice(), app.0, app.1, application.as_mut_slice())?;

        let (client_to_server, server_to_client) = match cipher {
            None => (None, None),
            Some(cipher) => {
                // [MS-SMB2] 3.2.5.3.1: AES-256 ciphers on 3.1.1 derive from Session.FullSessionKey.
                let kdf_key = if cipher.key_len() == 32 { session_key } else { key16.as_slice() };
                let derive_cipher_key = |(label, ctx): (&[u8], &[u8])| -> Result<CipherKey> {
                    let mut key = Zeroizing::new([0; 32]);
                    let key = key.get_mut(..cipher.key_len()).ok_or(Error::InvalidArgument("cipher key too long"))?;
                    kdf(kdf_key, label, ctx, key)?;
                    CipherKey::new(cipher, key)
                };
                (Some(derive_cipher_key(c2s)?), Some(derive_cipher_key(s2c)?))
            }
        };
        Ok(Self { signing, application: Some(application), client_to_server, server_to_client })
    }

    /// Session.SigningKey (for 2.x, Session.SessionKey).
    pub(crate) fn signing_key(&self) -> &[u8; 16] {
        &self.signing
    }

    /// Session.ApplicationKey (3.x only).
    pub(crate) fn application_key(&self) -> Option<&[u8; 16]> {
        self.application.as_deref()
    }

    /// Key that `sender` encrypts its messages with: the client's Session.EncryptionKey or the server's
    /// Session.EncryptionKey (which is the client's DecryptionKey).
    pub(crate) fn sealing_key(&self, sender: Role) -> Option<&CipherKey> {
        match sender {
            Role::Client => self.client_to_server.as_ref(),
            Role::Server => self.server_to_client.as_ref(),
        }
    }

    /// Key that `receiver` decrypts incoming messages with (its Session.DecryptionKey).
    pub(crate) fn opening_key(&self, receiver: Role) -> Option<&CipherKey> {
        self.sealing_key(receiver.peer())
    }
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("signing", &"<redacted>")
            .field("application", &self.application.as_ref().map(|_| "<redacted>"))
            .field("client_to_server", &self.client_to_server)
            .field("server_to_client", &self.server_to_client)
            .finish()
    }
}
