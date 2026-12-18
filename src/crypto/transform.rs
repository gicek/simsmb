//! SMB2 TRANSFORM_HEADER and message encryption ([MS-SMB2] 2.2.41, 3.1.4.3, 3.2.5.1.1.1, 3.3.5.2.1.1).

use super::{Cipher, CipherKey};
use crate::env::Environment;
use crate::{Error, Result};
use aes::{Aes128, Aes256};
use aes_gcm::aead::consts::{U11, U16};
use aes_gcm::aead::{AeadCore, AeadInOut, KeyInit, Nonce, Tag};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use ccm::Ccm;

/// Size of the SMB2 TRANSFORM_HEADER.
pub(crate) const TRANSFORM_HEADER_SIZE: usize = 52;
/// ProtocolId of a transform header: 0xFD 'S' 'M' 'B'.
pub(crate) const TRANSFORM_PROTOCOL_ID: [u8; 4] = [0xFD, b'S', b'M', b'B'];
/// Flags (3.1.1) / EncryptionAlgorithm (3.0, 3.0.2): the only defined value, "encrypted" / AES-128-CCM.
pub(crate) const TRANSFORM_FLAGS_ENCRYPTED: u16 = 0x0001;
/// The authenticated data is the header after ProtocolId and Signature: Nonce through SessionId.
const AAD_OFFSET: usize = 20;
const SMB2_PROTOCOL_ID: [u8; 4] = [0xFE, b'S', b'M', b'B'];

type Aes128Ccm = Ccm<Aes128, U16, U11>;
type Aes256Ccm = Ccm<Aes256, U16, U11>;

/// SMB2 TRANSFORM_HEADER ([MS-SMB2] 2.2.41). Reserved is written as zero and ignored on receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TransformHeader {
    pub(crate) signature: [u8; 16],
    pub(crate) nonce: [u8; 16],
    pub(crate) original_message_size: u32,
    pub(crate) flags: u16,
    pub(crate) session_id: u64,
}

impl TransformHeader {
    pub(crate) fn encode(&self) -> [u8; TRANSFORM_HEADER_SIZE] {
        let mut out = [0; TRANSFORM_HEADER_SIZE];
        let fields: [&[u8]; 7] = [
            &TRANSFORM_PROTOCOL_ID,
            &self.signature,
            &self.nonce,
            &self.original_message_size.to_le_bytes(),
            &[0; 2],
            &self.flags.to_le_bytes(),
            &self.session_id.to_le_bytes(),
        ];
        let mut pos = 0;
        for field in fields {
            out[pos..pos + field.len()].copy_from_slice(field);
            pos += field.len();
        }
        out
    }

    /// Decode the first [`TRANSFORM_HEADER_SIZE`] bytes of `buf`, checking only the ProtocolId.
    ///
    /// # Errors
    /// `Error::Malformed` if `buf` is too short or the ProtocolId is wrong.
    pub(crate) fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = crate::codec::Reader::new(buf);
        if r.array::<4>()? != TRANSFORM_PROTOCOL_ID {
            return Err(Error::Malformed("not an SMB2 transform header"));
        }
        let (signature, nonce, original_message_size) = (r.array()?, r.array()?, r.u32()?);
        r.skip(2)?;
        Ok(Self { signature, nonce, original_message_size, flags: r.u16()?, session_id: r.u64()? })
    }
}

/// Encrypt one complete SMB2 message (or compound chain) into a transform message ([MS-SMB2] 3.1.4.3).
///
/// `nonce` is the whole 16-byte Nonce field; the cipher uses its first 11 (CCM) or 12 (GCM) bytes. For GCM the
/// remaining 4 bytes MUST be zero ([MS-SMB2] 2.2.41); for CCM they SHOULD be zero but are carried as given
/// (Windows 8 / Server 2012 send random bytes there). [`NonceSequence`] produces suitable values.
///
/// # Errors
/// `Error::InvalidArgument` for an empty or over-long plaintext, or a GCM nonce with non-zero reserved bytes.
pub(crate) fn encrypt(key: &CipherKey, nonce: &[u8; 16], session_id: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = key.cipher();
    if plaintext.is_empty() {
        return Err(Error::InvalidArgument("cannot encrypt an empty message"));
    }
    if cipher.is_gcm() && nonce[12..] != [0; 4] {
        return Err(Error::InvalidArgument("AES-GCM nonce reserved bytes must be zero"));
    }
    let header = TransformHeader {
        signature: [0; 16],
        nonce: *nonce,
        original_message_size: crate::codec::len_u32(plaintext.len())?,
        flags: TRANSFORM_FLAGS_ENCRYPTED,
        session_id,
    }
    .encode();
    let mut out = Vec::with_capacity(TRANSFORM_HEADER_SIZE + plaintext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(plaintext);
    let (head, body) = out.split_at_mut(TRANSFORM_HEADER_SIZE);
    let tag = seal(key, &nonce[..cipher.nonce_len()], &head[AAD_OFFSET..], body)?;
    head[4..AAD_OFFSET].copy_from_slice(&tag);
    Ok(out)
}

/// Decrypt and authenticate one transform message, returning the SMB2 message it carries
/// ([MS-SMB2] 3.2.5.1.1.1 for the client, 3.3.5.2.1.1 for the server).
///
/// Checked before decryption: the message is longer than the transform header, ProtocolId is 0xFD 'S' 'M' 'B',
/// Flags/EncryptionAlgorithm is 0x0001, SessionId is `expected_session_id`, and OriginalMessageSize equals the
/// ciphertext length. After decryption the payload must be a plain SMB2 message: a nested transform header is
/// rejected as the specification requires, and compressed payloads are not supported.
///
/// # Errors
/// `Error::Malformed` for a malformed header or payload, `Error::Security` for a session mismatch or a failed
/// authentication tag.
pub(crate) fn decrypt(key: &CipherKey, message: &[u8], expected_session_id: u64) -> Result<Vec<u8>> {
    let header = TransformHeader::decode(message)?;
    let (head, ciphertext) = message.split_at_checked(TRANSFORM_HEADER_SIZE).ok_or(Error::Malformed("truncated transform header"))?;
    if ciphertext.is_empty() {
        return Err(Error::Malformed("empty encrypted message"));
    }
    if header.flags != TRANSFORM_FLAGS_ENCRYPTED {
        return Err(Error::Malformed("unknown transform header flags"));
    }
    if header.session_id != expected_session_id {
        return Err(Error::Security("encrypted message for another session"));
    }
    if usize::try_from(header.original_message_size).ok() != Some(ciphertext.len()) {
        return Err(Error::Malformed("transform OriginalMessageSize does not match the message"));
    }
    let aad = head.get(AAD_OFFSET..).ok_or(Error::Malformed("truncated transform header"))?;
    let nonce = header.nonce.get(..key.cipher().nonce_len()).ok_or(Error::Malformed("bad nonce length"))?;
    let mut plaintext = ciphertext.to_vec();
    open(key, nonce, aad, &mut plaintext, &header.signature)?;
    if !plaintext.starts_with(&SMB2_PROTOCOL_ID) {
        return Err(Error::Malformed("encrypted payload is not an SMB2 message"));
    }
    Ok(plaintext)
}

fn seal(key: &CipherKey, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> Result<[u8; 16]> {
    match key.cipher() {
        Cipher::Aes128Ccm => seal_with::<Aes128Ccm>(key.as_bytes(), nonce, aad, buf),
        Cipher::Aes128Gcm => seal_with::<Aes128Gcm>(key.as_bytes(), nonce, aad, buf),
        Cipher::Aes256Ccm => seal_with::<Aes256Ccm>(key.as_bytes(), nonce, aad, buf),
        Cipher::Aes256Gcm => seal_with::<Aes256Gcm>(key.as_bytes(), nonce, aad, buf),
    }
}

fn open(key: &CipherKey, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> Result<()> {
    match key.cipher() {
        Cipher::Aes128Ccm => open_with::<Aes128Ccm>(key.as_bytes(), nonce, aad, buf, tag),
        Cipher::Aes128Gcm => open_with::<Aes128Gcm>(key.as_bytes(), nonce, aad, buf, tag),
        Cipher::Aes256Ccm => open_with::<Aes256Ccm>(key.as_bytes(), nonce, aad, buf, tag),
        Cipher::Aes256Gcm => open_with::<Aes256Gcm>(key.as_bytes(), nonce, aad, buf, tag),
    }
}

/// Encrypt `buf` in place and return the 16-byte tag.
pub(super) fn seal_with<A: AeadInOut + AeadCore<TagSize = U16> + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; 16]> {
    let aead = A::new_from_slice(key).map_err(|_| Error::InvalidArgument("wrong key length for cipher"))?;
    let nonce = Nonce::<A>::try_from(nonce).map_err(|_| Error::InvalidArgument("wrong nonce length for cipher"))?;
    let tag = aead.encrypt_inout_detached(&nonce, aad, buf.into()).map_err(|_| Error::InvalidArgument("message too long to encrypt"))?;
    Ok(tag.into())
}

/// Authenticate and decrypt `buf` in place. The tag comparison is constant time inside the AEAD implementation, and
/// `buf` is left encrypted when authentication fails.
pub(super) fn open_with<A: AeadInOut + AeadCore<TagSize = U16> + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<()> {
    let aead = A::new_from_slice(key).map_err(|_| Error::InvalidArgument("wrong key length for cipher"))?;
    let nonce = Nonce::<A>::try_from(nonce).map_err(|_| Error::InvalidArgument("wrong nonce length for cipher"))?;
    aead.decrypt_inout_detached(&nonce, aad, buf.into(), &Tag::<A>::from(*tag))
        .map_err(|_| Error::Security("encrypted message failed authentication"))
}

/// Unique nonces for one encryption key ([MS-SMB2] 2.2.41: a nonce MUST NOT be reused within a session).
///
/// Each nonce is a random prefix drawn once from the [`Environment`] followed by a 32-bit little-endian counter:
/// 8 + 4 bytes for GCM, 7 + 4 bytes for CCM, zero-padded to the 16-byte Nonce field. After 2³² nonces the sequence
/// is exhausted and [`Self::next`] fails instead of wrapping; the session must then be abandoned.
#[derive(Debug)]
pub(crate) struct NonceSequence {
    nonce: [u8; 16],
    prefix_len: usize,
    next: Option<u32>,
}

impl NonceSequence {
    /// # Errors
    /// `Error::Random` if the environment cannot supply randomness.
    pub(crate) fn new(cipher: Cipher, env: &mut impl Environment) -> Result<Self> {
        let prefix_len = cipher.nonce_len() - 4;
        let mut nonce = [0; 16];
        env.fill_random(&mut nonce[..prefix_len])?;
        Ok(Self { nonce, prefix_len, next: Some(0) })
    }

    #[cfg(test)]
    pub(super) fn with_counter(cipher: Cipher, prefix: [u8; 8], counter: u32) -> Self {
        let prefix_len = cipher.nonce_len() - 4;
        let mut nonce = [0; 16];
        nonce[..prefix_len].copy_from_slice(&prefix[..prefix_len]);
        Self { nonce, prefix_len, next: Some(counter) }
    }

    /// The next Nonce field value.
    ///
    /// # Errors
    /// `Error::LimitExceeded` once all 2³² nonces have been used.
    pub(crate) fn next(&mut self) -> Result<[u8; 16]> {
        let counter = self.next.ok_or(Error::LimitExceeded("encryption nonces exhausted for this session"))?;
        self.next = counter.checked_add(1);
        let mut nonce = self.nonce;
        nonce[self.prefix_len..self.prefix_len + 4].copy_from_slice(&counter.to_le_bytes());
        Ok(nonce)
    }
}
