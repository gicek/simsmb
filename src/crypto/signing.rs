//! SMB2 message signing and verification ([MS-SMB2] 3.1.4.1, 3.1.5.1).

use super::{Role, SigningAlgorithm};
use crate::{Error, Result};
use aes::Aes128;
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use cmac::{Cmac, Mac};
use hmac::Hmac;
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// SMB2 header size ([MS-SMB2] 2.2.1).
pub(crate) const SMB2_HEADER_SIZE: usize = 64;
/// SMB2_FLAGS_SIGNED in the header Flags field ([MS-SMB2] 2.2.1.1).
pub(crate) const SMB2_FLAGS_SIGNED: u32 = 0x0000_0008;
const PROTOCOL_ID: [u8; 4] = [0xFE, b'S', b'M', b'B'];
const FLAGS_OFFSET: usize = 16;
const MESSAGE_ID_OFFSET: usize = 24;
const SIGNATURE_OFFSET: usize = 48;

/// Sign a complete SMB2 message in place: set SMB2_FLAGS_SIGNED, zero the Signature field, compute the signature
/// over the whole message and store it in the Signature field ([MS-SMB2] 3.1.4.1).
///
/// `key` is Session.SigningKey (for 2.x, Session.SessionKey); `sender` is the role of the side signing, and
/// `is_cancel` marks an SMB2 CANCEL request. Both only affect AES-GMAC.
///
/// # Errors
/// `Error::InvalidArgument` if `message` does not start with an SMB2 header.
pub(crate) fn sign(algorithm: SigningAlgorithm, key: &[u8; 16], message: &mut [u8], sender: Role, is_cancel: bool) -> Result<()> {
    if !has_smb2_header(message) {
        return Err(Error::InvalidArgument("cannot sign a message without an SMB2 header"));
    }
    let flags = message.get_mut(FLAGS_OFFSET..FLAGS_OFFSET + 4).ok_or(Error::InvalidArgument("truncated SMB2 header"))?;
    let signed = u32::from_le_bytes([flags[0], flags[1], flags[2], flags[3]]) | SMB2_FLAGS_SIGNED;
    flags.copy_from_slice(&signed.to_le_bytes());
    let signature = compute(algorithm, key, message, sender, is_cancel)?;
    message.get_mut(SIGNATURE_OFFSET..SMB2_HEADER_SIZE).ok_or(Error::InvalidArgument("truncated SMB2 header"))?.copy_from_slice(&signature);
    Ok(())
}

/// Verify the signature of exactly `message` (one complete SMB2 message, header included) in constant time
/// ([MS-SMB2] 3.1.5.1). `sender` is the role of the side that sent the message.
///
/// # Errors
/// `Error::Security` if the message is shorter than an SMB2 header, is not marked SMB2_FLAGS_SIGNED, or the
/// signature does not match.
pub(crate) fn verify(algorithm: SigningAlgorithm, key: &[u8; 16], message: &[u8], sender: Role, is_cancel: bool) -> Result<()> {
    if !has_smb2_header(message) {
        return Err(Error::Security("message too short to carry a signature"));
    }
    let flags = message.get(FLAGS_OFFSET..FLAGS_OFFSET + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
    if flags.is_none_or(|flags| flags & SMB2_FLAGS_SIGNED == 0) {
        return Err(Error::Security("message is not signed"));
    }
    let received = message.get(SIGNATURE_OFFSET..SMB2_HEADER_SIZE).ok_or(Error::Security("message too short to carry a signature"))?;
    let expected = compute(algorithm, key, message, sender, is_cancel)?;
    if bool::from(expected.ct_eq(received)) { Ok(()) } else { Err(Error::Security("bad message signature")) }
}

fn has_smb2_header(message: &[u8]) -> bool {
    message.len() >= SMB2_HEADER_SIZE && message.starts_with(&PROTOCOL_ID)
}

/// Signature of `message` as if its Signature field were zero. The caller has checked the header length.
fn compute(algorithm: SigningAlgorithm, key: &[u8; 16], message: &[u8], sender: Role, is_cancel: bool) -> Result<[u8; 16]> {
    let (head, rest) = message.split_at_checked(SIGNATURE_OFFSET).ok_or(Error::Security("truncated SMB2 header"))?;
    let body = rest.get(16..).ok_or(Error::Security("truncated SMB2 header"))?;
    let parts = [head, &[0; 16], body];
    match algorithm {
        SigningAlgorithm::HmacSha256 => hmac_sha256_128(key, &parts),
        SigningAlgorithm::AesCmac => Ok(aes_cmac(key, &parts)),
        SigningAlgorithm::AesGmac => {
            // [MS-SMB2] 3.1.4.1: nonce = MessageId ‖ u32 (bit 0: sent by the server, bit 1: CANCEL request).
            let mut nonce = [0; 12];
            nonce[..8]
                .copy_from_slice(message.get(MESSAGE_ID_OFFSET..MESSAGE_ID_OFFSET + 8).ok_or(Error::Security("truncated SMB2 header"))?);
            let role_bits = u32::from(sender == Role::Server) | (u32::from(is_cancel) << 1);
            nonce[8..].copy_from_slice(&role_bits.to_le_bytes());
            aes_gmac(key, &nonce, &parts.concat())
        }
    }
}

/// HMAC-SHA256 over the concatenated `parts`, truncated to its first 16 bytes ([MS-SMB2] 3.1.4.1).
pub(super) fn hmac_sha256_128(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 16]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::InvalidArgument("invalid HMAC key"))?;
    parts.iter().for_each(|part| mac.update(part));
    let mut out = [0; 16];
    out.copy_from_slice(&mac.finalize().into_bytes()[..16]);
    Ok(out)
}

/// AES-128-CMAC (RFC 4493) over the concatenated `parts`.
pub(super) fn aes_cmac(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = <Cmac<Aes128> as KeyInit>::new(key.into());
    parts.iter().for_each(|part| mac.update(part));
    mac.finalize().into_bytes().into()
}

/// AES-128-GMAC (RFC 4543): AES-128-GCM with an empty plaintext and `data` as the authenticated data.
pub(super) fn aes_gmac(key: &[u8; 16], nonce: &[u8; 12], data: &[u8]) -> Result<[u8; 16]> {
    let tag = Aes128Gcm::new(key.into())
        .encrypt_inout_detached(nonce.into(), data, (&mut [][..]).into())
        .map_err(|_| Error::Security("message too long for AES-GMAC"))?;
    Ok(tag.into())
}
