//! NTLM session security with extended session security ([MS-NLMP] 3.4): GSS_GetMIC / GSS_VerifyMIC in
//! connection-oriented mode, used here only for the SPNEGO mechListMIC.

use super::crypto::{hmac_md5, md5_key};
use super::messages::flags;
use crate::{Error, Result};
use rc4::{KeyInit, Rc4, StreamCipher};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Which side of the exchange this session belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    Server,
}

/// Signing state for one direction: SignKey, SealKey, the RC4 handle and the sequence number. Client and server
/// directions are separate ([MS-NLMP] 3.4: connection-oriented mode computes each sealing key once).
struct Direction {
    sign_key: Zeroizing<[u8; 16]>,
    seal_key: Zeroizing<[u8; 16]>,
    rc4: Rc4,
    /// Keystream bytes consumed from `rc4`, so the handle can be rebuilt ([MS-SPNG] 3.3.5.1).
    rc4_used: u64,
    seq: u32,
}

impl Direction {
    /// SIGNKEY and SEALKEY ([MS-NLMP] 3.4.5.2, 3.4.5.3) with extended session security.
    fn new(exported: &[u8; 16], negotiated: u32, sign_magic: &[u8], seal_magic: &[u8]) -> Self {
        let sign_key = md5_key(&[exported, sign_magic]);
        let truncated: &[u8] = match negotiated {
            f if f & flags::NEGOTIATE_128 != 0 => exported,
            f if f & flags::NEGOTIATE_56 != 0 => &exported[..7],
            _ => &exported[..5],
        };
        let seal_key = md5_key(&[truncated, seal_magic]);
        let rc4 = new_rc4(&seal_key[..]);
        Self { sign_key, seal_key, rc4, rc4_used: 0, seq: 0 }
    }

    /// MAC() of [MS-NLMP] 3.4.4.2: Version 1, HMAC_MD5(SigningKey, SeqNum ‖ Message)[0..8] (RC4-sealed when
    /// KEY_EXCH was negotiated), SeqNum. Advances the sequence number.
    fn mac(&mut self, message: &[u8], key_exch: bool) -> Result<[u8; 16]> {
        let seq = self.seq;
        self.seq = seq.checked_add(1).ok_or(Error::Security("NTLM sequence number exhausted"))?;
        let mut checksum = [0; 8];
        checksum.copy_from_slice(&hmac_md5(&self.sign_key[..], &[&seq.to_le_bytes(), message])[..8]);
        if key_exch {
            self.rc4.apply_keystream(&mut checksum);
            self.rc4_used += 8;
        }
        let mut signature = [0; 16];
        signature[..4].copy_from_slice(&1u32.to_le_bytes());
        signature[4..12].copy_from_slice(&checksum);
        signature[12..].copy_from_slice(&seq.to_le_bytes());
        Ok(signature)
    }

    /// Rebuild the RC4 handle as it was after `used` keystream bytes.
    fn rewind_rc4(&mut self, used: u64) {
        self.rc4 = new_rc4(&self.seal_key[..]);
        let mut scratch = [0u8; 64];
        let mut left = used;
        while left > 0 {
            let n = usize::try_from(left.min(64)).unwrap_or(64);
            self.rc4.apply_keystream(&mut scratch[..n]);
            left -= n as u64;
        }
        self.rc4_used = used;
    }
}

fn new_rc4(key: &[u8]) -> Rc4 {
    // SealKey is always 16 bytes (an MD5 output), within RC4's 1..=256 key range.
    Rc4::new_from_slice(key).unwrap_or_else(|_| unreachable!("16-byte RC4 key"))
}

const CLIENT_SIGN: &[u8] = b"session key to client-to-server signing key magic constant\0";
const SERVER_SIGN: &[u8] = b"session key to server-to-client signing key magic constant\0";
const CLIENT_SEAL: &[u8] = b"session key to client-to-server sealing key magic constant\0";
const SERVER_SEAL: &[u8] = b"session key to server-to-client sealing key magic constant\0";

/// An established NTLM security context: the exported session key and GSS signing state.
///
/// `sign` uses this side's outgoing direction (client-to-server keys for [`Role::Client`]); `verify` uses the
/// peer's direction. A failed verification poisons the context, since its RC4 state and sequence numbers can no
/// longer be trusted to match the peer's.
pub(crate) struct NtlmSession {
    exported_session_key: Zeroizing<[u8; 16]>,
    role: Role,
    key_exch: bool,
    outgoing: Direction,
    incoming: Direction,
    poisoned: bool,
}

impl NtlmSession {
    /// Derives the signing state from ExportedSessionKey and the negotiated flags. Callers guarantee extended
    /// session security was negotiated (both [`super::NtlmClient`] and [`super::NtlmServer`] require it).
    pub(crate) fn new(exported_session_key: Zeroizing<[u8; 16]>, negotiated: u32, role: Role) -> Self {
        let key = &*exported_session_key;
        let client = Direction::new(key, negotiated, CLIENT_SIGN, CLIENT_SEAL);
        let server = Direction::new(key, negotiated, SERVER_SIGN, SERVER_SEAL);
        let (outgoing, incoming) = match role {
            Role::Client => (client, server),
            Role::Server => (server, client),
        };
        let key_exch = negotiated & flags::KEY_EXCH != 0;
        Self { exported_session_key, role, key_exch, outgoing, incoming, poisoned: false }
    }

    /// ExportedSessionKey, the SMB session key.
    pub(crate) fn session_key(&self) -> &[u8; 16] {
        &self.exported_session_key
    }

    pub(crate) fn role(&self) -> Role {
        self.role
    }

    fn check(&self) -> Result<()> {
        if self.poisoned { Err(Error::Security("NTLM security context failed earlier")) } else { Ok(()) }
    }

    /// GSS_GetMIC ([MS-NLMP] 3.4.2, 3.4.4.2): returns an NTLMSSP_MESSAGE_SIGNATURE.
    pub(crate) fn sign(&mut self, message: &[u8]) -> Result<[u8; 16]> {
        self.check()?;
        self.outgoing.mac(message, self.key_exch)
    }

    /// GSS_VerifyMIC ([MS-NLMP] 3.4.2): the signature must match the next expected sequence number, so replayed
    /// or reordered signatures fail. Comparison is constant time.
    pub(crate) fn verify(&mut self, message: &[u8], signature: &[u8]) -> Result<()> {
        self.check()?;
        let expected = self.incoming.mac(message, self.key_exch);
        let ok = expected.is_ok_and(|e| bool::from(e.ct_eq(signature)));
        if !ok {
            self.poisoned = true;
            return Err(Error::Security("NTLM message signature mismatch"));
        }
        Ok(())
    }

    /// GSS_GetMIC for the SPNEGO mechListMIC. The RC4 handle is restored afterwards so the first application
    /// message is sealed with the same key state ([MS-SPNG] 3.3.5.1 for the client, 3.2.5.1 for the server).
    /// The sequence number still advances: the specification restores only the handle.
    pub(crate) fn sign_mech_list(&mut self, mech_types: &[u8]) -> Result<[u8; 16]> {
        let used = self.outgoing.rc4_used;
        let signature = self.sign(mech_types)?;
        self.outgoing.rewind_rc4(used);
        Ok(signature)
    }

    /// GSS_VerifyMIC for the peer's mechListMIC, restoring the peer-direction RC4 handle afterwards
    /// ([MS-SPNG] 3.3.5.1 / 3.2.5.1).
    pub(crate) fn verify_mech_list(&mut self, mech_types: &[u8], signature: &[u8]) -> Result<()> {
        let used = self.incoming.rc4_used;
        self.verify(mech_types, signature)?;
        self.incoming.rewind_rc4(used);
        Ok(())
    }
}

impl fmt::Debug for NtlmSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtlmSession")
            .field("role", &self.role)
            .field("key_exch", &self.key_exch)
            .field("outgoing_seq", &self.outgoing.seq)
            .field("incoming_seq", &self.incoming.seq)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl NtlmSession {
    /// Applies the outgoing RC4 handle to `data`, as GSS_WrapEx sealing would ([MS-NLMP] 3.4.3). Only used to
    /// reproduce the published GSS_WrapEx example, whose checksum is sealed after the data.
    pub(crate) fn seal_for_test(&mut self, data: &mut [u8]) {
        self.outgoing.rc4.apply_keystream(data);
        self.outgoing.rc4_used += data.len() as u64;
    }

    pub(crate) fn set_outgoing_seq_for_test(&mut self, seq: u32) {
        self.outgoing.seq = seq;
    }

    pub(crate) fn keys_for_test(&self) -> ([u8; 16], [u8; 16]) {
        (*self.outgoing.sign_key, *self.outgoing.seal_key)
    }
}
