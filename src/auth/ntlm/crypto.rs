//! NTLMv2 computations ([MS-NLMP] 3.3.2, 3.4.5.1, 6).

use super::messages::{AvPairs, NtlmV2ClientChallenge};
use crate::{Error, Result};
use hmac::{Hmac, KeyInit, Mac};
use md4::{Digest, Md4};
use md5::Md5;
use rc4::{Rc4, StreamCipher};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// MD5 of the concatenated `parts`, as a key: written straight into a zeroizing buffer.
pub(crate) fn md5_key(parts: &[&[u8]]) -> Zeroizing<[u8; 16]> {
    let mut out = Zeroizing::new([0; 16]);
    parts.iter().fold(Md5::new(), |h, p| h.chain_update(p)).finalize_into((&mut *out).into());
    out
}

/// HMAC-MD5 over the concatenated `parts`, written into `out`. With the `zeroize` features of `digest` and `md-5`
/// the hash states are wiped on drop, and so is the MAC output (`CtOutput`), which is read in place.
pub(crate) fn hmac_md5_into(key: &[u8], parts: &[&[u8]], out: &mut [u8; 16]) {
    // HMAC accepts keys of any length.
    let mac = <Hmac<Md5> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    out.copy_from_slice(parts.iter().fold(mac, |m, p| m.chain_update(p)).finalize().as_bytes());
}

/// HMAC-MD5 for values that are not secret (MICs, NTProofStr, checksums).
pub(crate) fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut out = [0; 16];
    hmac_md5_into(key, parts, &mut out);
    out
}

/// HMAC-MD5 for key material, written straight into a zeroizing buffer.
pub(crate) fn hmac_md5_key(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 16]> {
    let mut out = Zeroizing::new([0; 16]);
    hmac_md5_into(key, parts, &mut out);
    out
}

/// RC4K(key, data) ([MS-NLMP] 6): RC4 with a fresh key schedule, used for the key exchange.
pub(crate) fn rc4k(key: &[u8; 16], data: &[u8; 16]) -> Zeroizing<[u8; 16]> {
    let mut out = Zeroizing::new(*data);
    let mut cipher = <Rc4 as rc4::KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("16-byte RC4 key"));
    cipher.apply_keystream(&mut out[..]);
    out
}

/// Windows-style upper-casing of one UTF-16 code unit: a 1:1 mapping; code units whose uppercase form is not a
/// single BMP character (multi-character expansions such as `ß` → `SS`, and surrogates) are left unchanged.
/// Rust exposes only full case mappings, so a character whose full mapping expands but whose simple mapping does
/// not (for example U+1F80) is also left unchanged.
fn upcase_unit(unit: u16) -> u16 {
    let Some(c) = char::from_u32(u32::from(unit)) else { return unit };
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u16::try_from(u32::from(u)).unwrap_or(unit),
        _ => unit,
    }
}

/// UTF-16LE of `Uppercase(user)` per the 1:1 rule above.
pub(crate) fn upcase_utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().map(upcase_unit).flat_map(u16::to_le_bytes).collect()
}

/// Case-insensitive comparison of account names under the same rule.
pub(crate) fn eq_ignore_case(a: &str, b: &str) -> bool {
    a.encode_utf16().map(upcase_unit).eq(b.encode_utf16().map(upcase_unit))
}

/// NTOWFv2 ([MS-NLMP] 3.3.2): HMAC_MD5(MD4(UNICODE(Passwd)), UNICODE(Uppercase(User) ‖ UserDom)).
/// The domain is not upper-cased.
pub(crate) fn ntowfv2(password: &str, user: &str, domain: &str) -> Zeroizing<[u8; 16]> {
    let password = Zeroizing::new(crate::codec::utf16le(password));
    let mut nt_hash = Zeroizing::new([0; 16]);
    Md4::new().chain_update(&*password).finalize_into((&mut *nt_hash).into());
    hmac_md5_key(&nt_hash[..], &[&upcase_utf16le(user), &crate::codec::utf16le(domain)])
}

/// FILETIME: 100 ns intervals since 1601-01-01 UTC ([MS-DTYP] 2.3.3).
pub(crate) fn filetime(time: SystemTime) -> Result<u64> {
    const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
    let since = time.duration_since(UNIX_EPOCH).map_err(|_| Error::InvalidArgument("clock is before 1970"))?;
    u64::try_from(since.as_nanos() / 100)
        .ok()
        .and_then(|t| t.checked_add(UNIX_EPOCH_AS_FILETIME))
        .ok_or(Error::InvalidArgument("clock out of range"))
}

/// Outputs of ComputeResponse() for NTLMv2 ([MS-NLMP] 3.3.2).
pub(crate) struct Responses {
    pub(crate) nt_response: Vec<u8>,
    /// LMv2 response (`HMAC_MD5(ResponseKeyLM, ServerChallenge ‖ ClientChallenge) ‖ ClientChallenge`).
    pub(crate) lm_response: Vec<u8>,
    pub(crate) session_base_key: Zeroizing<[u8; 16]>,
}

impl Responses {
    /// NTProofStr, the first 16 bytes of the NT response.
    pub(crate) fn nt_proof(&self) -> &[u8] {
        &self.nt_response[..16]
    }
}

/// ComputeResponse() for NTLMv2 ([MS-NLMP] 3.3.2). ResponseKeyLM equals ResponseKeyNT for NTLMv2, and
/// KeyExchangeKey equals SessionBaseKey (KXKEY, [MS-NLMP] 3.4.5.1).
pub(crate) fn compute_response(
    response_key: &[u8; 16],
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    timestamp: u64,
    av_pairs: &AvPairs,
) -> Result<Responses> {
    let temp = NtlmV2ClientChallenge { timestamp, client_challenge: *client_challenge, av_pairs: av_pairs.clone() }.encode()?;
    Ok(responses_from_temp(response_key, server_challenge, client_challenge, &temp))
}

/// Same as [`compute_response`], over an already-encoded `temp` (the server side recomputes over the bytes the
/// client sent, not a re-encoding).
pub(crate) fn responses_from_temp(
    response_key: &[u8; 16],
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    temp: &[u8],
) -> Responses {
    let nt_proof = hmac_md5(response_key, &[server_challenge, temp]);
    let mut nt_response = Vec::with_capacity(16 + temp.len());
    nt_response.extend_from_slice(&nt_proof);
    nt_response.extend_from_slice(temp);
    let mut lm_response = hmac_md5(response_key, &[server_challenge, client_challenge]).to_vec();
    lm_response.extend_from_slice(client_challenge);
    let session_base_key = hmac_md5_key(response_key, &[&nt_proof]);
    Responses { nt_response, lm_response, session_base_key }
}
