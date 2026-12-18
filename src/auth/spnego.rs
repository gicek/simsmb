//! Minimal SPNEGO ([RFC 4178], [MS-SPNG]) with the DER subset it needs.
//!
//! The decoder accepts definite lengths of up to four length octets (long form need not be minimal), rejects
//! indefinite lengths, high tag numbers, truncation and trailing data, and follows the fixed token grammar
//! without recursion: nesting depth is bounded by the code, not by the input.

use crate::codec::Reader;
use crate::{Error, Result};

/// 1.3.6.1.5.5.2, SPNEGO.
pub(crate) const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
/// 1.3.6.1.4.1.311.2.2.10, NTLMSSP.
pub(crate) const NTLMSSP_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
/// Upper bound on mechanisms accepted in a MechTypeList.
pub(crate) const MAX_MECH_TYPES: usize = 32;
/// negHints.hintName sent by servers ([MS-SPNG] 3.2.5.2).
const HINT_NAME: &[u8] = b"not_defined_in_RFC4178@please_ignore";

const APPLICATION_0: u8 = 0x60;
const SEQUENCE: u8 = 0x30;
const OID: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;
const ENUMERATED: u8 = 0x0a;
const GENERAL_STRING: u8 = 0x1b;
const NEG_TOKEN_INIT: u8 = 0xa0;
const NEG_TOKEN_RESP: u8 = 0xa1;

const fn context(n: u8) -> u8 {
    0xa0 | n
}

// ---------------------------------------------------------------------------------------------------------
// DER encoding

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn concat(parts: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    parts.into_iter().flatten().collect()
}

// ---------------------------------------------------------------------------------------------------------
// DER decoding

struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    /// The whole element, tag and length included.
    raw: &'a [u8],
}

fn read_tlv<'a>(r: &mut Reader<'a>) -> Result<Tlv<'a>> {
    let start = r.position();
    let tag = r.u8()?;
    if tag & 0x1f == 0x1f {
        return Err(Error::Malformed("unsupported DER tag"));
    }
    let first = r.u8()?;
    let len = match first {
        0..=0x7f => usize::from(first),
        0x80 => return Err(Error::Malformed("indefinite DER length")),
        0x81..=0x84 => {
            let mut len = 0u32;
            for _ in 0..first & 0x7f {
                len = len << 8 | u32::from(r.u8()?);
            }
            usize::try_from(len).map_err(|_| Error::Malformed("DER length too large"))?
        }
        _ => return Err(Error::Malformed("DER length too large")),
    };
    let value = r.bytes(len)?;
    Ok(Tlv { tag, value, raw: &r.buffer()[start..r.position()] })
}

/// `bytes` must be exactly one element with tag `tag`.
fn single(bytes: &[u8], tag: u8) -> Result<Tlv<'_>> {
    let mut r = Reader::new(bytes);
    let element = read_tlv(&mut r)?;
    if element.tag != tag {
        return Err(Error::Malformed("unexpected DER tag"));
    }
    if !r.is_empty() {
        return Err(Error::Malformed("trailing data after DER element"));
    }
    Ok(element)
}

/// Splits a SEQUENCE body of explicitly tagged fields `[0]`..`[4]` into their contents. Tags must be
/// constructed context-specific and strictly increasing (DER); higher tags are skipped (extension marker).
fn fields(body: &[u8]) -> Result<[Option<&[u8]>; 5]> {
    let mut out = [None; 5];
    let mut r = Reader::new(body);
    let mut last = None;
    while !r.is_empty() {
        let element = read_tlv(&mut r)?;
        if element.tag & 0xe0 != 0xa0 {
            return Err(Error::Malformed("unexpected SPNEGO field"));
        }
        let n = element.tag & 0x1f;
        if last.is_some_and(|last| n <= last) {
            return Err(Error::Malformed("SPNEGO fields out of order"));
        }
        last = Some(n);
        if let Some(slot) = out.get_mut(usize::from(n)) {
            *slot = Some(element.value);
        }
    }
    Ok(out)
}

fn octet_string(field: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
    field.map(|f| single(f, OCTET_STRING).map(|t| t.value.to_vec())).transpose()
}

// ---------------------------------------------------------------------------------------------------------
// Tokens

/// A MechTypeList ([RFC 4178] 4.1) with its DER encoding, which is the input of the mechListMIC ([RFC 4178] 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MechTypeList {
    /// OID contents (without tag and length).
    pub(crate) oids: Vec<Vec<u8>>,
    /// The `SEQUENCE OF MechType` element exactly as sent or received.
    pub(crate) der: Vec<u8>,
}

impl MechTypeList {
    pub(crate) fn new(oids: &[&[u8]]) -> Self {
        let der = tlv(SEQUENCE, &concat(oids.iter().map(|oid| tlv(OID, oid))));
        Self { oids: oids.iter().map(|o| o.to_vec()).collect(), der }
    }

    fn decode(field: &[u8]) -> Result<Self> {
        let list = single(field, SEQUENCE)?;
        let mut r = Reader::new(list.value);
        let mut oids = Vec::new();
        while !r.is_empty() {
            let oid = read_tlv(&mut r)?;
            if oid.tag != OID || oid.value.is_empty() {
                return Err(Error::Malformed("bad mechanism OID"));
            }
            if oids.len() == MAX_MECH_TYPES {
                return Err(Error::Malformed("too many SPNEGO mechanisms"));
            }
            oids.push(oid.value.to_vec());
        }
        Ok(Self { oids, der: list.raw.to_vec() })
    }

    pub(crate) fn contains(&self, oid: &[u8]) -> bool {
        self.oids.iter().any(|o| o == oid)
    }
}

/// NegTokenInit ([RFC 4178] 4.2.1) / NegTokenInit2 ([MS-SPNG] 2.2.1) inside a GSS-API InitialContextToken
/// ([RFC 2743] 3.1). reqFlags and mechListMIC are never sent and ignored on receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NegTokenInit {
    pub(crate) mech_types: Option<MechTypeList>,
    pub(crate) mech_token: Option<Vec<u8>>,
    /// NegTokenInit2 negHints with the standard hintName (server role only).
    pub(crate) neg_hints: bool,
}

impl NegTokenInit {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        if let Some(mech_types) = &self.mech_types {
            body.extend(tlv(context(0), &mech_types.der));
        }
        if let Some(token) = &self.mech_token {
            body.extend(tlv(context(2), &tlv(OCTET_STRING, token)));
        }
        if self.neg_hints {
            body.extend(tlv(context(3), &tlv(SEQUENCE, &tlv(context(0), &tlv(GENERAL_STRING, HINT_NAME)))));
        }
        let inner = tlv(NEG_TOKEN_INIT, &tlv(SEQUENCE, &body));
        tlv(APPLICATION_0, &concat([tlv(OID, SPNEGO_OID), inner]))
    }

    pub(crate) fn decode(token: &[u8]) -> Result<Self> {
        let outer = single(token, APPLICATION_0)?;
        let mut r = Reader::new(outer.value);
        let oid = read_tlv(&mut r)?;
        if oid.tag != OID || oid.value != SPNEGO_OID {
            return Err(Error::Unsupported("GSS-API token is not SPNEGO"));
        }
        let init = single(r.rest(), NEG_TOKEN_INIT)?;
        let [mech_types, _req_flags, mech_token, field3, _mic] = fields(single(init.value, SEQUENCE)?.value)?;
        // [3] is negHints (a SEQUENCE) in NegTokenInit2 and mechListMIC (an OCTET STRING) in RFC 4178; both ignored.
        let neg_hints = field3.map(|f| single(f, SEQUENCE)).transpose().is_ok_and(|h| h.is_some());
        Ok(Self { mech_types: mech_types.map(MechTypeList::decode).transpose()?, mech_token: octet_string(mech_token)?, neg_hints })
    }
}

/// negState ([RFC 4178] 4.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NegState {
    AcceptCompleted = 0,
    AcceptIncomplete = 1,
    Reject = 2,
    RequestMic = 3,
}

/// NegTokenResp ([RFC 4178] 4.2.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NegTokenResp {
    pub(crate) neg_state: Option<NegState>,
    pub(crate) supported_mech: Option<Vec<u8>>,
    pub(crate) response_token: Option<Vec<u8>>,
    pub(crate) mech_list_mic: Option<Vec<u8>>,
}

impl NegTokenResp {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        if let Some(state) = self.neg_state {
            body.extend(tlv(context(0), &tlv(ENUMERATED, &[state as u8])));
        }
        if let Some(mech) = &self.supported_mech {
            body.extend(tlv(context(1), &tlv(OID, mech)));
        }
        if let Some(token) = &self.response_token {
            body.extend(tlv(context(2), &tlv(OCTET_STRING, token)));
        }
        if let Some(mic) = &self.mech_list_mic {
            body.extend(tlv(context(3), &tlv(OCTET_STRING, mic)));
        }
        tlv(NEG_TOKEN_RESP, &tlv(SEQUENCE, &body))
    }

    pub(crate) fn decode(token: &[u8]) -> Result<Self> {
        let resp = single(token, NEG_TOKEN_RESP)?;
        let [state, mech, response_token, mic, _] = fields(single(resp.value, SEQUENCE)?.value)?;
        let neg_state = state
            .map(|f| match single(f, ENUMERATED)?.value {
                [0] => Ok(NegState::AcceptCompleted),
                [1] => Ok(NegState::AcceptIncomplete),
                [2] => Ok(NegState::Reject),
                [3] => Ok(NegState::RequestMic),
                _ => Err(Error::Malformed("bad SPNEGO negState")),
            })
            .transpose()?;
        let supported_mech = mech
            .map(|f| match single(f, OID)? {
                oid if oid.value.is_empty() => Err(Error::Malformed("bad mechanism OID")),
                oid => Ok(oid.value.to_vec()),
            })
            .transpose()?;
        Ok(Self { neg_state, supported_mech, response_token: octet_string(response_token)?, mech_list_mic: octet_string(mic)? })
    }
}
