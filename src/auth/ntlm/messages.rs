//! NTLM wire structures ([MS-NLMP] 2.2): NEGOTIATE, CHALLENGE and AUTHENTICATE messages, AV_PAIR lists,
//! VERSION and the NTLMv2 client challenge. Every structure encodes and decodes; decoders treat input as untrusted.

use crate::codec::{Reader, Writer, from_utf16le, len_u16, len_u32, utf16le};
use crate::{Error, Result};

/// `NTLMSSP\0` ([MS-NLMP] 2.2.1).
const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const NEGOTIATE: u32 = 1;
const CHALLENGE: u32 = 2;
const AUTHENTICATE: u32 = 3;

/// NEGOTIATE flags ([MS-NLMP] 2.2.2.5).
pub(crate) mod flags {
    pub(crate) const UNICODE: u32 = 0x0000_0001;
    pub(crate) const OEM: u32 = 0x0000_0002;
    pub(crate) const REQUEST_TARGET: u32 = 0x0000_0004;
    pub(crate) const SIGN: u32 = 0x0000_0010;
    pub(crate) const SEAL: u32 = 0x0000_0020;
    pub(crate) const NTLM: u32 = 0x0000_0200;
    pub(crate) const ANONYMOUS: u32 = 0x0000_0800;
    pub(crate) const ALWAYS_SIGN: u32 = 0x0000_8000;
    pub(crate) const TARGET_TYPE_SERVER: u32 = 0x0002_0000;
    pub(crate) const EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
    pub(crate) const TARGET_INFO: u32 = 0x0080_0000;
    pub(crate) const VERSION: u32 = 0x0200_0000;
    pub(crate) const NEGOTIATE_128: u32 = 0x2000_0000;
    pub(crate) const KEY_EXCH: u32 = 0x4000_0000;
    pub(crate) const NEGOTIATE_56: u32 = 0x8000_0000;
}

/// AV_PAIR identifiers ([MS-NLMP] 2.2.2.1).
pub(crate) mod av {
    pub(crate) const EOL: u16 = 0;
    pub(crate) const NB_COMPUTER_NAME: u16 = 1;
    pub(crate) const NB_DOMAIN_NAME: u16 = 2;
    pub(crate) const DNS_COMPUTER_NAME: u16 = 3;
    pub(crate) const DNS_DOMAIN_NAME: u16 = 4;
    pub(crate) const FLAGS: u16 = 6;
    pub(crate) const TIMESTAMP: u16 = 7;
    pub(crate) const TARGET_NAME: u16 = 9;
    pub(crate) const CHANNEL_BINDINGS: u16 = 10;

    /// MsvAvFlags bit: the AUTHENTICATE message carries a MIC.
    pub(crate) const FLAG_MIC_PRESENT: u32 = 0x0000_0002;
}

/// VERSION structure ([MS-NLMP] 2.2.2.10). Informational only; never used for decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Version {
    pub(crate) major: u8,
    pub(crate) minor: u8,
    pub(crate) build: u16,
    pub(crate) revision: u8,
}

impl Version {
    /// What we advertise: 10.0.20348, NTLMSSP_REVISION_W2K3 (15).
    pub(crate) const CURRENT: Self = Self { major: 10, minor: 0, build: 20348, revision: 15 };

    fn encode(&self, w: &mut Writer) {
        w.u8(self.major).u8(self.minor).u16(self.build).zeros(3).u8(self.revision);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let (major, minor, build) = (r.u8()?, r.u8()?, r.u16()?);
        r.skip(3)?;
        Ok(Self { major, minor, build, revision: r.u8()? })
    }
}

/// An attribute/value pair ([MS-NLMP] 2.2.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AvPair {
    pub(crate) id: u16,
    pub(crate) value: Vec<u8>,
}

/// An AV_PAIR list without its terminating MsvAvEOL (added by [`AvPairs::encode`]).
///
/// Decoding is strict: the list must contain MsvAvEOL, may hold at most [`AvPairs::MAX_PAIRS`] pairs, must not
/// repeat an AvId (a duplicate would make "which timestamp/flags count" ambiguous between peers, so it is
/// rejected rather than resolved), and the pairs we interpret must have their fixed sizes. Bytes after MsvAvEOL
/// are ignored: the NTLMv2 client challenge legitimately carries padding there ([MS-NLMP] 2.2.2.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AvPairs(pub(crate) Vec<AvPair>);

impl AvPairs {
    pub(crate) const MAX_PAIRS: usize = 64;

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let mut pairs: Vec<AvPair> = Vec::new();
        loop {
            let (id, len) = (r.u16()?, usize::from(r.u16()?));
            let value = r.bytes(len)?;
            if id == av::EOL {
                if len != 0 {
                    return Err(Error::Malformed("MsvAvEOL with a value"));
                }
                return Ok(Self(pairs));
            }
            let fixed = match id {
                av::FLAGS => Some(4),
                av::TIMESTAMP => Some(8),
                av::CHANNEL_BINDINGS => Some(16),
                _ => None,
            };
            if fixed.is_some_and(|n| n != len) {
                return Err(Error::Malformed("AV pair has the wrong size"));
            }
            if pairs.iter().any(|p| p.id == id) {
                return Err(Error::Malformed("duplicate AV pair"));
            }
            if pairs.len() == Self::MAX_PAIRS {
                return Err(Error::Malformed("too many AV pairs"));
            }
            pairs.push(AvPair { id, value: value.to_vec() });
        }
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<()> {
        for pair in &self.0 {
            w.u16(pair.id).u16(len_u16(pair.value.len())?).bytes(&pair.value);
        }
        w.u16(av::EOL).u16(0);
        Ok(())
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        self.encode(&mut w)?;
        Ok(w.into_vec())
    }

    pub(crate) fn get(&self, id: u16) -> Option<&[u8]> {
        self.0.iter().find(|p| p.id == id).map(|p| p.value.as_slice())
    }

    /// Replace the value of `id` in place, or append it.
    pub(crate) fn set(&mut self, id: u16, value: Vec<u8>) {
        match self.0.iter_mut().find(|p| p.id == id) {
            Some(pair) => pair.value = value,
            None => self.0.push(AvPair { id, value }),
        }
    }

    pub(crate) fn flags(&self) -> Option<u32> {
        self.get(av::FLAGS).and_then(|v| v.try_into().ok()).map(u32::from_le_bytes)
    }

    pub(crate) fn timestamp(&self) -> Option<u64> {
        self.get(av::TIMESTAMP).and_then(|v| v.try_into().ok()).map(u64::from_le_bytes)
    }
}

/// Reads a `Len, MaxLen, Offset` field descriptor and returns the referenced payload ([MS-NLMP] 2.2.1).
/// Non-empty payloads must lie entirely after the fixed header and inside the message.
fn payload<'a>(r: &mut Reader<'a>, header_len: usize) -> Result<&'a [u8]> {
    let len = usize::from(r.u16()?);
    let _max_len = r.u16()?;
    let offset = usize::try_from(r.u32()?).map_err(|_| Error::Malformed("offset out of range"))?;
    if len != 0 && offset < header_len {
        return Err(Error::Malformed("NTLM payload overlaps the header"));
    }
    r.optional_slice_at(offset, len)
}

/// Appends payloads in the given order and back-patches their 8-byte descriptors (`(descriptor position, data)`).
fn write_payloads(w: &mut Writer, fields: &[(usize, &[u8])]) -> Result<()> {
    for &(descriptor, data) in fields {
        let (len, offset) = (len_u16(data.len())?, len_u32(w.position())?);
        w.patch_u16(descriptor, len);
        w.patch_u16(descriptor + 2, len);
        w.patch_u32(descriptor + 4, offset);
        w.bytes(data);
    }
    Ok(())
}

fn header(r: &mut Reader<'_>, expected: u32) -> Result<()> {
    if r.bytes(8)? != SIGNATURE {
        return Err(Error::Malformed("missing NTLMSSP signature"));
    }
    if r.u32()? != expected {
        return Err(Error::Malformed("unexpected NTLM message type"));
    }
    Ok(())
}

/// NEGOTIATE_MESSAGE ([MS-NLMP] 2.2.1.1). Domain and workstation are OEM strings, kept as bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NegotiateMessage {
    pub(crate) flags: u32,
    pub(crate) domain: Vec<u8>,
    pub(crate) workstation: Vec<u8>,
    pub(crate) version: Option<Version>,
}

impl NegotiateMessage {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(40);
        w.bytes(SIGNATURE).u32(NEGOTIATE).u32(self.flags).zeros(16);
        if let Some(version) = &self.version {
            version.encode(&mut w);
        }
        write_payloads(&mut w, &[(16, &self.domain), (24, &self.workstation)])?;
        Ok(w.into_vec())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        header(&mut r, NEGOTIATE)?;
        let flags = r.u32()?;
        let header_len = if flags & flags::VERSION != 0 { 40 } else { 32 };
        let domain = payload(&mut r, header_len)?.to_vec();
        let workstation = payload(&mut r, header_len)?.to_vec();
        let version = if flags & flags::VERSION != 0 { Some(Version::decode(&mut r)?) } else { None };
        Ok(Self { flags, domain, workstation, version })
    }
}

/// CHALLENGE_MESSAGE ([MS-NLMP] 2.2.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChallengeMessage {
    pub(crate) flags: u32,
    pub(crate) server_challenge: [u8; 8],
    /// TargetName, raw (UTF-16LE when UNICODE is negotiated). Not interpreted.
    pub(crate) target_name: Vec<u8>,
    /// TargetInfo, present when `NTLMSSP_NEGOTIATE_TARGET_INFO` is set.
    pub(crate) target_info: Option<AvPairs>,
    pub(crate) version: Option<Version>,
}

impl ChallengeMessage {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(256);
        w.bytes(SIGNATURE).u32(CHALLENGE).zeros(8).u32(self.flags).bytes(&self.server_challenge).zeros(16);
        if let Some(version) = &self.version {
            version.encode(&mut w);
        }
        let info = self.target_info.as_ref().map(AvPairs::to_bytes).transpose()?.unwrap_or_default();
        write_payloads(&mut w, &[(12, &self.target_name), (40, &info)])?;
        Ok(w.into_vec())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        header(&mut r, CHALLENGE)?;
        let mut peek = r.clone();
        peek.skip(8)?;
        let flags = peek.u32()?;
        let has_version = flags & flags::VERSION != 0;
        let header_len = if has_version { 56 } else { 48 };
        let target_name = payload(&mut r, header_len)?.to_vec();
        r.skip(4)?;
        let server_challenge = r.array()?;
        r.skip(8)?;
        let info = payload(&mut r, header_len)?;
        let version = if has_version { Some(Version::decode(&mut r)?) } else { None };
        let target_info = if flags & flags::TARGET_INFO != 0 { Some(AvPairs::decode(info)?) } else { None };
        Ok(Self { flags, server_challenge, target_name, target_info, version })
    }
}

/// AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3). The Version field is always present (all zero when not
/// negotiated); the MIC field is present when `mic` is `Some`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthenticateMessage {
    pub(crate) flags: u32,
    pub(crate) lm_response: Vec<u8>,
    pub(crate) nt_response: Vec<u8>,
    pub(crate) domain: String,
    pub(crate) user: String,
    pub(crate) workstation: String,
    pub(crate) encrypted_session_key: Vec<u8>,
    pub(crate) version: Option<Version>,
    pub(crate) mic: Option<[u8; 16]>,
}

impl AuthenticateMessage {
    /// Offset of the MIC field.
    pub(crate) const MIC_OFFSET: usize = 72;

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(512);
        w.bytes(SIGNATURE).u32(AUTHENTICATE).zeros(48).u32(self.flags);
        match &self.version {
            Some(version) => version.encode(&mut w),
            None => {
                w.zeros(8);
            }
        }
        if let Some(mic) = &self.mic {
            w.bytes(mic);
        }
        let (domain, user, workstation) = (utf16le(&self.domain), utf16le(&self.user), utf16le(&self.workstation));
        write_payloads(
            &mut w,
            &[
                (28, &domain),
                (36, &user),
                (44, &workstation),
                (12, &self.lm_response),
                (20, &self.nt_response),
                (52, &self.encrypted_session_key),
            ],
        )?;
        Ok(w.into_vec())
    }

    /// Decodes the message. Whether the MIC field exists is not self-describing: it is present exactly when the
    /// NTLMv2 response carries MsvAvFlags with bit 0x2 ([MS-NLMP] 3.2.5.1.2), so the NT response is parsed here.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        header(&mut r, AUTHENTICATE)?;
        let mut fields = r.clone();
        r.skip(48)?;
        let flags = r.u32()?;
        let version = Version::decode(&mut r)?;
        let version = (flags & flags::VERSION != 0).then_some(version);
        // Locate the NT response first to learn whether the MIC field is present.
        let mut peek = fields.clone();
        peek.skip(8)?;
        let nt_response = payload(&mut peek, Self::MIC_OFFSET)?;
        let mic_present = nt_response.len() > 24
            && NtlmV2ClientChallenge::decode(nt_response.get(16..).unwrap_or_default())?
                .av_pairs
                .flags()
                .is_some_and(|f| f & av::FLAG_MIC_PRESENT != 0);
        let mic = if mic_present { Some(r.array::<16>()?) } else { None };
        let header_len = r.position();
        let lm_response = payload(&mut fields, header_len)?.to_vec();
        let nt_response = payload(&mut fields, header_len)?.to_vec();
        let domain = from_utf16le(payload(&mut fields, header_len)?)?;
        let user = from_utf16le(payload(&mut fields, header_len)?)?;
        let workstation = from_utf16le(payload(&mut fields, header_len)?)?;
        let encrypted_session_key = payload(&mut fields, header_len)?.to_vec();
        Ok(Self { flags, lm_response, nt_response, domain, user, workstation, encrypted_session_key, version, mic })
    }
}

/// NTLMv2_CLIENT_CHALLENGE ([MS-NLMP] 2.2.2.7), called `temp` in [MS-NLMP] 3.3.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NtlmV2ClientChallenge {
    pub(crate) timestamp: u64,
    pub(crate) client_challenge: [u8; 8],
    pub(crate) av_pairs: AvPairs,
}

impl NtlmV2ClientChallenge {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(256);
        w.u8(1).u8(1).zeros(6).u64(self.timestamp).bytes(&self.client_challenge).zeros(4);
        self.av_pairs.encode(&mut w)?;
        w.zeros(4);
        Ok(w.into_vec())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        // RespType and HiRespType MUST be 1 ([MS-NLMP] 2.2.2.7).
        if r.u8()? != 1 || r.u8()? != 1 {
            return Err(Error::Malformed("unsupported NTLMv2 response version"));
        }
        r.skip(6)?;
        let timestamp = r.u64()?;
        let client_challenge = r.array()?;
        r.skip(4)?;
        Ok(Self { timestamp, client_challenge, av_pairs: AvPairs::decode(r.rest())? })
    }
}
