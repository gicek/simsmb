//! NEGOTIATE request and response with negotiate contexts ([MS-SMB2] 2.2.3, 2.2.3.1, 2.2.4, 2.2.4.1).

use super::{Capabilities, FileTime, HEADER_LEN, Message, SecurityMode, body_end, buffer_at, read_utf16};
use crate::codec::{Reader, Writer, len_u16, len_u32, utf16le};
use crate::{Command, Error, Result};

/// Dialect revision that requires negotiate contexts.
pub(crate) const DIALECT_311: u16 = 0x0311;
/// "SMB 2.???" wildcard revision a server returns to an SMB1 multi-protocol negotiate ([MS-SMB2] 2.2.4).
pub(crate) const DIALECT_WILDCARD: u16 = 0x02FF;

/// Negotiate context type ids ([MS-SMB2] 2.2.3.1).
pub(crate) mod context_type {
    pub(crate) const PREAUTH_INTEGRITY_CAPABILITIES: u16 = 0x0001;
    pub(crate) const ENCRYPTION_CAPABILITIES: u16 = 0x0002;
    pub(crate) const COMPRESSION_CAPABILITIES: u16 = 0x0003;
    pub(crate) const NETNAME_NEGOTIATE_CONTEXT_ID: u16 = 0x0005;
    pub(crate) const TRANSPORT_CAPABILITIES: u16 = 0x0006;
    pub(crate) const RDMA_TRANSFORM_CAPABILITIES: u16 = 0x0007;
    pub(crate) const SIGNING_CAPABILITIES: u16 = 0x0008;
}

/// Hash algorithm id SHA-512 ([MS-SMB2] 2.2.3.1.1).
pub(crate) const HASH_SHA512: u16 = 0x0001;

/// A negotiate context ([MS-SMB2] 2.2.3.1). Cipher, signing-algorithm and hash ids stay raw `u16`s; the crypto
/// module maps them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NegotiateContext {
    /// SMB2_PREAUTH_INTEGRITY_CAPABILITIES ([MS-SMB2] 2.2.3.1.1).
    PreauthIntegrity { hash_algorithms: Vec<u16>, salt: Vec<u8> },
    /// SMB2_ENCRYPTION_CAPABILITIES ([MS-SMB2] 2.2.3.1.2). A response may carry the single cipher 0: no cipher.
    Encryption { ciphers: Vec<u16> },
    /// SMB2_SIGNING_CAPABILITIES ([MS-SMB2] 2.2.3.1.7).
    Signing { algorithms: Vec<u16> },
    /// SMB2_NETNAME_NEGOTIATE_CONTEXT_ID ([MS-SMB2] 2.2.3.1.4): the server name, UTF-16LE without terminator.
    NetName(String),
    /// Any other context, kept as raw data.
    Other { context_type: u16, data: Vec<u8> },
}

impl NegotiateContext {
    pub(crate) const fn context_type(&self) -> u16 {
        match self {
            Self::PreauthIntegrity { .. } => context_type::PREAUTH_INTEGRITY_CAPABILITIES,
            Self::Encryption { .. } => context_type::ENCRYPTION_CAPABILITIES,
            Self::Signing { .. } => context_type::SIGNING_CAPABILITIES,
            Self::NetName(_) => context_type::NETNAME_NEGOTIATE_CONTEXT_ID,
            Self::Other { context_type, .. } => *context_type,
        }
    }

    fn encode_data(&self, w: &mut Writer) -> Result<()> {
        match self {
            Self::PreauthIntegrity { hash_algorithms, salt } => {
                w.u16(len_u16(hash_algorithms.len())?).u16(len_u16(salt.len())?);
                hash_algorithms.iter().for_each(|&h| _ = w.u16(h));
                w.bytes(salt);
            }
            Self::Encryption { ciphers: ids } | Self::Signing { algorithms: ids } => {
                w.u16(len_u16(ids.len())?);
                ids.iter().for_each(|&id| _ = w.u16(id));
            }
            Self::NetName(name) => _ = w.bytes(&utf16le(name)),
            Self::Other { data, .. } => _ = w.bytes(data),
        }
        Ok(())
    }

    /// Parse the Data of one context. Counts must be non-zero and the declared content must fit in DataLength
    /// ([MS-SMB2] 3.2.5.2 rejects a DataLength smaller than the structure); trailing bytes are ignored.
    fn decode_data(context_type: u16, data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let ids = |r: &mut Reader<'_>, count: u16| (0..count).map(|_| r.u16()).collect::<Result<Vec<_>>>();
        let truncated = |_| Error::Malformed("negotiate context data truncated");
        Ok(match context_type {
            context_type::PREAUTH_INTEGRITY_CAPABILITIES => {
                let count = r.u16().map_err(truncated)?;
                let salt_len = r.u16().map_err(truncated)?;
                if count == 0 {
                    return Err(Error::Malformed("no preauth integrity hash algorithms"));
                }
                // Check sizes before collecting so the allocation is bounded by the bytes present.
                if r.remaining() < 2 * usize::from(count) + usize::from(salt_len) {
                    return Err(Error::Malformed("negotiate context data truncated"));
                }
                let hash_algorithms = ids(&mut r, count)?;
                Self::PreauthIntegrity { hash_algorithms, salt: r.bytes(salt_len.into())?.to_vec() }
            }
            context_type::ENCRYPTION_CAPABILITIES | context_type::SIGNING_CAPABILITIES => {
                let count = r.u16().map_err(truncated)?;
                if count == 0 {
                    return Err(Error::Malformed("empty negotiate context algorithm list"));
                }
                if r.remaining() < 2 * usize::from(count) {
                    return Err(Error::Malformed("negotiate context data truncated"));
                }
                let list = ids(&mut r, count)?;
                if context_type == context_type::ENCRYPTION_CAPABILITIES {
                    Self::Encryption { ciphers: list }
                } else {
                    Self::Signing { algorithms: list }
                }
            }
            context_type::NETNAME_NEGOTIATE_CONTEXT_ID => Self::NetName(read_utf16(data)?),
            _ => Self::Other { context_type, data: data.to_vec() },
        })
    }
}

/// Context types that may appear at most once in a list ([MS-SMB2] 3.2.5.2 for responses; 3.3.5.4 applies the same
/// rule to requests).
const UNIQUE_CONTEXTS: [u16; 6] = [
    context_type::PREAUTH_INTEGRITY_CAPABILITIES,
    context_type::ENCRYPTION_CAPABILITIES,
    context_type::COMPRESSION_CAPABILITIES,
    context_type::TRANSPORT_CAPABILITIES,
    context_type::RDMA_TRANSFORM_CAPABILITIES,
    context_type::SIGNING_CAPABILITIES,
];

/// Write contexts at the current position, which must already be 8-byte aligned; each later context starts at the
/// next 8-byte boundary, and no padding follows the last ([MS-SMB2] 2.2.3, 2.2.4).
fn encode_contexts(w: &mut Writer, contexts: &[NegotiateContext]) -> Result<()> {
    for (i, context) in contexts.iter().enumerate() {
        if i > 0 {
            w.align(8);
        }
        w.u16(context.context_type());
        let length_at = w.position();
        w.u16(0).u32(0);
        let start = w.position();
        context.encode_data(w)?;
        w.patch_u16(length_at, len_u16(w.position() - start)?);
    }
    Ok(())
}

/// Parse `count` contexts starting at `offset` (relative to the header). `count` is untrusted: the loop stops at the
/// first context that does not fit, and each context consumes at least 8 bytes, so the allocation is bounded by the
/// message length.
fn decode_contexts(r: &Reader<'_>, offset: usize, count: u16, min_offset: usize) -> Result<Vec<NegotiateContext>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if offset < min_offset {
        return Err(Error::Malformed("negotiate context offset points into the header or fixed body"));
    }
    if !offset.is_multiple_of(8) {
        return Err(Error::Malformed("negotiate context list is not 8-byte aligned"));
    }
    let mut cursor = Reader::new(r.buffer());
    cursor.seek(offset)?;
    let mut contexts = Vec::new();
    for i in 0..count {
        if i > 0 {
            cursor.align(8).map_err(|_| Error::Malformed("negotiate context count exceeds data"))?;
        }
        let context_type = cursor.u16()?;
        let data_len = cursor.u16()?;
        cursor.skip(4)?; // Reserved
        let data = cursor.bytes(data_len.into())?;
        if UNIQUE_CONTEXTS.contains(&context_type) && contexts.iter().any(|c: &NegotiateContext| c.context_type() == context_type) {
            return Err(Error::Malformed("duplicate negotiate context"));
        }
        contexts.push(NegotiateContext::decode_data(context_type, data)?);
    }
    Ok(contexts)
}

/// SMB2 NEGOTIATE request ([MS-SMB2] 2.2.3).
///
/// Negotiate contexts are sent (and parsed) only when `dialects` contains 0x0311; otherwise the
/// NegotiateContextOffset/Count/Reserved2 bytes are ClientStartTime, written as 0 and ignored on receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NegotiateRequest {
    pub(crate) security_mode: SecurityMode,
    pub(crate) capabilities: Capabilities,
    pub(crate) client_guid: [u8; 16],
    pub(crate) dialects: Vec<u16>,
    pub(crate) contexts: Vec<NegotiateContext>,
}

impl Message for NegotiateRequest {
    const COMMAND: Command = Command::Negotiate;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 36;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        if self.dialects.is_empty() {
            return Err(Error::InvalidArgument("no dialects to negotiate"));
        }
        let with_contexts = self.dialects.contains(&DIALECT_311);
        if !with_contexts && !self.contexts.is_empty() {
            return Err(Error::InvalidArgument("negotiate contexts require dialect 3.1.1"));
        }
        w.u16(len_u16(self.dialects.len())?).u16(self.security_mode.bits()).u16(0).u32(self.capabilities.bits());
        w.bytes(&self.client_guid);
        let context_fields = w.position();
        w.u64(0);
        self.dialects.iter().for_each(|&d| _ = w.u16(d));
        if with_contexts && !self.contexts.is_empty() {
            w.align(8);
            w.patch_u32(context_fields, len_u32(w.position())?);
            w.patch_u16(context_fields + 4, len_u16(self.contexts.len())?);
            encode_contexts(w, &self.contexts)?;
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let dialect_count = r.u16()?;
        let security_mode = SecurityMode::from_bits(r.u16()?);
        r.skip(2)?;
        let capabilities = Capabilities::from_bits(r.u32()?);
        let client_guid = r.array()?;
        let context_offset = r.u32()?;
        let context_count = r.u16()?;
        r.skip(2)?;
        if dialect_count == 0 {
            return Err(Error::Malformed("NEGOTIATE request without dialects"));
        }
        if r.remaining() < 2 * usize::from(dialect_count) {
            return Err(Error::Malformed("dialect list truncated"));
        }
        let dialects = (0..dialect_count).map(|_| r.u16()).collect::<Result<Vec<_>>>()?;
        let contexts = if dialects.contains(&DIALECT_311) {
            decode_contexts(r, context_offset as usize, context_count, r.position())?
        } else {
            Vec::new()
        };
        Ok(Self { security_mode, capabilities, client_guid, dialects, contexts })
    }
}

/// SMB2 NEGOTIATE response ([MS-SMB2] 2.2.4).
///
/// `dialect_revision` stays raw so that the wildcard 0x02FF decodes. Contexts are parsed only when it is 0x0311;
/// for other dialects the NegotiateContextCount/Offset fields are reserved and ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NegotiateResponse {
    pub(crate) security_mode: SecurityMode,
    pub(crate) dialect_revision: u16,
    pub(crate) server_guid: [u8; 16],
    pub(crate) capabilities: Capabilities,
    pub(crate) max_transact_size: u32,
    pub(crate) max_read_size: u32,
    pub(crate) max_write_size: u32,
    pub(crate) system_time: FileTime,
    pub(crate) server_start_time: FileTime,
    pub(crate) security_buffer: Vec<u8>,
    pub(crate) contexts: Vec<NegotiateContext>,
}

impl Message for NegotiateResponse {
    const COMMAND: Command = Command::Negotiate;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 65;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let with_contexts = self.dialect_revision == DIALECT_311 && !self.contexts.is_empty();
        if !self.contexts.is_empty() && !with_contexts {
            return Err(Error::InvalidArgument("negotiate contexts require dialect 3.1.1"));
        }
        w.u16(self.security_mode.bits()).u16(self.dialect_revision).u16(len_u16(self.contexts.len())?);
        w.bytes(&self.server_guid).u32(self.capabilities.bits());
        w.u32(self.max_transact_size).u32(self.max_read_size).u32(self.max_write_size);
        w.u64(self.system_time.raw()).u64(self.server_start_time.raw());
        let buffer_start = body_end(Self::STRUCTURE_SIZE);
        w.u16(len_u16(buffer_start)?).u16(len_u16(self.security_buffer.len())?);
        let context_offset_at = w.position();
        w.u32(0);
        w.bytes(&self.security_buffer);
        if with_contexts {
            w.align(8);
            w.patch_u32(context_offset_at, len_u32(w.position())?);
            encode_contexts(w, &self.contexts)?;
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let security_mode = SecurityMode::from_bits(r.u16()?);
        let dialect_revision = r.u16()?;
        let context_count = r.u16()?;
        let server_guid = r.array()?;
        let capabilities = Capabilities::from_bits(r.u32()?);
        let (max_transact_size, max_read_size, max_write_size) = (r.u32()?, r.u32()?, r.u32()?);
        let system_time = FileTime::read(r)?;
        let server_start_time = FileTime::read(r)?;
        let (buffer_offset, buffer_len) = (r.u16()?, r.u16()?);
        let context_offset = r.u32()?;
        let min = body_end(Self::STRUCTURE_SIZE);
        let security_buffer = buffer_at(r, buffer_offset.into(), buffer_len.into(), min)?.to_vec();
        let contexts =
            if dialect_revision == DIALECT_311 { decode_contexts(r, context_offset as usize, context_count, min)? } else { Vec::new() };
        Ok(Self {
            security_mode,
            dialect_revision,
            server_guid,
            capabilities,
            max_transact_size,
            max_read_size,
            max_write_size,
            system_time,
            server_start_time,
            security_buffer,
            contexts,
        })
    }
}

// The header is 64 bytes, so 8-byte alignment relative to the header equals alignment relative to the message.
const _: () = assert!(HEADER_LEN.is_multiple_of(8));

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb2::{Header, decode_message, encode_message};

    pub(crate) fn sample_request() -> NegotiateRequest {
        NegotiateRequest {
            security_mode: SecurityMode::SIGNING_ENABLED,
            capabilities: Capabilities::DFS | Capabilities::LARGE_MTU | Capabilities::ENCRYPTION,
            client_guid: [7; 16],
            dialects: vec![0x0210, 0x0300, 0x0302, 0x0311],
            contexts: vec![
                NegotiateContext::PreauthIntegrity { hash_algorithms: vec![HASH_SHA512], salt: vec![0x5A; 32] },
                NegotiateContext::Encryption { ciphers: vec![4, 2, 3, 1] },
                NegotiateContext::Signing { algorithms: vec![2, 1, 0] },
                NegotiateContext::NetName("server.example".into()),
                NegotiateContext::Other { context_type: 0x0003, data: vec![1, 2, 3] },
            ],
        }
    }

    pub(crate) fn sample_response() -> NegotiateResponse {
        NegotiateResponse {
            security_mode: SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED,
            dialect_revision: DIALECT_311,
            server_guid: [9; 16],
            capabilities: Capabilities::LARGE_MTU,
            max_transact_size: 8 << 20,
            max_read_size: 8 << 20,
            max_write_size: 8 << 20,
            system_time: FileTime::from_raw(0x01D0_AECB_ADE5_DAD8),
            server_start_time: FileTime::ZERO,
            security_buffer: vec![0x60, 0x03, 1, 2, 3],
            contexts: vec![
                NegotiateContext::PreauthIntegrity { hash_algorithms: vec![HASH_SHA512], salt: vec![1; 32] },
                NegotiateContext::Encryption { ciphers: vec![2] },
                NegotiateContext::Signing { algorithms: vec![2] },
            ],
        }
    }

    fn round_trip<M: Message + PartialEq + std::fmt::Debug>(m: &M) -> Vec<u8> {
        let bytes = encode_message(&Header::new(M::COMMAND), m).unwrap();
        assert_eq!(&decode_message::<M>(&bytes).unwrap().1, m);
        bytes
    }

    #[test]
    fn request_round_trips() {
        let bytes = round_trip(&sample_request());
        // First context at the first 8-byte boundary after the dialects: 64 + 36 + 8 = 108 -> 112.
        assert_eq!(u32::from_le_bytes(bytes[92..96].try_into().unwrap()), 112);
        let mut old = sample_request();
        old.dialects = vec![0x0202, 0x0210];
        old.contexts.clear();
        let bytes = round_trip(&old);
        assert_eq!(bytes.len(), HEADER_LEN + 36 + 4);
        old.contexts.push(NegotiateContext::Encryption { ciphers: vec![1] });
        assert!(encode_message(&Header::new(Command::Negotiate), &old).is_err());
        // 3.1.1 offered without contexts (permitted by the codec; the client always sends preauth).
        let mut bare = sample_request();
        bare.contexts.clear();
        round_trip(&bare);
    }

    #[test]
    fn response_round_trips() {
        round_trip(&sample_response());
        let mut r = sample_response();
        r.security_buffer.clear();
        round_trip(&r);
        // Context list that starts exactly on an 8-byte boundary after the security buffer (64 + 64 + 8 = 136).
        r.security_buffer = vec![0xAA; 8];
        let bytes = round_trip(&r);
        assert_eq!(u32::from_le_bytes(bytes[124..128].try_into().unwrap()), 136);
        let mut old = sample_response();
        old.dialect_revision = DIALECT_WILDCARD;
        old.contexts.clear();
        old.security_buffer.clear();
        let bytes = round_trip(&old);
        assert_eq!(bytes.len(), HEADER_LEN + 64);
    }

    #[test]
    fn context_edge_cases() {
        let ctx = |ty: u16, data: &[u8]| NegotiateContext::decode_data(ty, data);
        assert!(ctx(1, &[0, 0, 0, 0]).is_err(), "zero hash algorithms");
        assert!(ctx(1, &[1, 0, 32, 0, 1, 0]).is_err(), "salt longer than data");
        assert!(ctx(1, &[1, 0]).is_err());
        assert!(ctx(2, &[0, 0]).is_err(), "zero ciphers");
        assert!(ctx(2, &[0xFF, 0xFF, 1, 0]).is_err(), "cipher count larger than data");
        assert!(ctx(8, &[2, 0, 1, 0]).is_err());
        assert!(ctx(5, &[0x41]).is_err(), "odd UTF-16");
        assert!(ctx(5, &[0x00, 0xDC]).is_err(), "unpaired surrogate");
        assert_eq!(ctx(2, &[1, 0, 2, 0, 0xEE]).unwrap(), NegotiateContext::Encryption { ciphers: vec![2] }, "trailing data ignored");
        assert_eq!(ctx(2, &[1, 0, 0, 0]).unwrap(), NegotiateContext::Encryption { ciphers: vec![0] }, "cipher 0 = none");
        assert_eq!(ctx(0x99, &[]).unwrap(), NegotiateContext::Other { context_type: 0x99, data: vec![] });
    }

    fn patch(bytes: &mut [u8], at: usize, v: &[u8]) {
        bytes[at..at + v.len()].copy_from_slice(v);
    }

    #[test]
    fn rejects_malformed_context_lists() {
        let good = encode_message(&Header::new(Command::Negotiate), &sample_response()).unwrap();
        let count_at = HEADER_LEN + 6;
        let offset_at = HEADER_LEN + 60;
        let first = u32::from_le_bytes(good[offset_at..offset_at + 4].try_into().unwrap()) as usize;
        // More contexts announced than present.
        let mut bad = good.clone();
        patch(&mut bad, count_at, &4u16.to_le_bytes());
        assert!(decode_message::<NegotiateResponse>(&bad).is_err());
        patch(&mut bad, count_at, &u16::MAX.to_le_bytes());
        assert!(decode_message::<NegotiateResponse>(&bad).is_err());
        // Offsets: into the header, misaligned, past the end, u32::MAX.
        for offset in [0u32, 8, first as u32 + 4, good.len() as u32, u32::MAX] {
            let mut bad = good.clone();
            patch(&mut bad, offset_at, &offset.to_le_bytes());
            assert!(decode_message::<NegotiateResponse>(&bad).is_err(), "offset {offset}");
        }
        // Duplicate contexts: make the encryption context (second) a second preauth context.
        let mut dup = sample_response();
        dup.contexts[1] = dup.contexts[0].clone();
        let bytes = encode_message(&Header::new(Command::Negotiate), &dup).unwrap();
        assert!(matches!(decode_message::<NegotiateResponse>(&bytes), Err(Error::Malformed("duplicate negotiate context"))));
        for i in [1, 2] {
            let mut dup = sample_response();
            dup.contexts.push(dup.contexts[i].clone());
            let bytes = encode_message(&Header::new(Command::Negotiate), &dup).unwrap();
            assert!(decode_message::<NegotiateResponse>(&bytes).is_err());
        }
        // Duplicate unknown or NETNAME contexts are tolerated.
        let mut ok = sample_response();
        ok.contexts.push(NegotiateContext::NetName("a".into()));
        ok.contexts.push(NegotiateContext::NetName("b".into()));
        ok.contexts.push(NegotiateContext::Other { context_type: 0x100, data: vec![] });
        ok.contexts.push(NegotiateContext::Other { context_type: 0x100, data: vec![1] });
        round_trip(&ok);
        // Duplicate COMPRESSION contexts (kept opaque) are rejected.
        let mut dup = sample_response();
        dup.contexts.push(NegotiateContext::Other { context_type: 3, data: vec![] });
        dup.contexts.push(NegotiateContext::Other { context_type: 3, data: vec![] });
        let bytes = encode_message(&Header::new(Command::Negotiate), &dup).unwrap();
        assert!(decode_message::<NegotiateResponse>(&bytes).is_err());
        // Same rules in a request.
        let mut dup = sample_request();
        dup.contexts.push(NegotiateContext::Signing { algorithms: vec![1] });
        let bytes = encode_message(&Header::new(Command::Negotiate), &dup).unwrap();
        assert!(decode_message::<NegotiateRequest>(&bytes).is_err());
    }

    #[test]
    fn non_311_ignores_context_fields() {
        let mut r = sample_response();
        r.dialect_revision = 0x0302;
        r.contexts.clear();
        let mut bytes = encode_message(&Header::new(Command::Negotiate), &r).unwrap();
        patch(&mut bytes, HEADER_LEN + 6, &7u16.to_le_bytes());
        patch(&mut bytes, HEADER_LEN + 60, &u32::MAX.to_le_bytes());
        assert_eq!(decode_message::<NegotiateResponse>(&bytes).unwrap().1, r);
    }

    #[test]
    fn rejects_bad_dialect_lists() {
        let mut bytes = encode_message(&Header::new(Command::Negotiate), &sample_request()).unwrap();
        patch(&mut bytes, HEADER_LEN + 2, &0u16.to_le_bytes());
        assert!(decode_message::<NegotiateRequest>(&bytes).is_err());
        patch(&mut bytes, HEADER_LEN + 2, &u16::MAX.to_le_bytes());
        assert!(decode_message::<NegotiateRequest>(&bytes).is_err());
        let mut empty = sample_request();
        empty.dialects.clear();
        assert!(encode_message(&Header::new(Command::Negotiate), &empty).is_err());
    }
}
