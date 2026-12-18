//! Connection-oriented DCE/RPC 5.0 PDUs (C706 chapter 12, [MS-RPCE] 2.2.2), fragmentation and reassembly.
//!
//! Only the PDUs needed for one srvsvc call over a named pipe are implemented: BIND, BIND_ACK, BIND_NAK, REQUEST,
//! RESPONSE and FAULT, each with an encoder and a decoder. RPC-level authentication is not used (the SMB session
//! provides integrity and confidentiality), so every PDU must carry `auth_length` 0.

use crate::codec::{Reader, Writer, len_u16, len_u32};
use crate::{Error, Result};

/// Size of the common header (C706 12.6.3.1).
pub(crate) const HEADER_LEN: usize = 16;
/// Size of the REQUEST and RESPONSE headers, after which the stub starts (C706 12.6.4.9, 12.6.4.10).
pub(crate) const CALL_HEADER_LEN: usize = 24;
/// Size of a FAULT PDU without optional trailing data (C706 12.6.4.7).
const FAULT_LEN: usize = 32;

/// `pfc_flags`: first fragment of a call (C706 12.6.3.1).
pub(crate) const PFC_FIRST_FRAG: u8 = 0x01;
/// `pfc_flags`: last fragment of a call.
pub(crate) const PFC_LAST_FRAG: u8 = 0x02;
/// `pfc_flags`: the REQUEST carries an object UUID after the opnum.
pub(crate) const PFC_OBJECT_UUID: u8 = 0x80;
/// Both fragment flags: a call that fits in one PDU.
pub(crate) const PFC_SINGLE: u8 = PFC_FIRST_FRAG | PFC_LAST_FRAG;

/// Data representation label: little-endian integers, ASCII characters, IEEE floats (C706 14.1).
const DREP: [u8; 4] = [0x10, 0, 0, 0];

/// Smallest fragment size every implementation must accept (C706 12.6.3.1 `MustRecvFragSize`).
pub(crate) const MIN_FRAG: u16 = 1432;
/// Fragment size we offer in both directions, matching Windows.
pub(crate) const DEFAULT_FRAG: u16 = 4280;

/// `p_cont_def_result_t` values (C706 12.6.3.1, [MS-RPCE] 2.2.2.4 adds negotiate_ack).
pub(crate) const RESULT_ACCEPTANCE: u16 = 0;
pub(crate) const RESULT_USER_REJECTION: u16 = 1;
pub(crate) const RESULT_PROVIDER_REJECTION: u16 = 2;
/// `p_provider_reason_t` values used by the test server.
pub(crate) const REASON_ABSTRACT_SYNTAX_NOT_SUPPORTED: u16 = 1;
pub(crate) const REASON_TRANSFER_SYNTAXES_NOT_SUPPORTED: u16 = 2;

/// Fault status: opnum out of range (C706 appendix E `nca_s_op_rng_error`).
pub(crate) const NCA_S_OP_RNG_ERROR: u32 = 0x1C01_0002;
/// Fault status: unknown interface (`nca_s_unk_if`).
pub(crate) const NCA_S_UNK_IF: u32 = 0x1C01_0003;
/// Fault status: protocol error (`nca_s_proto_error`).
pub(crate) const NCA_S_PROTO_ERROR: u32 = 0x1C01_000B;
/// Fault status: the stub could not unmarshal the arguments (`RPC_X_BAD_STUB_DATA`, [MS-RPCE] 3.1.1.5.5).
pub(crate) const NCA_S_FAULT_NDR: u32 = 0x0000_06F7;
/// Fault status: access denied (`ERROR_ACCESS_DENIED`, [MS-RPCE] 3.1.1.5.5).
pub(crate) const FAULT_ACCESS_DENIED: u32 = 0x0000_0005;

/// PDU type (`PTYPE`, C706 12.6.3.1). Other types are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketType {
    Request = 0,
    Response = 2,
    Fault = 3,
    Bind = 11,
    BindAck = 12,
    BindNak = 13,
}

impl PacketType {
    fn from_wire(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::Request,
            2 => Self::Response,
            3 => Self::Fault,
            11 => Self::Bind,
            12 => Self::BindAck,
            13 => Self::BindNak,
            _ => return Err(Error::Malformed("unsupported DCE/RPC packet type")),
        })
    }

    /// Smallest valid `frag_length` for this type.
    const fn min_len(self) -> usize {
        match self {
            Self::Request | Self::Response => CALL_HEADER_LEN,
            Self::Fault => FAULT_LEN,
            Self::Bind => HEADER_LEN + 12,
            Self::BindAck => HEADER_LEN + 10,
            Self::BindNak => HEADER_LEN + 2,
        }
    }
}

/// A DCE UUID. The first three fields are little-endian on the wire under our data representation (C706 appendix A).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Uuid {
    pub(crate) time_low: u32,
    pub(crate) time_mid: u16,
    pub(crate) time_hi_and_version: u16,
    pub(crate) rest: [u8; 8],
}

impl Uuid {
    pub(crate) const fn new(time_low: u32, time_mid: u16, time_hi_and_version: u16, rest: [u8; 8]) -> Self {
        Self { time_low, time_mid, time_hi_and_version, rest }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { time_low: r.u32()?, time_mid: r.u16()?, time_hi_and_version: r.u16()?, rest: r.array()? })
    }

    fn write(&self, w: &mut Writer) {
        w.u32(self.time_low).u16(self.time_mid).u16(self.time_hi_and_version).bytes(&self.rest);
    }
}

/// Interface or transfer syntax identifier (`p_syntax_id_t`): UUID plus `if_version` (major in the low 16 bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SyntaxId {
    pub(crate) uuid: Uuid,
    pub(crate) major: u16,
    pub(crate) minor: u16,
}

impl SyntaxId {
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { uuid: Uuid::read(r)?, major: r.u16()?, minor: r.u16()? })
    }

    fn write(&self, w: &mut Writer) {
        self.uuid.write(w);
        w.u16(self.major).u16(self.minor);
    }
}

/// srvsvc abstract syntax 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0 ([MS-SRVS] 1.9).
pub(crate) const SRVSVC_SYNTAX: SyntaxId =
    SyntaxId { uuid: Uuid::new(0x4B32_4FC8, 0x1670, 0x01D3, [0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88]), major: 3, minor: 0 };

/// NDR 2.0 transfer syntax 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0 (C706 appendix I, [MS-RPCE] 2.2.4.12).
pub(crate) const NDR_SYNTAX: SyntaxId =
    SyntaxId { uuid: Uuid::new(0x8A88_5D04, 0x1CEB, 0x11C9, [0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60]), major: 2, minor: 0 };

/// One entry of the presentation context list of a BIND (`p_cont_elem_t`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PresentationContext {
    pub(crate) context_id: u16,
    pub(crate) abstract_syntax: SyntaxId,
    pub(crate) transfer_syntaxes: Vec<SyntaxId>,
}

/// One entry of the result list of a BIND_ACK (`p_result_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContextResult {
    pub(crate) result: u16,
    pub(crate) reason: u16,
    pub(crate) transfer_syntax: SyntaxId,
}

/// BIND body (C706 12.6.4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bind {
    pub(crate) max_xmit_frag: u16,
    pub(crate) max_recv_frag: u16,
    pub(crate) assoc_group_id: u32,
    pub(crate) contexts: Vec<PresentationContext>,
}

/// BIND_ACK body (C706 12.6.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindAck {
    pub(crate) max_xmit_frag: u16,
    pub(crate) max_recv_frag: u16,
    pub(crate) assoc_group_id: u32,
    /// `port_any_t` bytes as sent, including the terminating NUL (for example `\PIPE\srvsvc\0`).
    pub(crate) secondary_address: Vec<u8>,
    pub(crate) results: Vec<ContextResult>,
}

/// BIND_NAK body (C706 12.6.4.5). The protocol version list and any [MS-RPCE] extension are ignored on decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BindNak {
    pub(crate) reason: u16,
}

/// REQUEST body (C706 12.6.4.9). Object UUIDs are not supported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) alloc_hint: u32,
    pub(crate) context_id: u16,
    pub(crate) opnum: u16,
    pub(crate) stub: Vec<u8>,
}

/// RESPONSE body (C706 12.6.4.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Response {
    pub(crate) alloc_hint: u32,
    pub(crate) context_id: u16,
    pub(crate) cancel_count: u8,
    pub(crate) stub: Vec<u8>,
}

/// FAULT body (C706 12.6.4.7). Trailing extended error data ([MS-RPCE] 2.2.2.9) is ignored on decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fault {
    pub(crate) alloc_hint: u32,
    pub(crate) context_id: u16,
    pub(crate) cancel_count: u8,
    pub(crate) status: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Body {
    Bind(Bind),
    BindAck(BindAck),
    BindNak(BindNak),
    Request(Request),
    Response(Response),
    Fault(Fault),
}

impl Body {
    const fn packet_type(&self) -> PacketType {
        match self {
            Self::Bind(_) => PacketType::Bind,
            Self::BindAck(_) => PacketType::BindAck,
            Self::BindNak(_) => PacketType::BindNak,
            Self::Request(_) => PacketType::Request,
            Self::Response(_) => PacketType::Response,
            Self::Fault(_) => PacketType::Fault,
        }
    }
}

/// Validated common header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) ptype: PacketType,
    pub(crate) flags: u8,
    pub(crate) frag_length: usize,
    pub(crate) call_id: u32,
}

impl Header {
    /// Parse and validate the common header at the start of `buf` (C706 12.6.3.1).
    ///
    /// Rejects versions other than 5.0/5.1, any data representation other than little-endian/ASCII/IEEE, unknown packet
    /// types, a `frag_length` shorter than the packet type allows, and a non-zero `auth_length`.
    pub(crate) fn parse(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let (major, minor, ptype, flags) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        // C706 12.6.3.1: rpc_vers 5; minor 0 (DCE 1.0) or 1 (DCE 1.1). Windows and Samba send 0.
        if major != 5 || minor > 1 {
            return Err(Error::Unsupported("DCE/RPC protocol version other than 5.0 or 5.1"));
        }
        // The packed drep must be checked before interpreting any multi-byte field.
        let drep: [u8; 4] = r.array()?;
        if drep[..2] != DREP[..2] {
            return Err(Error::Unsupported("DCE/RPC data representation other than little-endian, ASCII, IEEE"));
        }
        let ptype = PacketType::from_wire(ptype)?;
        let (frag_length, auth_length, call_id) = (usize::from(r.u16()?), r.u16()?, r.u32()?);
        if auth_length != 0 {
            return Err(Error::Malformed("unexpected DCE/RPC authentication verifier"));
        }
        if frag_length < ptype.min_len() {
            return Err(Error::Malformed("DCE/RPC fragment length too small"));
        }
        Ok(Self { ptype, flags, frag_length, call_id })
    }
}

/// A complete PDU: common header fields plus body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pdu {
    pub(crate) flags: u8,
    pub(crate) call_id: u32,
    pub(crate) body: Body,
}

impl Pdu {
    /// Decode exactly one PDU. `buf.len()` must equal `frag_length`.
    pub(crate) fn decode(buf: &[u8]) -> Result<Self> {
        let header = Header::parse(buf)?;
        if header.frag_length != buf.len() {
            return Err(Error::Malformed("DCE/RPC fragment length does not match the bytes provided"));
        }
        let mut r = Reader::new(buf);
        r.seek(HEADER_LEN)?;
        let body = match header.ptype {
            PacketType::Bind => Body::Bind(decode_bind(&mut r)?),
            PacketType::BindAck => Body::BindAck(decode_bind_ack(&mut r)?),
            PacketType::BindNak => Body::BindNak(BindNak { reason: r.u16()? }),
            PacketType::Request => {
                let (alloc_hint, context_id, opnum) = (r.u32()?, r.u16()?, r.u16()?);
                if header.flags & PFC_OBJECT_UUID != 0 {
                    return Err(Error::Unsupported("DCE/RPC object UUID"));
                }
                Body::Request(Request { alloc_hint, context_id, opnum, stub: r.rest().to_vec() })
            }
            PacketType::Response => {
                let (alloc_hint, context_id, cancel_count) = (r.u32()?, r.u16()?, r.u8()?);
                r.skip(1)?;
                Body::Response(Response { alloc_hint, context_id, cancel_count, stub: r.rest().to_vec() })
            }
            PacketType::Fault => {
                let (alloc_hint, context_id, cancel_count) = (r.u32()?, r.u16()?, r.u8()?);
                r.skip(1)?;
                Body::Fault(Fault { alloc_hint, context_id, cancel_count, status: r.u32()? })
            }
        };
        Ok(Self { flags: header.flags, call_id: header.call_id, body })
    }

    /// Encode the PDU. Fails if it would exceed 65535 bytes.
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(5).u8(0).u8(self.body.packet_type() as u8).u8(self.flags).bytes(&DREP).u16(0).u16(0).u32(self.call_id);
        match &self.body {
            Body::Bind(b) => {
                w.u16(b.max_xmit_frag).u16(b.max_recv_frag).u32(b.assoc_group_id);
                w.u8(u8::try_from(b.contexts.len()).map_err(|_| Error::InvalidArgument("too many presentation contexts"))?);
                w.u8(0).u16(0);
                for c in &b.contexts {
                    let n = u8::try_from(c.transfer_syntaxes.len()).map_err(|_| Error::InvalidArgument("too many transfer syntaxes"))?;
                    w.u16(c.context_id).u8(n).u8(0);
                    c.abstract_syntax.write(&mut w);
                    c.transfer_syntaxes.iter().for_each(|t| t.write(&mut w));
                }
            }
            Body::BindAck(b) => {
                w.u16(b.max_xmit_frag).u16(b.max_recv_frag).u32(b.assoc_group_id);
                w.u16(len_u16(b.secondary_address.len())?).bytes(&b.secondary_address).align(4);
                w.u8(u8::try_from(b.results.len()).map_err(|_| Error::InvalidArgument("too many context results"))?);
                w.u8(0).u16(0);
                for res in &b.results {
                    w.u16(res.result).u16(res.reason);
                    res.transfer_syntax.write(&mut w);
                }
            }
            // Supported versions: one entry, 5.0; padded to a multiple of 4.
            Body::BindNak(n) => {
                w.u16(n.reason).u8(1).u8(5).u8(0).align(4);
            }
            Body::Request(q) => {
                w.u32(q.alloc_hint).u16(q.context_id).u16(q.opnum).bytes(&q.stub);
            }
            Body::Response(p) => {
                w.u32(p.alloc_hint).u16(p.context_id).u8(p.cancel_count).u8(0).bytes(&p.stub);
            }
            Body::Fault(f) => {
                w.u32(f.alloc_hint).u16(f.context_id).u8(f.cancel_count).u8(0).u32(f.status).u32(0);
            }
        }
        let len = len_u16(w.position())?;
        w.patch_u16(8, len);
        Ok(w.into_vec())
    }
}

fn decode_bind(r: &mut Reader<'_>) -> Result<Bind> {
    let (max_xmit_frag, max_recv_frag, assoc_group_id) = (r.u16()?, r.u16()?, r.u32()?);
    let n = r.u8()?;
    r.skip(3)?;
    let mut contexts = Vec::new();
    for _ in 0..n {
        let (context_id, n_transfer) = (r.u16()?, r.u8()?);
        r.skip(1)?;
        let abstract_syntax = SyntaxId::read(r)?;
        let transfer_syntaxes = (0..n_transfer).map(|_| SyntaxId::read(r)).collect::<Result<_>>()?;
        contexts.push(PresentationContext { context_id, abstract_syntax, transfer_syntaxes });
    }
    if !r.is_empty() {
        return Err(Error::Malformed("trailing bytes after BIND"));
    }
    Ok(Bind { max_xmit_frag, max_recv_frag, assoc_group_id, contexts })
}

fn decode_bind_ack(r: &mut Reader<'_>) -> Result<BindAck> {
    let (max_xmit_frag, max_recv_frag, assoc_group_id) = (r.u16()?, r.u16()?, r.u32()?);
    let len = usize::from(r.u16()?);
    let secondary_address = r.bytes(len)?.to_vec();
    // The result list is 4-byte aligned relative to the start of the PDU (C706 12.6.4.4 `pad2`).
    r.align(4)?;
    let n = r.u8()?;
    r.skip(3)?;
    let mut results = Vec::new();
    for _ in 0..n {
        let (result, reason) = (r.u16()?, r.u16()?);
        results.push(ContextResult { result, reason, transfer_syntax: SyntaxId::read(r)? });
    }
    if !r.is_empty() {
        return Err(Error::Malformed("trailing bytes after BIND_ACK"));
    }
    Ok(BindAck { max_xmit_frag, max_recv_frag, assoc_group_id, secondary_address, results })
}

/// Split `stub` into REQUEST (`opnum: Some`) or RESPONSE (`opnum: None`) fragments of at most `max_frag` bytes each.
///
/// Every fragment except the last carries a multiple of 8 stub bytes so NDR alignment is preserved across
/// fragments. `alloc_hint` is the number of stub bytes remaining from the start of each fragment (C706 12.6.4.9).
pub(crate) fn fragments(call_id: u32, context_id: u16, opnum: Option<u16>, stub: &[u8], max_frag: u16) -> Result<Vec<Vec<u8>>> {
    let chunk = (usize::from(max_frag).saturating_sub(CALL_HEADER_LEN)) & !7;
    if chunk == 0 {
        return Err(Error::InvalidArgument("DCE/RPC fragment size too small"));
    }
    len_u32(stub.len())?;
    let count = stub.len().div_ceil(chunk).max(1);
    (0..count)
        .map(|i| {
            let start = i * chunk;
            let part = &stub[start..stub.len().min(start + chunk)];
            let flags = if i == 0 { PFC_FIRST_FRAG } else { 0 } | if i + 1 == count { PFC_LAST_FRAG } else { 0 };
            let alloc_hint = len_u32(stub.len() - start)?;
            let body = match opnum {
                Some(opnum) => Body::Request(Request { alloc_hint, context_id, opnum, stub: part.to_vec() }),
                None => Body::Response(Response { alloc_hint, context_id, cancel_count: 0, stub: part.to_vec() }),
            };
            Pdu { flags, call_id, body }.encode()
        })
        .collect()
}

/// Splits a byte stream into whole PDUs, keeping at most the bytes received so far.
#[derive(Debug)]
pub(crate) struct PduBuffer {
    pending: Vec<u8>,
    max_frag: usize,
}

impl PduBuffer {
    /// `max_frag` is the largest `frag_length` accepted (the receive size we negotiated).
    pub(crate) fn new(max_frag: u16) -> Self {
        Self { pending: Vec::new(), max_frag: usize::from(max_frag) }
    }

    pub(crate) fn extend(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
    }

    /// True when no partial PDU is buffered.
    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Next complete PDU, `None` if more bytes are needed. The header is validated as soon as it is complete.
    pub(crate) fn next_pdu(&mut self) -> Result<Option<(Header, Vec<u8>)>> {
        if self.pending.len() < HEADER_LEN {
            return Ok(None);
        }
        let header = Header::parse(&self.pending)?;
        if header.frag_length > self.max_frag {
            return Err(Error::Malformed("DCE/RPC fragment exceeds the negotiated fragment size"));
        }
        if self.pending.len() < header.frag_length {
            return Ok(None);
        }
        let rest = self.pending.split_off(header.frag_length);
        Ok(Some((header, std::mem::replace(&mut self.pending, rest))))
    }
}

/// A reassembled call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Call {
    pub(crate) call_id: u32,
    pub(crate) context_id: u16,
    /// Operation number for requests; 0 for responses.
    pub(crate) opnum: u16,
    pub(crate) stub: Vec<u8>,
}

/// Incremental reassembler for the fragments of one REQUEST or RESPONSE call (C706 12.6.2, [MS-RPCE] 3.3.1.5.6.1).
///
/// Accepts any chunking of the byte stream, including several PDUs in one buffer and PDUs split across reads (a
/// pipe read that returned `STATUS_BUFFER_OVERFLOW`). Enforces: first fragment has `PFC_FIRST_FRAG` and later ones
/// do not; every fragment has the same call id, context id (and opnum); the stub total stays within `max_stub`;
/// no bytes follow the last fragment. A FAULT is turned into an error. After any error the reassembler is poisoned.
#[derive(Debug)]
pub(crate) struct Reassembler {
    expect: PacketType,
    call_id: Option<u32>,
    context_id: Option<u16>,
    opnum: u16,
    max_stub: usize,
    input: PduBuffer,
    stub: Vec<u8>,
    started: bool,
    finished: bool,
    failed: bool,
}

impl Reassembler {
    /// Reassemble RESPONSE fragments for `call_id` on `context_id`.
    pub(crate) fn response(call_id: u32, context_id: u16, max_frag: u16, max_stub: usize) -> Self {
        Self::new(PacketType::Response, Some(call_id), Some(context_id), max_frag, max_stub)
    }

    /// Reassemble REQUEST fragments; the call id, context id and opnum are taken from the first fragment.
    pub(crate) fn request(max_frag: u16, max_stub: usize) -> Self {
        Self::new(PacketType::Request, None, None, max_frag, max_stub)
    }

    fn new(expect: PacketType, call_id: Option<u32>, context_id: Option<u16>, max_frag: u16, max_stub: usize) -> Self {
        let input = PduBuffer::new(max_frag);
        Self { expect, call_id, context_id, opnum: 0, max_stub, input, stub: Vec::new(), started: false, finished: false, failed: false }
    }

    /// Feed received bytes. Returns the call once its last fragment has arrived.
    pub(crate) fn push(&mut self, data: &[u8]) -> Result<Option<Call>> {
        if self.failed {
            return Err(Error::Poisoned);
        }
        if self.finished {
            self.failed = true;
            return Err(Error::Malformed("DCE/RPC data after the last fragment"));
        }
        let result = self.push_inner(data);
        self.failed = result.is_err();
        result
    }

    fn push_inner(&mut self, data: &[u8]) -> Result<Option<Call>> {
        self.input.extend(data);
        while let Some((header, bytes)) = self.input.next_pdu()? {
            if self.call_id.is_some_and(|id| id != header.call_id) {
                return Err(Error::Malformed("DCE/RPC call id mismatch"));
            }
            let pdu = Pdu::decode(&bytes)?;
            let (context_id, opnum, stub) = match pdu.body {
                Body::Fault(f) => return Err(fault_error(f.status)),
                Body::Response(p) if self.expect == PacketType::Response => (p.context_id, 0, p.stub),
                Body::Request(q) if self.expect == PacketType::Request => (q.context_id, q.opnum, q.stub),
                _ => return Err(Error::Malformed("unexpected DCE/RPC packet type")),
            };
            let first = pdu.flags & PFC_FIRST_FRAG != 0;
            if first == self.started {
                return Err(Error::Malformed("inconsistent DCE/RPC first-fragment flag"));
            }
            if self.started && opnum != self.opnum {
                return Err(Error::Malformed("DCE/RPC opnum changed between fragments"));
            }
            if self.context_id.is_some_and(|id| id != context_id) {
                return Err(Error::Malformed("DCE/RPC context id mismatch"));
            }
            if stub.len() > self.max_stub - self.stub.len() {
                return Err(Error::LimitExceeded("DCE/RPC stub too large"));
            }
            self.started = true;
            self.call_id = Some(pdu.call_id);
            self.context_id = Some(context_id);
            self.opnum = opnum;
            self.stub.extend_from_slice(&stub);
            if pdu.flags & PFC_LAST_FRAG != 0 {
                if !self.input.is_empty() {
                    return Err(Error::Malformed("DCE/RPC data after the last fragment"));
                }
                self.finished = true;
                let stub = std::mem::take(&mut self.stub);
                return Ok(Some(Call { call_id: pdu.call_id, context_id, opnum, stub }));
            }
        }
        Ok(None)
    }
}

/// Error for a FAULT PDU (C706 appendix E, [MS-RPCE] 3.1.1.5.5). The status is kept in the message for known codes.
pub(crate) fn fault_error(status: u32) -> Error {
    Error::Unsupported(match status {
        NCA_S_OP_RNG_ERROR => "RPC fault nca_s_op_rng_error (0x1C010002)",
        NCA_S_UNK_IF => "RPC fault nca_s_unk_if (0x1C010003)",
        NCA_S_PROTO_ERROR => "RPC fault nca_s_proto_error (0x1C01000B)",
        NCA_S_FAULT_NDR => "RPC fault RPC_X_BAD_STUB_DATA (0x000006F7)",
        FAULT_ACCESS_DENIED => "RPC fault ERROR_ACCESS_DENIED (0x00000005)",
        _ => "RPC fault with an unrecognised status",
    })
}

/// Error for a BIND_NAK (C706 12.6.3.1 `p_reject_reason_t`, [MS-RPCE] 2.2.2.5).
pub(crate) fn bind_nak_error(reason: u16) -> Error {
    Error::Unsupported(match reason {
        0 => "RPC bind rejected: reason not specified",
        1 => "RPC bind rejected: temporary congestion",
        2 => "RPC bind rejected: local limit exceeded",
        4 => "RPC bind rejected: protocol version not supported",
        8 => "RPC bind rejected: authentication type not recognized",
        9 => "RPC bind rejected: invalid checksum",
        _ => "RPC bind rejected",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind() -> Pdu {
        let ctx = PresentationContext { context_id: 0, abstract_syntax: SRVSVC_SYNTAX, transfer_syntaxes: vec![NDR_SYNTAX] };
        let body = Body::Bind(Bind { max_xmit_frag: 4280, max_recv_frag: 4280, assoc_group_id: 0, contexts: vec![ctx] });
        Pdu { flags: PFC_SINGLE, call_id: 1, body }
    }

    fn samples() -> Vec<Pdu> {
        let ack = BindAck {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0x1234,
            secondary_address: b"\\PIPE\\srvsvc\0".to_vec(),
            results: vec![
                ContextResult { result: 0, reason: 0, transfer_syntax: NDR_SYNTAX },
                ContextResult { result: 2, reason: 2, transfer_syntax: SyntaxId { uuid: Uuid::new(0, 0, 0, [0; 8]), major: 0, minor: 0 } },
            ],
        };
        let empty_ack = BindAck { secondary_address: Vec::new(), results: Vec::new(), ..ack.clone() };
        vec![
            bind(),
            Pdu {
                flags: PFC_SINGLE,
                call_id: 1,
                body: Body::Bind(Bind { max_xmit_frag: 1, max_recv_frag: 2, assoc_group_id: 3, contexts: vec![] }),
            },
            Pdu { flags: PFC_SINGLE, call_id: 1, body: Body::BindAck(ack) },
            Pdu { flags: PFC_SINGLE, call_id: 9, body: Body::BindAck(empty_ack) },
            Pdu { flags: PFC_SINGLE, call_id: 1, body: Body::BindNak(BindNak { reason: 4 }) },
            Pdu {
                flags: PFC_FIRST_FRAG,
                call_id: 2,
                body: Body::Request(Request { alloc_hint: 9, context_id: 0, opnum: 15, stub: vec![1; 9] }),
            },
            Pdu { flags: 0, call_id: 2, body: Body::Request(Request { alloc_hint: 0, context_id: 1, opnum: 0, stub: vec![] }) },
            Pdu {
                flags: PFC_LAST_FRAG,
                call_id: u32::MAX,
                body: Body::Response(Response { alloc_hint: 3, context_id: 0, cancel_count: 1, stub: vec![7, 8, 9] }),
            },
            Pdu {
                flags: PFC_SINGLE | 0x20,
                call_id: 2,
                body: Body::Fault(Fault { alloc_hint: 32, context_id: 0, cancel_count: 0, status: NCA_S_OP_RNG_ERROR }),
            },
        ]
    }

    #[test]
    fn every_pdu_round_trips() {
        for pdu in samples() {
            let bytes = pdu.encode().unwrap();
            assert_eq!(usize::from(u16::from_le_bytes([bytes[8], bytes[9]])), bytes.len());
            assert_eq!(Pdu::decode(&bytes).unwrap(), pdu, "{pdu:?}");
        }
    }

    #[test]
    fn bind_ack_secondary_address_alignment() {
        // C706 12.6.4.4: the result list starts at a 4-byte boundary after port_any_t.
        for len in 0..9 {
            let ack =
                BindAck { max_xmit_frag: 1, max_recv_frag: 1, assoc_group_id: 0, secondary_address: vec![b'a'; len], results: vec![] };
            let bytes = Pdu { flags: PFC_SINGLE, call_id: 1, body: Body::BindAck(ack.clone()) }.encode().unwrap();
            assert_eq!(bytes.len(), (26 + len).next_multiple_of(4) + 4);
            assert_eq!(Pdu::decode(&bytes).unwrap().body, Body::BindAck(ack));
        }
    }

    #[test]
    fn bind_wire_layout() {
        let bytes = bind().encode().unwrap();
        #[rustfmt::skip]
        let expected = [
            0x05, 0x00, 0x0B, 0x03, 0x10, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // header, frag 72
            0xB8, 0x10, 0xB8, 0x10, 0x00, 0x00, 0x00, 0x00,                                                 // 4280, 4280, group 0
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,                                                 // 1 context; id 0; 1 syntax
            0xC8, 0x4F, 0x32, 0x4B, 0x70, 0x16, 0xD3, 0x01, 0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88, // srvsvc
            0x03, 0x00, 0x00, 0x00,                                                                         // v3.0
            0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60, // NDR
            0x02, 0x00, 0x00, 0x00,                                                                         // v2.0
        ];
        assert_eq!(bytes, expected);
    }

    #[test]
    fn header_rejections() {
        let good = samples()[5].encode().unwrap();
        let mutate = |at: usize, v: u8| {
            let mut b = good.clone();
            b[at] = v;
            Pdu::decode(&b).unwrap_err()
        };
        assert!(matches!(mutate(0, 4), Error::Unsupported(_)), "rpc_vers");
        assert!(matches!(mutate(1, 2), Error::Unsupported(_)), "rpc_vers_minor");
        assert!(matches!(mutate(4, 0x00), Error::Unsupported(_)), "big-endian drep");
        assert!(matches!(mutate(4, 0x11), Error::Unsupported(_)), "EBCDIC drep");
        assert!(matches!(mutate(5, 1), Error::Unsupported(_)), "VAX floats");
        assert!(matches!(mutate(2, 14), Error::Malformed(_)), "alter_context not supported");
        assert!(matches!(mutate(10, 8), Error::Malformed(_)), "auth_length");
        assert!(matches!(mutate(8, 23), Error::Malformed(_)), "frag_length below minimum");
        assert!(matches!(mutate(8, good[8] + 1), Error::Malformed(_)), "frag_length mismatch");
        assert!(matches!(mutate(3, PFC_FIRST_FRAG | PFC_OBJECT_UUID), Error::Unsupported(_)), "object uuid");
        assert!(Pdu::decode(&good[..good.len() - 1]).is_err());
        let mut longer = good.clone();
        longer.push(0);
        assert!(Pdu::decode(&longer).is_err());
        assert!(Pdu::decode(&[]).is_err());
        // Minor version 1 (DCE 1.1) is accepted.
        let mut minor1 = good.clone();
        minor1[1] = 1;
        assert!(Pdu::decode(&minor1).is_ok());
    }

    #[test]
    fn truncation_at_every_byte_is_an_error() {
        for pdu in samples() {
            let bytes = pdu.encode().unwrap();
            let ptype = pdu.body.packet_type();
            for cut in 0..bytes.len() {
                let mut b = bytes[..cut].to_vec();
                if cut >= 10 {
                    // Keep frag_length consistent so the body parsers see the truncation.
                    b[8..10].copy_from_slice(&u16::try_from(cut).unwrap().to_le_bytes());
                }
                // Past the fixed part, a shorter REQUEST/RESPONSE stub or BIND_NAK version list is still a valid PDU.
                if cut < 10 || cut < ptype.min_len() || matches!(ptype, PacketType::Bind | PacketType::BindAck) {
                    assert!(Pdu::decode(&b).is_err(), "{ptype:?} cut at {cut}");
                }
            }
        }
    }

    #[test]
    fn bind_trailing_bytes_rejected() {
        let mut bytes = bind().encode().unwrap();
        bytes.push(0);
        bytes[8] += 1;
        assert!(matches!(Pdu::decode(&bytes), Err(Error::Malformed(_))));
    }

    #[test]
    fn fragmentation_respects_max_frag() {
        let stub: Vec<u8> = (0..=255).cycle().take(10_000).collect();
        for max_frag in [32u16, 33, 39, 40, 100, 1432, 4280, u16::MAX] {
            let frags = fragments(7, 0, Some(15), &stub, max_frag).unwrap();
            let mut joined = Vec::new();
            for (i, f) in frags.iter().enumerate() {
                assert!(f.len() <= usize::from(max_frag));
                let pdu = Pdu::decode(f).unwrap();
                assert_eq!(pdu.flags & PFC_FIRST_FRAG != 0, i == 0);
                assert_eq!(pdu.flags & PFC_LAST_FRAG != 0, i + 1 == frags.len());
                let Body::Request(q) = pdu.body else { panic!() };
                assert_eq!((q.opnum, pdu.call_id, q.alloc_hint as usize), (15, 7, stub.len() - joined.len()));
                if i + 1 < frags.len() {
                    assert_eq!(q.stub.len() % 8, 0);
                    assert_eq!(q.stub.len(), (usize::from(max_frag) - 24) & !7, "fragments are filled");
                }
                joined.extend(q.stub);
            }
            assert_eq!(joined, stub);
            let mut r = Reassembler::request(u16::MAX, stub.len());
            let all: Vec<u8> = frags.concat();
            let call = r.push(&all).unwrap().unwrap();
            assert_eq!((call.call_id, call.opnum, call.stub), (7, 15, stub.clone()));
        }
        assert_eq!(fragments(1, 0, None, &[], 32).unwrap().len(), 1);
        assert_eq!(fragments(1, 0, None, &[0; 8], 32).unwrap().len(), 1);
        assert_eq!(fragments(1, 0, None, &[0; 9], 32).unwrap().len(), 2);
        assert!(fragments(1, 0, None, &[0; 9], 31).is_err());
    }

    fn response_frags(call_id: u32, stub: &[u8], max_frag: u16) -> Vec<u8> {
        fragments(call_id, 0, None, stub, max_frag).unwrap().concat()
    }

    #[test]
    fn reassembly_in_any_chunking() {
        let stub: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let wire = response_frags(3, &stub, 64);
        for chunk in [1, 2, 3, 7, 16, 23, 24, 25, 63, 64, 65, 200, wire.len()] {
            let mut r = Reassembler::response(3, 0, 64, 4096);
            let mut out = None;
            for (i, part) in wire.chunks(chunk).enumerate() {
                assert!(out.is_none(), "completed early at chunk {i}");
                out = r.push(part).unwrap();
            }
            assert_eq!(out.unwrap().stub, stub, "chunk {chunk}");
            assert!(r.push(&[]).is_err(), "push after completion");
        }
    }

    #[test]
    fn reassembly_rejections() {
        let stub = vec![0xAA; 100];
        let frags = fragments(5, 0, None, &stub, 64).unwrap();
        let run = |wire: &[u8]| Reassembler::response(5, 0, 64, 4096).push(wire);
        // Missing first fragment.
        assert!(run(&frags[1..].concat()).is_err());
        // Two first fragments.
        assert!(run(&[frags[0].clone(), frags[0].clone()].concat()).is_err());
        // Wrong call id.
        assert!(Reassembler::response(6, 0, 64, 4096).push(&frags.concat()).is_err());
        let mut mixed = frags.clone();
        mixed[1][12] = 9;
        assert!(run(&mixed.concat()).is_err());
        // Wrong context id.
        assert!(Reassembler::response(5, 1, 64, 4096).push(&frags.concat()).is_err());
        // Oversized total.
        assert!(matches!(Reassembler::response(5, 0, 64, 99).push(&frags.concat()), Err(Error::LimitExceeded(_))));
        assert!(Reassembler::response(5, 0, 64, 100).push(&frags.concat()).unwrap().is_some());
        // Fragment longer than negotiated.
        assert!(Reassembler::response(5, 0, 63, 4096).push(&frags.concat()).is_err());
        // Trailing bytes after the last fragment, in the same buffer.
        assert!(run(&[frags.concat(), vec![5]].concat()).is_err());
        // A REQUEST where a RESPONSE is expected.
        let req = fragments(5, 0, Some(1), &stub, 64).unwrap().concat();
        assert!(run(&req).is_err());
        // Opnum changes between request fragments.
        let mut req = fragments(5, 0, Some(1), &stub, 64).unwrap();
        req[1][22] = 2;
        assert!(Reassembler::request(64, 4096).push(&req.concat()).is_err());
        // Non-zero auth_length is detected from the header alone.
        let mut auth = frags[0].clone();
        auth[10] = 16;
        assert!(Reassembler::response(5, 0, 64, 4096).push(&auth[..16]).is_err());
        // Big-endian data representation.
        let mut be = frags[0].clone();
        be[4] = 0;
        assert!(Reassembler::response(5, 0, 64, 4096).push(&be[..16]).is_err());
        // Poisoned after an error.
        let mut r = Reassembler::response(5, 0, 64, 4096);
        assert!(r.push(&frags[1]).is_err());
        assert!(matches!(r.push(&frags[0]), Err(Error::Poisoned)));
    }

    #[test]
    fn fault_and_nak_become_errors() {
        let fault =
            Pdu { flags: PFC_SINGLE, call_id: 5, body: Body::Fault(Fault { alloc_hint: 0, context_id: 0, cancel_count: 0, status: 5 }) };
        let err = Reassembler::response(5, 0, 4280, 4096).push(&fault.encode().unwrap()).unwrap_err();
        assert!(err.to_string().contains("ACCESS_DENIED"), "{err}");
        assert!(fault_error(0xDEAD).to_string().contains("unrecognised"));
        assert!(bind_nak_error(4).to_string().contains("protocol version"));
        // A FAULT with MS-RPCE extended error data after the fixed part still decodes.
        let mut bytes = fault.encode().unwrap();
        bytes.extend([1, 2, 3, 4]);
        bytes[8] = 36;
        assert_eq!(Pdu::decode(&bytes).unwrap(), fault);
    }
}
