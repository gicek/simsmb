//! srvsvc NetrShareEnum level 1 ([MS-SRVS] 3.1.4.8): stub codecs, the client state machine and the test server.

use super::ndr::{NdrReader, NdrWriter};
use super::pdu::{
    Bind, BindAck, Body, ContextResult, DEFAULT_FRAG, Fault, MIN_FRAG, NCA_S_FAULT_NDR, NCA_S_OP_RNG_ERROR, NCA_S_UNK_IF, NDR_SYNTAX,
    PFC_FIRST_FRAG, PFC_LAST_FRAG, PFC_SINGLE, Pdu, PduBuffer, PresentationContext, REASON_ABSTRACT_SYNTAX_NOT_SUPPORTED,
    REASON_TRANSFER_SYNTAXES_NOT_SUPPORTED, RESULT_ACCEPTANCE, RESULT_PROVIDER_REJECTION, Reassembler, SRVSVC_SYNTAX, SyntaxId, Uuid,
    bind_nak_error, fault_error, fragments,
};
use crate::{Error, Result};

/// NetrShareEnum operation number ([MS-SRVS] 3.1.4.8).
pub(crate) const OPNUM_NETR_SHARE_ENUM: u16 = 15;
/// `ERROR_MORE_DATA` ([MS-ERREF] 2.2): more entries are available; call again with the returned resume handle.
pub(crate) const ERROR_MORE_DATA: u32 = 234;
/// The only information level we use: `SHARE_INFO_1` ([MS-SRVS] 2.2.4.23).
const LEVEL_1: u32 = 1;
/// `PreferedMaximumLength` meaning "no limit" ([MS-SRVS] 3.1.4.8).
const MAX_PREFERRED_LENGTH: u32 = 0xFFFF_FFFF;
/// Fixed (non-deferred) size of one `SHARE_INFO_1` in NDR: two pointers and a DWORD.
const SHARE_INFO_1_FIXED: usize = 12;
/// Presentation context id the client offers.
const CONTEXT_ID: u16 = 0;
/// Largest request stub the test server reassembles.
const SERVER_MAX_STUB: usize = 64 * 1024;

/// Base share type mask (`STYPE_MASK`); the high bits are flags ([MS-SRVS] 2.2.2.4).
const STYPE_MASK: u32 = 0x0000_00FF;
const STYPE_DISKTREE: u32 = 0;
const STYPE_PRINTQ: u32 = 1;
const STYPE_IPC: u32 = 3;
const STYPE_TEMPORARY: u32 = 0x4000_0000;
const STYPE_SPECIAL: u32 = 0x8000_0000;

/// A share returned by share enumeration (`SHARE_INFO_1`, [MS-SRVS] 2.2.4.23).
///
/// `share_type` is the raw value from the server: a base type in the low byte (`STYPE_DISKTREE` 0, `STYPE_PRINTQ` 1,
/// `STYPE_DEVICE` 2, `STYPE_IPC` 3) combined with flags such as `STYPE_SPECIAL` (0x80000000, administrative shares
/// like `C$` and `IPC$`) and `STYPE_TEMPORARY` (0x40000000) ([MS-SRVS] 2.2.2.4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(unreachable_pub)] // Re-exported by the client module.
pub struct Share {
    /// Share name, for example `public` or `IPC$`.
    pub name: String,
    /// Raw `shi1_type`.
    pub share_type: u32,
    /// Free-form comment; empty when the server sent none.
    pub remark: String,
}

#[allow(unreachable_pub)]
impl Share {
    pub(crate) fn new(name: impl Into<String>, share_type: u32, remark: impl Into<String>) -> Self {
        Self { name: name.into(), share_type, remark: remark.into() }
    }

    /// Base type without the flag bits (`share_type & STYPE_MASK`).
    #[must_use]
    pub const fn base_type(&self) -> u32 {
        self.share_type & STYPE_MASK
    }

    /// A disk share (`STYPE_DISKTREE`), including special ones such as `C$`.
    #[must_use]
    pub const fn is_disk(&self) -> bool {
        self.base_type() == STYPE_DISKTREE
    }

    /// A print queue (`STYPE_PRINTQ`).
    #[must_use]
    pub const fn is_printer(&self) -> bool {
        self.base_type() == STYPE_PRINTQ
    }

    /// The interprocess communication share (`STYPE_IPC`), usually `IPC$`.
    #[must_use]
    pub const fn is_ipc(&self) -> bool {
        self.base_type() == STYPE_IPC
    }

    /// An administrative or hidden share (`STYPE_SPECIAL`), such as `ADMIN$`, `C$` or `IPC$`.
    #[must_use]
    pub const fn is_special(&self) -> bool {
        self.share_type & STYPE_SPECIAL != 0
    }

    /// A temporary share (`STYPE_TEMPORARY`).
    #[must_use]
    pub const fn is_temporary(&self) -> bool {
        self.share_type & STYPE_TEMPORARY != 0
    }
}

/// NetrShareEnum `[in]` parameters at level 1 ([MS-SRVS] 3.1.4.8).
///
/// NDR layout: `ServerName` (unique `[string] wchar_t*`), `InfoStruct` (top-level ref pointer, not marshalled, to
/// `SHARE_ENUM_STRUCT { Level; union tag; unique SHARE_INFO_1_CONTAINER* }`, the container `{ EntriesRead = 0;
/// Buffer = null }` deferred after it), `PreferedMaximumLength`, `ResumeHandle` (unique `DWORD*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShareEnumRequest {
    pub(crate) server_name: Option<String>,
    pub(crate) prefered_maximum_length: u32,
    pub(crate) resume_handle: Option<u32>,
}

impl ShareEnumRequest {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = NdrWriter::new();
        w.unique_ptr(self.server_name.is_some());
        if let Some(name) = &self.server_name {
            w.string(name)?;
        }
        w.u32(LEVEL_1).u32(LEVEL_1).unique_ptr(true);
        w.u32(0).unique_ptr(false);
        w.u32(self.prefered_maximum_length).unique_ptr(self.resume_handle.is_some());
        if let Some(handle) = self.resume_handle {
            w.u32(handle);
        }
        Ok(w.into_vec())
    }

    /// Server-side decode. Only level 1 with an empty input container is accepted.
    pub(crate) fn decode(stub: &[u8]) -> Result<Self> {
        let mut r = NdrReader::new(stub);
        let server_name = r.unique_ptr()?.map(|_| r.string()).transpose()?;
        if r.u32()? != LEVEL_1 || r.u32()? != LEVEL_1 {
            return Err(Error::Unsupported("NetrShareEnum level other than 1"));
        }
        r.ref_ptr()?;
        r.u32()?;
        if r.unique_ptr()?.is_some() {
            return Err(Error::Malformed("NetrShareEnum input container is not empty"));
        }
        let prefered_maximum_length = r.u32()?;
        let resume_handle = r.unique_ptr()?.map(|_| r.u32()).transpose()?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes after NetrShareEnum request"));
        }
        Ok(Self { server_name, prefered_maximum_length, resume_handle })
    }
}

/// NetrShareEnum `[out]` parameters and return value at level 1 ([MS-SRVS] 3.1.4.8).
///
/// NDR layout: `Level`, union tag, unique pointer to the container; deferred container `{ EntriesRead; unique
/// SHARE_INFO_1* Buffer }`; deferred array: conformance, `EntriesRead` × `{ netname ptr, type, remark ptr }`, then the
/// strings in pointer order (netname₀, remark₀, netname₁, …); `TotalEntries`; unique `ResumeHandle`; `WERROR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShareEnumResponse {
    pub(crate) shares: Vec<Share>,
    pub(crate) total_entries: u32,
    pub(crate) resume_handle: Option<u32>,
    /// `WERROR` return value: 0, [`ERROR_MORE_DATA`] or a failure code.
    pub(crate) status: u32,
}

impl ShareEnumResponse {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let n = u32::try_from(self.shares.len()).map_err(|_| Error::InvalidArgument("too many shares"))?;
        let mut w = NdrWriter::new();
        w.u32(LEVEL_1).u32(LEVEL_1).unique_ptr(true);
        w.u32(n).unique_ptr(n > 0);
        if n > 0 {
            w.u32(n);
            for share in &self.shares {
                w.unique_ptr(true).u32(share.share_type).unique_ptr(true);
            }
            for share in &self.shares {
                w.string(&share.name)?.string(&share.remark)?;
            }
        }
        w.u32(self.total_entries).unique_ptr(self.resume_handle.is_some());
        if let Some(handle) = self.resume_handle {
            w.u32(handle);
        }
        w.u32(self.status);
        Ok(w.into_vec())
    }

    /// Client-side decode. At most `max_entries` shares are accepted (`Error::LimitExceeded` beyond).
    ///
    /// The trailing `WERROR` is read first: for a failure code the `[out]` parameters are undefined, so they are not
    /// parsed and only `status` is meaningful. A null remark pointer decodes as an empty remark. A null name
    /// pointer, an empty name and a name containing `\`, `/` or NUL are malformed.
    pub(crate) fn decode(stub: &[u8], max_entries: usize) -> Result<Self> {
        let status = stub.last_chunk().map(|b| u32::from_le_bytes(*b)).ok_or(Error::Malformed("NetrShareEnum response too short"))?;
        if status != 0 && status != ERROR_MORE_DATA {
            return Ok(Self { shares: Vec::new(), total_entries: 0, resume_handle: None, status });
        }
        let mut r = NdrReader::new(stub);
        if r.u32()? != LEVEL_1 || r.u32()? != LEVEL_1 {
            return Err(Error::Malformed("NetrShareEnum response level is not 1"));
        }
        r.ref_ptr().map_err(|_| Error::Malformed("NetrShareEnum response has no container"))?;
        let entries_read = r.u32()?;
        let buffer = r.unique_ptr()?;
        let mut shares = Vec::new();
        match buffer {
            None if entries_read != 0 => return Err(Error::Malformed("NetrShareEnum entries without a buffer")),
            None => {}
            Some(_) => {
                let count = r.conformance(max_entries, SHARE_INFO_1_FIXED)?;
                if u32::try_from(count) != Ok(entries_read) {
                    return Err(Error::Malformed("NetrShareEnum array size differs from EntriesRead"));
                }
                // `count` is bounded by `max_entries` and by the bytes present.
                let mut fixed = Vec::with_capacity(count);
                for _ in 0..count {
                    fixed.push((r.unique_ptr()?, r.u32()?, r.unique_ptr()?));
                }
                shares.reserve_exact(count);
                for (name, share_type, remark) in fixed {
                    if name.is_none() {
                        return Err(Error::Malformed("null share name"));
                    }
                    let name = r.string()?;
                    // [MS-SRVS] 2.2.4.23 shi1_netname names one share: never empty, never a path ([MS-FSCC] 2.1.5.2
                    // separators). NUL is already refused by the NDR string decoder.
                    if name.is_empty() || name.contains(['\\', '/', '\0']) {
                        return Err(Error::Malformed("invalid share name"));
                    }
                    let remark = remark.map(|_| r.string()).transpose()?.unwrap_or_default();
                    shares.push(Share { name, share_type, remark });
                }
            }
        }
        let total_entries = r.u32()?;
        let resume_handle = r.unique_ptr()?.map(|_| r.u32()).transpose()?;
        r.u32()?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes after NetrShareEnum response"));
        }
        Ok(Self { shares, total_entries, resume_handle, status })
    }
}

/// Error for a failing NetrShareEnum `WERROR` ([MS-ERREF] 2.2, [MS-SRVS] 3.1.4.8).
pub(crate) fn werror_error(code: u32) -> Error {
    Error::Unsupported(match code {
        5 => "NetrShareEnum failed: ERROR_ACCESS_DENIED (5)",
        8 => "NetrShareEnum failed: ERROR_NOT_ENOUGH_MEMORY (8)",
        87 => "NetrShareEnum failed: ERROR_INVALID_PARAMETER (87)",
        124 => "NetrShareEnum failed: ERROR_INVALID_LEVEL (124)",
        2123 => "NetrShareEnum failed: NERR_BufTooSmall (2123)",
        _ => "NetrShareEnum failed with an unrecognised WERROR",
    })
}

/// What the caller must do next with the srvsvc pipe.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// Write these PDUs to the pipe in order (for example WRITE for all but the last and FSCTL_PIPE_TRANSCEIVE for
    /// the last), then read the reply and pass it to [`SrvsvcClient::receive`].
    Send(Vec<Vec<u8>>),
    /// The reply is incomplete (the read returned `STATUS_BUFFER_OVERFLOW` or a non-last fragment): read again
    /// and pass the bytes to [`SrvsvcClient::receive`].
    Receive,
    /// Enumeration finished.
    Done(Vec<Share>),
}

#[derive(Debug)]
enum State {
    Idle,
    AwaitBindAck(PduBuffer),
    AwaitResponse(Reassembler),
    Done,
    Failed,
}

/// Transport-agnostic srvsvc client: BIND, then NetrShareEnum level 1 with bounded ERROR_MORE_DATA resumption.
///
/// Usage: send [`Self::bind`], then feed every pipe read to [`Self::receive`] and follow the returned [`Action`]
/// until `Done`. Call ids: 1 for the BIND, 2, 3, … for the requests. Any error poisons the client.
#[derive(Debug)]
pub(crate) struct SrvsvcClient {
    server_name: String,
    max_shares: usize,
    max_stub: usize,
    max_xmit: u16,
    call_id: u32,
    shares: Vec<Share>,
    state: State,
}

impl SrvsvcClient {
    /// `server` is a host name or address (`\\` is prepended unless present). At most `max_shares` shares are
    /// accepted in total and each response stub is limited to `max_stub` bytes.
    pub(crate) fn new(server: &str, max_shares: usize, max_stub: usize) -> Result<Self> {
        if server.trim_start_matches('\\').is_empty() || server.contains('\0') {
            return Err(Error::InvalidArgument("invalid server name"));
        }
        let server_name = if server.starts_with("\\\\") { server.to_owned() } else { format!("\\\\{server}") };
        Ok(Self { server_name, max_shares, max_stub, max_xmit: DEFAULT_FRAG, call_id: 1, shares: Vec::new(), state: State::Idle })
    }

    /// The BIND PDU: one presentation context, srvsvc v3.0 over NDR 2.0, offering 4280-byte fragments.
    pub(crate) fn bind(&mut self) -> Result<Vec<u8>> {
        if !matches!(self.state, State::Idle) {
            return Err(self.fail(Error::InvalidArgument("srvsvc client already started")));
        }
        let ctx = PresentationContext { context_id: CONTEXT_ID, abstract_syntax: SRVSVC_SYNTAX, transfer_syntaxes: vec![NDR_SYNTAX] };
        let bind = Bind { max_xmit_frag: DEFAULT_FRAG, max_recv_frag: DEFAULT_FRAG, assoc_group_id: 0, contexts: vec![ctx] };
        self.state = State::AwaitBindAck(PduBuffer::new(DEFAULT_FRAG));
        Pdu { flags: PFC_SINGLE, call_id: self.call_id, body: Body::Bind(bind) }.encode()
    }

    /// Process bytes read from the pipe.
    pub(crate) fn receive(&mut self, data: &[u8]) -> Result<Action> {
        let result = match std::mem::replace(&mut self.state, State::Failed) {
            State::AwaitBindAck(buffer) => self.on_bind_ack(buffer, data),
            State::AwaitResponse(reassembler) => self.on_response(reassembler, data),
            State::Failed => return Err(Error::Poisoned),
            State::Idle | State::Done => Err(Error::Malformed("unexpected srvsvc data")),
        };
        result.map_err(|e| self.fail(e))
    }

    fn fail(&mut self, e: Error) -> Error {
        self.state = State::Failed;
        e
    }

    fn on_bind_ack(&mut self, mut buffer: PduBuffer, data: &[u8]) -> Result<Action> {
        buffer.extend(data);
        let Some((header, bytes)) = buffer.next_pdu()? else {
            self.state = State::AwaitBindAck(buffer);
            return Ok(Action::Receive);
        };
        if !buffer.is_empty() {
            return Err(Error::Malformed("data after BIND_ACK"));
        }
        if header.call_id != self.call_id {
            return Err(Error::Malformed("DCE/RPC call id mismatch"));
        }
        let pdu = Pdu::decode(&bytes)?;
        if pdu.flags & PFC_SINGLE != PFC_SINGLE {
            return Err(Error::Malformed("fragmented BIND_ACK"));
        }
        let ack = match pdu.body {
            Body::BindAck(ack) => ack,
            Body::BindNak(nak) => return Err(bind_nak_error(nak.reason)),
            Body::Fault(f) => return Err(fault_error(f.status)),
            _ => return Err(Error::Malformed("unexpected reply to BIND")),
        };
        // C706 12.6.4.4: one result per offered context, in order; ours must be accepted with NDR 2.0.
        match ack.results.as_slice() {
            [ContextResult { result: RESULT_ACCEPTANCE, transfer_syntax, .. }] if *transfer_syntax == NDR_SYNTAX => {}
            [_] => return Err(Error::Unsupported("server rejected the srvsvc presentation context")),
            _ => return Err(Error::Malformed("BIND_ACK result count differs from the offered contexts")),
        }
        if ack.max_recv_frag < MIN_FRAG {
            return Err(Error::Malformed("BIND_ACK receive fragment size below the minimum"));
        }
        self.max_xmit = ack.max_recv_frag.min(DEFAULT_FRAG);
        self.request(0)
    }

    fn request(&mut self, resume: u32) -> Result<Action> {
        self.call_id = self.call_id.checked_add(1).ok_or(Error::LimitExceeded("DCE/RPC call ids exhausted"))?;
        let request = ShareEnumRequest {
            server_name: Some(self.server_name.clone()),
            prefered_maximum_length: MAX_PREFERRED_LENGTH,
            resume_handle: Some(resume),
        };
        let pdus = fragments(self.call_id, CONTEXT_ID, Some(OPNUM_NETR_SHARE_ENUM), &request.encode()?, self.max_xmit)?;
        self.state = State::AwaitResponse(Reassembler::response(self.call_id, CONTEXT_ID, DEFAULT_FRAG, self.max_stub));
        Ok(Action::Send(pdus))
    }

    fn on_response(&mut self, mut reassembler: Reassembler, data: &[u8]) -> Result<Action> {
        let Some(call) = reassembler.push(data)? else {
            self.state = State::AwaitResponse(reassembler);
            return Ok(Action::Receive);
        };
        let response = ShareEnumResponse::decode(&call.stub, self.max_shares - self.shares.len())?;
        match response.status {
            0 => {
                self.shares.extend(response.shares);
                self.state = State::Done;
                Ok(Action::Done(std::mem::take(&mut self.shares)))
            }
            // Every round must add at least one entry, so `max_shares` also bounds the number of rounds.
            ERROR_MORE_DATA => {
                if response.shares.is_empty() {
                    return Err(Error::Malformed("ERROR_MORE_DATA without entries"));
                }
                let resume = response.resume_handle.ok_or(Error::Malformed("ERROR_MORE_DATA without a resume handle"))?;
                self.shares.extend(response.shares);
                self.request(resume)
            }
            code => Err(werror_error(code)),
        }
    }
}

/// In-memory srvsvc endpoint for the test server: answers BIND and NetrShareEnum level 1 for a fixed share list.
///
/// The resume handle is the index of the next share. Protocol errors that a real server answers on the wire become
/// BIND_ACK rejections or FAULT PDUs; bytes that are not valid PDUs are returned as errors.
#[derive(Debug)]
pub(crate) struct SrvsvcServer {
    shares: Vec<Share>,
    page_size: usize,
    xmit_limit: u16,
    xmit: u16,
    context: Option<u16>,
    input: PduBuffer,
    pending: Option<(u32, u16, u16, Vec<u8>)>,
}

impl SrvsvcServer {
    pub(crate) fn new(shares: Vec<Share>) -> Self {
        let input = PduBuffer::new(DEFAULT_FRAG);
        Self { shares, page_size: usize::MAX, xmit_limit: DEFAULT_FRAG, xmit: DEFAULT_FRAG, context: None, input, pending: None }
    }

    /// Return at most `n` (≥ 1) shares per call, with ERROR_MORE_DATA while more remain.
    pub(crate) fn with_page_size(mut self, n: usize) -> Self {
        self.page_size = n.max(1);
        self
    }

    /// Cap the size of the response fragments this server sends (to exercise reassembly).
    pub(crate) fn with_max_xmit_frag(mut self, n: u16) -> Self {
        self.xmit_limit = n;
        self
    }

    /// Process bytes written by the client; returns the bytes to deliver on the next pipe read (possibly empty).
    pub(crate) fn handle(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.input.extend(data);
        let mut out = Vec::new();
        while let Some((_, bytes)) = self.input.next_pdu()? {
            let pdu = Pdu::decode(&bytes)?;
            match pdu.body {
                Body::Bind(bind) => out.extend(self.bind(pdu.call_id, &bind)?),
                Body::Request(q) => {
                    let first = pdu.flags & PFC_FIRST_FRAG != 0;
                    let (call_id, ctx, opnum, mut stub) = match self.pending.take() {
                        None if first => (pdu.call_id, q.context_id, q.opnum, Vec::new()),
                        Some(p) if !first && (p.0, p.1, p.2) == (pdu.call_id, q.context_id, q.opnum) => p,
                        _ => return Err(Error::Malformed("inconsistent request fragments")),
                    };
                    if q.stub.len() > SERVER_MAX_STUB - stub.len() {
                        return Err(Error::LimitExceeded("request stub too large"));
                    }
                    stub.extend_from_slice(&q.stub);
                    if pdu.flags & PFC_LAST_FRAG != 0 {
                        out.extend(self.dispatch(call_id, ctx, opnum, &stub)?);
                    } else {
                        self.pending = Some((call_id, ctx, opnum, stub));
                    }
                }
                _ => return Err(Error::Malformed("unexpected PDU from client")),
            }
        }
        Ok(out)
    }

    fn bind(&mut self, call_id: u32, bind: &Bind) -> Result<Vec<u8>> {
        let none = SyntaxId { uuid: Uuid::new(0, 0, 0, [0; 8]), major: 0, minor: 0 };
        let mut results = Vec::new();
        for ctx in &bind.contexts {
            let result = if ctx.abstract_syntax != SRVSVC_SYNTAX {
                ContextResult { result: RESULT_PROVIDER_REJECTION, reason: REASON_ABSTRACT_SYNTAX_NOT_SUPPORTED, transfer_syntax: none }
            } else if self.context.is_none() && ctx.transfer_syntaxes.contains(&NDR_SYNTAX) {
                self.context = Some(ctx.context_id);
                ContextResult { result: RESULT_ACCEPTANCE, reason: 0, transfer_syntax: NDR_SYNTAX }
            } else {
                ContextResult { result: RESULT_PROVIDER_REJECTION, reason: REASON_TRANSFER_SYNTAXES_NOT_SUPPORTED, transfer_syntax: none }
            };
            results.push(result);
        }
        self.xmit = bind.max_recv_frag.max(MIN_FRAG).min(self.xmit_limit);
        let ack = BindAck {
            max_xmit_frag: self.xmit,
            max_recv_frag: DEFAULT_FRAG,
            assoc_group_id: if bind.assoc_group_id == 0 { 0x0001_2345 } else { bind.assoc_group_id },
            secondary_address: b"\\PIPE\\srvsvc\0".to_vec(),
            results,
        };
        Pdu { flags: PFC_SINGLE, call_id, body: Body::BindAck(ack) }.encode()
    }

    fn dispatch(&self, call_id: u32, ctx: u16, opnum: u16, stub: &[u8]) -> Result<Vec<u8>> {
        let fault = |status| {
            Pdu { flags: PFC_SINGLE, call_id, body: Body::Fault(Fault { alloc_hint: 0, context_id: ctx, cancel_count: 0, status }) }
                .encode()
        };
        if self.context != Some(ctx) {
            return fault(NCA_S_UNK_IF);
        }
        if opnum != OPNUM_NETR_SHARE_ENUM {
            return fault(NCA_S_OP_RNG_ERROR);
        }
        let Ok(request) = ShareEnumRequest::decode(stub) else { return fault(NCA_S_FAULT_NDR) };
        let start = request.resume_handle.map_or(0, |h| usize::try_from(h).unwrap_or(usize::MAX)).min(self.shares.len());
        let end = start.saturating_add(self.page_size).min(self.shares.len());
        let response = ShareEnumResponse {
            shares: self.shares[start..end].to_vec(),
            total_entries: u32::try_from(self.shares.len()).map_err(|_| Error::InvalidArgument("too many shares"))?,
            resume_handle: request
                .resume_handle
                .map(|_| u32::try_from(end))
                .transpose()
                .map_err(|_| Error::InvalidArgument("too many shares"))?,
            status: if end < self.shares.len() { ERROR_MORE_DATA } else { 0 },
        };
        Ok(fragments(call_id, ctx, None, &response.encode()?, self.xmit)?.concat())
    }
}
