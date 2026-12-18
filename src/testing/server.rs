//! Server state and the per-message pipeline of [MS-SMB2] 3.3.5.2: decryption, compound splitting, connection
//! state, sequence numbers and credits, signatures, session and tree verification, dispatch, then response credits,
//! signing, encryption and fault injection.

use super::fs::{FsTree, split_path};
use super::{Config, CreditPolicy, Fault, MemoryServer, NegotiateTamper, Negotiated, ShareConfig};
use crate::auth::ntlm::{NtlmServer, ServerTargetInfo};
use crate::auth::{ServerAuthenticator, ServerStep};
use crate::crypto::{
    self, Cipher, NonceSequence, PreauthHash, Role, SessionKeys, SigningAlgorithm, TRANSFORM_HEADER_SIZE, TransformHeader,
};
use crate::rpc::Share;
use crate::smb2::{
    Capabilities, ErrorResponse, FileId, FileTime, HEADER_LEN, Header, HeaderFlags, HeaderId, LogoffResponse, Message, NegotiateContext,
    NegotiateRequest, NegotiateResponse, OplockBreakNotification, SecurityMode, SessionFlags, SessionSetupRequest, SessionSetupResponse,
    context_type, decode_body, encode_message,
};
use crate::{Command, Dialect, Error, NtStatus};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) use super::ops::Open;

/// STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP ([MS-SMB2] 3.3.5.4).
const NO_PREAUTH_HASH_OVERLAP: NtStatus = NtStatus(0xC05D_0000);
/// SHA-512, the only preauth integrity hash ([MS-SMB2] 2.2.3.1.1).
const SHA512: u16 = crate::smb2::HASH_SHA512;
/// Requests larger than this without multi-credit support are dropped ([MS-SMB2] 3.3.5.2: 68 KiB).
const SINGLE_CREDIT_LIMIT: usize = 68 * 1024;
/// Offset of NextCommand in the SMB2 header.
const NEXT_COMMAND_OFFSET: usize = 20;

/// Why a request produced no normal response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fail {
    /// Send an ERROR response with this status.
    Status(NtStatus),
    /// Drop the connection without replying ([MS-SMB2] 3.3.7.1).
    Disconnect,
}

impl From<NtStatus> for Fail {
    fn from(status: NtStatus) -> Self {
        Self::Status(status)
    }
}

pub(super) type HResult = Result<Vec<u8>, Fail>;

/// Map any decoding error to STATUS_INVALID_PARAMETER.
pub(super) fn invalid<E>(_: E) -> Fail {
    Fail::Status(NtStatus::INVALID_PARAMETER)
}

/// A disk share and its tree.
#[derive(Debug)]
pub(crate) struct DiskShare {
    pub(crate) config: ShareConfig,
    pub(crate) tree: FsTree,
}

/// What a tree connect points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShareRef {
    Ipc,
    Disk(usize),
}

#[derive(Debug)]
pub(crate) struct Tree {
    pub(super) share: ShareRef,
    /// TreeConnect.Share.EncryptData on a 3.x connection.
    pub(super) encrypt: bool,
}

/// Connection-level negotiation results.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Neg {
    pub(crate) dialect: Dialect,
    pub(crate) signing: SigningAlgorithm,
    pub(crate) cipher: Option<Cipher>,
    /// Connection.ServerCapabilities.
    pub(crate) server_caps: Capabilities,
    pub(crate) security_mode: SecurityMode,
    pub(crate) multi_credit: bool,
    pub(crate) max_transact: u32,
    pub(crate) max_read: u32,
    pub(crate) max_write: u32,
}

impl Neg {
    pub(crate) fn public(self) -> Negotiated {
        Negotiated {
            dialect: self.dialect,
            signing: self.signing,
            cipher: self.cipher,
            capabilities: self.server_caps.bits(),
            max_transact_size: self.max_transact,
            max_read_size: self.max_read,
            max_write_size: self.max_write,
            multi_credit: self.multi_credit,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Session {
    /// Present while the session is InProgress.
    auth: Option<ServerAuthenticator>,
    preauth: PreauthHash,
    keys: Option<SessionKeys>,
    nonces: Option<NonceSequence>,
    user: String,
    pub(crate) signing_required: bool,
    pub(crate) encrypt_data: bool,
    pub(crate) trees: BTreeMap<u32, Tree>,
    /// LOGOFF processed; removed after its response is sealed.
    closing: bool,
}

impl Session {
    pub(super) const fn is_valid(&self) -> bool {
        self.auth.is_none() && self.keys.is_some()
    }
}

#[derive(Debug)]
pub(crate) struct Connection {
    pub(crate) disconnected: bool,
    pub(crate) negotiated: Option<Neg>,
    pub(super) client_guid: [u8; 16],
    pub(super) client_caps: Capabilities,
    pub(super) client_security_mode: SecurityMode,
    pub(super) client_dialects: Vec<u16>,
    should_sign: bool,
    preauth: PreauthHash,
    pub(crate) sessions: BTreeMap<u64, Session>,
    /// Connection.CommandSequenceWindow ([MS-SMB2] 3.3.1.1).
    window: BTreeSet<u64>,
    next_grant: u64,
}

impl Connection {
    fn new() -> Self {
        Self {
            disconnected: false,
            negotiated: None,
            client_guid: [0; 16],
            client_caps: Capabilities::empty(),
            client_security_mode: SecurityMode::empty(),
            client_dialects: Vec::new(),
            should_sign: false,
            preauth: PreauthHash::new(),
            sessions: BTreeMap::new(),
            window: BTreeSet::from([0]),
            next_grant: 1,
        }
    }
}

/// All mutable server state.
#[derive(Debug)]
pub(crate) struct State {
    pub(crate) shares: Vec<DiskShare>,
    pub(crate) connections: BTreeMap<u64, Connection>,
    pub(crate) opens: BTreeMap<u64, Open>,
    pub(crate) faults: Vec<Fault>,
    pub(crate) last_negotiated: Option<Negotiated>,
    /// GlobalClientTable: ClientGuid → dialect ([MS-SMB2] 3.3.5.5.3).
    clients: HashMap<[u8; 16], Dialect>,
    next_id: u64,
}

impl State {
    pub(crate) fn new(_now: FileTime) -> Self {
        Self {
            shares: Vec::new(),
            connections: BTreeMap::new(),
            opens: BTreeMap::new(),
            faults: Vec::new(),
            last_negotiated: None,
            clients: HashMap::new(),
            next_id: 0x10,
        }
    }

    pub(super) fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    pub(crate) fn add_share(&mut self, config: ShareConfig, now: FileTime) {
        assert!(!config.name.eq_ignore_ascii_case("IPC$") && self.share(&config.name).is_none(), "duplicate share {}", config.name);
        self.shares.push(DiskShare { config, tree: FsTree::new(now) });
    }

    pub(crate) fn share(&self, name: &str) -> Option<&DiskShare> {
        self.shares.iter().find(|s| super::fs::fold(&s.config.name) == super::fs::fold(name))
    }

    pub(super) fn share_index(&self, name: &str) -> Option<usize> {
        self.shares.iter().position(|s| super::fs::fold(&s.config.name) == super::fs::fold(name))
    }

    pub(crate) fn put_file(&mut self, share: &str, path: &str, contents: &[u8], now: FileTime) -> bool {
        let Some(i) = self.share_index(share) else { return false };
        let path = path.replace('/', "\\");
        let Ok(components) = split_path(path.trim_matches('\\')) else { return false };
        let Some((name, dirs)) = components.split_last() else { return false };
        let tree = &mut self.shares[i].tree;
        let Some(dir) = tree.mkdirs(dirs, now) else { return false };
        let id = match tree.child(dir, name) {
            Some(id) => id,
            None => match tree.create(dir, name, false, crate::smb2::FileAttributes::ARCHIVE, now) {
                Some(id) => id,
                None => return false,
            },
        };
        match tree.get_mut(id).map(|n| &mut n.kind) {
            Some(super::fs::Kind::File(data)) => {
                *data = contents.to_vec();
                true
            }
            _ => false,
        }
    }

    pub(crate) fn put_link(&mut self, share: &str, path: &str, directory: bool, now: FileTime) -> bool {
        let Some(i) = self.share_index(share) else { return false };
        let path = path.replace('/', "\\");
        let Ok(components) = split_path(path.trim_matches('\\')) else { return false };
        let Some((name, dirs)) = components.split_last() else { return false };
        let tree = &mut self.shares[i].tree;
        let Some(dir) = tree.mkdirs(dirs, now) else { return false };
        tree.child(dir, name).is_none() && tree.create_link(dir, name, directory, now).is_some()
    }

    pub(crate) fn make_directory(&mut self, share: &str, path: &str, now: FileTime) -> bool {
        let Some(i) = self.share_index(share) else { return false };
        let path = path.replace('/', "\\");
        split_path(path.trim_matches('\\')).ok().and_then(|c| self.shares[i].tree.mkdirs(&c, now)).is_some()
    }

    pub(crate) fn open_connection(&mut self) -> super::ConnectionId {
        let id = self.next_id();
        self.connections.insert(id, Connection::new());
        super::ConnectionId(id)
    }

    /// Tear down a connection ([MS-SMB2] 3.3.7.1): close its opens, forget its sessions and its client entry.
    pub(crate) fn close_connection(&mut self, connection: super::ConnectionId) {
        self.disconnect(connection.0);
        if let Some(conn) = self.connections.remove(&connection.0) {
            let guid = conn.client_guid;
            if !self.connections.values().any(|c| c.negotiated.is_some() && c.client_guid == guid) {
                self.clients.remove(&guid);
            }
        }
    }

    /// Mark a connection dead and release everything it owned; the entry stays so that its transport sees EOF.
    pub(super) fn disconnect(&mut self, conn: u64) {
        let sessions: Vec<u64> = self.connections.get(&conn).map(|c| c.sessions.keys().copied().collect()).unwrap_or_default();
        for session in sessions {
            self.close_session(conn, session);
        }
        if let Some(c) = self.connections.get_mut(&conn) {
            c.disconnected = true;
        }
    }

    /// Close every open and tree connect of a session and remove it.
    pub(super) fn close_session(&mut self, conn: u64, session: u64) {
        let handles: Vec<u64> = self.opens.iter().filter(|(_, o)| o.connection == conn && o.session == session).map(|(&k, _)| k).collect();
        for h in handles {
            self.close_open(h);
        }
        if let Some(c) = self.connections.get_mut(&conn) {
            c.sessions.remove(&session);
        }
    }

    pub(super) fn conn(&self, conn: u64) -> Result<&Connection, Fail> {
        self.connections.get(&conn).ok_or(Fail::Disconnect)
    }

    pub(super) fn conn_mut(&mut self, conn: u64) -> Result<&mut Connection, Fail> {
        self.connections.get_mut(&conn).ok_or(Fail::Disconnect)
    }

    pub(super) fn negotiated(&self, conn: u64) -> Result<Neg, Fail> {
        self.conn(conn)?.negotiated.ok_or(Fail::Disconnect)
    }

    pub(super) fn session(&self, conn: u64, id: u64) -> Option<&Session> {
        self.connections.get(&conn)?.sessions.get(&id)
    }

    pub(super) fn session_mut(&mut self, conn: u64, id: u64) -> Option<&mut Session> {
        self.connections.get_mut(&conn)?.sessions.get_mut(&id)
    }

    pub(super) fn tree(&self, ctx: &Ctx) -> Option<&Tree> {
        self.session(ctx.conn, ctx.hdr.session_id)?.trees.get(&ctx.hdr.tree_id()?)
    }

    /// Take the first queued fault for which `pick` returns a value.
    pub(super) fn take_fault<T>(&mut self, pick: impl Fn(&Fault) -> Option<T>) -> Option<T> {
        let i = self.faults.iter().position(|f| pick(f).is_some())?;
        pick(&self.faults.remove(i))
    }
}

/// One request of a (possibly compound) message being processed.
#[derive(Debug)]
pub(super) struct Ctx {
    pub(super) conn: u64,
    /// Header with related-operation ids substituted; handlers may set the response SessionId / TreeId here.
    pub(super) hdr: Header,
    /// The request bytes as received (for signatures and the preauth hash).
    pub(super) received: Vec<u8>,
    /// The request with NextCommand cleared, for the codecs.
    pub(super) raw: Vec<u8>,
    pub(super) encrypted: bool,
    /// FileId produced or used by the previous request of a related compound chain, or its failure status.
    pub(super) related: Option<Result<FileId, NtStatus>>,
    /// The FileId this request operated on or created, for the next related request.
    pub(super) file_out: Option<FileId>,
    /// Preauth hash bookkeeping and signing duties decided by the handler.
    post: Post,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Post {
    #[default]
    None,
    /// NEGOTIATE response: fold into Connection.PreauthIntegrityHashValue (3.1.1).
    ConnectionPreauth,
    /// Non-final SESSION_SETUP response: fold into Session.PreauthIntegrityHashValue (3.1.1).
    SessionPreauth,
    /// Final SESSION_SETUP response: always signed ([MS-SMB2] 3.3.5.5.3 step 12).
    SignFinal,
}

impl Ctx {
    /// Resolve the FileId of a request, applying the related-compound substitution ([MS-SMB2] 3.3.5.2.7.2).
    pub(super) fn file_id(&mut self, id: FileId) -> Result<FileId, Fail> {
        let id = match self.related {
            Some(Ok(prev)) if id == FileId::ANY => prev,
            Some(Err(status)) if id == FileId::ANY => return Err(Fail::Status(status)),
            _ => id,
        };
        self.file_out = Some(id);
        Ok(id)
    }

    /// Response header for this request.
    pub(super) fn response_header(&self, status: NtStatus) -> Header {
        let keep = HeaderFlags::PRIORITY_MASK.bits() | HeaderFlags::RELATED_OPERATIONS.bits();
        let reserved = match self.hdr.id {
            HeaderId::Sync { reserved, .. } => reserved,
            HeaderId::Async { .. } => 0,
        };
        Header {
            credit_charge: self.hdr.credit_charge,
            status,
            command: self.hdr.command,
            credits: 0,
            flags: HeaderFlags::from_bits(self.hdr.flags.bits() & keep) | HeaderFlags::SERVER_TO_REDIR,
            message_id: self.hdr.message_id,
            id: HeaderId::Sync { reserved, tree_id: self.hdr.tree_id().unwrap_or(0) },
            session_id: self.hdr.session_id,
            signature: [0; 16],
        }
    }

    pub(super) fn reply<M: Message>(&self, body: &M) -> HResult {
        self.reply_status(NtStatus::SUCCESS, body)
    }

    pub(super) fn reply_status<M: Message>(&self, status: NtStatus, body: &M) -> HResult {
        encode_message(&self.response_header(status), body).map_err(|_| Fail::Status(NtStatus::INTERNAL_ERROR))
    }
}

/// A response element on its way out.
#[derive(Debug)]
struct Reply {
    msg: Vec<u8>,
    command: Command,
    session_id: u64,
    /// Sign with this session's key.
    sign: bool,
    /// Encrypt the whole message for this session.
    encrypt: bool,
    /// [`Fault::Interim`]: send this many interim responses first, the first carrying these credits; `msg` already
    /// has the async header.
    interim: Option<(u8, u16)>,
}

/// Keys and identifiers of a session with keys, exposed to the fuzzing harness so that it can sign and encrypt
/// messages it has mutated (`crate::fuzzing`).
#[cfg(feature = "fuzzing")]
#[derive(Clone, Debug)]
pub(crate) struct FuzzSession {
    pub(crate) id: u64,
    pub(crate) signing: SigningAlgorithm,
    pub(crate) keys: SessionKeys,
    /// TreeIds connected on the session.
    pub(crate) trees: Vec<u32>,
}

#[cfg(feature = "fuzzing")]
impl MemoryServer {
    /// The session `id` on `connection` (or its first session when `id` is `None`), if its keys exist.
    pub(crate) fn fuzz_session(&self, connection: super::ConnectionId, id: Option<u64>) -> Option<FuzzSession> {
        let c = self.state.connections.get(&connection.0)?;
        let neg = c.negotiated?;
        let (&id, session) = match id {
            Some(id) => c.sessions.get_key_value(&id)?,
            None => c.sessions.iter().find(|(_, s)| s.keys.is_some())?,
        };
        let keys = session.keys.clone()?;
        Some(FuzzSession { id, signing: neg.signing, keys, trees: session.trees.keys().copied().collect() })
    }

    /// Lowest MessageId in the connection's command sequence window.
    pub(crate) fn fuzz_next_message_id(&self, connection: super::ConnectionId) -> Option<u64> {
        self.state.connections.get(&connection.0)?.window.first().copied()
    }
}

/// Process one received message; see [`MemoryServer::handle`].
pub(super) fn handle(server: &mut MemoryServer, connection: super::ConnectionId, request: &[u8]) -> Vec<Vec<u8>> {
    if server.state.connections.get(&connection.0).is_none_or(|c| c.disconnected) {
        return Vec::new();
    }
    let out = process(server, connection.0, request);
    // Sessions that processed LOGOFF are gone once their response has been sealed.
    if let Some(c) = server.state.connections.get(&connection.0) {
        let closing: Vec<u64> = c.sessions.iter().filter(|(_, s)| s.closing).map(|(&id, _)| id).collect();
        closing.into_iter().for_each(|id| server.state.close_session(connection.0, id));
    }
    match out {
        Ok(messages) => messages,
        Err(Fail::Disconnect | Fail::Status(_)) => {
            server.state.disconnect(connection.0);
            Vec::new()
        }
    }
}

/// The largest message accepted: [MS-SMB2] 3.3.5.2 allows MaxTransactSize + 256; WRITE carries up to MaxWriteSize.
fn message_limit(cfg: &Config) -> usize {
    cfg.max_transact.max(cfg.max_write) as usize + 256
}

fn process(server: &mut MemoryServer, conn: u64, request: &[u8]) -> Result<Vec<Vec<u8>>, Fail> {
    if request.len() > message_limit(&server.cfg) + TRANSFORM_HEADER_SIZE {
        return Err(Fail::Disconnect);
    }
    let (plain, transform_session) = if request.starts_with(&crypto::TRANSFORM_PROTOCOL_ID) {
        let (plain, session) = decrypt(server, conn, request)?;
        (plain, Some(session))
    } else if request.starts_with(&crate::smb2::PROTOCOL_ID) {
        (request.to_vec(), None)
    } else {
        // SMB1 and anything else: [MS-SMB2] 3.3.5.2 disconnects (we never negotiate through SMB_COM_NEGOTIATE).
        return Err(Fail::Disconnect);
    };
    if plain.len() > message_limit(&server.cfg) {
        return Err(Fail::Disconnect);
    }
    let multi_credit = server.state.conn(conn)?.negotiated.is_none_or(|n| n.multi_credit);

    let mut replies = Vec::new();
    let mut pos = 0;
    let mut related: Option<Result<FileId, NtStatus>> = None;
    let mut prev_ids: Option<(u64, u32)> = None;
    while pos < plain.len() {
        // [MS-SMB2] 3.3.5.2.7: walk the chain by NextCommand; each must be 8-byte aligned and inside the message.
        let rest = &plain[pos..];
        let next = rest.get(NEXT_COMMAND_OFFSET..NEXT_COMMAND_OFFSET + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
        let next = next.ok_or(Fail::Disconnect)?;
        let len = if next == 0 { rest.len() } else { next };
        if next != 0 && (!next.is_multiple_of(8) || next < HEADER_LEN || next >= rest.len()) {
            return Err(Fail::Disconnect);
        }
        let element = &rest[..len];
        let command_code = element.get(12..14).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
        let big_ok = matches!(command_code, 8 | 9 | 11 | 14 | 15 | 16 | 17);
        if element.len() > SINGLE_CREDIT_LIMIT && (!multi_credit || !big_ok) {
            return Err(Fail::Disconnect);
        }
        let reply = process_element(server, conn, element, transform_session, &mut related, &mut prev_ids, pos == 0)?;
        replies.extend(reply);
        pos += len;
    }
    finish(server, conn, replies, transform_session)
}

/// [MS-SMB2] 3.3.5.2.1.1: decrypt a transform message. Any failure disconnects.
fn decrypt(server: &MemoryServer, conn: u64, request: &[u8]) -> Result<(Vec<u8>, u64), Fail> {
    let header = TransformHeader::decode(request).map_err(|_| Fail::Disconnect)?;
    let c = server.state.conn(conn)?;
    if !c.negotiated.is_some_and(|n| n.dialect.is_smb3()) {
        return Err(Fail::Disconnect);
    }
    let session = c.sessions.get(&header.session_id).filter(|s| s.is_valid()).ok_or(Fail::Disconnect)?;
    let key = session.keys.as_ref().and_then(|k| k.opening_key(Role::Server)).ok_or(Fail::Disconnect)?;
    let plain = crypto::decrypt(key, request, header.session_id).map_err(|_| Fail::Disconnect)?;
    Ok((plain, header.session_id))
}

/// Process one request of a chain and return its reply (none for CANCEL).
fn process_element(
    server: &mut MemoryServer,
    conn: u64,
    element: &[u8],
    transform_session: Option<u64>,
    related: &mut Option<Result<FileId, NtStatus>>,
    prev_ids: &mut Option<(u64, u32)>,
    first: bool,
) -> Result<Option<Reply>, Fail> {
    // Interim responses are only injected for a request that is not compounded.
    let single = first && element.get(NEXT_COMMAND_OFFSET..NEXT_COMMAND_OFFSET + 4) == Some(&[0; 4][..]);
    let mut raw = element.to_vec();
    raw[NEXT_COMMAND_OFFSET..NEXT_COMMAND_OFFSET + 4].fill(0);
    // An unknown command code still gets an answer: decode with a placeholder and patch the code back.
    let unknown_command = raw.get(12..14).map(|b| u16::from_le_bytes([b[0], b[1]])).filter(|&c| Command::from_code(c).is_none());
    if unknown_command.is_some() {
        raw[12..14].copy_from_slice(&Command::Echo.code().to_le_bytes());
    }
    let mut hdr = Header::decode(&raw).map_err(|_| Fail::Disconnect)?;
    if hdr.is_response() {
        return Err(Fail::Disconnect);
    }
    if hdr.command == Command::Cancel && unknown_command.is_none() {
        // [MS-SMB2] 3.3.5.16: no response, no sequence number; nothing here is ever pending.
        return Ok(None);
    }
    let is_related = hdr.flags.contains(HeaderFlags::RELATED_OPERATIONS);
    if is_related {
        // [MS-SMB2] 3.3.5.2.7.2: inherit SessionId and TreeId from the previous request.
        // A chain that starts with a related request fails below with STATUS_INVALID_PARAMETER.
        if let Some((session_id, tree_id)) = *prev_ids {
            hdr.session_id = session_id;
            if let HeaderId::Sync { tree_id: t, .. } = &mut hdr.id {
                *t = tree_id;
            }
        }
    } else {
        *related = None;
    }
    let mut ctx = Ctx {
        conn,
        hdr,
        received: element.to_vec(),
        raw,
        encrypted: transform_session.is_some(),
        related: related.take(),
        file_out: None,
        post: Post::None,
    };

    // 3.3.5.2.2: nothing but NEGOTIATE before a dialect is negotiated.
    let negotiated = server.state.conn(conn)?.negotiated;
    if negotiated.is_none() && ctx.hdr.command != Command::Negotiate {
        return Err(Fail::Disconnect);
    }
    // 3.3.5.2.3: sequence number window.
    consume_sequence(server, &ctx)?;
    let charge = ctx.hdr.credit_charge;

    let result = if first && is_related {
        Err(Fail::Status(NtStatus::INVALID_PARAMETER))
    } else if let Some(code) = unknown_command {
        let _ = code;
        Err(Fail::Status(NtStatus::INVALID_PARAMETER))
    } else {
        pre_checks(server, &mut ctx, transform_session).and_then(|()| dispatch(server, &mut ctx))
    };
    let status_of = |r: &HResult| match r {
        Err(Fail::Status(s)) => Some(*s),
        _ => None,
    };
    let failed = status_of(&result);
    let mut msg = match result {
        Ok(msg) => msg,
        Err(Fail::Disconnect) => return Err(Fail::Disconnect),
        Err(Fail::Status(status)) => ErrorResponse::default().encode(&ctx.response_header(status)).map_err(|_| Fail::Disconnect)?,
    };
    // Remember ids for related requests that follow.
    let resp = Header::decode(&msg).map_err(|_| Fail::Disconnect)?;
    if let Some(code) = unknown_command {
        msg[12..14].copy_from_slice(&code.to_le_bytes());
    }
    *prev_ids = Some((resp.session_id, resp.tree_id().unwrap_or(0)));
    *related = Some(match failed {
        Some(status) => Err(status),
        None => ctx.file_out.ok_or(NtStatus::INVALID_PARAMETER),
    });

    // 3.3.4.1.2: grant credits.
    let credits = grant_credits(server, conn, ctx.hdr.credits, charge)?;
    msg[14..16].copy_from_slice(&credits.to_le_bytes());

    // [MS-SMB2] 3.3.4.2: with Fault::Interim the final response uses the async header and the first interim response
    // carries the credits. Convert it now, so that the preauth hash below covers the response exactly as it is sent
    // ("all bytes ... to the last byte sent to the network", 3.3.5.4 and 3.3.5.5.3).
    let mut interim = None;
    if single
        && let Some(n) = server.state.take_fault(|f| if let Fault::Interim(n) = f { Some(*n) } else { None })
        && n > 0
    {
        let async_id = server.state.next_id();
        let mut h = Header::decode(&msg).map_err(|_| Fail::Disconnect)?;
        interim = Some((n, h.credits));
        h.id = HeaderId::Async { async_id };
        h.credits = 0;
        let mut w = crate::codec::Writer::new();
        h.encode(&mut w);
        w.bytes(&msg[HEADER_LEN..]);
        msg = w.into_vec();
    }

    // 3.1.1 preauth integrity: the response as sent (credits included, unsigned).
    let c = server.state.conn_mut(conn)?;
    let is_311 = c.negotiated.is_some_and(|n| n.dialect == Dialect::Smb311);
    match ctx.post {
        Post::ConnectionPreauth if is_311 => c.preauth.update(&msg),
        Post::SessionPreauth if is_311 => {
            if let Some(s) = c.sessions.get_mut(&resp.session_id) {
                s.preauth.update(&msg);
            }
        }
        _ => {}
    }
    if ctx.hdr.command == Command::Negotiate
        && failed.is_none()
        && let Some(tamper) = server.state.take_fault(|f| if let Fault::Negotiate(t) = f { Some(*t) } else { None })
    {
        msg = tamper_negotiate(&msg, tamper).unwrap_or(msg);
    }

    // Decide signing and encryption ([MS-SMB2] 3.3.4.1.1, 3.3.4.1.4). Share.EncryptData alone never encrypts a
    // TREE_CONNECT response: only Request.IsEncrypted or Session.EncryptData do (3.3.4.1.4).
    let session = server.state.session(conn, resp.session_id).filter(|s| s.is_valid());
    let tree_encrypt = ctx.hdr.command != Command::TreeConnect && server.state.tree(&ctx).is_some_and(|t| t.encrypt);
    let encrypt_session = session.is_some_and(|s| s.encrypt_data);
    let encrypt = session.is_some()
        && (ctx.encrypted || (ctx.hdr.command != Command::SessionSetup && (encrypt_session || tree_encrypt)))
        && negotiated.is_some_and(|n| n.dialect.is_smb3());
    let request_signed = ctx.hdr.flags.contains(HeaderFlags::SIGNED);
    let sign = session.is_some_and(|s| ctx.post == Post::SignFinal || request_signed || s.signing_required);
    Ok(Some(Reply { msg, command: ctx.hdr.command, session_id: resp.session_id, sign, encrypt, interim }))
}

/// [MS-SMB2] 3.3.5.2.3: every request consumes CreditCharge consecutive MessageIds from the window.
fn consume_sequence(server: &mut MemoryServer, ctx: &Ctx) -> Result<(), Fail> {
    let c = server.state.conn_mut(ctx.conn)?;
    let multi = c.negotiated.is_some_and(|n| n.multi_credit);
    let count = if multi { u64::from(ctx.hdr.credit_charge.max(1)) } else { 1 };
    let first = ctx.hdr.message_id;
    let end = first.checked_add(count).filter(|&e| e != u64::MAX && first != u64::MAX).ok_or(Fail::Disconnect)?;
    if !(first..end).all(|id| c.window.contains(&id)) {
        return Err(Fail::Disconnect);
    }
    (first..end).for_each(|id| _ = c.window.remove(&id));
    Ok(())
}

/// [MS-SMB2] 3.3.4.1.2: extend the window by the number of credits granted.
fn grant_credits(server: &mut MemoryServer, conn: u64, requested: u16, charge: u16) -> Result<u16, Fail> {
    let zero = server.state.take_fault(|f| (*f == Fault::ZeroCredits).then_some(())).is_some();
    let policy = server.cfg.credits;
    let c = server.state.conn_mut(conn)?;
    let (wanted, max) = match policy {
        CreditPolicy::Requested { max_outstanding } => (requested.max(charge).max(1), max_outstanding),
        CreditPolicy::Fixed { grant, max_outstanding } => (grant, max_outstanding),
    };
    let outstanding = c.window.len();
    let room = usize::from(max).saturating_sub(outstanding);
    let mut grant = usize::from(wanted).min(room);
    if outstanding == 0 && grant == 0 {
        grant = 1; // never leave the client without a credit
    }
    if zero {
        grant = 0;
    }
    for _ in 0..grant {
        c.window.insert(c.next_grant);
        c.next_grant += 1;
    }
    Ok(u16::try_from(grant).unwrap_or(u16::MAX))
}

/// Checks before dispatch: signature (3.3.5.2.4), credit charge (3.3.5.2.5), session (3.3.5.2.9), tree
/// (3.3.5.2.11) and injected status faults.
fn pre_checks(server: &mut MemoryServer, ctx: &mut Ctx, transform_session: Option<u64>) -> Result<(), Fail> {
    let cmd = ctx.hdr.command;
    let signed = ctx.hdr.flags.contains(HeaderFlags::SIGNED);
    let injected = |state: &mut State| {
        state.take_fault(|f| match f {
            Fault::Status { command, status } if *command == cmd => Some(*status),
            _ => None,
        })
    };
    if cmd == Command::Negotiate {
        if signed {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        return injected(&mut server.state).map_or(Ok(()), |status| Err(status.into()));
    }
    let neg = server.state.negotiated(ctx.conn)?;
    if let Some(ts) = transform_session {
        // The decrypted requests must belong to the session that encrypted them.
        if ctx.hdr.session_id != ts {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
    } else if signed {
        let session = server.state.session(ctx.conn, ctx.hdr.session_id).ok_or(NtStatus::USER_SESSION_DELETED)?;
        let keys = session.keys.as_ref().ok_or(NtStatus::NOT_SUPPORTED)?;
        crypto::verify(neg.signing, keys.signing_key(), &ctx.received, Role::Client, false).map_err(|_| NtStatus::ACCESS_DENIED)?;
    } else if server.state.session(ctx.conn, ctx.hdr.session_id).is_some_and(|s| s.is_valid() && s.signing_required) {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    if neg.multi_credit {
        check_credit_charge(ctx)?;
    }
    if let Some(status) = injected(&mut server.state) {
        return Err(status.into());
    }
    if matches!(cmd, Command::SessionSetup | Command::Echo) {
        return Ok(());
    }
    // 3.3.5.2.9
    let session = server.state.session(ctx.conn, ctx.hdr.session_id).ok_or(NtStatus::USER_SESSION_DELETED)?;
    if !session.is_valid() && !matches!(cmd, Command::Logoff | Command::Close | Command::Lock) {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    if neg.dialect.is_smb3() && session.encrypt_data && !ctx.encrypted && (server.cfg.reject_unencrypted || neg.dialect == Dialect::Smb311)
    {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    if matches!(cmd, Command::Logoff | Command::TreeConnect) {
        return Ok(());
    }
    // 3.3.5.2.11
    let tree = ctx.hdr.tree_id().and_then(|t| session.trees.get(&t)).ok_or(NtStatus::NETWORK_NAME_DELETED)?;
    if tree.encrypt && !ctx.encrypted && server.cfg.reject_unencrypted {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    Ok(())
}

/// [MS-SMB2] 3.3.5.2.5 with the CreditCharge formula of 3.1.5.2.
fn check_credit_charge(ctx: &Ctx) -> Result<(), Fail> {
    let body = |at: usize| ctx.raw.get(HEADER_LEN + at..HEADER_LEN + at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let size = u64::from(match ctx.hdr.command {
        Command::Read | Command::Write | Command::SetInfo | Command::ChangeNotify => body(4),
        Command::QueryDirectory => body(28),
        Command::QueryInfo => body(4).max(body(12)),
        Command::Ioctl => body(28).saturating_add(body(40)).max(body(32).saturating_add(body(44))),
        _ => return Ok(()),
    });
    let charge = u64::from(ctx.hdr.credit_charge);
    let needed = if size == 0 { 1 } else { (size - 1) / 65536 + 1 };
    if (charge == 0 && size > 65536) || (charge > 0 && needed > charge) {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    Ok(())
}

fn dispatch(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    use super::ops;
    match ctx.hdr.command {
        Command::Negotiate => negotiate(server, ctx),
        Command::SessionSetup => session_setup(server, ctx),
        Command::Logoff => logoff(server, ctx),
        Command::TreeConnect => ops::tree_connect(server, ctx),
        Command::TreeDisconnect => ops::tree_disconnect(server, ctx),
        Command::Create => ops::create(server, ctx),
        Command::Close => ops::close(server, ctx),
        Command::Flush => ops::flush(server, ctx),
        Command::Read => ops::read(server, ctx),
        Command::Write => ops::write(server, ctx),
        Command::Ioctl => ops::ioctl(server, ctx),
        Command::Echo => ctx.reply(&crate::smb2::EchoResponse),
        Command::QueryDirectory => ops::query_directory(server, ctx),
        Command::QueryInfo => ops::query_info(server, ctx),
        Command::SetInfo => ops::set_info(server, ctx),
        // Byte-range locks, change notification and oplock acknowledgements are not implemented.
        Command::Lock | Command::ChangeNotify | Command::OplockBreak | Command::Cancel => Err(NtStatus::NOT_SUPPORTED.into()),
    }
}

/// [MS-SMB2] 3.3.5.4.
fn negotiate(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let MemoryServer { cfg, env, state } = server;
    let conn = state.conn_mut(ctx.conn)?;
    // A second NEGOTIATE on a connection disconnects it.
    if conn.negotiated.is_some() {
        return Err(Fail::Disconnect);
    }
    let req: NegotiateRequest = decode_body(&ctx.raw).map_err(invalid)?;
    conn.client_caps = req.capabilities;
    conn.client_security_mode = req.security_mode;
    conn.client_guid = req.client_guid;
    conn.should_sign = req.security_mode.contains(SecurityMode::SIGNING_REQUIRED);
    conn.client_dialects = req.dialects.clone();
    let dialect = cfg.dialects.iter().copied().filter(|d| req.dialects.contains(&d.revision())).max().ok_or(NtStatus::NOT_SUPPORTED)?;
    let multi_credit = dialect != Dialect::Smb202 && cfg.large_mtu;
    let cap = |v: u32| if multi_credit { v } else { v.min(65536) };
    let mut neg = Neg {
        dialect,
        signing: SigningAlgorithm::default_for(dialect),
        cipher: None,
        server_caps: Capabilities::empty(),
        security_mode: SecurityMode::SIGNING_ENABLED,
        multi_credit,
        max_transact: cap(cfg.max_transact),
        max_read: cap(cfg.max_read),
        max_write: cap(cfg.max_write),
    };
    if cfg.require_signing {
        neg.security_mode |= SecurityMode::SIGNING_REQUIRED;
    }
    if multi_credit {
        neg.server_caps |= Capabilities::LARGE_MTU;
    }
    let mut contexts = Vec::new();
    if dialect == Dialect::Smb311 {
        let count = |t: u16| req.contexts.iter().filter(|c| c.context_type() == t).count();
        if count(context_type::PREAUTH_INTEGRITY_CAPABILITIES) != 1 {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        for c in &req.contexts {
            match c {
                NegotiateContext::PreauthIntegrity { hash_algorithms, .. } if !hash_algorithms.contains(&SHA512) => {
                    return Err(NO_PREAUTH_HASH_OVERLAP.into());
                }
                NegotiateContext::Encryption { ciphers } if !cfg.ciphers.is_empty() => {
                    neg.cipher = cfg.ciphers.iter().copied().find(|c| ciphers.contains(&c.id()));
                }
                NegotiateContext::Signing { algorithms } if !cfg.signing_algorithms.is_empty() => {
                    neg.signing =
                        cfg.signing_algorithms.iter().copied().find(|a| algorithms.contains(&a.id())).unwrap_or(SigningAlgorithm::AesCmac);
                }
                _ => {}
            }
        }
        let mut salt = vec![0; 32];
        env.fill_random(&mut salt).map_err(|_| NtStatus::INTERNAL_ERROR)?;
        contexts.push(NegotiateContext::PreauthIntegrity { hash_algorithms: vec![SHA512], salt });
        if count(context_type::ENCRYPTION_CAPABILITIES) == 1 && !cfg.ciphers.is_empty() {
            contexts.push(NegotiateContext::Encryption { ciphers: vec![neg.cipher.map_or(0, Cipher::id)] });
        }
        if count(context_type::SIGNING_CAPABILITIES) == 1 && !cfg.signing_algorithms.is_empty() {
            contexts.push(NegotiateContext::Signing { algorithms: vec![neg.signing.id()] });
        }
        conn.preauth = PreauthHash::new();
        conn.preauth.update(&ctx.received);
    } else if dialect.is_smb3() && cfg.ciphers.contains(&Cipher::Aes128Ccm) && req.capabilities.contains(Capabilities::ENCRYPTION) {
        neg.cipher = Some(Cipher::Aes128Ccm);
    }
    let mut response_caps = neg.server_caps;
    if neg.cipher.is_some() {
        neg.server_caps |= Capabilities::ENCRYPTION;
        if dialect != Dialect::Smb311 {
            response_caps |= Capabilities::ENCRYPTION;
        }
    }
    conn.negotiated = Some(neg);
    state.last_negotiated = Some(neg.public());
    ctx.post = Post::ConnectionPreauth;
    let now = FileTime::from_system_time(env.now()).unwrap_or(FileTime::ZERO);
    ctx.reply(&NegotiateResponse {
        security_mode: neg.security_mode,
        dialect_revision: dialect.revision(),
        server_guid: cfg.server_guid,
        capabilities: response_caps,
        max_transact_size: neg.max_transact,
        max_read_size: neg.max_read,
        max_write_size: neg.max_write,
        system_time: now,
        server_start_time: FileTime::ZERO,
        security_buffer: ServerAuthenticator::negotiate_hints(),
        contexts,
    })
}

fn ntlm_server(cfg: &Config) -> NtlmServer {
    let target = ServerTargetInfo {
        nb_domain_name: cfg.domain.clone(),
        nb_computer_name: cfg.server_name.clone(),
        dns_domain_name: cfg.dns_domain.clone(),
        dns_computer_name: cfg.dns_computer.clone(),
        timestamp: cfg.target_timestamp,
    };
    NtlmServer::new(target, cfg.users.clone()).with_key_exchange(cfg.key_exchange).with_require_mic(cfg.target_timestamp)
}

/// [MS-SMB2] 3.3.5.5 and 3.3.5.5.3.
fn session_setup(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let MemoryServer { cfg, env, state } = server;
    let neg = state.negotiated(ctx.conn)?;
    let req: SessionSetupRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let client_caps = state.conn(ctx.conn)?.client_caps;
    let can_encrypt = neg.cipher.is_some() && client_caps.contains(Capabilities::ENCRYPTION);
    if cfg.encrypt_data && cfg.reject_unencrypted && (!neg.dialect.is_smb3() || !can_encrypt) {
        return Err(NtStatus::ACCESS_DENIED.into()); // steps 1 and 2
    }
    if req.flags & crate::smb2::SESSION_FLAG_BINDING != 0 {
        return Err(NtStatus::REQUEST_NOT_ACCEPTED.into()); // not multichannel capable (<291>)
    }
    let id = match ctx.hdr.session_id {
        0 => {
            let id = state.next_id();
            let conn = state.conn_mut(ctx.conn)?;
            let session = Session {
                auth: Some(ServerAuthenticator::new(ntlm_server(cfg))),
                preauth: conn.preauth.clone(),
                keys: None,
                nonces: None,
                user: String::new(),
                signing_required: false,
                encrypt_data: false,
                trees: BTreeMap::new(),
                closing: false,
            };
            conn.sessions.insert(id, session);
            id
        }
        id => match state.session(ctx.conn, id) {
            None => return Err(NtStatus::USER_SESSION_DELETED.into()),
            Some(s) if s.is_valid() => return Err(NtStatus::REQUEST_NOT_ACCEPTED.into()), // no re-authentication
            Some(_) => id,
        },
    };
    ctx.hdr.session_id = id;
    let session = state.session_mut(ctx.conn, id).ok_or(Fail::Disconnect)?;
    if neg.dialect == Dialect::Smb311 {
        session.preauth.update(&ctx.received);
    }
    let step = match session.auth.as_mut() {
        Some(auth) => auth.accept(&req.security_buffer, &mut **env),
        None => Err(Error::InvalidArgument("no authentication in progress")),
    };
    let (token, session_key, user) = match step {
        Ok(ServerStep::Continue(token)) => {
            ctx.post = Post::SessionPreauth;
            let body = SessionSetupResponse { session_flags: SessionFlags::empty(), security_buffer: token };
            return ctx.reply_status(NtStatus::MORE_PROCESSING_REQUIRED, &body);
        }
        Ok(ServerStep::Done { token, session_key, user, .. }) => (token, session_key, user),
        Err(e) => {
            state.close_session(ctx.conn, id);
            return Err(match e {
                Error::Auth(_) => NtStatus::LOGON_FAILURE,
                _ => NtStatus::INVALID_PARAMETER,
            }
            .into());
        }
    };
    // Dialect verification against GlobalClientTable.
    let guid = state.conn(ctx.conn)?.client_guid;
    if neg.dialect != Dialect::Smb202 {
        match state.clients.get(&guid) {
            Some(&d) if d != neg.dialect => {
                state.close_session(ctx.conn, id);
                return Err(NtStatus::USER_SESSION_DELETED.into());
            }
            Some(_) => {}
            None => _ = state.clients.insert(guid, neg.dialect),
        }
    }
    let cipher = if neg.dialect.is_smb3() { neg.cipher } else { None };
    let should_sign = state.conn(ctx.conn)?.should_sign;
    let session = state.session_mut(ctx.conn, id).ok_or(Fail::Disconnect)?;
    let preauth = (neg.dialect == Dialect::Smb311).then_some(&session.preauth);
    let keys = SessionKeys::derive(neg.dialect, &session_key[..], preauth, cipher).map_err(|_| NtStatus::INTERNAL_ERROR)?;
    session.nonces = cipher.map(|c| NonceSequence::new(c, &mut *env)).transpose().map_err(|_| NtStatus::INTERNAL_ERROR)?;
    session.keys = Some(keys);
    session.auth = None;
    session.user = user.clone();
    // Step 5 and step 10.
    session.signing_required = req.security_mode & 0x02 != 0 || should_sign || cfg.require_signing;
    let mut flags = SessionFlags::empty();
    if cfg.encrypt_data && neg.dialect.is_smb3() && neg.server_caps.contains(Capabilities::ENCRYPTION) && cfg.reject_unencrypted {
        flags |= SessionFlags::ENCRYPT_DATA;
        session.signing_required = false;
        session.encrypt_data = true;
    }
    // Step 13: PreviousSessionId of the same user is logged off.
    if req.previous_session_id != 0 && req.previous_session_id != id {
        let old: Vec<(u64, u64)> = state
            .connections
            .iter()
            .flat_map(|(&c, conn)| conn.sessions.iter().map(move |(&s, sess)| (c, s, sess)))
            .filter(|(_, s, sess)| *s == req.previous_session_id && sess.is_valid() && sess.user.eq_ignore_ascii_case(&user))
            .map(|(c, s, _)| (c, s))
            .collect();
        old.into_iter().for_each(|(c, s)| state.close_session(c, s));
    }
    ctx.post = Post::SignFinal;
    ctx.reply(&SessionSetupResponse { session_flags: flags, security_buffer: token })
}

/// [MS-SMB2] 3.3.5.6.
fn logoff(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let session = server.state.session_mut(ctx.conn, ctx.hdr.session_id).ok_or(NtStatus::USER_SESSION_DELETED)?;
    session.closing = true;
    ctx.reply(&LogoffResponse)
}

/// Rewrite a NEGOTIATE response as [`NegotiateTamper`] describes.
fn tamper_negotiate(msg: &[u8], tamper: NegotiateTamper) -> Option<Vec<u8>> {
    let header = Header::decode(msg).ok()?;
    let mut resp: NegotiateResponse = decode_body(msg).ok()?;
    match tamper {
        NegotiateTamper::Dialect(d) => {
            resp.dialect_revision = d.revision();
            if d != Dialect::Smb311 {
                resp.contexts.clear();
            }
        }
        NegotiateTamper::DropContext(t) => resp.contexts.retain(|c| c.context_type() != t),
        NegotiateTamper::Cipher(id) => {
            for c in &mut resp.contexts {
                if let NegotiateContext::Encryption { ciphers } = c {
                    *ciphers = vec![id];
                }
            }
        }
        NegotiateTamper::SigningAlgorithm(id) => {
            for c in &mut resp.contexts {
                if let NegotiateContext::Signing { algorithms } = c {
                    *algorithms = vec![id];
                }
            }
        }
        NegotiateTamper::SecurityMode(m) => resp.security_mode = SecurityMode::from_bits(m),
        NegotiateTamper::Capabilities(c) => resp.capabilities = Capabilities::from_bits(c),
    }
    encode_message(&header, &resp).ok()
}

/// Patch the main length field of a response so that it points past the end of the message.
fn oversize_length(msg: &mut [u8]) {
    let Ok(h) = Header::decode(msg) else { return };
    let total = msg.len() as u32;
    let error = crate::smb2::has_error_body(h.command, h.status);
    let (at, wide) = match h.command {
        _ if error => (4, true),
        Command::Negotiate => (58, false),
        Command::SessionSetup => (6, false),
        Command::Read | Command::QueryInfo | Command::QueryDirectory => (4, true),
        Command::Ioctl => (36, true),
        Command::Create => (84, true),
        _ => return,
    };
    let at = HEADER_LEN + at;
    if wide {
        if let Some(f) = msg.get_mut(at..at + 4) {
            f.copy_from_slice(&total.to_le_bytes());
        }
    } else if let Some(f) = msg.get_mut(at..at + 2) {
        f.copy_from_slice(&u16::MAX.to_le_bytes());
    }
}

/// Apply response faults, compound the replies, then sign and encrypt ([MS-SMB2] 3.3.4.1.1, 3.3.4.1.3, 3.3.4.1.4).
fn finish(server: &mut MemoryServer, conn: u64, mut replies: Vec<Reply>, transform_session: Option<u64>) -> Result<Vec<Vec<u8>>, Fail> {
    if replies.is_empty() {
        return Ok(Vec::new());
    }
    let state = &mut server.state;
    if let Some(id) = state.take_fault(|f| if let Fault::MessageId(id) = f { Some(*id) } else { None }) {
        replies[0].msg[24..32].copy_from_slice(&id.to_le_bytes());
    }
    if state.take_fault(|f| (*f == Fault::OversizeLength).then_some(())).is_some() {
        oversize_length(&mut replies[0].msg);
    }
    // A response to an encrypted request is encrypted for the session that encrypted it.
    let seal_target = transform_session.or_else(|| replies.iter().find(|r| r.encrypt).map(|r| r.session_id));
    let unencrypted = seal_target.is_some() && state.take_fault(|f| (*f == Fault::Unencrypted).then_some(())).is_some();
    let seal_session = if unencrypted { None } else { seal_target };

    let mut out = Vec::new();
    if state.take_fault(|f| (*f == Fault::OplockBreak).then_some(())).is_some() {
        let mut h = Header::new(Command::OplockBreak);
        h.message_id = crate::smb2::UNSOLICITED_MESSAGE_ID;
        let note = OplockBreakNotification { oplock_level: 0, file_id: FileId::new(1, 1) };
        out.push(encode_message(&h, &note).map_err(|_| Fail::Disconnect)?);
    }
    if let Some((count, credits)) = replies.first().and_then(|r| r.interim) {
        let reply = &replies[0];
        let h = Header::decode(&reply.msg).map_err(|_| Fail::Disconnect)?;
        for i in 0..count {
            let mut ih = h.clone();
            ih.status = NtStatus::PENDING;
            ih.credits = if i == 0 { credits } else { 0 };
            let interim = ErrorResponse::default().encode(&ih).map_err(|_| Fail::Disconnect)?;
            let sealed = seal(state, conn, vec![(interim, reply.session_id, reply.sign || unencrypted)], seal_session)?;
            out.push(sealed);
        }
    }
    let elements = replies.into_iter().map(|r| (r.msg, r.session_id, (r.sign || unencrypted) && r.command != Command::Negotiate)).collect();
    let mut message = seal(state, conn, elements, seal_session)?;
    if let Some(n) = state.take_fault(|f| if let Fault::Truncate(n) = f { Some(*n) } else { None }) {
        message.truncate(n);
    }
    out.push(message);
    Ok(out)
}

/// Compound `elements` (8-byte aligned, NextCommand set), sign each element whose flag says so (unless the message is
/// encrypted), apply the signature faults, and encrypt for `seal_session` if given.
fn seal(state: &mut State, conn: u64, elements: Vec<(Vec<u8>, u64, bool)>, seal_session: Option<u64>) -> Result<Vec<u8>, Fail> {
    let count = elements.len();
    let mut message = Vec::new();
    let mut any_signed = false;
    for (i, (mut msg, session_id, sign)) in elements.into_iter().enumerate() {
        if i + 1 < count {
            msg.resize(msg.len().next_multiple_of(8), 0);
            let len = msg.len() as u32;
            msg[NEXT_COMMAND_OFFSET..NEXT_COMMAND_OFFSET + 4].copy_from_slice(&len.to_le_bytes());
        }
        if sign && seal_session.is_none() {
            let neg = state.negotiated(conn)?;
            if let Some(keys) = state.session(conn, session_id).and_then(|s| s.keys.as_ref()) {
                crypto::sign(neg.signing, keys.signing_key(), &mut msg, Role::Server, false).map_err(|_| Fail::Disconnect)?;
                any_signed = true;
            }
        }
        message.extend_from_slice(&msg);
    }
    if any_signed {
        if state.take_fault(|f| (*f == Fault::CorruptSignature).then_some(())).is_some() {
            message[50] ^= 0x5A;
            message[60] ^= 0x01;
        }
        if state.take_fault(|f| (*f == Fault::StripSignature).then_some(())).is_some() {
            message[16] &= !(HeaderFlags::SIGNED.bits() as u8);
            message[48..64].fill(0);
        }
    }
    let Some(session_id) = seal_session else { return Ok(message) };
    let session = state.session_mut(conn, session_id).ok_or(Fail::Disconnect)?;
    let key = session.keys.as_ref().and_then(|k| k.sealing_key(Role::Server)).ok_or(Fail::Disconnect)?.clone();
    let nonce = session.nonces.as_mut().ok_or(Fail::Disconnect)?.next().map_err(|_| Fail::Disconnect)?;
    crypto::encrypt(&key, &nonce, session_id, &message).map_err(|_| Fail::Disconnect)
}

/// Shares for NetrShareEnum: the disk shares, then IPC$.
pub(super) fn share_list(state: &State) -> Vec<Share> {
    let mut shares: Vec<Share> = state.shares.iter().map(|s| Share::new(s.config.name.clone(), 0, s.config.remark.clone())).collect();
    shares.push(Share::new("IPC$", 0x8000_0003, "IPC Service"));
    shares
}
