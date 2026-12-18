//! Tree, file and pipe commands ([MS-SMB2] 3.3.5.7 – 3.3.5.21) over the in-memory tree, with the object store
//! semantics of [MS-FSA] 2.1.5 and the information classes of [MS-FSCC] 2.4 / 2.5.

use super::MemoryServer;
use super::fs::{FsTree, Kind, NodeId, matches, split_path};
use super::server::{Ctx, Fail, HResult, ShareRef, State, Tree, invalid, share_list};
use crate::NtStatus;
use crate::codec::{Writer, utf16le};
use crate::rpc::SrvsvcServer;
use crate::smb2::{
    CloseRequest, CloseResponse, CreateAction, CreateRequest, CreateResponse, DirectoryEntry, FileAttributes, FileId, FileTime,
    FlushRequest, FlushResponse, IoctlRequest, IoctlResponse, QueryDirectoryRequest, QueryDirectoryResponse, QueryInfoRequest,
    QueryInfoResponse, ReadRequest, ReadResponse, SetInfoRequest, SetInfoResponse, ShareCapabilities, ShareFlags, ShareType,
    TreeConnectRequest, TreeConnectResponse, TreeDisconnectResponse, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
    WriteRequest, WriteResponse, access, create_options as opt, decode_body, directory_class, disposition, encode_directory, info_type,
    query_directory_flags, share_access,
};

const CANNOT_DELETE: NtStatus = NtStatus(0xC000_0121);
const BAD_IMPERSONATION_LEVEL: NtStatus = NtStatus(0xC000_00A5);
const PIPE_EMPTY: NtStatus = NtStatus(0xC000_00D9);
const PIPE_BUSY: NtStatus = NtStatus(0xC000_00AE);

/// Largest file the in-memory store holds; beyond it writes fail with STATUS_DISK_FULL (bounds peer-driven memory).
const MAX_FILE_SIZE: u64 = 256 << 20;
/// FILE_ALL_ACCESS.
const ALL_ACCESS: u32 = 0x001F_01FF;
/// Access bits a read-only share never grants.
const WRITE_ACCESS: u32 = access::FILE_WRITE_DATA
    | access::FILE_APPEND_DATA
    | access::FILE_WRITE_EA
    | access::FILE_WRITE_ATTRIBUTES
    | access::FILE_DELETE_CHILD
    | access::DELETE
    | access::WRITE_DAC
    | access::WRITE_OWNER;
/// DesiredAccess bits with a meaning; anything else is refused ([MS-SMB2] 3.3.5.9).
const VALID_ACCESS: u32 = ALL_ACCESS
    | access::ACCESS_SYSTEM_SECURITY
    | access::MAXIMUM_ALLOWED
    | access::GENERIC_ALL
    | access::GENERIC_EXECUTE
    | access::GENERIC_WRITE
    | access::GENERIC_READ;

const FSCTL_DFS_GET_REFERRALS: u32 = 0x0006_0194;
const FSCTL_DFS_GET_REFERRALS_EX: u32 = 0x0006_01B0;

/// An open handle (Open in [MS-SMB2] 3.3.1.10).
#[derive(Debug)]
pub(crate) struct Open {
    pub(crate) persistent: u64,
    pub(crate) connection: u64,
    pub(crate) session: u64,
    pub(crate) tree: u32,
    pub(crate) kind: OpenKind,
}

#[derive(Debug)]
pub(crate) enum OpenKind {
    File(FileOpen),
    Pipe(PipeOpen),
}

#[derive(Debug)]
pub(crate) struct FileOpen {
    share: usize,
    node: NodeId,
    access: u32,
    share_access: u32,
    delete_on_close: bool,
    search: Option<Search>,
}

/// An enumeration in progress (Open.EnumerationLocation / Open.EnumerationSearchPattern).
#[derive(Debug)]
struct Search {
    pattern: String,
    entries: Vec<DirectoryEntry>,
    next: usize,
    returned_any: bool,
}

#[derive(Debug)]
pub(crate) struct PipeOpen {
    rpc: SrvsvcServer,
    /// Bytes written by the RPC server and not yet read by the client.
    pending: Vec<u8>,
}

impl State {
    /// Close an open: delete-on-close and delete-pending semantics of [MS-FSA] 2.1.5.4.
    pub(crate) fn close_open(&mut self, handle: u64) -> Option<Open> {
        let open = self.opens.remove(&handle)?;
        if let OpenKind::File(f) = &open.kind {
            let others = self.opens.values().any(|o| matches!(&o.kind, OpenKind::File(g) if g.share == f.share && g.node == f.node));
            let tree = &mut self.shares[f.share].tree;
            if let Some(node) = tree.get_mut(f.node) {
                if f.delete_on_close {
                    node.delete_pending = true;
                }
                if !others && node.delete_pending && !tree.remove(f.node) {
                    // A directory that gained children cannot go; the pending delete is dropped.
                    if let Some(node) = tree.get_mut(f.node) {
                        node.delete_pending = false;
                    }
                }
            }
        }
        Some(open)
    }

    fn open_mut(&mut self, ctx: &Ctx, id: FileId) -> Result<&mut Open, Fail> {
        let (conn, session, tree) = (ctx.conn, ctx.hdr.session_id, ctx.hdr.tree_id().unwrap_or(0));
        self.opens
            .get_mut(&id.volatile())
            .filter(|o| o.persistent == id.persistent() && o.connection == conn && o.session == session && o.tree == tree)
            .ok_or(Fail::Status(NtStatus::FILE_CLOSED))
    }

    fn other_opens(&self, share: usize, node: NodeId, except: Option<u64>) -> impl Iterator<Item = &FileOpen> {
        self.opens.iter().filter(move |(k, _)| Some(**k) != except).filter_map(move |(_, o)| match &o.kind {
            OpenKind::File(f) if f.share == share && f.node == node => Some(f),
            _ => None,
        })
    }
}

fn now(server: &MemoryServer) -> FileTime {
    server.now()
}

/// [MS-SMB2] 3.3.5.7.
pub(super) fn tree_connect(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: TreeConnectRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let neg = server.state.negotiated(ctx.conn)?;
    let share_name = req
        .path
        .strip_prefix("\\\\")
        .and_then(|rest| rest.split_once('\\'))
        .map(|(_, share)| share)
        .filter(|s| !s.is_empty() && !s.contains('\\'))
        .ok_or(NtStatus::BAD_NETWORK_NAME)?;
    let (share, encrypt_share, read_only) = if share_name.eq_ignore_ascii_case("IPC$") {
        (ShareRef::Ipc, false, false)
    } else {
        let i = server.state.share_index(share_name).ok_or(NtStatus::BAD_NETWORK_NAME)?;
        let c = &server.state.shares[i].config;
        (ShareRef::Disk(i), c.encrypt, c.read_only)
    };
    let client_caps = server.state.conn(ctx.conn)?.client_caps;
    let can_encrypt = neg.dialect.is_smb3() && neg.cipher.is_some() && client_caps.contains(crate::smb2::Capabilities::ENCRYPTION);
    if encrypt_share && !can_encrypt && server.cfg.reject_unencrypted {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    let encrypt = encrypt_share && can_encrypt;
    let tree_id = u32::try_from(server.state.next_id()).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let session = server.state.session_mut(ctx.conn, ctx.hdr.session_id).ok_or(NtStatus::USER_SESSION_DELETED)?;
    session.trees.insert(tree_id, Tree { share, encrypt });
    if let crate::smb2::HeaderId::Sync { tree_id: t, .. } = &mut ctx.hdr.id {
        *t = tree_id;
    }
    let mut share_flags = if share == ShareRef::Ipc { ShareFlags::NO_CACHING } else { ShareFlags::MANUAL_CACHING };
    if encrypt {
        share_flags |= ShareFlags::ENCRYPT_DATA;
    }
    ctx.reply(&TreeConnectResponse {
        share_type: if share == ShareRef::Ipc { ShareType::Pipe } else { ShareType::Disk },
        share_flags,
        capabilities: ShareCapabilities::empty(),
        maximal_access: if read_only { ALL_ACCESS & !WRITE_ACCESS } else { ALL_ACCESS },
    })
}

/// [MS-SMB2] 3.3.5.8.
pub(super) fn tree_disconnect(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let (conn, session, tree) = (ctx.conn, ctx.hdr.session_id, ctx.hdr.tree_id().unwrap_or(0));
    let handles: Vec<u64> = server
        .state
        .opens
        .iter()
        .filter(|(_, o)| o.connection == conn && o.session == session && o.tree == tree)
        .map(|(&k, _)| k)
        .collect();
    handles.into_iter().for_each(|h| _ = server.state.close_open(h));
    if let Some(s) = server.state.session_mut(conn, session) {
        s.trees.remove(&tree);
    }
    ctx.reply(&TreeDisconnectResponse)
}

fn tree_share(server: &MemoryServer, ctx: &Ctx) -> Result<ShareRef, Fail> {
    server.state.tree(ctx).map(|t| t.share).ok_or(Fail::Status(NtStatus::NETWORK_NAME_DELETED))
}

/// Generic access mapping for files ([MS-SMB2] 2.2.13.1.1, [MS-DTYP] 2.4.3).
fn map_generic(desired: u32, maximum: u32) -> u32 {
    let mut a = desired & ALL_ACCESS;
    if desired & access::GENERIC_READ != 0 {
        a |= access::FILE_READ_DATA | access::FILE_READ_ATTRIBUTES | access::FILE_READ_EA | access::READ_CONTROL | access::SYNCHRONIZE;
    }
    if desired & access::GENERIC_WRITE != 0 {
        a |= access::FILE_WRITE_DATA
            | access::FILE_APPEND_DATA
            | access::FILE_WRITE_ATTRIBUTES
            | access::FILE_WRITE_EA
            | access::READ_CONTROL
            | access::SYNCHRONIZE;
    }
    if desired & access::GENERIC_EXECUTE != 0 {
        a |= access::FILE_EXECUTE | access::FILE_READ_ATTRIBUTES | access::READ_CONTROL | access::SYNCHRONIZE;
    }
    if desired & (access::GENERIC_ALL | access::MAXIMUM_ALLOWED) != 0 {
        a |= maximum;
    }
    a
}

/// [MS-FSA] 2.1.5.1.2: sharing check between an existing open and a new one.
fn share_conflict(existing: &FileOpen, desired: u32, shared: u32) -> bool {
    const READ: u32 = access::FILE_READ_DATA | access::FILE_EXECUTE;
    const WRITE: u32 = access::FILE_WRITE_DATA | access::FILE_APPEND_DATA;
    let pairs = [(READ, share_access::READ), (WRITE, share_access::WRITE), (access::DELETE, share_access::DELETE)];
    // [MS-FSA] 2.1.5.1.2.1: opens without data or delete access take no part in sharing checks.
    let data = READ | WRITE | access::DELETE;
    if existing.access & data == 0 || desired & data == 0 {
        return false;
    }
    pairs.iter().any(|&(bits, share)| {
        (existing.access & bits != 0 && shared & share == 0) || (desired & bits != 0 && existing.share_access & share == 0)
    })
}

/// [MS-SMB2] 3.3.5.9 and [MS-FSA] 2.1.5.1.
pub(super) fn create(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: CreateRequest = decode_body(&ctx.raw).map_err(invalid)?;
    if req.impersonation_level > 3 {
        return Err(BAD_IMPERSONATION_LEVEL.into());
    }
    if req.create_options & (opt::OPEN_BY_FILE_ID | opt::RESERVE_OPFILTER) != 0 {
        return Err(NtStatus::NOT_SUPPORTED.into());
    }
    let dir_only = req.create_options & opt::DIRECTORY_FILE != 0;
    let file_only = req.create_options & opt::NON_DIRECTORY_FILE != 0;
    if (dir_only && file_only) || req.create_disposition > disposition::OVERWRITE_IF {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    if dir_only && !matches!(req.create_disposition, disposition::CREATE | disposition::OPEN | disposition::OPEN_IF) {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    if req.desired_access & !VALID_ACCESS != 0 {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    if req.desired_access & access::ACCESS_SYSTEM_SECURITY != 0 {
        return Err(NtStatus::PRIVILEGE_NOT_HELD.into());
    }
    if req.name.starts_with('\\') {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    match tree_share(server, ctx)? {
        ShareRef::Ipc => create_pipe(server, ctx, &req),
        ShareRef::Disk(share) => create_file(server, ctx, &req, share),
    }
}

fn create_pipe(server: &mut MemoryServer, ctx: &mut Ctx, req: &CreateRequest) -> HResult {
    if !req.name.eq_ignore_ascii_case("srvsvc") {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into());
    }
    let rpc = SrvsvcServer::new(share_list(&server.state));
    let id = insert_open(server, ctx, OpenKind::Pipe(PipeOpen { rpc, pending: Vec::new() }));
    let t = now(server);
    ctx.reply(&CreateResponse {
        oplock_level: 0,
        flags: 0,
        create_action: CreateAction::Opened,
        creation_time: t,
        last_access_time: t,
        last_write_time: t,
        change_time: t,
        allocation_size: 4096,
        end_of_file: 0,
        file_attributes: FileAttributes::NORMAL,
        file_id: id,
        contexts: Vec::new(),
    })
}

fn insert_open(server: &mut MemoryServer, ctx: &mut Ctx, kind: OpenKind) -> FileId {
    let volatile = server.state.next_id();
    let persistent = volatile ^ 0x5EED_0000_0000_0000;
    let open = Open { persistent, connection: ctx.conn, session: ctx.hdr.session_id, tree: ctx.hdr.tree_id().unwrap_or(0), kind };
    server.state.opens.insert(volatile, open);
    let id = FileId::new(persistent, volatile);
    ctx.file_out = Some(id);
    id
}

fn create_file(server: &mut MemoryServer, ctx: &mut Ctx, req: &CreateRequest, share: usize) -> HResult {
    let read_only_share = server.state.shares[share].config.read_only;
    let maximum = if read_only_share { ALL_ACCESS & !WRITE_ACCESS } else { ALL_ACCESS };
    let granted = map_generic(req.desired_access, maximum);
    if req.create_options & opt::DELETE_ON_CLOSE != 0 && granted & access::DELETE == 0 {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let components = split_path(&req.name)?;
    let dir_only = req.create_options & opt::DIRECTORY_FILE != 0;
    let file_only = req.create_options & opt::NON_DIRECTORY_FILE != 0;
    let t = now(server);
    let tree = &server.state.shares[share].tree;
    let resolved = tree.resolve(&components)?;
    let disp = req.create_disposition;
    let writes = matches!(disp, disposition::SUPERSEDE | disposition::OVERWRITE | disposition::OVERWRITE_IF | disposition::CREATE);
    // Creating a file needs FILE_ADD_FILE / FILE_ADD_SUBDIRECTORY on the parent, which a read-only share never grants
    // ([MS-SMB2] 3.3.5.9, [MS-FSA] 2.1.5.1.1): OPEN_IF of a missing file is a create as well.
    let creates = resolved.node.is_none() && disp == disposition::OPEN_IF;
    if read_only_share
        && (granted & WRITE_ACCESS != 0
            || (writes && resolved.node.is_none())
            || creates
            || disp != disposition::OPEN && disp != disposition::OPEN_IF)
    {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    let delete_on_close = req.create_options & opt::DELETE_ON_CLOSE != 0;
    let (node, action) = match resolved.node {
        Some(id) => {
            let n = tree.get(id).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            if n.delete_pending {
                return Err(NtStatus::DELETE_PENDING.into());
            }
            if disp == disposition::CREATE {
                return Err(NtStatus::OBJECT_NAME_COLLISION.into());
            }
            if n.is_link() {
                // [MS-SMB2] 3.3.5.9: without FILE_OPEN_REPARSE_POINT the open would follow the link, which the client
                // resolves; with it, the link itself opens, as a file or directory of the kind it presents.
                if req.create_options & opt::OPEN_REPARSE_POINT == 0 {
                    return Err(NtStatus::STOPPED_ON_SYMLINK.into());
                }
                if file_only && n.has_directory_attribute() {
                    return Err(NtStatus::FILE_IS_A_DIRECTORY.into());
                }
                if dir_only && !n.has_directory_attribute() {
                    return Err(NtStatus::NOT_A_DIRECTORY.into());
                }
                if !matches!(disp, disposition::OPEN | disposition::OPEN_IF) {
                    return Err(NtStatus::INVALID_PARAMETER.into());
                }
            } else if n.is_dir() {
                if file_only {
                    return Err(NtStatus::FILE_IS_A_DIRECTORY.into());
                }
                if !matches!(disp, disposition::OPEN | disposition::OPEN_IF) {
                    return Err(NtStatus::INVALID_PARAMETER.into());
                }
                if delete_on_close && (n.has_children() || id == tree.root()) {
                    return Err(if id == tree.root() { NtStatus::ACCESS_DENIED } else { NtStatus::DIRECTORY_NOT_EMPTY }.into());
                }
            } else {
                if dir_only {
                    return Err(NtStatus::NOT_A_DIRECTORY.into());
                }
                if n.attributes.is_readonly() {
                    if delete_on_close {
                        return Err(CANNOT_DELETE.into());
                    }
                    if granted & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) != 0
                        || disp != disposition::OPEN && disp != disposition::OPEN_IF
                    {
                        return Err(NtStatus::ACCESS_DENIED.into());
                    }
                }
            }
            let share_data =
                access::FILE_READ_DATA | access::FILE_EXECUTE | access::FILE_WRITE_DATA | access::FILE_APPEND_DATA | access::DELETE;
            if granted & share_data != 0 && server.state.other_opens(share, id, None).any(|o| share_conflict(o, granted, req.share_access))
            {
                return Err(NtStatus::SHARING_VIOLATION.into());
            }
            let action = match disp {
                disposition::SUPERSEDE => CreateAction::Superseded,
                disposition::OVERWRITE | disposition::OVERWRITE_IF => CreateAction::Overwritten,
                _ => CreateAction::Opened,
            };
            if action != CreateAction::Opened {
                let n = server.state.shares[share].tree.get_mut(id).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
                n.kind = Kind::File(Vec::new());
                n.attributes = settable(req.file_attributes) | FileAttributes::ARCHIVE;
                n.written = t;
                n.changed = t;
            }
            (id, action)
        }
        None => {
            if matches!(disp, disposition::OPEN | disposition::OVERWRITE) {
                return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into());
            }
            if tree.get(resolved.parent).is_some_and(|p| p.delete_pending) {
                return Err(NtStatus::DELETE_PENDING.into());
            }
            let name = resolved.name.ok_or(NtStatus::OBJECT_NAME_INVALID)?;
            let mut attributes = settable(req.file_attributes);
            if !dir_only {
                attributes |= FileAttributes::ARCHIVE;
            }
            let id = server.state.shares[share]
                .tree
                .create(resolved.parent, name, dir_only, attributes, t)
                .ok_or(NtStatus::OBJECT_PATH_NOT_FOUND)?;
            (id, CreateAction::Created)
        }
    };
    let open = FileOpen { share, node, access: granted, share_access: req.share_access, delete_on_close, search: None };
    let file_id = insert_open(server, ctx, OpenKind::File(open));
    let n = server.state.shares[share].tree.get(node).ok_or(NtStatus::INTERNAL_ERROR)?;
    ctx.reply(&CreateResponse {
        oplock_level: 0,
        flags: 0,
        create_action: action,
        creation_time: n.created,
        last_access_time: n.accessed,
        last_write_time: n.written,
        change_time: n.changed,
        allocation_size: n.allocation(),
        end_of_file: n.size(),
        file_attributes: n.attributes(),
        file_id,
        contexts: Vec::new(),
    })
}

/// Attributes a client may set ([MS-FSA] 2.1.5.1: DIRECTORY and NORMAL are not stored).
fn settable(a: FileAttributes) -> FileAttributes {
    let mask = FileAttributes::READONLY
        | FileAttributes::HIDDEN
        | FileAttributes::SYSTEM
        | FileAttributes::ARCHIVE
        | FileAttributes::TEMPORARY
        | FileAttributes::OFFLINE
        | FileAttributes::NOT_CONTENT_INDEXED;
    FileAttributes::from_bits(a.bits() & mask.bits())
}

/// [MS-SMB2] 3.3.5.10.
pub(super) fn close(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: CloseRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let id = ctx.file_id(req.file_id)?;
    server.state.open_mut(ctx, id)?;
    // Attributes are captured before a delete-on-close removes the file.
    let attrs = match &server.state.opens.get(&id.volatile()).map(|o| &o.kind) {
        Some(OpenKind::File(f)) => server.state.shares[f.share]
            .tree
            .get(f.node)
            .map(|n| (n.created, n.accessed, n.written, n.changed, n.allocation(), n.size(), n.attributes())),
        _ => None,
    };
    server.state.close_open(id.volatile());
    let mut resp = CloseResponse {
        flags: 0,
        creation_time: FileTime::ZERO,
        last_access_time: FileTime::ZERO,
        last_write_time: FileTime::ZERO,
        change_time: FileTime::ZERO,
        allocation_size: 0,
        end_of_file: 0,
        file_attributes: FileAttributes::empty(),
    };
    if req.flags & crate::smb2::CLOSE_FLAG_POSTQUERY_ATTRIB != 0 {
        resp.flags = crate::smb2::CLOSE_FLAG_POSTQUERY_ATTRIB;
        if let Some((c, a, w, ch, alloc, eof, attributes)) = attrs {
            (resp.creation_time, resp.last_access_time, resp.last_write_time, resp.change_time) = (c, a, w, ch);
            (resp.allocation_size, resp.end_of_file, resp.file_attributes) = (alloc, eof, attributes);
        }
    }
    ctx.reply(&resp)
}

/// [MS-SMB2] 3.3.5.11.
pub(super) fn flush(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: FlushRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let id = ctx.file_id(req.file_id)?;
    if let OpenKind::File(f) = &server.state.open_mut(ctx, id)?.kind
        && f.access & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) == 0
    {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    ctx.reply(&FlushResponse)
}

/// [MS-SMB2] 3.3.5.12 and [MS-FSA] 2.1.5.2.
pub(super) fn read(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: ReadRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let neg = server.state.negotiated(ctx.conn)?;
    if req.length > neg.max_read {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let id = ctx.file_id(req.file_id)?;
    let (share, node, granted) = match &mut server.state.open_mut(ctx, id)?.kind {
        OpenKind::Pipe(p) => {
            if p.pending.is_empty() {
                return Err(PIPE_EMPTY.into());
            }
            let n = p.pending.len().min(req.length as usize);
            let data: Vec<u8> = p.pending.drain(..n).collect();
            // Message-mode pipe: the rest of the message is still there ([MS-FSCC] 2.1.2.4 / STATUS_BUFFER_OVERFLOW).
            let status = if p.pending.is_empty() { NtStatus::SUCCESS } else { NtStatus::BUFFER_OVERFLOW };
            let remaining = u32::try_from(p.pending.len()).unwrap_or(u32::MAX);
            return ctx.reply_status(status, &ReadResponse { data_remaining: remaining, data });
        }
        OpenKind::File(f) => (f.share, f.node, f.access),
    };
    let n = server.state.shares[share].tree.get(node).ok_or(NtStatus::FILE_CLOSED)?;
    let Kind::File(content) = &n.kind else { return Err(NtStatus::INVALID_DEVICE_REQUEST.into()) };
    if granted & access::FILE_READ_DATA == 0 {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    let size = content.len() as u64;
    if req.offset >= size && !(req.length == 0 && req.offset == size) {
        return Err(NtStatus::END_OF_FILE.into());
    }
    let start = req.offset as usize;
    let end = start.saturating_add(req.length as usize).min(content.len());
    let data = content.get(start..end).unwrap_or_default().to_vec();
    if (data.len() as u64) < u64::from(req.minimum_count) {
        return Err(NtStatus::END_OF_FILE.into());
    }
    ctx.reply(&ReadResponse { data_remaining: 0, data })
}

/// [MS-SMB2] 3.3.5.13 and [MS-FSA] 2.1.5.3.
pub(super) fn write(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: WriteRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let neg = server.state.negotiated(ctx.conn)?;
    if req.data.len() > neg.max_write as usize {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let id = ctx.file_id(req.file_id)?;
    let count = u32::try_from(req.data.len()).map_err(invalid)?;
    let (share, node, granted) = match &mut server.state.open_mut(ctx, id)?.kind {
        OpenKind::Pipe(p) => {
            let out = p.rpc.handle(&req.data).map_err(invalid)?;
            p.pending.extend_from_slice(&out);
            return ctx.reply(&WriteResponse { count, remaining: 0 });
        }
        OpenKind::File(f) => (f.share, f.node, f.access),
    };
    let t = now(server);
    let n = server.state.shares[share].tree.get_mut(node).ok_or(NtStatus::FILE_CLOSED)?;
    let size = n.size();
    let Kind::File(content) = &mut n.kind else { return Err(NtStatus::INVALID_DEVICE_REQUEST.into()) };
    // FILE_WRITE_TO_END_OF_FILE (offset all ones) appends; append-only access may only append.
    let offset = if req.offset == u64::MAX { size } else { req.offset };
    let allowed = granted & access::FILE_WRITE_DATA != 0 || (granted & access::FILE_APPEND_DATA != 0 && offset == size);
    if !allowed {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    let end = offset.checked_add(req.data.len() as u64).filter(|&e| e <= MAX_FILE_SIZE).ok_or(NtStatus::DISK_FULL)?;
    if !req.data.is_empty() {
        if content.len() < end as usize {
            content.resize(end as usize, 0);
        }
        content[offset as usize..end as usize].copy_from_slice(&req.data);
        n.written = t;
        n.changed = t;
    }
    ctx.reply(&WriteResponse { count, remaining: 0 })
}

/// Fixed size of a directory information class entry ([MS-FSCC] 2.4).
fn directory_fixed_len(class: u8) -> Option<usize> {
    Some(match class {
        directory_class::FILE_DIRECTORY_INFORMATION => 64,
        directory_class::FILE_FULL_DIRECTORY_INFORMATION => 68,
        directory_class::FILE_BOTH_DIRECTORY_INFORMATION => 94,
        directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION => 104,
        directory_class::FILE_ID_FULL_DIRECTORY_INFORMATION => 80,
        _ => return None,
    })
}

fn entry(tree: &FsTree, id: NodeId, name: &str) -> Option<DirectoryEntry> {
    let n = tree.get(id)?;
    let mut e = DirectoryEntry::new(name);
    e.attributes = n.attributes();
    e.size = n.size();
    e.allocation_size = n.allocation();
    (e.created, e.accessed, e.written, e.changed) = (n.created, n.accessed, n.written, n.changed);
    e.file_id = id;
    if n.is_link() {
        // [MS-FSCC] 2.4.10: EaSize carries the reparse tag; IO_REPARSE_TAG_SYMLINK ([MS-FSCC] 2.1.2.1).
        e.ea_size = 0xA000_000C;
    }
    Some(e)
}

/// [MS-SMB2] 3.3.5.18 and [MS-FSA] 2.1.5.6.3.
pub(super) fn query_directory(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: QueryDirectoryRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let neg = server.state.negotiated(ctx.conn)?;
    let id = ctx.file_id(req.file_id)?;
    if req.output_buffer_length > neg.max_transact {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let (share, node, granted) = match &server.state.open_mut(ctx, id)?.kind {
        OpenKind::File(f) => (f.share, f.node, f.access),
        OpenKind::Pipe(_) => return Err(NtStatus::INVALID_PARAMETER.into()),
    };
    if !server.state.shares[share].tree.get(node).is_some_and(super::fs::Node::is_dir) {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    if granted & access::FILE_LIST_DIRECTORY == 0 {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    let fixed = directory_fixed_len(req.file_information_class).ok_or(NtStatus::INVALID_INFO_CLASS)?;
    // [MS-SMB2] 3.3.5.18: SMB2_REOPEN restarts the enumeration with the new pattern; RESTART_SCANS alone rewinds it
    // but keeps Open.EnumerationSearchPattern from the first query, as Windows does ([MS-FSA] 2.1.5.6.3 only takes
    // FileNamePattern when the open has no QueryPattern yet).
    let reopen = req.flags & query_directory_flags::REOPEN != 0;
    let restart = reopen || req.flags & query_directory_flags::RESTART_SCANS != 0;
    let tree = &server.state.shares[share].tree;
    let snapshot = |pattern: &str| {
        let pattern = if pattern.is_empty() { "*" } else { pattern };
        let parent = tree.get(node).and_then(|n| n.parent).unwrap_or(node);
        let dots = [(node, "."), (parent, "..")].into_iter().filter_map(|(id, name)| entry(tree, id, name));
        let children = tree.children(node).into_iter().filter_map(|c| entry(tree, c, &tree.get(c)?.name));
        let entries = dots.chain(children).filter(|e| matches(pattern, &e.name)).collect();
        Search { pattern: pattern.to_owned(), entries, next: 0, returned_any: false }
    };
    let Some(OpenKind::File(f)) = server.state.opens.get_mut(&id.volatile()).map(|o| &mut o.kind) else {
        return Err(NtStatus::FILE_CLOSED.into());
    };
    match &f.search {
        Some(old) if !reopen => {
            if restart {
                f.search = Some(snapshot(&old.pattern.clone()));
            }
        }
        _ => f.search = Some(snapshot(&req.pattern)),
    }
    let search = f.search.as_mut().ok_or(NtStatus::INTERNAL_ERROR)?;
    if search.next >= search.entries.len() {
        // [MS-FSA] 2.1.5.6.3: no match at all on the first query is STATUS_NO_SUCH_FILE.
        return Err(if search.returned_any { NtStatus::NO_MORE_FILES } else { NtStatus::NO_SUCH_FILE }.into());
    }
    if (req.output_buffer_length as usize) < fixed {
        return Err(NtStatus::INFO_LENGTH_MISMATCH.into());
    }
    let single = req.flags & query_directory_flags::RETURN_SINGLE_ENTRY != 0;
    let end = if single { search.next + 1 } else { search.entries.len() };
    let (output, n) = encode_directory(req.file_information_class, &search.entries[search.next..end], req.output_buffer_length as usize)
        .map_err(|_| NtStatus::INVALID_INFO_CLASS)?;
    if n == 0 {
        return Err(NtStatus::BUFFER_OVERFLOW.into());
    }
    search.next += n;
    search.returned_any = true;
    ctx.reply(&QueryDirectoryResponse { output })
}

/// Everything QUERY_INFO and SET_INFO need about the target of an open.
struct Target {
    share: usize,
    node: NodeId,
    access: u32,
}

fn file_target(server: &mut MemoryServer, ctx: &mut Ctx, id: FileId) -> Result<Option<Target>, Fail> {
    let id = ctx.file_id(id)?;
    Ok(match &server.state.open_mut(ctx, id)?.kind {
        OpenKind::File(f) => Some(Target { share: f.share, node: f.node, access: f.access }),
        OpenKind::Pipe(_) => None,
    })
}

fn basic(n: &super::fs::Node) -> Writer {
    let mut w = Writer::new();
    w.u64(n.created.raw()).u64(n.accessed.raw()).u64(n.written.raw()).u64(n.changed.raw()).u32(n.attributes().bits()).u32(0);
    w
}

fn standard(n: &super::fs::Node) -> Writer {
    let mut w = Writer::new();
    w.u64(n.allocation()).u64(n.size()).u32(1).u8(n.delete_pending.into()).u8(n.has_directory_attribute().into()).u16(0);
    w
}

/// FileFsVolume/Size/Device/Attribute/FullSize/SectorSize ([MS-FSCC] 2.5) for a 1 TiB volume.
fn fs_info(class: u8, used: u64) -> Result<(Vec<u8>, usize), Fail> {
    const UNIT: u64 = 4096;
    const TOTAL: u64 = (1 << 40) / UNIT;
    let free = TOTAL.saturating_sub(used.div_ceil(UNIT));
    let mut w = Writer::new();
    let fixed = match class {
        1 => {
            let label = utf16le("MEMORY");
            w.u64(0).u32(0x5349_4D53).u32(label.len() as u32).u8(0).u8(0).bytes(&label);
            18
        }
        3 => {
            w.u64(TOTAL).u64(free).u32(8).u32(512);
            24
        }
        4 => {
            w.u32(7).u32(0); // FILE_DEVICE_DISK
            8
        }
        5 => {
            let name = utf16le("NTFS");
            // FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
            w.u32(0x0000_0006).u32(255).u32(name.len() as u32).bytes(&name);
            12
        }
        7 => {
            w.u64(TOTAL).u64(free).u64(free).u32(8).u32(512);
            32
        }
        11 => {
            w.u32(512).u32(512).u32(512).u32(512).u32(0).u32(0).u32(0);
            28
        }
        _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
    };
    Ok((w.into_vec(), fixed))
}

/// [MS-SMB2] 3.3.5.20 and [MS-FSA] 2.1.5.11 / 2.1.5.12.
pub(super) fn query_info(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: QueryInfoRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let neg = server.state.negotiated(ctx.conn)?;
    if req.output_buffer_length > neg.max_transact || req.input.len() > neg.max_transact as usize {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let target = file_target(server, ctx, req.file_id)?;
    let (data, fixed) = match (req.info_type, target) {
        (info_type::FILE, Some(t)) => file_info(server, &t, req.file_info_class)?,
        (info_type::FILE, None) => match req.file_info_class {
            // A named pipe: FileStandardInformation only.
            5 => {
                let mut w = Writer::new();
                w.u64(4096).u64(0).u32(1).u8(0).u8(0).u16(0);
                (w.into_vec(), 24)
            }
            _ => return Err(NtStatus::NOT_SUPPORTED.into()),
        },
        (info_type::FILESYSTEM, Some(t)) => {
            let used = total_size(&server.state.shares[t.share].tree);
            fs_info(req.file_info_class, used)?
        }
        (info_type::SECURITY, Some(t)) => {
            if t.access & access::READ_CONTROL == 0 {
                return Err(NtStatus::ACCESS_DENIED.into());
            }
            // A self-relative security descriptor with a NULL DACL ([MS-DTYP] 2.4.6): SE_SELF_RELATIVE | SE_DACL_PRESENT.
            let mut w = Writer::new();
            w.u8(1).u8(0).u16(0x8004).u32(0).u32(0).u32(0).u32(0);
            (w.into_vec(), 20)
        }
        (info_type::FILESYSTEM | info_type::SECURITY | info_type::QUOTA, _) => return Err(NtStatus::NOT_SUPPORTED.into()),
        _ => return Err(NtStatus::INVALID_PARAMETER.into()),
    };
    let limit = req.output_buffer_length as usize;
    if limit < fixed {
        return Err(NtStatus::INFO_LENGTH_MISMATCH.into());
    }
    if data.len() > limit {
        return ctx.reply_status(NtStatus::BUFFER_OVERFLOW, &QueryInfoResponse { output: data[..limit].to_vec() });
    }
    ctx.reply(&QueryInfoResponse { output: data })
}

fn total_size(tree: &FsTree) -> u64 {
    let mut total = 0;
    let mut stack = vec![tree.root()];
    while let Some(id) = stack.pop() {
        total += tree.get(id).map_or(0, super::fs::Node::size);
        stack.extend(tree.children(id));
    }
    total
}

/// File information classes ([MS-FSCC] 2.4) and the size of their fixed part.
fn file_info(server: &MemoryServer, t: &Target, class: u8) -> Result<(Vec<u8>, usize), Fail> {
    let tree = &server.state.shares[t.share].tree;
    let n = tree.get(t.node).ok_or(NtStatus::FILE_CLOSED)?;
    let need = |bits: u32| if t.access & bits == 0 { Err(Fail::Status(NtStatus::ACCESS_DENIED)) } else { Ok(()) };
    let mut w = Writer::new();
    let fixed = match class {
        4 => {
            need(access::FILE_READ_ATTRIBUTES)?;
            w = basic(n);
            40
        }
        5 => {
            w = standard(n);
            24
        }
        6 => {
            w.u64(t.node);
            8
        }
        7 => {
            w.u32(0);
            4
        }
        8 => {
            w.u32(t.access);
            4
        }
        9 => {
            let name = utf16le(&tree.path_of(t.node));
            w.u32(name.len() as u32).bytes(&name);
            4
        }
        14 => {
            w.u64(0);
            8
        }
        16 | 17 => {
            w.u32(0);
            4
        }
        18 => {
            need(access::FILE_READ_ATTRIBUTES)?;
            let name = utf16le(&tree.path_of(t.node));
            w.bytes(basic(n).as_slice()).bytes(standard(n).as_slice());
            w.u64(t.node).u32(0).u32(t.access).u64(0).u32(0).u32(0).u32(name.len() as u32).bytes(&name);
            100
        }
        22 => {
            if !n.has_directory_attribute() {
                let name = utf16le("::$DATA");
                w.u32(0).u32(name.len() as u32).u64(n.size()).u64(n.allocation()).bytes(&name);
            }
            0
        }
        34 => {
            need(access::FILE_READ_ATTRIBUTES)?;
            w.u64(n.created.raw()).u64(n.accessed.raw()).u64(n.written.raw()).u64(n.changed.raw());
            w.u64(n.allocation()).u64(n.size()).u32(n.attributes().bits()).u32(0);
            56
        }
        35 => {
            need(access::FILE_READ_ATTRIBUTES)?;
            w.u32(n.attributes().bits()).u32(0);
            8
        }
        _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
    };
    Ok((w.into_vec(), fixed))
}

/// [MS-SMB2] 3.3.5.21 and [MS-FSA] 2.1.5.14.
pub(super) fn set_info(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: SetInfoRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let neg = server.state.negotiated(ctx.conn)?;
    if req.buffer.len() > neg.max_transact as usize {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let handle = ctx.file_id(req.file_id)?;
    let target = file_target(server, ctx, req.file_id)?;
    match (req.info_type, target) {
        (info_type::FILE, Some(t)) => set_file_info(server, &t, handle.volatile(), req.file_info_class, &req.buffer)?,
        (info_type::FILE | info_type::FILESYSTEM | info_type::SECURITY | info_type::QUOTA, _) => {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        _ => return Err(NtStatus::INVALID_PARAMETER.into()),
    }
    ctx.reply(&SetInfoResponse)
}

fn set_file_info(server: &mut MemoryServer, t: &Target, handle: u64, class: u8, buf: &[u8]) -> Result<(), Fail> {
    let need = |bits: u32| if t.access & bits == 0 { Err(Fail::Status(NtStatus::ACCESS_DENIED)) } else { Ok(()) };
    let short = |n: usize| if buf.len() < n { Err(Fail::Status(NtStatus::INFO_LENGTH_MISMATCH)) } else { Ok(()) };
    let stamp = now(server);
    let tree = &mut server.state.shares[t.share].tree;
    let root = tree.root();
    let n = tree.get_mut(t.node).ok_or(NtStatus::FILE_CLOSED)?;
    let u64_at = |at: usize| buf.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])));
    match class {
        // FileBasicInformation: 0 and -1 leave a time unchanged; a zero attribute value leaves the attributes.
        4 => {
            short(40)?;
            need(access::FILE_WRITE_ATTRIBUTES)?;
            let attributes = FileAttributes::from_bits(buf.get(32..36).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])));
            if attributes.is_directory() && !n.has_directory_attribute() {
                return Err(NtStatus::INVALID_PARAMETER.into());
            }
            let times = [&mut n.created, &mut n.accessed, &mut n.written, &mut n.changed];
            for (i, field) in times.into_iter().enumerate() {
                let v = u64_at(8 * i);
                if v != 0 && v < u64::MAX - 1 {
                    *field = FileTime::from_raw(v);
                }
            }
            if !attributes.is_empty() {
                n.attributes = settable(attributes);
            }
        }
        // FileEndOfFileInformation, FileAllocationInformation.
        0x14 | 0x13 => {
            short(8)?;
            need(access::FILE_WRITE_DATA)?;
            let size = u64_at(0);
            let Kind::File(content) = &mut n.kind else { return Err(NtStatus::INVALID_PARAMETER.into()) };
            if size > MAX_FILE_SIZE {
                return Err(NtStatus::DISK_FULL.into());
            }
            if class == 0x14 || size < content.len() as u64 {
                content.resize(size as usize, 0);
                n.written = stamp;
                n.changed = stamp;
            }
        }
        // FileDispositionInformation.
        0x0D => {
            short(1)?;
            need(access::DELETE)?;
            let delete = buf[0] != 0;
            if delete {
                if t.node == root {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                if n.attributes.is_readonly() {
                    return Err(CANNOT_DELETE.into());
                }
                if n.has_children() {
                    return Err(NtStatus::DIRECTORY_NOT_EMPTY.into());
                }
            }
            n.delete_pending = delete;
        }
        0x0A => {
            short(20)?;
            need(access::DELETE)?;
            rename(server, t, handle, buf)?;
        }
        _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
    }
    Ok(())
}

/// FileRenameInformation ([MS-SMB2] 3.3.5.21.1, [MS-FSA] 2.1.5.14.11).
fn rename(server: &mut MemoryServer, t: &Target, handle: u64, buf: &[u8]) -> Result<(), Fail> {
    use crate::smb2::InfoClass;
    let info = crate::smb2::FileRenameInformation::decode(buf).map_err(invalid)?;
    let name = info.file_name.strip_prefix('\\').unwrap_or(&info.file_name);
    if name.is_empty() {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let components = split_path(name)?;
    let state = &server.state;
    let tree = &state.shares[t.share].tree;
    if t.node == tree.root() {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    let target = tree.resolve(&components)?;
    let new_name = target.name.ok_or(NtStatus::OBJECT_NAME_INVALID)?;
    if tree.get(target.parent).is_some_and(|p| p.delete_pending) {
        return Err(NtStatus::DELETE_PENDING.into());
    }
    if tree.is_ancestor(t.node, target.parent) {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    // A directory with open handles below it cannot move.
    let open_below = state.opens.iter().any(|(&k, o)| {
        k != handle && matches!(&o.kind, OpenKind::File(f) if f.share == t.share && f.node != t.node && tree.is_ancestor(t.node, f.node))
    });
    if open_below {
        return Err(NtStatus::ACCESS_DENIED.into());
    }
    let mut remove = None;
    if let Some(existing) = target.node.filter(|&e| e != t.node) {
        if !info.replace_if_exists {
            return Err(NtStatus::OBJECT_NAME_COLLISION.into());
        }
        let e = tree.get(existing).ok_or(NtStatus::INTERNAL_ERROR)?;
        if e.has_directory_attribute() || e.attributes.is_readonly() || state.other_opens(t.share, existing, None).next().is_some() {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        remove = Some(existing);
    }
    let stamp = now(server);
    let tree = &mut server.state.shares[t.share].tree;
    if let Some(existing) = remove {
        tree.remove(existing);
    }
    tree.rename(t.node, target.parent, new_name);
    if let Some(n) = tree.get_mut(t.node) {
        n.changed = stamp;
    }
    Ok(())
}

/// [MS-SMB2] 3.3.5.15.
pub(super) fn ioctl(server: &mut MemoryServer, ctx: &mut Ctx) -> HResult {
    let req: IoctlRequest = decode_body(&ctx.raw).map_err(invalid)?;
    let neg = server.state.negotiated(ctx.conn)?;
    if req.flags != crate::smb2::IOCTL_IS_FSCTL {
        return Err(NtStatus::NOT_SUPPORTED.into());
    }
    if req.input.len() > neg.max_transact as usize
        || req.max_output_response > neg.max_transact
        || req.max_input_response > neg.max_transact
    {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }
    match req.ctl_code {
        crate::smb2::FSCTL_VALIDATE_NEGOTIATE_INFO => validate_negotiate(server, ctx, &req),
        crate::smb2::FSCTL_PIPE_TRANSCEIVE => {
            let id = ctx.file_id(req.file_id)?;
            let OpenKind::Pipe(p) = &mut server.state.open_mut(ctx, id)?.kind else {
                return Err(NtStatus::INVALID_DEVICE_REQUEST.into());
            };
            if !p.pending.is_empty() {
                return Err(PIPE_BUSY.into());
            }
            let out = p.rpc.handle(&req.input).map_err(invalid)?;
            let n = out.len().min(req.max_output_response as usize);
            p.pending = out[n..].to_vec();
            let status = if p.pending.is_empty() { NtStatus::SUCCESS } else { NtStatus::BUFFER_OVERFLOW };
            let resp = IoctlResponse { ctl_code: req.ctl_code, file_id: id, input: Vec::new(), output: out[..n].to_vec() };
            ctx.reply_status(status, &resp)
        }
        FSCTL_DFS_GET_REFERRALS | FSCTL_DFS_GET_REFERRALS_EX => Err(NtStatus::FS_DRIVER_REQUIRED.into()),
        _ => Err(NtStatus::INVALID_DEVICE_REQUEST.into()),
    }
}

/// [MS-SMB2] 3.3.5.15.12: every mismatch terminates the connection.
fn validate_negotiate(server: &mut MemoryServer, ctx: &mut Ctx, req: &IoctlRequest) -> HResult {
    let conn = server.state.conn(ctx.conn)?;
    let neg = conn.negotiated.ok_or(Fail::Disconnect)?;
    if neg.dialect == crate::Dialect::Smb311 || (req.max_output_response as usize) < 24 {
        return Err(Fail::Disconnect);
    }
    let info = ValidateNegotiateInfoRequest::decode(&req.input).map_err(|_| Fail::Disconnect)?;
    let implemented = &server.cfg.dialects;
    let common = implemented.iter().copied().filter(|d| info.dialects.contains(&d.revision())).max();
    let dialects_ok = if implemented.contains(&crate::Dialect::Smb311) { info.dialects == conn.client_dialects } else { true };
    if !dialects_ok
        || common != Some(neg.dialect)
        || info.guid != conn.client_guid
        || info.security_mode != conn.client_security_mode
        || info.capabilities != conn.client_caps
    {
        return Err(Fail::Disconnect);
    }
    let output = ValidateNegotiateInfoResponse {
        capabilities: neg.server_caps,
        guid: server.cfg.server_guid,
        security_mode: neg.security_mode,
        dialect: neg.dialect.revision(),
    }
    .encode();
    ctx.reply(&IoctlResponse { ctl_code: req.ctl_code, file_id: FileId::ANY, input: Vec::new(), output })
}
