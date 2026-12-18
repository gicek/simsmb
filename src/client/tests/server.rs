//! A small scripted SMB server for the client unit tests. It implements just enough of the server side (with the
//! crate's own server-side codecs) to run every client operation, and lets a test rewrite or inject responses
//! before they are signed or encrypted.

use crate::auth::ntlm::{NtlmServer, ServerTargetInfo};
use crate::auth::{ServerAuthenticator, ServerStep};
use crate::crypto::{
    Cipher, NonceSequence, PreauthHash, Role, SessionKeys, SigningAlgorithm, TRANSFORM_PROTOCOL_ID, decrypt, encrypt, sign, verify,
};
use crate::rpc::{Share, SrvsvcServer};
use crate::smb2::*;
use crate::{Command, Credentials, Dialect, Error, FixedEnvironment, NtStatus, Result};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

pub(super) const USER: &str = "alice";
pub(super) const PASSWORD: &str = "correct horse";
pub(super) const SERVER: &str = "server";
pub(super) const SESSION_ID: u64 = 0x0000_4000_0000_0041;

/// How a response leaves the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protect {
    /// Encrypt or sign as the session and tree require.
    Auto,
    /// Send as is.
    Plain,
    /// Sign (even when encryption would be required).
    Sign,
    /// Sign, then flip a signature bit.
    CorruptSignature,
    /// Encrypt.
    Encrypt,
}

#[derive(Clone, Debug)]
pub(super) struct Out {
    pub(super) plain: Vec<u8>,
    pub(super) protect: Protect,
}

impl Out {
    pub(super) fn auto(plain: Vec<u8>) -> Self {
        Self { plain, protect: Protect::Auto }
    }
}

pub(super) type Hook = Box<dyn FnMut(&Header, &mut Vec<Out>) + Send>;

/// Server behaviour.
#[derive(Clone, Debug)]
pub(super) struct Config {
    pub(super) dialects: Vec<Dialect>,
    pub(super) ciphers: Vec<Cipher>,
    pub(super) signing: Vec<SigningAlgorithm>,
    pub(super) large_mtu: bool,
    pub(super) max_io: u32,
    pub(super) session_encrypt: bool,
    pub(super) guest: bool,
    /// Credits granted per response (None: echo the client's CreditRequest).
    pub(super) grant: Option<u16>,
    /// Status for FSCTL_VALIDATE_NEGOTIATE_INFO, or None to answer normally.
    pub(super) vneg_status: Option<NtStatus>,
    pub(super) shares: Vec<Share>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dialects: Dialect::ALL.to_vec(),
            ciphers: vec![Cipher::Aes128Gcm, Cipher::Aes128Ccm, Cipher::Aes256Gcm, Cipher::Aes256Ccm],
            signing: vec![SigningAlgorithm::AesGmac, SigningAlgorithm::AesCmac, SigningAlgorithm::HmacSha256],
            large_mtu: true,
            max_io: 8 << 20,
            session_encrypt: false,
            guest: false,
            grant: None,
            vneg_status: None,
            shares: vec![
                Share::new("public", 0, "public share"),
                Share::new("secure", 0, "encrypted share"),
                Share::new("IPC$", 0x8000_0003, "IPC Service"),
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Logged {
    pub(super) header: Header,
    pub(super) encrypted: bool,
    pub(super) signed_ok: bool,
}

#[derive(Debug)]
struct Node {
    dir: bool,
    data: Vec<u8>,
}

#[derive(Debug)]
struct OpenFile {
    path: String,
    pipe: Option<SrvsvcServer>,
    pipe_out: Vec<u8>,
    cursor: Option<usize>,
    delete: bool,
}

pub(super) struct Server {
    pub(super) cfg: Config,
    pub(super) hook: Option<Hook>,
    pub(super) log: Vec<Logged>,
    env: FixedEnvironment,
    auth: Option<ServerAuthenticator>,
    conn_hash: PreauthHash,
    session_hash: PreauthHash,
    dialect: Option<Dialect>,
    cipher: Option<Cipher>,
    signing: SigningAlgorithm,
    capabilities: Capabilities,
    keys: Option<SessionKeys>,
    nonces: Option<NonceSequence>,
    established: bool,
    trees: BTreeMap<u32, (String, bool)>,
    next_tree: u32,
    files: BTreeMap<String, Node>,
    opens: BTreeMap<u64, OpenFile>,
    next_file: u64,
    pub(super) vneg_request: Option<ValidateNegotiateInfoRequest>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

impl Server {
    pub(super) fn new(cfg: Config) -> Self {
        let mut files = BTreeMap::new();
        files.insert(String::new(), Node { dir: true, data: Vec::new() });
        Self {
            cfg,
            hook: None,
            log: Vec::new(),
            env: FixedEnvironment::new(99, now()),
            auth: None,
            conn_hash: PreauthHash::new(),
            session_hash: PreauthHash::new(),
            dialect: None,
            cipher: None,
            signing: SigningAlgorithm::HmacSha256,
            capabilities: Capabilities::empty(),
            keys: None,
            nonces: None,
            established: false,
            trees: BTreeMap::new(),
            next_tree: 1,
            files,
            opens: BTreeMap::new(),
            next_file: 1,
            vneg_request: None,
        }
    }

    pub(super) fn file(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).filter(|n| !n.dir).map(|n| n.data.as_slice())
    }

    pub(super) fn put_file(&mut self, path: &str, data: &[u8]) {
        self.files.insert(path.into(), Node { dir: false, data: data.to_vec() });
    }

    pub(super) fn put_dir(&mut self, path: &str) {
        self.files.insert(path.into(), Node { dir: true, data: Vec::new() });
    }

    /// Process one client message and return the wire messages to deliver.
    pub(super) fn handle(&mut self, wire: &[u8]) -> Result<Vec<Vec<u8>>> {
        let (plain, encrypted) = if wire.starts_with(&TRANSFORM_PROTOCOL_ID) {
            let key = self.keys.as_ref().and_then(|k| k.opening_key(Role::Server)).ok_or(Error::Security("no key"))?;
            (decrypt(key, wire, SESSION_ID)?, true)
        } else {
            (wire.to_vec(), false)
        };
        let header = Header::decode(&plain)?;
        let signed_ok = match &self.keys {
            Some(keys) if header.flags.contains(HeaderFlags::SIGNED) => {
                verify(self.signing, keys.signing_key(), &plain, Role::Client, false).is_ok()
            }
            _ => false,
        };
        self.log.push(Logged { header: header.clone(), encrypted, signed_ok });
        let mut outs = self.dispatch(&header, &plain)?;
        if let Some(hook) = self.hook.as_mut() {
            hook(&header, &mut outs);
        }
        let mut wires = Vec::new();
        for out in outs {
            let tree_encrypt = header.tree_id().and_then(|t| self.trees.get(&t)).is_some_and(|t| t.1);
            let protect = match out.protect {
                Protect::Auto if !self.established && header.command != Command::SessionSetup => Protect::Plain,
                Protect::Auto if header.command == Command::SessionSetup => {
                    let status = Header::decode(&out.plain)?.status;
                    if status == NtStatus::SUCCESS { Protect::Sign } else { Protect::Plain }
                }
                Protect::Auto if encrypted || self.cfg.session_encrypt || tree_encrypt => Protect::Encrypt,
                Protect::Auto => Protect::Sign,
                other => other,
            };
            let mut message = out.plain;
            let wire = match protect {
                Protect::Plain | Protect::Auto => message,
                Protect::Sign | Protect::CorruptSignature => {
                    let keys = self.keys.as_ref().ok_or(Error::Security("no key"))?;
                    sign(self.signing, keys.signing_key(), &mut message, Role::Server, false)?;
                    if protect == Protect::CorruptSignature {
                        message[50] ^= 1;
                    }
                    message
                }
                Protect::Encrypt => {
                    let keys = self.keys.as_ref().ok_or(Error::Security("no key"))?;
                    let nonce = self.nonces.as_mut().ok_or(Error::Security("no nonces"))?.next()?;
                    encrypt(keys.sealing_key(Role::Server).ok_or(Error::Security("no key"))?, &nonce, SESSION_ID, &message)?
                }
            };
            match header.command {
                Command::Negotiate => {
                    self.conn_hash.update(&plain);
                    self.conn_hash.update(&wire);
                }
                Command::SessionSetup if Header::decode(&wire).is_ok_and(|h| h.status == NtStatus::MORE_PROCESSING_REQUIRED) => {
                    self.session_hash.update(&wire);
                }
                _ => {}
            }
            wires.push(wire);
        }
        Ok(wires)
    }

    fn header(&self, req: &Header, status: NtStatus) -> Header {
        let mut h = req.clone();
        h.status = status;
        h.flags = HeaderFlags::SERVER_TO_REDIR;
        h.signature = [0; 16];
        h.credits = self.cfg.grant.unwrap_or(req.credits.max(1));
        h
    }

    pub(super) fn ok<M: Message>(&self, req: &Header, body: &M) -> Vec<Out> {
        self.with_status(req, NtStatus::SUCCESS, body)
    }

    fn with_status<M: Message>(&self, req: &Header, status: NtStatus, body: &M) -> Vec<Out> {
        vec![Out::auto(encode_message(&self.header(req, status), body).expect("encode"))]
    }

    pub(super) fn error(&self, req: &Header, status: NtStatus) -> Vec<Out> {
        vec![Out::auto(ErrorResponse::default().encode(&self.header(req, status)).expect("encode"))]
    }

    fn dispatch(&mut self, h: &Header, msg: &[u8]) -> Result<Vec<Out>> {
        Ok(match h.command {
            Command::Negotiate => self.negotiate(h, msg)?,
            Command::SessionSetup => self.session_setup(h, msg)?,
            Command::Logoff => self.ok(h, &LogoffResponse),
            Command::Echo => self.ok(h, &EchoResponse),
            Command::TreeConnect => {
                let req: TreeConnectRequest = decode_body(msg)?;
                let share = req.path.rsplit('\\').next().unwrap_or_default().to_owned();
                let (share_type, encrypt) = match share.as_str() {
                    "public" => (ShareType::Disk, false),
                    "secure" => (ShareType::Disk, true),
                    "IPC$" => (ShareType::Pipe, false),
                    _ => return Ok(self.error(h, NtStatus::BAD_NETWORK_NAME)),
                };
                let id = self.next_tree;
                self.next_tree += 1;
                self.trees.insert(id, (share, encrypt));
                let mut header = self.header(h, NtStatus::SUCCESS);
                header.id = HeaderId::Sync { reserved: 0, tree_id: id };
                let flags = if encrypt { ShareFlags::ENCRYPT_DATA } else { ShareFlags::empty() };
                let body = TreeConnectResponse {
                    share_type,
                    share_flags: flags,
                    capabilities: ShareCapabilities::empty(),
                    maximal_access: 0x001F_01FF,
                };
                vec![Out::auto(encode_message(&header, &body)?)]
            }
            Command::TreeDisconnect => {
                self.trees.remove(&h.tree_id().unwrap_or(0));
                self.ok(h, &TreeDisconnectResponse)
            }
            Command::Create => self.create(h, msg)?,
            Command::Close => {
                let req: CloseRequest = decode_body(msg)?;
                let Some(open) = self.opens.remove(&req.file_id.volatile()) else { return Ok(self.error(h, NtStatus::FILE_CLOSED)) };
                let size = self.files.get(&open.path).map_or(0, |n| n.data.len() as u64);
                let attributes = self.attributes(&open.path);
                if open.delete {
                    self.files.remove(&open.path);
                }
                let body = CloseResponse {
                    flags: CLOSE_FLAG_POSTQUERY_ATTRIB,
                    creation_time: FileTime::from_raw(1),
                    last_access_time: FileTime::from_raw(2),
                    last_write_time: FileTime::from_raw(3),
                    change_time: FileTime::from_raw(4),
                    allocation_size: size,
                    end_of_file: size,
                    file_attributes: attributes,
                };
                self.ok(h, &body)
            }
            Command::Flush => self.ok(h, &FlushResponse),
            Command::Read => {
                let req: ReadRequest = decode_body(msg)?;
                let Some(open) = self.opens.get_mut(&req.file_id.volatile()) else { return Ok(self.error(h, NtStatus::FILE_CLOSED)) };
                if open.pipe.is_some() {
                    let n = open.pipe_out.len().min(req.length as usize);
                    let data: Vec<u8> = open.pipe_out.drain(..n).collect();
                    let status = if open.pipe_out.is_empty() { NtStatus::SUCCESS } else { NtStatus::BUFFER_OVERFLOW };
                    return Ok(self.with_status(h, status, &ReadResponse { data_remaining: 0, data }));
                }
                let data = &self.files[&open.path].data;
                let start = usize::try_from(req.offset).unwrap_or(usize::MAX);
                if start >= data.len() {
                    return Ok(self.error(h, NtStatus::END_OF_FILE));
                }
                let end = start.saturating_add(req.length as usize).min(data.len());
                let data = data[start..end].to_vec();
                self.ok(h, &ReadResponse { data_remaining: 0, data })
            }
            Command::Write => {
                let req: WriteRequest = decode_body(msg)?;
                let Some(open) = self.opens.get_mut(&req.file_id.volatile()) else { return Ok(self.error(h, NtStatus::FILE_CLOSED)) };
                if let Some(pipe) = open.pipe.as_mut() {
                    let out = pipe.handle(&req.data)?;
                    open.pipe_out.extend(out);
                } else {
                    let node = self.files.get_mut(&open.path).ok_or(Error::Malformed("gone"))?;
                    let start = req.offset as usize;
                    if node.data.len() < start + req.data.len() {
                        node.data.resize(start + req.data.len(), 0);
                    }
                    node.data[start..start + req.data.len()].copy_from_slice(&req.data);
                }
                self.ok(h, &WriteResponse { count: req.data.len() as u32, remaining: 0 })
            }
            Command::Ioctl => self.ioctl(h, msg)?,
            Command::QueryDirectory => self.query_directory(h, msg)?,
            Command::QueryInfo => {
                let req: QueryInfoRequest = decode_body(msg)?;
                let Some(open) = self.opens.get(&req.file_id.volatile()) else { return Ok(self.error(h, NtStatus::FILE_CLOSED)) };
                let size = self.files.get(&open.path).map_or(0, |n| n.data.len() as u64);
                let info = FileNetworkOpenInformation {
                    creation_time: FileTime::from_raw(10),
                    last_access_time: FileTime::from_raw(11),
                    last_write_time: FileTime::from_raw(12),
                    change_time: FileTime::from_raw(13),
                    allocation_size: size.next_multiple_of(4096),
                    end_of_file: size,
                    file_attributes: self.attributes(&open.path),
                };
                self.ok(h, &QueryInfoResponse { output: info.encode()? })
            }
            Command::SetInfo => self.set_info(h, msg)?,
            _ => self.error(h, NtStatus::NOT_SUPPORTED),
        })
    }

    fn attributes(&self, path: &str) -> FileAttributes {
        if self.files.get(path).is_some_and(|n| n.dir) { FileAttributes::DIRECTORY } else { FileAttributes::ARCHIVE }
    }

    fn negotiate(&mut self, h: &Header, msg: &[u8]) -> Result<Vec<Out>> {
        let req: NegotiateRequest = decode_body(msg)?;
        let dialect = self
            .cfg
            .dialects
            .iter()
            .rev()
            .find(|d| req.dialects.contains(&d.revision()))
            .copied()
            .ok_or(Error::Unsupported("no common dialect"))?;
        self.dialect = Some(dialect);
        let mut capabilities = Capabilities::empty();
        if self.cfg.large_mtu && dialect != Dialect::Smb202 {
            capabilities |= Capabilities::LARGE_MTU;
        }
        let mut contexts = Vec::new();
        self.signing = SigningAlgorithm::default_for(dialect);
        if dialect == Dialect::Smb311 {
            contexts.push(NegotiateContext::PreauthIntegrity { hash_algorithms: vec![HASH_SHA512], salt: vec![7; 32] });
            for ctx in &req.contexts {
                match ctx {
                    NegotiateContext::Encryption { ciphers } => {
                        let chosen = ciphers.iter().filter_map(|&c| Cipher::from_id(c)).find(|c| self.cfg.ciphers.contains(c));
                        self.cipher = chosen;
                        contexts.push(NegotiateContext::Encryption { ciphers: vec![chosen.map_or(0, |c| c.id())] });
                    }
                    NegotiateContext::Signing { algorithms } => {
                        let chosen = algorithms.iter().filter_map(|&a| SigningAlgorithm::from_id(a)).find(|a| self.cfg.signing.contains(a));
                        if let Some(alg) = chosen {
                            self.signing = alg;
                            contexts.push(NegotiateContext::Signing { algorithms: vec![alg.id()] });
                        }
                    }
                    _ => {}
                }
            }
        } else if dialect.is_smb3() && self.cfg.ciphers.contains(&Cipher::Aes128Ccm) && req.capabilities.contains(Capabilities::ENCRYPTION)
        {
            capabilities |= Capabilities::ENCRYPTION;
            self.cipher = Some(Cipher::Aes128Ccm);
        }
        self.capabilities = capabilities;
        let body = NegotiateResponse {
            security_mode: SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED,
            dialect_revision: dialect.revision(),
            server_guid: [0x5A; 16],
            capabilities,
            max_transact_size: self.cfg.max_io,
            max_read_size: self.cfg.max_io,
            max_write_size: self.cfg.max_io,
            system_time: FileTime::from_raw(0x01DA_0000_0000_0000),
            server_start_time: FileTime::ZERO,
            security_buffer: ServerAuthenticator::negotiate_hints(),
            contexts,
        };
        let mut header = self.header(h, NtStatus::SUCCESS);
        header.credits = 1;
        Ok(vec![Out::auto(encode_message(&header, &body)?)])
    }

    fn session_setup(&mut self, h: &Header, msg: &[u8]) -> Result<Vec<Out>> {
        let req: SessionSetupRequest = decode_body(msg)?;
        if self.auth.is_none() {
            let target = ServerTargetInfo {
                nb_domain_name: "TEST".into(),
                nb_computer_name: "SERVER".into(),
                dns_domain_name: None,
                dns_computer_name: None,
                timestamp: true,
            };
            self.auth = Some(ServerAuthenticator::new(NtlmServer::new(target, vec![Credentials::new(USER, PASSWORD)])));
            self.session_hash = self.conn_hash.clone();
        }
        self.session_hash.update(msg);
        let dialect = self.dialect.ok_or(Error::Malformed("no dialect"))?;
        let mut header = self.header(h, NtStatus::SUCCESS);
        header.session_id = SESSION_ID;
        let auth = self.auth.as_mut().ok_or(Error::Malformed("no auth"))?;
        match auth.accept(&req.security_buffer, &mut self.env) {
            Ok(ServerStep::Continue(token)) => {
                header.status = NtStatus::MORE_PROCESSING_REQUIRED;
                let body = SessionSetupResponse { session_flags: SessionFlags::empty(), security_buffer: token };
                Ok(vec![Out::auto(encode_message(&header, &body)?)])
            }
            Ok(ServerStep::Done { token, session_key, .. }) => {
                let preauth = (dialect == Dialect::Smb311).then_some(&self.session_hash);
                let keys = SessionKeys::derive(dialect, session_key.as_slice(), preauth, self.cipher)?;
                self.nonces = self.cipher.map(|c| NonceSequence::new(c, &mut self.env)).transpose()?;
                self.keys = Some(keys);
                self.established = true;
                let mut flags = SessionFlags::empty();
                flags.set(SessionFlags::ENCRYPT_DATA, self.cfg.session_encrypt);
                flags.set(SessionFlags::IS_GUEST, self.cfg.guest);
                Ok(vec![Out::auto(encode_message(&header, &SessionSetupResponse { session_flags: flags, security_buffer: token })?)])
            }
            Err(_) => Ok(vec![Out::auto(ErrorResponse::default().encode(&self.header(h, NtStatus::LOGON_FAILURE))?)]),
        }
    }

    fn create(&mut self, h: &Header, msg: &[u8]) -> Result<Vec<Out>> {
        let req: CreateRequest = decode_body(msg)?;
        let share = h.tree_id().and_then(|t| self.trees.get(&t)).map(|t| t.0.clone()).unwrap_or_default();
        let (pipe, path) = if share == "IPC$" {
            if req.name != "srvsvc" {
                return Ok(self.error(h, NtStatus::OBJECT_NAME_NOT_FOUND));
            }
            (Some(SrvsvcServer::new(self.cfg.shares.clone()).with_page_size(2).with_max_xmit_frag(1500)), String::from("srvsvc"))
        } else {
            (None, req.name.clone())
        };
        if pipe.is_none() {
            let exists = self.files.contains_key(&path);
            let parent = path.rsplit_once('\\').map_or("", |p| p.0);
            if !self.files.get(parent).is_some_and(|n| n.dir) {
                return Ok(self.error(h, NtStatus::OBJECT_PATH_NOT_FOUND));
            }
            match (req.create_disposition, exists) {
                (disposition::OPEN | disposition::OVERWRITE, false) => return Ok(self.error(h, NtStatus::OBJECT_NAME_NOT_FOUND)),
                (disposition::CREATE, true) => return Ok(self.error(h, NtStatus::OBJECT_NAME_COLLISION)),
                (_, false) => {
                    let dir = req.create_options & create_options::DIRECTORY_FILE != 0;
                    self.files.insert(path.clone(), Node { dir, data: Vec::new() });
                }
                (disposition::OVERWRITE | disposition::OVERWRITE_IF | disposition::SUPERSEDE, true) => {
                    if let Some(n) = self.files.get_mut(&path) {
                        n.data.clear();
                    }
                }
                _ => {}
            }
        }
        let id = self.next_file;
        self.next_file += 1;
        let size = self.files.get(&path).map_or(0, |n| n.data.len() as u64);
        let attributes = self.attributes(&path);
        self.opens.insert(id, OpenFile { path, pipe, pipe_out: Vec::new(), cursor: None, delete: false });
        let body = CreateResponse {
            oplock_level: 0,
            flags: 0,
            create_action: CreateAction::Opened,
            creation_time: FileTime::from_raw(1),
            last_access_time: FileTime::from_raw(2),
            last_write_time: FileTime::from_raw(3),
            change_time: FileTime::from_raw(4),
            allocation_size: size,
            end_of_file: size,
            file_attributes: attributes,
            file_id: FileId::new(id + 100, id),
            contexts: Vec::new(),
        };
        Ok(self.ok(h, &body))
    }

    fn ioctl(&mut self, h: &Header, msg: &[u8]) -> Result<Vec<Out>> {
        let req: IoctlRequest = decode_body(msg)?;
        match req.ctl_code {
            FSCTL_VALIDATE_NEGOTIATE_INFO => {
                self.vneg_request = Some(ValidateNegotiateInfoRequest::decode(&req.input)?);
                if let Some(status) = self.cfg.vneg_status {
                    return Ok(self.error(h, status));
                }
                let reply = ValidateNegotiateInfoResponse {
                    capabilities: self.capabilities,
                    guid: [0x5A; 16],
                    security_mode: SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED,
                    dialect: self.dialect.map_or(0, Dialect::revision),
                };
                Ok(self.ok(h, &IoctlResponse { ctl_code: req.ctl_code, file_id: req.file_id, input: Vec::new(), output: reply.encode() }))
            }
            FSCTL_PIPE_TRANSCEIVE => {
                let Some(open) = self.opens.get_mut(&req.file_id.volatile()) else { return Ok(self.error(h, NtStatus::FILE_CLOSED)) };
                let pipe = open.pipe.as_mut().ok_or(Error::Malformed("not a pipe"))?;
                let mut out = pipe.handle(&req.input)?;
                let n = out.len().min(req.max_output_response as usize);
                open.pipe_out = out.split_off(n);
                let status = if open.pipe_out.is_empty() { NtStatus::SUCCESS } else { NtStatus::BUFFER_OVERFLOW };
                let body = IoctlResponse { ctl_code: req.ctl_code, file_id: req.file_id, input: Vec::new(), output: out };
                Ok(self.with_status(h, status, &body))
            }
            _ => Ok(self.error(h, NtStatus::INVALID_DEVICE_REQUEST)),
        }
    }

    fn query_directory(&mut self, h: &Header, msg: &[u8]) -> Result<Vec<Out>> {
        let req: QueryDirectoryRequest = decode_body(msg)?;
        let Some(open) = self.opens.get(&req.file_id.volatile()) else { return Ok(self.error(h, NtStatus::FILE_CLOSED)) };
        let prefix = if open.path.is_empty() { String::new() } else { format!("{}\\", open.path) };
        let mut entries = vec![DirectoryEntry::new("."), DirectoryEntry::new("..")];
        for (path, node) in self.files.range(prefix.clone()..) {
            let Some(rest) = path.strip_prefix(&prefix) else { break };
            if rest.is_empty() || rest.contains('\\') {
                continue;
            }
            let mut e = DirectoryEntry::new(rest);
            e.size = node.data.len() as u64;
            e.attributes = if node.dir { FileAttributes::DIRECTORY } else { FileAttributes::ARCHIVE };
            entries.push(e);
        }
        let restart = req.flags & query_directory_flags::RESTART_SCANS != 0;
        let open = self.opens.get_mut(&req.file_id.volatile()).ok_or(Error::Malformed("gone"))?;
        let start = if restart { 0 } else { open.cursor.unwrap_or(0) };
        if start >= entries.len() {
            open.cursor = Some(start);
            return Ok(self.error(h, NtStatus::NO_MORE_FILES));
        }
        let (output, count) = encode_directory(req.file_information_class, &entries[start..], req.output_buffer_length as usize)?;
        open.cursor = Some(start + count);
        Ok(self.ok(h, &QueryDirectoryResponse { output }))
    }

    fn set_info(&mut self, h: &Header, msg: &[u8]) -> Result<Vec<Out>> {
        let req: SetInfoRequest = decode_body(msg)?;
        let Some(open) = self.opens.get_mut(&req.file_id.volatile()) else { return Ok(self.error(h, NtStatus::FILE_CLOSED)) };
        match req.file_info_class {
            FileEndOfFileInformation::CLASS => {
                let info = FileEndOfFileInformation::decode(&req.buffer)?;
                if let Some(n) = self.files.get_mut(&open.path) {
                    n.data.resize(info.end_of_file as usize, 0);
                }
            }
            FileDispositionInformation::CLASS => open.delete = FileDispositionInformation::decode(&req.buffer)?.delete_pending,
            FileRenameInformation::CLASS => {
                let info = FileRenameInformation::decode(&req.buffer)?;
                if self.files.contains_key(&info.file_name) && !info.replace_if_exists {
                    return Ok(self.error(h, NtStatus::OBJECT_NAME_COLLISION));
                }
                let node = self.files.remove(&open.path).ok_or(Error::Malformed("gone"))?;
                self.files.insert(info.file_name.clone(), node);
                open.path = info.file_name;
            }
            FileBasicInformation::CLASS => {
                FileBasicInformation::decode(&req.buffer)?;
            }
            _ => return Ok(self.error(h, NtStatus::INVALID_INFO_CLASS)),
        }
        Ok(self.ok(h, &SetInfoResponse))
    }
}

pub(super) type Tamper = Box<dyn FnMut(usize, &mut Vec<u8>) + Send>;

/// A [`crate::Transport`] connected to a [`Server`].
pub(super) struct ScriptedTransport {
    pub(super) server: Arc<Mutex<Server>>,
    queue: VecDeque<Vec<u8>>,
    /// Fail the n-th send (0-based) with an I/O error.
    pub(super) fail_send: Option<usize>,
    /// Rewrite messages in flight (after the server signed or encrypted them): `(index of the message, bytes)`.
    pub(super) tamper: Option<Tamper>,
    /// While set, `receive` never completes.
    pub(super) hold: Arc<AtomicBool>,
    sends: usize,
    received: usize,
}

impl std::fmt::Debug for ScriptedTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptedTransport").finish_non_exhaustive()
    }
}

impl ScriptedTransport {
    pub(super) fn new(server: Arc<Mutex<Server>>) -> Self {
        Self { server, queue: VecDeque::new(), fail_send: None, tamper: None, hold: Arc::default(), sends: 0, received: 0 }
    }
}

impl crate::Transport for ScriptedTransport {
    fn send(&mut self, message: Vec<u8>) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        let result = if self.fail_send == Some(self.sends) {
            Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "injected"))
        } else {
            let mut server = self.server.lock().expect("server lock");
            server.handle(&message).map(|out| self.queue.extend(out)).map_err(|e| std::io::Error::other(e.to_string()))
        };
        self.sends += 1;
        std::future::ready(result)
    }

    fn receive(&mut self) -> impl std::future::Future<Output = std::io::Result<Vec<u8>>> + Send {
        let hold = self.hold.load(Ordering::SeqCst);
        let mut next = self.queue.pop_front().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        if let (Ok(message), Some(tamper)) = (next.as_mut(), self.tamper.as_mut()) {
            tamper(self.received, message);
        }
        self.received += 1;
        async move {
            if hold {
                std::future::pending::<()>().await;
            }
            next
        }
    }
}

/// Deterministic client environment.
pub(super) fn env() -> FixedEnvironment {
    FixedEnvironment::new(1, now())
}

/// Poll a future that never waits on anything but immediately ready transports.
pub(super) fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => panic!("scripted future is pending"),
    }
}
