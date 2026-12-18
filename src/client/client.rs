//! The async client: drives the [`Engine`] over a [`Transport`].

use super::config::ClientConfig;
use super::engine::{CREDIT_UNIT, Engine, Expect, Incoming, Payload, Response};
use super::handshake::{
    CLIENT_SECURITY_MODE, check_validate_negotiate, needs_validate_negotiate, negotiate_request, process_negotiate,
    validate_negotiate_request,
};
use super::types::{BasicInfo, CreateOptions, Open, SessionInfo, TreeId, TreeInfo};
use crate::auth::Authenticator;
use crate::codec::utf16le;
use crate::crypto::{PreauthHash, SessionKeys};
use crate::env::Environment;
use crate::rpc::{Action, Share, SrvsvcClient};
use crate::smb2::{
    CLOSE_FLAG_POSTQUERY_ATTRIB, Capabilities, CloseRequest, CloseResponse, CreateRequest, CreateResponse, DirectoryEntry, EchoRequest,
    EchoResponse, FSCTL_PIPE_TRANSCEIVE, FSCTL_VALIDATE_NEGOTIATE_INFO, FileBasicInformation, FileDispositionInformation,
    FileEndOfFileInformation, FileId, FileInfo, FileNetworkOpenInformation, FileRenameInformation, FlushRequest, FlushResponse,
    IOCTL_IS_FSCTL, InfoClass, IoctlRequest, IoctlResponse, LogoffRequest, LogoffResponse, Message, NegotiateRequest, NegotiateResponse,
    QueryDirectoryRequest, QueryDirectoryResponse, QueryInfoRequest, QueryInfoResponse, ReadRequest, ReadResponse, SessionFlags,
    SessionSetupRequest, SessionSetupResponse, SetInfoRequest, SetInfoResponse, ShareFlags, TreeConnectRequest, TreeConnectResponse,
    TreeDisconnectRequest, TreeDisconnectResponse, ValidateNegotiateInfoResponse, WriteRequest, WriteResponse, decode_directory,
    directory_class, impersonation, oplock_level, query_directory_flags,
};
use crate::{Dialect, Error, NtStatus, Result};
use std::fmt;
use std::future::Future;
use std::io;

/// A message transport: carries complete, unframed SMB messages in both directions.
///
/// Over TCP port 445 add and strip the 4-byte Direct TCP header with [`crate::framing`]. The client sends one request
/// and then receives until the matching final response arrives; it never has two requests outstanding. If a client
/// future is dropped between `send` and the final `receive`, the client is poisoned, so a transport need not be
/// cancel safe beyond not corrupting its own framing.
pub trait Transport: Send {
    /// Send one complete SMB message.
    fn send(&mut self, message: Vec<u8>) -> impl Future<Output = io::Result<()>> + Send;
    /// Receive the next complete SMB message.
    fn receive(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn send(&mut self, message: Vec<u8>) -> impl Future<Output = io::Result<()>> + Send {
        (**self).send(message)
    }

    fn receive(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send {
        (**self).receive()
    }
}

macro_rules! client_struct {
    ($($default:tt)*) => {
        /// An authenticated SMB session over one [`Transport`].
        ///
        /// Create it with [`Client::connect`]. Operations take `&mut self`, so there is one request in flight at a time.
        /// After an error that can leave the connection out of sync (transport failure, failed security check,
        /// malformed response, or a future dropped mid-request), every call returns [`Error::Poisoned`]; plain error
        /// statuses from the server ([`Error::Status`]) leave the client usable.
        pub struct Client<T, E $($default)*> {
            transport: T,
            env: E,
            engine: Engine,
            server: String,
            /// Our NEGOTIATE request, kept until FSCTL_VALIDATE_NEGOTIATE_INFO has been sent (3.0, 3.0.2 and downgrades).
            validate: Option<NegotiateRequest>,
        }
    };
}
#[cfg(feature = "getrandom")]
client_struct!(= crate::SystemEnvironment);
#[cfg(not(feature = "getrandom"))]
client_struct!();

impl<T, E> fmt::Debug for Client<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("server", &self.server).field("engine", &self.engine).finish_non_exhaustive()
    }
}

/// Map a share-relative path to SMB form: `/` becomes `\`, leading separators are removed.
fn smb_path(path: &str) -> Result<String> {
    if path.contains('\0') {
        return Err(Error::InvalidArgument("path contains NUL"));
    }
    Ok(path.replace('/', "\\").trim_start_matches('\\').to_owned())
}

impl<T: Transport, E: Environment> Client<T, E> {
    /// Negotiate, authenticate and return a ready client.
    ///
    /// # Errors
    /// [`Error::Status`] or [`Error::Auth`] when the server refuses the credentials, [`Error::Unsupported`] when no
    /// acceptable dialect, algorithm or (with [`EncryptionPolicy::Required`](crate::EncryptionPolicy::Required))
    /// cipher can be agreed, [`Error::Security`] for downgrade or signature failures, [`Error::Transport`] for I/O
    /// errors, and [`Error::InvalidArgument`] for an invalid configuration.
    ///
    /// An [`Error::Status`] from SESSION_SETUP (for example `STATUS_LOGON_FAILURE` or `STATUS_ACCOUNT_LOCKED_OUT`)
    /// is not authenticated: no session key exists yet, so the response cannot be signed ([MS-SMB2] 3.2.5.3.1) and an
    /// on-path attacker can forge it. Do not treat it as proof of the account's state (for example to lock a user
    /// out locally); it only tells that this connection attempt failed.
    pub async fn connect(config: ClientConfig, transport: T, env: E) -> Result<Self> {
        config.validate()?;
        let mut client =
            Self { transport, env, engine: Engine::new(config.limits, config.encryption), server: config.server.clone(), validate: None };
        client.handshake(&config).await?;
        Ok(client)
    }

    async fn handshake(&mut self, config: &ClientConfig) -> Result<()> {
        // NEGOTIATE ([MS-SMB2] 3.2.4.2.2.2, 3.2.5.2).
        let request = negotiate_request(config, &mut self.env)?;
        let wire = self.engine.prepare(&request, 0, Expect::Plain, Payload::default())?;
        let mut preauth = PreauthHash::new();
        preauth.update(&wire);
        let response = self.round_trip(wire).await?;
        let negotiate: NegotiateResponse = self.decode(&response)?;
        preauth.update(&response.message);
        let negotiated = process_negotiate(config, &request, &negotiate);
        let negotiated = self.engine.guard(negotiated)?;
        let (dialect, cipher) = (negotiated.dialect, negotiated.cipher);
        self.engine.set_negotiated(negotiated);
        if needs_validate_negotiate(config, dialect) {
            self.validate = Some(request);
        }

        // SESSION_SETUP ([MS-SMB2] 3.2.4.2.3, 3.2.5.3.1): two legs of SPNEGO/NTLMv2.
        let mut auth = Authenticator::new(config.credentials.clone(), &config.server);
        let token = auth.start(&negotiate.security_buffer);
        let token = self.engine.guard(token)?;
        let wire = self.engine.prepare(&session_setup(token), 0, Expect::SessionSetup, Payload::default())?;
        // Session.PreauthIntegrityHashValue starts from the connection's value (3.1.1 only).
        let mut session_hash = preauth;
        session_hash.update(&wire);
        let response = self.round_trip(wire).await?;
        if response.header.status != NtStatus::MORE_PROCESSING_REQUIRED || response.header.session_id == 0 {
            self.engine.poison();
            return Err(Error::Malformed("unexpected first SESSION_SETUP response"));
        }
        session_hash.update(&response.message);
        let setup: SessionSetupResponse = self.decode(&response)?;
        self.engine.set_setup_session_id(response.header.session_id);
        let last = auth.step(&setup.security_buffer, &mut self.env);
        let last = self.engine.guard(last)?;
        let wire = self.engine.prepare(&session_setup(last.token), 0, Expect::SessionSetup, Payload::default())?;
        session_hash.update(&wire);
        let preauth = (dialect == Dialect::Smb311).then_some(&session_hash);
        let keys = SessionKeys::derive(dialect, last.session_key.as_slice(), preauth, cipher);
        let keys = self.engine.guard(keys)?;
        let installed = self.engine.install_session(keys, &mut self.env);
        self.engine.guard(installed)?;
        // The engine verifies the final response's signature with the new signing key.
        let response = self.round_trip(wire).await?;
        if response.header.status != NtStatus::SUCCESS {
            self.engine.poison();
            return Err(Error::Malformed("SESSION_SETUP needs more than two legs"));
        }
        let setup: SessionSetupResponse = self.decode(&response)?;
        if setup.session_flags.intersects(SessionFlags::IS_GUEST | SessionFlags::IS_NULL) {
            // [MS-SMB2] 3.2.5.3.1: guest sessions cannot be signed; anonymous ones are not authenticated.
            self.engine.poison();
            return Err(Error::Auth("server granted a guest or anonymous session"));
        }
        let encrypt = setup.session_flags.contains(SessionFlags::ENCRYPT_DATA);
        if encrypt && !(dialect.is_smb3() && cipher.is_some()) {
            self.engine.poison();
            return Err(Error::Unsupported("server requires encryption, but no cipher was negotiated"));
        }
        let finished = auth.finish(Some(&setup.security_buffer));
        self.engine.guard(finished)?;
        self.engine.establish_session(encrypt)
    }

    /// Send `wire` and wait for the final response to it.
    async fn round_trip(&mut self, wire: Vec<u8>) -> Result<Response> {
        if let Err(e) = self.transport.send(wire).await {
            self.engine.poison();
            return Err(e.into());
        }
        loop {
            let message = match self.transport.receive().await {
                Ok(message) => message,
                Err(e) => {
                    self.engine.poison();
                    return Err(e.into());
                }
            };
            match self.engine.accept(message)? {
                Incoming::Wait => {}
                Incoming::Final(response) => return Ok(response),
            }
        }
    }

    async fn exchange<M: Message>(&mut self, body: &M, tree: u32, payload: Payload) -> Result<Response> {
        let wire = self.engine.prepare(body, tree, Expect::Secured, payload)?;
        self.round_trip(wire).await
    }

    fn decode<M: Message>(&mut self, response: &Response) -> Result<M> {
        let body = response.body();
        self.engine.guard(body)
    }

    /// TreeId of a connected tree, or `InvalidArgument`.
    fn tree_id(&self, tree: TreeId) -> Result<u32> {
        self.engine.check_usable()?;
        self.engine.tree(tree.0).map(|_| tree.0).ok_or(Error::InvalidArgument("unknown TreeId"))
    }

    /// `false` once an error that can desynchronise the connection, or a dropped request, has made the client
    /// unusable; every later call then returns [`Error::Poisoned`]. Reconnect with a new transport.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.engine.check_usable().is_ok()
    }

    /// Properties of the session.
    #[must_use]
    pub fn session(&self) -> SessionInfo {
        let n = self.engine.negotiated();
        SessionInfo {
            dialect: n.map_or(Dialect::Smb202, |n| n.dialect),
            session_id: self.engine.session_id(),
            signing: n.map_or(crate::crypto::SigningAlgorithm::HmacSha256, |n| n.signing),
            cipher: n.and_then(|n| n.cipher),
            encrypted: self.engine.session_encrypted(),
            max_read_size: self.max_io(n.map_or(0, |n| n.max_read), self.engine.limits().max_read_bytes),
            max_write_size: self.max_io(n.map_or(0, |n| n.max_write), self.engine.limits().max_write_bytes),
            max_transact_size: self.max_io(n.map_or(0, |n| n.max_transact), self.engine.limits().max_transact_bytes),
            large_mtu: n.is_some_and(|n| n.multi_credit),
            server_guid: n.map_or([0; 16], |n| n.server_guid),
        }
    }

    /// Largest single request payload: the server's maximum, our limit, and 64 KiB without multi-credit support.
    fn max_io(&self, server: u32, ours: u32) -> u32 {
        let multi = self.engine.negotiated().is_some_and(|n| n.multi_credit);
        let cap = server.min(ours);
        if multi { cap } else { cap.min(CREDIT_UNIT as u32) }
    }

    /// Payload length for one request now: `wanted` clamped to `cap` and to the credits held.
    fn budget(&self, wanted: usize, cap: u32) -> Result<usize> {
        let n = self.engine.payload_budget(wanted.min(cap as usize));
        if n == 0 && wanted > 0 {
            return Err(Error::LimitExceeded("the server has not granted enough credits for this request"));
        }
        Ok(n)
    }

    /// Properties of a connected tree, or `None` if `tree` is not connected.
    #[must_use]
    pub fn tree_info(&self, tree: TreeId) -> Option<TreeInfo> {
        self.engine.tree(tree.0).map(|(share_type, encrypted)| TreeInfo { share_type, encrypted })
    }

    /// Connect to `share` (a share name such as `public` or `IPC$`) on the configured server.
    ///
    /// On SMB 3.0 and 3.0.2 (and whenever a 3.x dialect was offered but an older one negotiated) the first tree
    /// connect also sends FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.2.5.5) to detect a downgraded NEGOTIATE.
    ///
    /// # Errors
    /// [`Error::Status`] (for example `STATUS_BAD_NETWORK_NAME`), [`Error::Security`] if negotiate validation fails,
    /// [`Error::Unsupported`] if the share requires encryption that the connection cannot provide,
    /// [`Error::Malformed`] if the server returns a TreeId that is already connected. If negotiate validation cannot
    /// be completed for any reason, the client is poisoned.
    pub async fn tree_connect(&mut self, share: &str) -> Result<TreeId> {
        self.engine.check_usable()?;
        if share.is_empty() || share.contains(['\\', '/', '\0']) {
            return Err(Error::InvalidArgument("invalid share name"));
        }
        let request = TreeConnectRequest { flags: 0, path: format!("\\\\{}\\{share}", self.server) };
        let response = self.exchange(&request, 0, Payload::default()).await?;
        let body: TreeConnectResponse = self.decode(&response)?;
        let tree_id = response.header.tree_id().filter(|&id| id != 0);
        let tree_id = self.engine.guard(tree_id.ok_or(Error::Malformed("TREE_CONNECT response without a TreeId")))?;
        let negotiated = self.engine.negotiated().map(|n| (n.dialect, n.cipher));
        let can_encrypt = negotiated.is_some_and(|(dialect, cipher)| dialect.is_smb3() && cipher.is_some());
        let encrypt = body.share_flags.contains(ShareFlags::ENCRYPT_DATA);
        // [MS-SMB2] 3.2.5.5: TreeConnect.EncryptData; fail closed if the share wants encryption we cannot do.
        let added = self.engine.add_tree(tree_id, body.share_type, encrypt && can_encrypt);
        self.engine.guard(added)?;
        if encrypt && !can_encrypt {
            let _ = self.tree_disconnect(TreeId(tree_id)).await;
            return Err(Error::Unsupported("share requires encryption, but no cipher was negotiated"));
        }
        if let Some(request) = self.validate.take() {
            // [MS-SMB2] 3.2.5.5: validation happens once per connection, so a validation that did not complete (for
            // example for lack of credits) must not be skipped by a later tree connect: poison instead.
            let validated = self.validate_negotiate(tree_id, &request).await;
            if validated.is_err() {
                self.engine.poison();
            }
            validated?;
        }
        Ok(TreeId(tree_id))
    }

    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.2.5.5, 3.2.5.14.12).
    async fn validate_negotiate(&mut self, tree_id: u32, negotiate: &NegotiateRequest) -> Result<()> {
        let input = validate_negotiate_request(negotiate).encode()?;
        let request = IoctlRequest {
            ctl_code: FSCTL_VALIDATE_NEGOTIATE_INFO,
            file_id: FileId::ANY,
            max_input_response: 0,
            max_output_response: 24,
            flags: IOCTL_IS_FSCTL,
            input,
        };
        let payload = Payload { send: request.input.len(), receive: 24 };
        // The engine already rejected a response that is neither signed nor encrypted.
        match self.exchange(&request, tree_id, payload).await {
            Ok(response) => {
                let body: IoctlResponse = self.decode(&response)?;
                let negotiated = self.engine.negotiated().cloned();
                let checked = match (body.ctl_code, negotiated) {
                    (FSCTL_VALIDATE_NEGOTIATE_INFO, Some(n)) => {
                        ValidateNegotiateInfoResponse::decode(&body.output).and_then(|reply| check_validate_negotiate(&n, &reply))
                    }
                    _ => Err(Error::Malformed("unexpected IOCTL response")),
                };
                self.engine.guard(checked)
            }
            // [MS-SMB2] 3.2.5.14.12: STATUS_ACCESS_DENIED terminates the connection.
            Err(Error::Status { status: NtStatus::ACCESS_DENIED, .. }) => {
                self.engine.poison();
                Err(Error::Security("server refused FSCTL_VALIDATE_NEGOTIATE_INFO"))
            }
            // Any other properly signed error status (servers without the FSCTL answer STATUS_NOT_SUPPORTED,
            // STATUS_INVALID_DEVICE_REQUEST or STATUS_FILE_CLOSED) does not terminate the connection.
            Err(Error::Status { .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Disconnect from a share.
    ///
    /// # Errors
    /// [`Error::InvalidArgument`] for an unknown tree, [`Error::Status`] if the server refuses.
    pub async fn tree_disconnect(&mut self, tree: TreeId) -> Result<()> {
        let tree_id = self.tree_id(tree)?;
        let result = self.exchange(&TreeDisconnectRequest, tree_id, Payload::default()).await;
        if self.engine.check_usable().is_ok() {
            self.engine.remove_tree(tree_id);
        }
        let response = result?;
        self.decode::<TreeDisconnectResponse>(&response).map(drop)
    }

    /// Open or create a file, directory or named pipe. `path` is relative to the share root; `/` and `\` both
    /// separate components and an empty path opens the root directory.
    ///
    /// No oplock or lease is requested; a response granting one is [`Error::Malformed`] and poisons the client.
    ///
    /// # Errors
    /// [`Error::Status`], for example `STATUS_OBJECT_NAME_NOT_FOUND` or `STATUS_OBJECT_NAME_COLLISION`.
    pub async fn create(&mut self, tree: TreeId, path: &str, options: &CreateOptions) -> Result<Open> {
        let tree_id = self.tree_id(tree)?;
        let request = CreateRequest {
            requested_oplock_level: oplock_level::NONE,
            impersonation_level: impersonation::IMPERSONATION,
            desired_access: options.desired_access()?,
            file_attributes: options.file_attributes(),
            share_access: options.share_access(),
            create_disposition: options.disposition_code(),
            create_options: options.create_options(),
            name: smb_path(path)?,
            contexts: Vec::new(),
        };
        let response = self.exchange(&request, tree_id, Payload::default()).await?;
        let body: CreateResponse = self.decode(&response)?;
        // [MS-SMB2] 3.3.5.9: the server never grants a higher oplock level than requested, and we request none.
        if body.oplock_level != oplock_level::NONE {
            self.engine.poison();
            return Err(Error::Malformed("CREATE granted an oplock or lease that was not requested"));
        }
        let info = FileInfo {
            created: body.creation_time,
            accessed: body.last_access_time,
            written: body.last_write_time,
            changed: body.change_time,
            size: body.end_of_file,
            allocation_size: body.allocation_size,
            attributes: body.file_attributes,
        };
        Ok(Open { file_id: body.file_id, info, create_action: body.create_action })
    }

    /// Close a handle. Returns the final attributes when the server supports SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB.
    ///
    /// # Errors
    /// [`Error::Status`], for example `STATUS_FILE_CLOSED`.
    pub async fn close(&mut self, tree: TreeId, file: FileId) -> Result<Option<FileInfo>> {
        let tree_id = self.tree_id(tree)?;
        let request = CloseRequest { flags: CLOSE_FLAG_POSTQUERY_ATTRIB, file_id: file };
        let response = self.exchange(&request, tree_id, Payload::default()).await?;
        let body: CloseResponse = self.decode(&response)?;
        Ok((body.flags & CLOSE_FLAG_POSTQUERY_ATTRIB != 0).then_some(FileInfo {
            created: body.creation_time,
            accessed: body.last_access_time,
            written: body.last_write_time,
            changed: body.change_time,
            size: body.end_of_file,
            allocation_size: body.allocation_size,
            attributes: body.file_attributes,
        }))
    }

    /// Flush cached data of a file to stable storage.
    ///
    /// # Errors
    /// [`Error::Status`].
    pub async fn flush(&mut self, tree: TreeId, file: FileId) -> Result<()> {
        let tree_id = self.tree_id(tree)?;
        let response = self.exchange(&FlushRequest { file_id: file }, tree_id, Payload::default()).await?;
        self.decode::<FlushResponse>(&response).map(drop)
    }

    /// One READ request of at most `len` bytes at `offset`. The length is clamped to
    /// [`SessionInfo::max_read_size`] and the credits held, so fewer bytes than requested may come back. An empty
    /// result means end of file.
    ///
    /// # Errors
    /// [`Error::Status`].
    pub async fn read(&mut self, tree: TreeId, file: FileId, offset: u64, len: u32) -> Result<Vec<u8>> {
        let tree_id = self.tree_id(tree)?;
        check_range(offset, len as usize)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let cap = self.session().max_read_size;
        match self.read_once(tree_id, file, offset, len as usize, cap).await {
            Ok((data, _)) => Ok(data),
            Err(Error::Status { status: NtStatus::END_OF_FILE, .. }) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// READ; also returns whether the server reported STATUS_BUFFER_OVERFLOW (more data in a pipe message).
    async fn read_once(&mut self, tree_id: u32, file: FileId, offset: u64, wanted: usize, cap: u32) -> Result<(Vec<u8>, bool)> {
        let len = self.budget(wanted, cap)?;
        let length = u32::try_from(len).map_err(|_| Error::InvalidArgument("read too large"))?;
        // Padding: where we would like the data to start (header + fixed READ response), as Windows does.
        let request = ReadRequest { padding: 0x50, flags: 0, length, offset, file_id: file, minimum_count: 0, remaining_bytes: 0 };
        let response = self.exchange(&request, tree_id, Payload { send: 0, receive: len }).await?;
        let body: ReadResponse = self.decode(&response)?;
        if body.data.len() > len {
            self.engine.poison();
            return Err(Error::Malformed("READ returned more data than requested"));
        }
        Ok((body.data, response.header.status == NtStatus::BUFFER_OVERFLOW))
    }

    /// Read up to `len` bytes starting at `offset` with as many READ requests as needed. Stops early at end of file.
    ///
    /// # Errors
    /// [`Error::Status`].
    pub async fn read_range(&mut self, tree: TreeId, file: FileId, offset: u64, len: usize) -> Result<Vec<u8>> {
        let tree_id = self.tree_id(tree)?;
        check_range(offset, len)?;
        let cap = self.session().max_read_size;
        let mut out = Vec::new();
        while out.len() < len {
            let at = offset.checked_add(out.len() as u64).ok_or(Error::InvalidArgument("offset overflow"))?;
            let chunk = match self.read_once(tree_id, file, at, len - out.len(), cap).await {
                Ok((chunk, _)) => chunk,
                Err(Error::Status { status: NtStatus::END_OF_FILE, .. }) => break,
                Err(e) => return Err(e),
            };
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// One WRITE request with as much of `data` as fits ([`SessionInfo::max_write_size`] and the credits held).
    /// Returns the number of bytes the server wrote.
    ///
    /// # Errors
    /// [`Error::Status`], for example `STATUS_DISK_FULL`.
    pub async fn write(&mut self, tree: TreeId, file: FileId, offset: u64, data: &[u8]) -> Result<u32> {
        let tree_id = self.tree_id(tree)?;
        check_range(offset, data.len())?;
        let cap = self.session().max_write_size;
        self.write_once(tree_id, file, offset, data, cap).await
    }

    async fn write_once(&mut self, tree_id: u32, file: FileId, offset: u64, data: &[u8], cap: u32) -> Result<u32> {
        let len = self.budget(data.len(), cap)?;
        let request = WriteRequest { offset, file_id: file, remaining_bytes: 0, flags: 0, data: data[..len].to_vec() };
        let response = self.exchange(&request, tree_id, Payload { send: len, receive: 0 }).await?;
        let body: WriteResponse = self.decode(&response)?;
        if body.count as usize > len {
            self.engine.poison();
            return Err(Error::Malformed("WRITE reports more bytes than were sent"));
        }
        Ok(body.count)
    }

    /// Write all of `data` at `offset` with as many WRITE requests as needed.
    ///
    /// # Errors
    /// [`Error::Status`]; [`Error::Malformed`] if the server accepts zero bytes of a non-empty write.
    pub async fn write_all(&mut self, tree: TreeId, file: FileId, offset: u64, data: &[u8]) -> Result<()> {
        let tree_id = self.tree_id(tree)?;
        check_range(offset, data.len())?;
        let cap = self.session().max_write_size;
        let mut done = 0;
        while done < data.len() {
            let at = offset.checked_add(done as u64).ok_or(Error::InvalidArgument("offset overflow"))?;
            let n = self.write_once(tree_id, file, at, &data[done..], cap).await? as usize;
            if n == 0 {
                self.engine.poison();
                return Err(Error::Malformed("server wrote zero bytes"));
            }
            done += n;
        }
        Ok(())
    }

    /// List a directory opened with [`Client::create`], fetching every page (FileIdBothDirectoryInformation).
    /// `pattern` filters names (`*` for everything; an empty pattern means `*`). The `.` and `..` pseudo-entries are
    /// never returned. A pattern that matches nothing yields an empty list. Each call restarts the scan with
    /// `pattern`, so one handle can be listed repeatedly with different patterns.
    ///
    /// # Errors
    /// [`Error::Status`]; [`Error::LimitExceeded`] when the server returns more than
    /// [`Limits::max_directory_entries`](crate::Limits) entries (counting `.` and `..`); [`Error::Malformed`] (and
    /// the client is poisoned) for an entry whose name is empty, longer than 255 UTF-16 code units, or contains
    /// `\`, `/` or NUL.
    pub async fn query_directory(&mut self, tree: TreeId, dir: FileId, pattern: &str) -> Result<Vec<DirectoryEntry>> {
        let tree_id = self.tree_id(tree)?;
        let pattern = if pattern.is_empty() { "*" } else { pattern };
        let cap = self.session().max_transact_size;
        let class = directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION;
        let max_entries = self.engine.limits().max_directory_entries;
        let mut entries = Vec::new();
        // Entries decoded so far, including the dropped `.` and `..`: bounds the number of pages.
        let mut seen = 0;
        // [MS-SMB2] 2.2.33, 3.3.5.18: RESTART_SCANS rewinds the enumeration, but only SMB2_REOPEN makes the server
        // adopt a new search pattern on a handle that was already enumerated (Windows keeps the first one).
        let first = query_directory_flags::RESTART_SCANS | query_directory_flags::REOPEN;
        let mut flags = first;
        loop {
            let len = self.budget(cap as usize, cap)?;
            let request = QueryDirectoryRequest {
                file_information_class: class,
                flags,
                file_index: 0,
                file_id: dir,
                pattern: pattern.to_owned(),
                output_buffer_length: u32::try_from(len).map_err(|_| Error::InvalidArgument("buffer too large"))?,
            };
            let payload = Payload { send: utf16le(pattern).len(), receive: len };
            let response = match self.exchange(&request, tree_id, payload).await {
                Ok(response) => response,
                Err(Error::Status { status: NtStatus::NO_MORE_FILES, .. }) => return Ok(entries),
                // Nothing matches the pattern ([MS-SMB2] 3.3.5.18: STATUS_NO_SUCH_FILE on the first query).
                Err(Error::Status { status: NtStatus::NO_SUCH_FILE, .. }) if flags == first => return Ok(entries),
                Err(e) => return Err(e),
            };
            let body: QueryDirectoryResponse = self.decode(&response)?;
            // Every page must make progress and fit the buffer we offered.
            let page = if body.output.is_empty() || body.output.len() > len {
                Err(Error::Malformed("QUERY_DIRECTORY output is empty or larger than requested"))
            } else {
                decode_directory(class, &body.output, max_entries - seen)
            };
            let page = self.engine.guard(page)?;
            seen += page.len();
            entries.extend(page.into_iter().filter(|e| !e.is_dot_or_dot_dot()));
            flags = 0;
        }
    }

    /// Times, size and attributes of an open file (FileNetworkOpenInformation).
    ///
    /// # Errors
    /// [`Error::Status`].
    pub async fn query_info(&mut self, tree: TreeId, file: FileId) -> Result<FileInfo> {
        let tree_id = self.tree_id(tree)?;
        const LEN: u32 = 56;
        let request = QueryInfoRequest::for_class::<FileNetworkOpenInformation>(file, LEN);
        let response = self.exchange(&request, tree_id, Payload { send: 0, receive: LEN as usize }).await?;
        let body: QueryInfoResponse = self.decode(&response)?;
        let info = if body.output.len() > LEN as usize {
            Err(Error::Malformed("QUERY_INFO output larger than requested"))
        } else {
            FileNetworkOpenInformation::decode(&body.output)
        };
        Ok(FileInfo::from(&self.engine.guard(info)?))
    }

    async fn set_info<I: InfoClass>(&mut self, tree: TreeId, file: FileId, info: &I) -> Result<()> {
        let tree_id = self.tree_id(tree)?;
        let request = SetInfoRequest::for_class(file, info)?;
        let response = self.exchange(&request, tree_id, Payload { send: request.buffer.len(), receive: 0 }).await?;
        self.decode::<SetInfoResponse>(&response).map(drop)
    }

    /// Change times and attributes (FileBasicInformation). Zero values are left unchanged.
    ///
    /// # Errors
    /// [`Error::Status`]. The handle needs write access.
    pub async fn set_basic_info(&mut self, tree: TreeId, file: FileId, info: &BasicInfo) -> Result<()> {
        let info = FileBasicInformation {
            creation_time: info.created,
            last_access_time: info.accessed,
            last_write_time: info.written,
            change_time: info.changed,
            file_attributes: info.attributes,
        };
        self.set_info(tree, file, &info).await
    }

    /// Truncate or extend a file (FileEndOfFileInformation).
    ///
    /// # Errors
    /// [`Error::Status`]. The handle needs write access.
    pub async fn set_end_of_file(&mut self, tree: TreeId, file: FileId, size: u64) -> Result<()> {
        self.set_info(tree, file, &FileEndOfFileInformation { end_of_file: size }).await
    }

    /// Mark an open file or empty directory for deletion when its last handle closes (FileDispositionInformation).
    ///
    /// # Errors
    /// [`Error::Status`], for example `STATUS_DIRECTORY_NOT_EMPTY`. The handle needs DELETE access.
    pub async fn delete(&mut self, tree: TreeId, file: FileId) -> Result<()> {
        self.set_info(tree, file, &FileDispositionInformation { delete_pending: true }).await
    }

    /// Rename or move an open file or directory to `new_path` (relative to the share root) (FileRenameInformation).
    ///
    /// # Errors
    /// [`Error::Status`], for example `STATUS_OBJECT_NAME_COLLISION` when the target exists and `replace` is false.
    /// The handle needs DELETE access.
    pub async fn rename(&mut self, tree: TreeId, file: FileId, new_path: &str, replace: bool) -> Result<()> {
        let info = FileRenameInformation { replace_if_exists: replace, file_name: smb_path(new_path)? };
        self.set_info(tree, file, &info).await
    }

    /// ECHO: check that the server is alive.
    ///
    /// # Errors
    /// Any transport or protocol error.
    pub async fn echo(&mut self) -> Result<()> {
        let response = self.exchange(&EchoRequest, 0, Payload::default()).await?;
        self.decode::<EchoResponse>(&response).map(drop)
    }

    /// Enumerate the server's shares with NetrShareEnum level 1 over the `srvsvc` pipe on `IPC$`.
    ///
    /// # Errors
    /// [`Error::Status`] from the SMB operations, [`Error::Unsupported`] for RPC faults or failure codes,
    /// [`Error::Malformed`] or [`Error::LimitExceeded`] for bad or oversized RPC responses.
    pub async fn list_shares(&mut self) -> Result<Vec<Share>> {
        let tree = self.tree_connect("IPC$").await?;
        let result = self.list_shares_on(tree).await;
        if self.engine.check_usable().is_ok() {
            let disconnected = self.tree_disconnect(tree).await;
            if result.is_ok() {
                disconnected?;
            }
        }
        result
    }

    async fn list_shares_on(&mut self, tree: TreeId) -> Result<Vec<Share>> {
        let pipe = self.create(tree, "srvsvc", &CreateOptions::new().write(true)).await?;
        let result = self.srvsvc(tree, pipe.file_id).await;
        if self.engine.check_usable().is_ok() {
            let closed = self.close(tree, pipe.file_id).await;
            if result.is_ok() {
                closed?;
            }
        }
        result
    }

    /// Drive [`SrvsvcClient`]: WRITE all but the last PDU of a request, FSCTL_PIPE_TRANSCEIVE the last one, and READ
    /// while the reply is incomplete (STATUS_BUFFER_OVERFLOW or a non-last fragment).
    async fn srvsvc(&mut self, tree: TreeId, pipe: FileId) -> Result<Vec<Share>> {
        let limits = *self.engine.limits();
        let tree_id = self.tree_id(tree)?;
        let mut rpc = SrvsvcClient::new(&self.server, limits.max_shares, limits.max_rpc_stub_bytes)?;
        let mut action = Action::Send(vec![rpc.bind()?]);
        // Raw pipe bytes are bounded by the stub limit plus generous room for PDU headers.
        let max_total = limits.max_rpc_stub_bytes.saturating_mul(2).saturating_add(64 * 1024);
        let mut total = 0usize;
        // FSCTL_PIPE_TRANSCEIVE output is bounded by MaxTransactSize ([MS-SMB2] 3.3.5.15), a continuation READ by
        // MaxReadSize ([MS-SMB2] 3.3.5.12); both at most 64 KiB here.
        let session = self.session();
        let transact_cap = session.max_transact_size.min(CREDIT_UNIT as u32);
        let read_cap = session.max_read_size.min(CREDIT_UNIT as u32);
        loop {
            let (data, more) = match action {
                Action::Done(shares) => return Ok(shares),
                Action::Receive => self.read_once(tree_id, pipe, 0, read_cap as usize, read_cap).await?,
                Action::Send(pdus) => {
                    let Some((last, rest)) = pdus.split_last() else { return Err(Error::Malformed("srvsvc produced no PDU")) };
                    for pdu in rest {
                        self.write_all(tree, pipe, 0, pdu).await?;
                    }
                    self.transceive(tree_id, pipe, last, transact_cap).await?
                }
            };
            if data.is_empty() {
                return Err(Error::Malformed("empty read from the srvsvc pipe"));
            }
            total = total.saturating_add(data.len());
            if total > max_total {
                return Err(Error::LimitExceeded("srvsvc response too large"));
            }
            action = rpc.receive(&data)?;
            if more && !matches!(action, Action::Receive) {
                return Err(Error::Malformed("data left in the srvsvc pipe after a complete RPC response"));
            }
        }
    }

    async fn transceive(&mut self, tree_id: u32, pipe: FileId, input: &[u8], cap: u32) -> Result<(Vec<u8>, bool)> {
        let max_output = self.budget(cap as usize, cap)?;
        let request = IoctlRequest {
            ctl_code: FSCTL_PIPE_TRANSCEIVE,
            file_id: pipe,
            input: input.to_vec(),
            max_input_response: 0,
            max_output_response: u32::try_from(max_output).map_err(|_| Error::InvalidArgument("buffer too large"))?,
            flags: IOCTL_IS_FSCTL,
        };
        let response = self.exchange(&request, tree_id, Payload { send: input.len(), receive: max_output }).await?;
        let body: IoctlResponse = self.decode(&response)?;
        let checked = if body.ctl_code != FSCTL_PIPE_TRANSCEIVE || body.file_id != pipe || body.output.len() > max_output {
            Err(Error::Malformed("IOCTL response does not match the pipe transceive request"))
        } else {
            Ok(())
        };
        self.engine.guard(checked)?;
        Ok((body.output, response.header.status == NtStatus::BUFFER_OVERFLOW))
    }

    /// End the session with LOGOFF and give the transport back. The connection itself is not closed.
    ///
    /// # Errors
    /// Any transport or protocol error; the transport is dropped in that case.
    pub async fn logoff(mut self) -> Result<T> {
        let response = self.exchange(&LogoffRequest, 0, Payload::default()).await?;
        self.decode::<LogoffResponse>(&response)?;
        Ok(self.transport)
    }

    #[cfg(test)]
    pub(crate) fn engine(&self) -> &Engine {
        &self.engine
    }
}

fn session_setup(token: Vec<u8>) -> SessionSetupRequest {
    SessionSetupRequest {
        flags: 0,
        security_mode: CLIENT_SECURITY_MODE.bits() as u8,
        capabilities: Capabilities::empty(),
        previous_session_id: 0,
        security_buffer: token,
    }
}

/// File offsets are signed 64-bit values ([MS-FSCC] 2.1.5; [MS-SMB2] 2.2.21: 0xFFFFFFFFFFFFFFFF means "append").
/// Reject ranges the server could reinterpret instead of sending them.
fn check_range(offset: u64, len: usize) -> Result<()> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= i64::MAX as u64 => Ok(()),
        _ => Err(Error::InvalidArgument("file range beyond the largest SMB file offset")),
    }
}
