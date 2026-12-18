//! In-memory SMB 2/3 server for tests (feature `testing`).
//!
//! [`MemoryServer`] is a strict, sans-IO SMB 2.0.2–3.1.1 server built on the same codecs as the client but written
//! against the server half of [MS-SMB2] section 3.3. It authenticates users with NTLMv2 inside SPNEGO, signs and
//! encrypts per the negotiated dialect, serves disk shares backed by an in-memory file tree and `IPC$` with the
//! `srvsvc` pipe (NetrShareEnum), and enforces the credit window. Fault injection ([`Fault`]) produces precisely
//! malformed or hostile responses, and the inspection methods expose the file tree and connection state.
//!
//! ```
//! use simsmb::testing::{Credentials, MemoryServer, ShareConfig};
//!
//! let server = MemoryServer::new()
//!     .with_user(Credentials::new("alice", "secret"))
//!     .with_share(ShareConfig::disk("public"))
//!     .with_file("public", "docs/readme.txt", b"hello")
//!     .into_shared();
//! let transport = MemoryServer::connect(&server);
//! // Hand `transport` to the client; inspect `server.lock()` afterwards.
//! # drop(transport);
//! assert_eq!(server.lock().unwrap().file("public", "docs\\readme.txt").as_deref(), Some(&b"hello"[..]));
//! ```
//!
//! Everything runs synchronously: [`MemoryServer::handle`] turns one request message into zero or more response
//! messages, and [`MemoryTransport`] calls it from `send` and queues the responses for `receive`.

mod fs;
mod ops;
mod server;
mod transport;

#[cfg(test)]
mod tests;

pub use crate::auth::Credentials;
pub use crate::crypto::{Cipher, SigningAlgorithm};
#[cfg(feature = "fuzzing")]
pub(crate) use server::FuzzSession;
pub use transport::MemoryTransport;

use crate::env::{Environment, FixedEnvironment};
use crate::smb2::FileTime;
use crate::{Command, Dialect, NtStatus};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Identifies one client connection to a [`MemoryServer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(pub(crate) u64);

/// A disk share served by [`MemoryServer`]. `IPC$` always exists and is not configured here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareConfig {
    pub(crate) name: String,
    pub(crate) remark: String,
    pub(crate) encrypt: bool,
    pub(crate) read_only: bool,
}

impl ShareConfig {
    /// A writable, unencrypted disk share.
    #[must_use]
    pub fn disk(name: impl Into<String>) -> Self {
        Self { name: name.into(), remark: String::new(), encrypt: false, read_only: false }
    }

    /// Require encryption on this share (`SMB2_SHAREFLAG_ENCRYPT_DATA`, [MS-SMB2] 3.3.5.7). 2.x clients are refused
    /// with STATUS_ACCESS_DENIED while RejectUnencryptedAccess is on.
    #[must_use]
    pub fn with_encryption(mut self, encrypt: bool) -> Self {
        self.encrypt = encrypt;
        self
    }

    /// Grant only read access: MaximalAccess excludes write and delete rights and such opens fail with
    /// STATUS_ACCESS_DENIED.
    #[must_use]
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Remark returned by share enumeration.
    #[must_use]
    pub fn with_remark(mut self, remark: impl Into<String>) -> Self {
        self.remark = remark.into();
        self
    }
}

/// How many credits the server grants in each response ([MS-SMB2] 3.3.4.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditPolicy {
    /// Grant what the client asks for (at least 1), keeping at most `max_outstanding` sequence numbers available.
    Requested {
        /// Upper bound on the client's available credits.
        max_outstanding: u16,
    },
    /// Grant exactly this many credits per response, capped by `max_outstanding`.
    Fixed {
        /// Credits per response.
        grant: u16,
        /// Upper bound on the client's available credits.
        max_outstanding: u16,
    },
}

impl Default for CreditPolicy {
    fn default() -> Self {
        Self::Requested { max_outstanding: 512 }
    }
}

/// A change made to the server's NEGOTIATE response after it was built and hashed, as an active attacker would.
///
/// The server keeps its real state (dialect, cipher, pre-authentication hash), so the client and server disagree:
/// 3.0/3.0.2 clients detect it with FSCTL_VALIDATE_NEGOTIATE_INFO, 3.1.1 clients through the pre-authentication
/// hash (the final SESSION_SETUP signature does not verify).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegotiateTamper {
    /// Report this DialectRevision (negotiate contexts are dropped when it is not 3.1.1).
    Dialect(Dialect),
    /// Remove the negotiate context of this type.
    DropContext(u16),
    /// Replace the cipher in SMB2_ENCRYPTION_CAPABILITIES.
    Cipher(u16),
    /// Replace the algorithm in SMB2_SIGNING_CAPABILITIES.
    SigningAlgorithm(u16),
    /// Replace the SecurityMode field.
    SecurityMode(u16),
    /// Replace the Capabilities field.
    Capabilities(u32),
}

/// A one-shot fault, queued with [`MemoryServer::inject`].
///
/// Unless stated otherwise a fault applies to the next response message the server produces (on any connection);
/// several queued faults can apply to the same response. Faults that rewrite a field re-sign the message (and
/// encrypt it if it would be encrypted), so the client sees a well-authenticated but wrong value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// Flip bits in the Signature field of the next response (after signing). Unsigned or encrypted responses are
    /// signed-message-free, so the fault waits for the next response that carries a signature.
    CorruptSignature,
    /// Clear SMB2_FLAGS_SIGNED and zero the Signature of the next signed response.
    StripSignature,
    /// Send the next response that would be encrypted in plain text instead, signed with the session's signing key.
    Unencrypted,
    /// Give the next response this MessageId.
    MessageId(u64),
    /// Precede the next response with this many interim STATUS_PENDING responses ([MS-SMB2] 3.3.4.2); the final
    /// response then uses the async header with the same AsyncId.
    Interim(u8),
    /// Send an unsolicited oplock break notification (MessageId 0xFFFFFFFFFFFFFFFF, [MS-SMB2] 3.3.4.6) before the
    /// next response.
    OplockBreak,
    /// Cut the next response's wire bytes (after signing and encryption) to this length.
    Truncate(usize),
    /// Tamper with the next NEGOTIATE response.
    Negotiate(NegotiateTamper),
    /// Fail the next request with this command with `status` (an ERROR response) instead of processing it.
    Status {
        /// Command to match.
        command: Command,
        /// Status to return.
        status: NtStatus,
    },
    /// Grant zero credits in the next response.
    ZeroCredits,
    /// Make the main length field of the next response (security buffer, data, output or ByteCount) claim more
    /// bytes than the message holds.
    OversizeLength,
    /// Make the next `send` on any [`MemoryTransport`] fail with `io::ErrorKind::BrokenPipe`.
    FailSend,
    /// Make the next `receive` on any [`MemoryTransport`] fail with `io::ErrorKind::ConnectionReset`.
    FailReceive,
}

/// Parameters the server negotiated on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Negotiated {
    /// Selected dialect.
    pub dialect: Dialect,
    /// Signing algorithm for sessions on this connection.
    pub signing: SigningAlgorithm,
    /// Encryption cipher, if encryption is possible on this connection.
    pub cipher: Option<Cipher>,
    /// Connection.ServerCapabilities (raw SMB2_GLOBAL_CAP_* bits).
    pub capabilities: u32,
    /// MaxTransactSize sent.
    pub max_transact_size: u32,
    /// MaxReadSize sent.
    pub max_read_size: u32,
    /// MaxWriteSize sent.
    pub max_write_size: u32,
    /// Multi-credit requests are allowed (Connection.SupportsMultiCredit).
    pub multi_credit: bool,
}

/// An entry of a directory in the in-memory tree, as returned by [`MemoryServer::list`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// Name as created (case preserved).
    pub name: String,
    /// The entry is a directory.
    pub is_directory: bool,
    /// File size in bytes (0 for directories).
    pub size: u64,
    /// The entry is a symbolic link (see [`MemoryServer::put_link`]); `is_directory` is then `false`.
    pub is_link: bool,
}

/// Server configuration; see the `with_*` methods of [`MemoryServer`].
#[derive(Clone)]
pub(crate) struct Config {
    pub(crate) server_name: String,
    pub(crate) domain: String,
    pub(crate) dns_domain: Option<String>,
    pub(crate) dns_computer: Option<String>,
    pub(crate) users: Vec<Credentials>,
    pub(crate) dialects: Vec<Dialect>,
    pub(crate) ciphers: Vec<Cipher>,
    pub(crate) signing_algorithms: Vec<SigningAlgorithm>,
    pub(crate) require_signing: bool,
    pub(crate) encrypt_data: bool,
    pub(crate) reject_unencrypted: bool,
    pub(crate) max_transact: u32,
    pub(crate) max_read: u32,
    pub(crate) max_write: u32,
    pub(crate) large_mtu: bool,
    pub(crate) credits: CreditPolicy,
    pub(crate) key_exchange: bool,
    pub(crate) target_timestamp: bool,
    pub(crate) server_guid: [u8; 16],
}

/// A strict in-memory SMB server. See the [module documentation](self).
///
/// Defaults: server `MEMSRV`, domain `MEMDOM`, every dialect, ciphers AES-128-GCM, AES-128-CCM, AES-256-GCM,
/// AES-256-CCM and signing algorithms AES-GMAC, AES-CMAC, HMAC-SHA256 (in preference order), signing required, no
/// global encryption, RejectUnencryptedAccess on, 1 MiB MaxTransact/Read/WriteSize, LARGE_MTU, credits as requested
/// up to 512, NTLM key exchange and MsvAvTimestamp on, and a [`FixedEnvironment`] (seed 0, 2024-01-01) for
/// deterministic salts, challenges and timestamps.
pub struct MemoryServer {
    pub(crate) cfg: Config,
    pub(crate) env: Box<dyn Environment>,
    pub(crate) state: server::State,
}

impl fmt::Debug for MemoryServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = &self.cfg;
        f.debug_struct("MemoryServer")
            .field("server_name", &c.server_name)
            .field("domain", &c.domain)
            .field("users", &c.users)
            .field("shares", &self.state.shares.iter().map(|s| &s.config.name).collect::<Vec<_>>())
            .field("dialects", &c.dialects)
            .field("ciphers", &c.ciphers)
            .field("signing_algorithms", &c.signing_algorithms)
            .field("require_signing", &c.require_signing)
            .field("encrypt_data", &c.encrypt_data)
            .field("connections", &self.state.connections.len())
            .field("open_handles", &self.state.opens.len())
            .field("pending_faults", &self.state.faults)
            .finish_non_exhaustive()
    }
}

impl Default for MemoryServer {
    fn default() -> Self {
        Self::new()
    }
}

/// 2024-01-01T00:00:00Z, the default clock.
const DEFAULT_TIME: Duration = Duration::from_secs(1_704_067_200);

impl MemoryServer {
    /// A server with the default configuration, no users and no disk shares.
    #[must_use]
    pub fn new() -> Self {
        let cfg = Config {
            server_name: "MEMSRV".into(),
            domain: "MEMDOM".into(),
            dns_domain: None,
            dns_computer: None,
            users: Vec::new(),
            dialects: Dialect::ALL.to_vec(),
            ciphers: vec![Cipher::Aes128Gcm, Cipher::Aes128Ccm, Cipher::Aes256Gcm, Cipher::Aes256Ccm],
            signing_algorithms: vec![SigningAlgorithm::AesGmac, SigningAlgorithm::AesCmac, SigningAlgorithm::HmacSha256],
            require_signing: true,
            encrypt_data: false,
            reject_unencrypted: true,
            max_transact: 1 << 20,
            max_read: 1 << 20,
            max_write: 1 << 20,
            large_mtu: true,
            credits: CreditPolicy::default(),
            key_exchange: true,
            target_timestamp: true,
            server_guid: *b"simsmb-memserver",
        };
        let env = FixedEnvironment::new(0, SystemTime::UNIX_EPOCH + DEFAULT_TIME);
        let now = FileTime::from_system_time(env.now()).unwrap_or(FileTime::ZERO);
        Self { cfg, env: Box::new(env), state: server::State::new(now) }
    }

    /// NetBIOS computer name (MsvAvNbComputerName, NetrShareEnum).
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.cfg.server_name = name.into();
        self
    }

    /// NetBIOS domain name (MsvAvNbDomainName).
    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.cfg.domain = domain.into();
        self
    }

    /// DNS domain and computer names (MsvAvDnsDomainName, MsvAvDnsComputerName) in the NTLM target info.
    #[must_use]
    pub fn with_dns_names(mut self, domain: impl Into<String>, computer: impl Into<String>) -> Self {
        self.cfg.dns_domain = Some(domain.into());
        self.cfg.dns_computer = Some(computer.into());
        self
    }

    /// Add a user account. Names match case-insensitively; an account with an empty domain accepts any domain.
    #[must_use]
    pub fn with_user(mut self, credentials: Credentials) -> Self {
        self.cfg.users.push(credentials);
        self
    }

    /// Add a disk share.
    #[must_use]
    pub fn with_share(mut self, share: ShareConfig) -> Self {
        self.state.add_share(share, self.now());
        self
    }

    /// Create a file (and its parent directories) in `share` with `contents`. `path` uses `\` or `/`.
    ///
    /// # Panics
    /// If the share does not exist or the path is invalid or names a directory: this is test setup.
    #[must_use]
    pub fn with_file(mut self, share: &str, path: &str, contents: &[u8]) -> Self {
        assert!(self.put_file(share, path, contents), "cannot create {share}\\{path}");
        self
    }

    /// Create a symbolic link (and its parent directories) in `share`; see [`Self::put_link`].
    ///
    /// # Panics
    /// If the share does not exist, the path is invalid or the name is taken: this is test setup.
    #[must_use]
    pub fn with_link(mut self, share: &str, path: &str, directory: bool) -> Self {
        assert!(self.put_link(share, path, directory), "cannot create {share}\\{path}");
        self
    }

    /// Create a directory (and its parents) in `share`.
    ///
    /// # Panics
    /// If the share does not exist or the path is invalid: this is test setup.
    #[must_use]
    pub fn with_directory(mut self, share: &str, path: &str) -> Self {
        assert!(self.make_directory(share, path), "cannot create {share}\\{path}");
        self
    }

    /// Dialects the server implements (selection picks the greatest common one, [MS-SMB2] 3.3.5.4).
    #[must_use]
    pub fn with_dialects(mut self, dialects: &[Dialect]) -> Self {
        self.cfg.dialects = dialects.to_vec();
        self
    }

    /// Ciphers in preference order. The server picks its most preferred cipher the client offered (cipher 0 when
    /// there is none). An empty list disables encryption (IsEncryptionSupported = FALSE); 3.0 and 3.0.2 encrypt
    /// only if AES-128-CCM is listed.
    #[must_use]
    pub fn with_ciphers(mut self, ciphers: &[Cipher]) -> Self {
        self.cfg.ciphers = ciphers.to_vec();
        self
    }

    /// Signing algorithms for 3.1.1 in preference order. The server picks its most preferred algorithm the client
    /// offered, else AES-CMAC ([MS-SMB2] 3.3.5.4). An empty list ignores SMB2_SIGNING_CAPABILITIES entirely.
    #[must_use]
    pub fn with_signing_algorithms(mut self, algorithms: &[SigningAlgorithm]) -> Self {
        self.cfg.signing_algorithms = algorithms.to_vec();
        self
    }

    /// RequireMessageSigning: set SMB2_NEGOTIATE_SIGNING_REQUIRED and require signed requests on every session
    /// that is not encrypted. When off, sessions are signed only if the client requires it.
    #[must_use]
    pub fn with_signing_required(mut self, required: bool) -> Self {
        self.cfg.require_signing = required;
        self
    }

    /// Global EncryptData: every 3.x session is encrypted (SMB2_SESSION_FLAG_ENCRYPT_DATA); with
    /// RejectUnencryptedAccess, 2.x clients and 3.x clients without encryption get STATUS_ACCESS_DENIED from
    /// SESSION_SETUP ([MS-SMB2] 3.3.5.5).
    #[must_use]
    pub fn with_encrypt_data(mut self, encrypt: bool) -> Self {
        self.cfg.encrypt_data = encrypt;
        self
    }

    /// RejectUnencryptedAccess (default on).
    #[must_use]
    pub fn with_reject_unencrypted_access(mut self, reject: bool) -> Self {
        self.cfg.reject_unencrypted = reject;
        self
    }

    /// MaxTransactSize.
    #[must_use]
    pub fn with_max_transact_size(mut self, size: u32) -> Self {
        self.cfg.max_transact = size;
        self
    }

    /// MaxReadSize.
    #[must_use]
    pub fn with_max_read_size(mut self, size: u32) -> Self {
        self.cfg.max_read = size;
        self
    }

    /// MaxWriteSize.
    #[must_use]
    pub fn with_max_write_size(mut self, size: u32) -> Self {
        self.cfg.max_write = size;
        self
    }

    /// Advertise SMB2_GLOBAL_CAP_LARGE_MTU (multi-credit requests) for 2.1 and later. Without it every request
    /// costs one credit and the Max sizes are capped at 64 KiB.
    #[must_use]
    pub fn with_large_mtu(mut self, enabled: bool) -> Self {
        self.cfg.large_mtu = enabled;
        self
    }

    /// Credit granting policy.
    #[must_use]
    pub fn with_credit_policy(mut self, policy: CreditPolicy) -> Self {
        self.cfg.credits = policy;
        self
    }

    /// Offer NTLMSSP_NEGOTIATE_KEY_EXCH (default on).
    #[must_use]
    pub fn with_ntlm_key_exchange(mut self, enabled: bool) -> Self {
        self.cfg.key_exchange = enabled;
        self
    }

    /// Send MsvAvTimestamp in the NTLM target info (default on). The NTLM MIC is required exactly when it is sent
    /// ([MS-NLMP] 3.1.5.1.2: clients add a MIC when the server provides a timestamp).
    #[must_use]
    pub fn with_ntlm_timestamp(mut self, enabled: bool) -> Self {
        self.cfg.target_timestamp = enabled;
        self
    }

    /// ServerGuid.
    #[must_use]
    pub fn with_server_guid(mut self, guid: [u8; 16]) -> Self {
        self.cfg.server_guid = guid;
        self
    }

    /// Source of randomness and time (salts, challenges, nonce prefixes, timestamps of new files).
    #[must_use]
    pub fn with_environment(mut self, env: impl Environment + 'static) -> Self {
        self.env = Box::new(env);
        self
    }

    /// Wrap the server for [`MemoryServer::connect`].
    #[must_use]
    pub fn into_shared(self) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(self))
    }

    /// Open a new connection and return a transport bound to it. Dropping the transport closes the connection.
    #[must_use]
    pub fn connect(shared: &Arc<Mutex<Self>>) -> MemoryTransport {
        MemoryTransport::new(Arc::clone(shared))
    }

    /// Start a connection for direct use with [`Self::handle`].
    pub fn open_connection(&mut self) -> ConnectionId {
        self.state.open_connection()
    }

    /// Close a connection as if the transport were torn down: its sessions, tree connects and opens go away.
    pub fn close_connection(&mut self, connection: ConnectionId) {
        self.state.close_connection(connection);
    }

    /// `false` once the server has disconnected the connection (protocol violation, failed decryption, …) or it
    /// was closed.
    #[must_use]
    pub fn is_connected(&self, connection: ConnectionId) -> bool {
        self.state.connections.get(&connection.0).is_some_and(|c| !c.disconnected)
    }

    /// Process one received message (an SMB2 message, compound chain or transform message, unframed) and return
    /// the messages to send back: usually one, none for CANCEL or after a disconnect, more with
    /// [`Fault::Interim`] or [`Fault::OplockBreak`]. Never panics on any input.
    pub fn handle(&mut self, connection: ConnectionId, request: &[u8]) -> Vec<Vec<u8>> {
        server::handle(self, connection, request)
    }

    /// Queue a fault.
    pub fn inject(&mut self, fault: Fault) {
        self.state.faults.push(fault);
    }

    /// Faults that have not fired yet.
    #[must_use]
    pub fn pending_faults(&self) -> &[Fault] {
        &self.state.faults
    }

    /// Contents of a file, or `None` if it does not exist or is a directory.
    #[must_use]
    pub fn file(&self, share: &str, path: &str) -> Option<Vec<u8>> {
        let tree = &self.state.share(share)?.tree;
        match &tree.get(tree.lookup(path)?)?.kind {
            fs::Kind::File(data) => Some(data.clone()),
            fs::Kind::Dir(_) | fs::Kind::Link { .. } => None,
        }
    }

    /// `true` if the path names a directory.
    #[must_use]
    pub fn is_directory(&self, share: &str, path: &str) -> bool {
        self.state.share(share).and_then(|s| s.tree.get(s.tree.lookup(path)?)).is_some_and(fs::Node::is_dir)
    }

    /// Entries of a directory (without `.` and `..`) in name order, or `None` if it is not a directory.
    #[must_use]
    pub fn list(&self, share: &str, path: &str) -> Option<Vec<Entry>> {
        let tree = &self.state.share(share)?.tree;
        let dir = tree.lookup(path).filter(|&id| tree.get(id).is_some_and(fs::Node::is_dir))?;
        let entries = tree.children(dir).into_iter().filter_map(|id| tree.get(id));
        Some(entries.map(|n| Entry { name: n.name.clone(), is_directory: n.is_dir(), size: n.size(), is_link: n.is_link() }).collect())
    }

    /// Create or replace a file (and its parent directories). Returns `false` if the share does not exist or the
    /// path is invalid or a directory.
    pub fn put_file(&mut self, share: &str, path: &str, contents: &[u8]) -> bool {
        let now = self.now();
        self.state.put_file(share, path, contents, now)
    }

    /// Create a symbolic link (a reparse point) to a directory or a file, and its parent directories. Clients see it
    /// with FILE_ATTRIBUTE_REPARSE_POINT; opening it, or a path through it, fails with STATUS_STOPPED_ON_SYMLINK
    /// unless the open asks for the link itself ([`CreateOptions::open_reparse_point`](crate::CreateOptions)), which
    /// can then delete or rename it. Its target is not modelled. Returns `false` if the share does not exist, the path
    /// is invalid or the name is taken.
    pub fn put_link(&mut self, share: &str, path: &str, directory: bool) -> bool {
        let now = self.now();
        self.state.put_link(share, path, directory, now)
    }

    /// Create a directory and its parents. Returns `false` on an invalid path.
    pub fn make_directory(&mut self, share: &str, path: &str) -> bool {
        let now = self.now();
        self.state.make_directory(share, path, now)
    }

    /// Number of open handles across all connections.
    #[must_use]
    pub fn open_handle_count(&self) -> usize {
        self.state.opens.len()
    }

    /// Number of sessions (in progress or established) across all connections.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.state.connections.values().map(|c| c.sessions.len()).sum()
    }

    /// Number of tree connects across all sessions.
    #[must_use]
    pub fn tree_connect_count(&self) -> usize {
        self.state.connections.values().flat_map(|c| c.sessions.values()).map(|s| s.trees.len()).sum()
    }

    /// Number of live (not disconnected) connections.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.state.connections.values().filter(|c| !c.disconnected).count()
    }

    /// Parameters negotiated on `connection`.
    #[must_use]
    pub fn negotiated(&self, connection: ConnectionId) -> Option<Negotiated> {
        self.state.connections.get(&connection.0)?.negotiated.map(|n| n.public())
    }

    /// Parameters of the most recent successful NEGOTIATE on any connection.
    #[must_use]
    pub fn last_negotiated(&self) -> Option<Negotiated> {
        self.state.last_negotiated
    }

    /// `true` if the server requires encryption for the established session on `connection` (Session.EncryptData,
    /// set by [`MemoryServer::with_encrypt_data`]). A client that encrypts on its own initiative (for example with
    /// `EncryptionPolicy::Required`) does not change this flag.
    #[must_use]
    pub fn session_encrypted(&self, connection: ConnectionId) -> bool {
        self.state.connections.get(&connection.0).is_some_and(|c| c.sessions.values().any(|s| s.encrypt_data))
    }

    pub(crate) fn now(&self) -> FileTime {
        FileTime::from_system_time(self.env.now()).unwrap_or(FileTime::ZERO)
    }
}

// Trait implementation for the client's transport abstraction; see `transport.rs`.
const _: () = {
    // `MemoryServer` must be shareable across threads for `MemoryTransport: Send`.
    const fn assert_send<T: Send>() {}
    assert_send::<MemoryServer>();
};
