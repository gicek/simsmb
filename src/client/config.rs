//! Client configuration: server name, credentials, dialects, encryption policy, algorithm preferences and limits.

use crate::auth::Credentials;
use crate::crypto::{Cipher, SigningAlgorithm};
use crate::{Dialect, Error, Result};

/// When the client encrypts traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncryptionPolicy {
    /// Encrypt when the server requires it for the session or a share (`SMB2_SESSION_FLAG_ENCRYPT_DATA`,
    /// `SMB2_SHAREFLAG_ENCRYPT_DATA`); otherwise sign. Every authenticated message is signed or encrypted either way.
    #[default]
    IfRequired,
    /// Encrypt every message after session setup and require encrypted responses. The connection fails right after
    /// NEGOTIATE, before any SESSION_SETUP request is sent (so before any authentication token leaves the client),
    /// if the negotiated dialect or server cannot encrypt with one of the configured ciphers.
    ///
    /// Session setup itself is never encrypted: encryption keys come out of it ([MS-SMB2] 3.2.4.1.8). The NTLM
    /// AUTHENTICATE message — user name, domain, workstation name and the NTLMv2 response, which an eavesdropper can
    /// use to guess the password offline — therefore always crosses the network in the clear. That is inherent to
    /// SMB with NTLM; only a trusted network or a tunnel protects it.
    Required,
}

/// Upper bounds on what the client sends, accepts and allocates. Every field has a conservative default.
///
/// The defaults allow 1 MiB per READ, WRITE, IOCTL and QUERY_DIRECTORY request, 2 MiB messages, 100 000 directory
/// entries per listing, 10 000 shares, 1 MiB of RPC response data and 64 interim or ignored messages per request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Largest SMB message accepted from the server (after decryption, and before it including the transform
    /// header). Must exceed each of the I/O limits below by at least 1 KiB.
    pub max_message_bytes: usize,
    /// Largest READ request, before clamping to the server's MaxReadSize.
    pub max_read_bytes: u32,
    /// Largest WRITE request, before clamping to the server's MaxWriteSize.
    pub max_write_bytes: u32,
    /// Largest IOCTL or QUERY_DIRECTORY output buffer, before clamping to the server's MaxTransactSize.
    pub max_transact_bytes: u32,
    /// Most entries the server may return in one directory listing, counting the `.` and `..` entries that
    /// [`Client::query_directory`](crate::Client::query_directory) drops.
    pub max_directory_entries: usize,
    /// Most shares returned by share enumeration.
    pub max_shares: usize,
    /// Largest DCE/RPC response stub accepted from the `srvsvc` pipe.
    pub max_rpc_stub_bytes: usize,
    /// Most interim (`STATUS_PENDING`) responses and discarded unsolicited oplock/lease breaks while waiting for
    /// one final response.
    ///
    /// Interim responses cannot be signed ([MS-SMB2] 3.2.5.1.3), so an on-path attacker can inject them to delay a
    /// request or, beyond this limit, poison the client; that is no worse than cutting the connection. Their credit
    /// grants only top the credit window up to the client's own target.
    pub max_interim_responses: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_bytes: 2 << 20,
            max_read_bytes: 1 << 20,
            max_write_bytes: 1 << 20,
            max_transact_bytes: 1 << 20,
            max_directory_entries: 100_000,
            max_shares: 10_000,
            max_rpc_stub_bytes: 1 << 20,
            max_interim_responses: 64,
        }
    }
}

impl Limits {
    /// Sets [`Self::max_message_bytes`].
    #[must_use]
    pub const fn with_max_message_bytes(mut self, n: usize) -> Self {
        self.max_message_bytes = n;
        self
    }

    /// Sets [`Self::max_read_bytes`].
    #[must_use]
    pub const fn with_max_read_bytes(mut self, n: u32) -> Self {
        self.max_read_bytes = n;
        self
    }

    /// Sets [`Self::max_write_bytes`].
    #[must_use]
    pub const fn with_max_write_bytes(mut self, n: u32) -> Self {
        self.max_write_bytes = n;
        self
    }

    /// Sets [`Self::max_transact_bytes`].
    #[must_use]
    pub const fn with_max_transact_bytes(mut self, n: u32) -> Self {
        self.max_transact_bytes = n;
        self
    }

    /// Sets [`Self::max_directory_entries`].
    #[must_use]
    pub const fn with_max_directory_entries(mut self, n: usize) -> Self {
        self.max_directory_entries = n;
        self
    }

    /// Sets [`Self::max_shares`].
    #[must_use]
    pub const fn with_max_shares(mut self, n: usize) -> Self {
        self.max_shares = n;
        self
    }

    /// Sets [`Self::max_rpc_stub_bytes`].
    #[must_use]
    pub const fn with_max_rpc_stub_bytes(mut self, n: usize) -> Self {
        self.max_rpc_stub_bytes = n;
        self
    }

    /// Sets [`Self::max_interim_responses`].
    #[must_use]
    pub const fn with_max_interim_responses(mut self, n: usize) -> Self {
        self.max_interim_responses = n;
        self
    }

    fn validate(&self) -> Result<()> {
        let io = [self.max_read_bytes, self.max_write_bytes, self.max_transact_bytes];
        if io.contains(&0) || self.max_directory_entries == 0 || self.max_shares == 0 || self.max_rpc_stub_bytes == 0 {
            return Err(Error::InvalidArgument("limits must be non-zero"));
        }
        let largest = io.into_iter().max().map_or(0, |n| n as usize);
        if self.max_message_bytes < largest.saturating_add(1024) || self.max_message_bytes > crate::framing::MAX_FRAME_LEN {
            return Err(Error::InvalidArgument("max_message_bytes must exceed the I/O limits by 1 KiB and fit a Direct TCP frame"));
        }
        Ok(())
    }
}

/// Everything [`Client::connect`](crate::Client::connect) needs besides the transport and the environment.
///
/// `Debug` never prints the password.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub(crate) server: String,
    pub(crate) credentials: Credentials,
    pub(crate) dialects: Vec<Dialect>,
    pub(crate) encryption: EncryptionPolicy,
    pub(crate) ciphers: Vec<Cipher>,
    pub(crate) signing: Vec<SigningAlgorithm>,
    pub(crate) limits: Limits,
}

impl ClientConfig {
    /// Default cipher preference, matching Windows 11: AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM.
    pub const DEFAULT_CIPHERS: [Cipher; 4] = [Cipher::Aes128Gcm, Cipher::Aes128Ccm, Cipher::Aes256Gcm, Cipher::Aes256Ccm];

    /// Default SMB 3.1.1 signing preference: AES-GMAC, AES-CMAC, HMAC-SHA256.
    pub const DEFAULT_SIGNING: [SigningAlgorithm; 3] = [SigningAlgorithm::AesGmac, SigningAlgorithm::AesCmac, SigningAlgorithm::HmacSha256];

    /// Configuration for `server` (a host name or address; used for the `cifs/<server>` SPN, UNC paths and the
    /// srvsvc server name) with the default dialects ([`Dialect::DEFAULT`]), [`EncryptionPolicy::IfRequired`],
    /// the default algorithm preferences and [`Limits::default`].
    #[must_use]
    pub fn new(server: impl Into<String>, credentials: Credentials) -> Self {
        Self {
            server: server.into(),
            credentials,
            dialects: Dialect::DEFAULT.to_vec(),
            encryption: EncryptionPolicy::default(),
            ciphers: Self::DEFAULT_CIPHERS.to_vec(),
            signing: Self::DEFAULT_SIGNING.to_vec(),
            limits: Limits::default(),
        }
    }

    /// Dialects to offer. Order does not matter; the server picks the highest common one.
    #[must_use]
    pub fn with_dialects(mut self, dialects: impl IntoIterator<Item = Dialect>) -> Self {
        let mut dialects: Vec<_> = dialects.into_iter().collect();
        dialects.sort_unstable();
        dialects.dedup();
        self.dialects = dialects;
        self
    }

    /// Encryption policy.
    #[must_use]
    pub const fn with_encryption(mut self, policy: EncryptionPolicy) -> Self {
        self.encryption = policy;
        self
    }

    /// Ciphers in order of preference. SMB 3.0 and 3.0.2 can only use AES-128-CCM, so they encrypt only when it is
    /// in this list. An empty list disables encryption.
    #[must_use]
    pub fn with_ciphers(mut self, ciphers: impl IntoIterator<Item = Cipher>) -> Self {
        self.ciphers = dedup(ciphers);
        self
    }

    /// SMB 3.1.1 signing algorithms in order of preference (other dialects have a fixed algorithm). If the server
    /// ignores the SMB2_SIGNING_CAPABILITIES context, AES-CMAC is used and must be in this list.
    #[must_use]
    pub fn with_signing_algorithms(mut self, algorithms: impl IntoIterator<Item = SigningAlgorithm>) -> Self {
        self.signing = dedup(algorithms);
        self
    }

    /// Limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Server name.
    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// Credentials.
    #[must_use]
    pub const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Offered dialects, oldest first.
    #[must_use]
    pub fn dialects(&self) -> &[Dialect] {
        &self.dialects
    }

    /// Encryption policy.
    #[must_use]
    pub const fn encryption(&self) -> EncryptionPolicy {
        self.encryption
    }

    /// Cipher preference.
    #[must_use]
    pub fn ciphers(&self) -> &[Cipher] {
        &self.ciphers
    }

    /// SMB 3.1.1 signing algorithm preference.
    #[must_use]
    pub fn signing_algorithms(&self) -> &[SigningAlgorithm] {
        &self.signing
    }

    /// Limits.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.server.is_empty() || self.server.contains(['\\', '/', '\0']) {
            return Err(Error::InvalidArgument("server name must be a non-empty host name or address"));
        }
        if self.credentials.user().is_empty() {
            // Anonymous sessions are a non-goal; refuse before anything is sent.
            return Err(Error::InvalidArgument("user name must not be empty"));
        }
        if self.dialects.is_empty() {
            return Err(Error::InvalidArgument("no dialects configured"));
        }
        if self.dialects.contains(&Dialect::Smb311) && self.signing.is_empty() {
            return Err(Error::InvalidArgument("SMB 3.1.1 needs at least one signing algorithm"));
        }
        self.limits.validate()
    }

    /// Highest offered dialect.
    pub(crate) fn max_dialect(&self) -> Dialect {
        self.dialects.last().copied().unwrap_or(Dialect::Smb202)
    }
}

fn dedup<T: PartialEq>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut out: Vec<T> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let config = ClientConfig::new("srv", Credentials::new("u", "secret-password"));
        config.validate().unwrap();
        assert_eq!(config.dialects(), &Dialect::DEFAULT);
        assert_eq!(config.max_dialect(), Dialect::Smb311);
        assert!(!format!("{config:?}").contains("secret-password"));
        let config = config.with_dialects([Dialect::Smb311, Dialect::Smb202, Dialect::Smb311]);
        assert_eq!(config.dialects(), &[Dialect::Smb202, Dialect::Smb311]);
        assert!(config.clone().with_dialects([]).validate().is_err());
        assert!(config.clone().with_signing_algorithms([]).validate().is_err());
        assert!(config.clone().with_dialects([Dialect::Smb302]).with_signing_algorithms([]).validate().is_ok());
        assert_eq!(config.clone().with_ciphers([Cipher::Aes128Ccm, Cipher::Aes128Ccm]).ciphers(), &[Cipher::Aes128Ccm]);
        for bad in ["", "a\\b", "a/b"] {
            assert!(ClientConfig::new(bad, Credentials::new("u", "p")).validate().is_err());
        }
        assert!(config.clone().with_limits(Limits::default().with_max_read_bytes(2 << 20)).validate().is_err());
        assert!(config.clone().with_limits(Limits::default().with_max_shares(0)).validate().is_err());
        let big = Limits::default().with_max_read_bytes(8 << 20).with_max_message_bytes(9 << 20);
        assert!(config.with_limits(big).validate().is_ok());
    }
}
