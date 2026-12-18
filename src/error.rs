//! Errors and NT status codes.

use std::fmt;

/// Result alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong while talking to an SMB server.
///
/// Messages never contain credentials, keys or server-controlled text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The server answered a request with an error status.
    #[error("server returned {status} for {command}")]
    Status {
        /// Command that failed.
        command: Command,
        /// Status code from the response header.
        status: NtStatus,
    },
    /// Authentication failed or the server refused the credentials.
    #[error("authentication failed: {0}")]
    Auth(&'static str),
    /// A message from the server is malformed or violates the protocol.
    #[error("malformed or unexpected server message: {0}")]
    Malformed(&'static str),
    /// A security check failed: bad signature, missing encryption, downgrade, or similar.
    #[error("security check failed: {0}")]
    Security(&'static str),
    /// The server requires something this client does not implement, or the configuration excludes it.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    /// A configured limit was exceeded.
    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),
    /// The caller passed an invalid argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    /// The transport failed.
    #[error("transport error: {0}")]
    Transport(#[from] std::io::Error),
    /// The environment could not provide random bytes.
    #[error("random number generator failed")]
    Random,
    /// An earlier failure or a dropped request left the connection unusable. Reconnect.
    #[error("connection is unusable after an earlier failure")]
    Poisoned,
}

impl Error {
    /// Status code when the server returned an error status.
    #[must_use]
    pub fn status(&self) -> Option<NtStatus> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// SMB2 command codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum Command {
    Negotiate,
    SessionSetup,
    Logoff,
    TreeConnect,
    TreeDisconnect,
    Create,
    Close,
    Flush,
    Read,
    Write,
    Lock,
    Ioctl,
    Cancel,
    Echo,
    QueryDirectory,
    ChangeNotify,
    QueryInfo,
    SetInfo,
    OplockBreak,
}

impl Command {
    /// Wire value.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Parse a wire value.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            0 => Self::Negotiate,
            1 => Self::SessionSetup,
            2 => Self::Logoff,
            3 => Self::TreeConnect,
            4 => Self::TreeDisconnect,
            5 => Self::Create,
            6 => Self::Close,
            7 => Self::Flush,
            8 => Self::Read,
            9 => Self::Write,
            10 => Self::Lock,
            11 => Self::Ioctl,
            12 => Self::Cancel,
            13 => Self::Echo,
            14 => Self::QueryDirectory,
            15 => Self::ChangeNotify,
            16 => Self::QueryInfo,
            17 => Self::SetInfo,
            18 => Self::OplockBreak,
            _ => return None,
        })
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// An NTSTATUS value ([MS-ERREF] 2.3).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtStatus(pub u32);

macro_rules! statuses {
    ($($name:ident = $value:literal,)*) => {
        impl NtStatus {
            $(
                #[allow(missing_docs)]
                pub const $name: Self = Self($value);
            )*

            /// Symbolic name for well-known codes.
            #[must_use]
            pub const fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

statuses! {
    SUCCESS = 0x0000_0000,
    PENDING = 0x0000_0103,
    NOTIFY_ENUM_DIR = 0x0000_010C,
    BUFFER_OVERFLOW = 0x8000_0005,
    NO_MORE_FILES = 0x8000_0006,
    UNSUCCESSFUL = 0xC000_0001,
    NOT_IMPLEMENTED = 0xC000_0002,
    INVALID_INFO_CLASS = 0xC000_0003,
    INFO_LENGTH_MISMATCH = 0xC000_0004,
    INVALID_HANDLE = 0xC000_0008,
    INVALID_PARAMETER = 0xC000_000D,
    NO_SUCH_FILE = 0xC000_000F,
    END_OF_FILE = 0xC000_0011,
    MORE_PROCESSING_REQUIRED = 0xC000_0016,
    NO_MEMORY = 0xC000_0017,
    ACCESS_DENIED = 0xC000_0022,
    BUFFER_TOO_SMALL = 0xC000_0023,
    OBJECT_NAME_INVALID = 0xC000_0033,
    OBJECT_NAME_NOT_FOUND = 0xC000_0034,
    OBJECT_NAME_COLLISION = 0xC000_0035,
    OBJECT_PATH_INVALID = 0xC000_0039,
    OBJECT_PATH_NOT_FOUND = 0xC000_003A,
    OBJECT_PATH_SYNTAX_BAD = 0xC000_003B,
    SHARING_VIOLATION = 0xC000_0043,
    QUOTA_EXCEEDED = 0xC000_0044,
    DELETE_PENDING = 0xC000_0056,
    PRIVILEGE_NOT_HELD = 0xC000_0061,
    WRONG_PASSWORD = 0xC000_006A,
    LOGON_FAILURE = 0xC000_006D,
    ACCOUNT_RESTRICTION = 0xC000_006E,
    INVALID_LOGON_HOURS = 0xC000_006F,
    INVALID_WORKSTATION = 0xC000_0070,
    PASSWORD_EXPIRED = 0xC000_0071,
    ACCOUNT_DISABLED = 0xC000_0072,
    DISK_FULL = 0xC000_007F,
    INSUFFICIENT_RESOURCES = 0xC000_009A,
    FILE_IS_A_DIRECTORY = 0xC000_00BA,
    NOT_SUPPORTED = 0xC000_00BB,
    NETWORK_NAME_DELETED = 0xC000_00C9,
    BAD_NETWORK_NAME = 0xC000_00CC,
    REQUEST_NOT_ACCEPTED = 0xC000_00D0,
    INTERNAL_ERROR = 0xC000_00E5,
    DIRECTORY_NOT_EMPTY = 0xC000_0101,
    NOT_A_DIRECTORY = 0xC000_0103,
    CANCELLED = 0xC000_0120,
    FILE_CLOSED = 0xC000_0128,
    USER_SESSION_DELETED = 0xC000_0203,
    NETWORK_SESSION_EXPIRED = 0xC000_035C,
    PASSWORD_MUST_CHANGE = 0xC000_0224,
    ACCOUNT_LOCKED_OUT = 0xC000_0234,
    PIPE_BROKEN = 0xC000_014B,
    PIPE_NOT_AVAILABLE = 0xC000_00AC,
    INVALID_DEVICE_REQUEST = 0xC000_0010,
    FS_DRIVER_REQUIRED = 0xC000_019C,
    STOPPED_ON_SYMLINK = 0x8000_002D,
    INVALID_NETWORK_RESPONSE = 0xC000_00C3,
    SMB_BAD_CLUSTER_DIALECT = 0xC000_05C3,
}

impl NtStatus {
    /// Severity is error (top two bits `11`).
    #[must_use]
    pub const fn is_error(self) -> bool {
        self.0 >> 30 == 3
    }

    /// Severity is warning (top two bits `10`).
    #[must_use]
    pub const fn is_warning(self) -> bool {
        self.0 >> 30 == 2
    }
}

impl fmt::Debug for NtStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for NtStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "STATUS_{name} (0x{:08X})", self.0),
            None => write!(f, "0x{:08X}", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_display_and_severity() {
        assert_eq!(NtStatus::LOGON_FAILURE.to_string(), "STATUS_LOGON_FAILURE (0xC000006D)");
        assert_eq!(NtStatus(0xC000_9999).to_string(), "0xC0009999");
        assert!(NtStatus::ACCESS_DENIED.is_error());
        assert!(NtStatus::BUFFER_OVERFLOW.is_warning());
        assert!(!NtStatus::PENDING.is_error());
    }

    #[test]
    fn command_codes_round_trip() {
        for code in 0..=18 {
            assert_eq!(Command::from_code(code).map(Command::code), Some(code));
        }
        assert_eq!(Command::from_code(19), None);
    }
}
