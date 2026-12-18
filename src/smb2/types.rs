//! Value types shared by several messages. The public ones are re-exported by the client.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::bitflags;
use crate::codec::{Reader, Writer};
use crate::{Error, Result};

/// Handle of an open file, directory or pipe: the 16-byte SMB2_FILEID ([MS-SMB2] 2.2.14.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
#[allow(unreachable_pub)]
pub struct FileId {
    persistent: u64,
    volatile: u64,
}

#[allow(unreachable_pub)]
impl FileId {
    /// All bits set: the FileId used by requests that do not refer to an open, such as
    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.31) and related compound requests.
    pub const ANY: Self = Self { persistent: u64::MAX, volatile: u64::MAX };

    /// Build from the Persistent and Volatile halves.
    #[must_use]
    pub const fn new(persistent: u64, volatile: u64) -> Self {
        Self { persistent, volatile }
    }

    /// Persistent half (stable across reconnects for durable handles).
    #[must_use]
    pub const fn persistent(self) -> u64 {
        self.persistent
    }

    /// Volatile half.
    #[must_use]
    pub const fn volatile(self) -> u64 {
        self.volatile
    }

    /// Wire form: Persistent then Volatile, little-endian.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        let mut out = [0; 16];
        out[..8].copy_from_slice(&self.persistent.to_le_bytes());
        out[8..].copy_from_slice(&self.volatile.to_le_bytes());
        out
    }

    /// Parse the wire form.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        let mut r = Reader::new(&bytes);
        // Infallible: the array is exactly 16 bytes.
        Self { persistent: r.u64().unwrap_or(0), volatile: r.u64().unwrap_or(0) }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { persistent: r.u64()?, volatile: r.u64()? })
    }

    pub(crate) fn write(self, w: &mut Writer) {
        w.u64(self.persistent).u64(self.volatile);
    }
}

impl fmt::Debug for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileId({:016x}:{:016x})", self.persistent, self.volatile)
    }
}

/// A Windows FILETIME: 100-nanosecond intervals since 1601-01-01 UTC ([MS-DTYP] 2.3.3).
///
/// Zero means "not set" (for example a time the server did not report, or a SET_INFO field to leave unchanged).
/// Values above `i64::MAX` are special markers on the wire (such as −1, "stop updating this time") rather than
/// times.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[allow(unreachable_pub)]
pub struct FileTime(u64);

#[allow(unreachable_pub)]
impl FileTime {
    /// "Not set".
    pub const ZERO: Self = Self(0);

    /// FILETIME of 1970-01-01T00:00:00Z.
    const UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    const TICKS_PER_SECOND: u64 = 10_000_000;

    /// Wrap a raw wire value.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Raw wire value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// `false` for the "not set" value 0.
    #[must_use]
    pub const fn is_set(self) -> bool {
        self.0 != 0
    }

    /// Convert to [`SystemTime`]. Returns `None` for 0 ("not set"), for special values above `i64::MAX`, and for
    /// times the platform cannot represent.
    #[must_use]
    pub fn to_system_time(self) -> Option<SystemTime> {
        if self.0 == 0 || self.0 > i64::MAX as u64 {
            return None;
        }
        let ticks_to_duration = |t: u64| Duration::new(t / Self::TICKS_PER_SECOND, (t % Self::TICKS_PER_SECOND) as u32 * 100);
        if self.0 >= Self::UNIX_EPOCH {
            UNIX_EPOCH.checked_add(ticks_to_duration(self.0 - Self::UNIX_EPOCH))
        } else {
            UNIX_EPOCH.checked_sub(ticks_to_duration(Self::UNIX_EPOCH - self.0))
        }
    }

    /// Convert from [`SystemTime`], truncating to 100 ns (towards the past). Returns `None` before 1601-01-01 or
    /// after the largest FILETIME (`i64::MAX` ticks). 1601-01-01T00:00:00Z itself maps to 0, "not set".
    #[must_use]
    pub fn from_system_time(time: SystemTime) -> Option<Self> {
        let raw = match time.duration_since(UNIX_EPOCH) {
            Ok(after) => {
                let ticks = u64::try_from(after.as_nanos() / 100).ok()?;
                Self::UNIX_EPOCH.checked_add(ticks)?
            }
            Err(before) => {
                let ticks = u64::try_from(before.duration().as_nanos().div_ceil(100)).ok()?;
                Self::UNIX_EPOCH.checked_sub(ticks)?
            }
        };
        (raw <= i64::MAX as u64).then_some(Self(raw))
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        r.u64().map(Self)
    }
}

impl fmt::Debug for FileTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileTime({})", self.0)
    }
}

bitflags! {
    /// File attributes ([MS-FSCC] 2.6).
    pub struct FileAttributes(u32) {
        /// FILE_ATTRIBUTE_READONLY.
        const READONLY = 0x0000_0001;
        /// FILE_ATTRIBUTE_HIDDEN.
        const HIDDEN = 0x0000_0002;
        /// FILE_ATTRIBUTE_SYSTEM.
        const SYSTEM = 0x0000_0004;
        /// FILE_ATTRIBUTE_DIRECTORY.
        const DIRECTORY = 0x0000_0010;
        /// FILE_ATTRIBUTE_ARCHIVE.
        const ARCHIVE = 0x0000_0020;
        /// FILE_ATTRIBUTE_NORMAL: valid only on its own.
        const NORMAL = 0x0000_0080;
        /// FILE_ATTRIBUTE_TEMPORARY.
        const TEMPORARY = 0x0000_0100;
        /// FILE_ATTRIBUTE_SPARSE_FILE.
        const SPARSE_FILE = 0x0000_0200;
        /// FILE_ATTRIBUTE_REPARSE_POINT (symbolic links, junctions, ...).
        const REPARSE_POINT = 0x0000_0400;
        /// FILE_ATTRIBUTE_COMPRESSED.
        const COMPRESSED = 0x0000_0800;
        /// FILE_ATTRIBUTE_OFFLINE.
        const OFFLINE = 0x0000_1000;
        /// FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.
        const NOT_CONTENT_INDEXED = 0x0000_2000;
        /// FILE_ATTRIBUTE_ENCRYPTED.
        const ENCRYPTED = 0x0000_4000;
        /// FILE_ATTRIBUTE_INTEGRITY_STREAM.
        const INTEGRITY_STREAM = 0x0000_8000;
        /// FILE_ATTRIBUTE_NO_SCRUB_DATA.
        const NO_SCRUB_DATA = 0x0002_0000;
        /// FILE_ATTRIBUTE_RECALL_ON_OPEN.
        const RECALL_ON_OPEN = 0x0004_0000;
        /// FILE_ATTRIBUTE_PINNED.
        const PINNED = 0x0008_0000;
        /// FILE_ATTRIBUTE_UNPINNED.
        const UNPINNED = 0x0010_0000;
        /// FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.
        const RECALL_ON_DATA_ACCESS = 0x0040_0000;
    }
}

#[allow(unreachable_pub)]
impl FileAttributes {
    /// The entry is a directory.
    #[must_use]
    pub const fn is_directory(self) -> bool {
        self.contains(Self::DIRECTORY)
    }

    /// The entry is read-only.
    #[must_use]
    pub const fn is_readonly(self) -> bool {
        self.contains(Self::READONLY)
    }

    /// The entry is hidden.
    #[must_use]
    pub const fn is_hidden(self) -> bool {
        self.contains(Self::HIDDEN)
    }

    /// The entry is a reparse point (symbolic link, junction, mount point, ...).
    #[must_use]
    pub const fn is_reparse_point(self) -> bool {
        self.contains(Self::REPARSE_POINT)
    }
}

bitflags! {
    /// Global capabilities exchanged in NEGOTIATE ([MS-SMB2] 2.2.3, 2.2.4).
    pub struct Capabilities(u32) {
        /// SMB2_GLOBAL_CAP_DFS.
        const DFS = 0x0000_0001;
        /// SMB2_GLOBAL_CAP_LEASING.
        const LEASING = 0x0000_0002;
        /// SMB2_GLOBAL_CAP_LARGE_MTU: multi-credit requests.
        const LARGE_MTU = 0x0000_0004;
        /// SMB2_GLOBAL_CAP_MULTI_CHANNEL.
        const MULTI_CHANNEL = 0x0000_0008;
        /// SMB2_GLOBAL_CAP_PERSISTENT_HANDLES.
        const PERSISTENT_HANDLES = 0x0000_0010;
        /// SMB2_GLOBAL_CAP_DIRECTORY_LEASING.
        const DIRECTORY_LEASING = 0x0000_0020;
        /// SMB2_GLOBAL_CAP_ENCRYPTION (3.0 and 3.0.2; 3.1.1 uses the encryption negotiate context).
        const ENCRYPTION = 0x0000_0040;
        /// SMB2_GLOBAL_CAP_NOTIFICATIONS.
        const NOTIFICATIONS = 0x0000_0080;
    }
}

bitflags! {
    /// SecurityMode of NEGOTIATE (16 bits) and SESSION_SETUP (8 bits) ([MS-SMB2] 2.2.3, 2.2.5).
    pub(crate) struct SecurityMode(u16) {
        /// SMB2_NEGOTIATE_SIGNING_ENABLED.
        const SIGNING_ENABLED = 0x0001;
        /// SMB2_NEGOTIATE_SIGNING_REQUIRED.
        const SIGNING_REQUIRED = 0x0002;
    }
}

bitflags! {
    /// SessionFlags of the SESSION_SETUP response ([MS-SMB2] 2.2.6).
    pub struct SessionFlags(u16) {
        /// SMB2_SESSION_FLAG_IS_GUEST: authenticated as guest.
        const IS_GUEST = 0x0001;
        /// SMB2_SESSION_FLAG_IS_NULL: anonymous session.
        const IS_NULL = 0x0002;
        /// SMB2_SESSION_FLAG_ENCRYPT_DATA: the server requires encryption for the whole session (3.x).
        const ENCRYPT_DATA = 0x0004;
    }
}

/// Kind of share returned by TREE_CONNECT ([MS-SMB2] 2.2.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(unreachable_pub)]
pub enum ShareType {
    /// SMB2_SHARE_TYPE_DISK: a file system share.
    Disk,
    /// SMB2_SHARE_TYPE_PIPE: named pipes (IPC$).
    Pipe,
    /// SMB2_SHARE_TYPE_PRINT: a printer.
    Print,
}

impl ShareType {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Disk => 1,
            Self::Pipe => 2,
            Self::Print => 3,
        }
    }

    pub(crate) fn from_code(code: u8) -> Result<Self> {
        Ok(match code {
            1 => Self::Disk,
            2 => Self::Pipe,
            3 => Self::Print,
            _ => return Err(Error::Malformed("unknown share type")),
        })
    }
}

bitflags! {
    /// ShareFlags of the TREE_CONNECT response ([MS-SMB2] 2.2.10). The caching policy is a two-bit field; see
    /// [`ShareFlags::CACHING_MASK`].
    pub struct ShareFlags(u32) {
        /// SMB2_SHAREFLAG_MANUAL_CACHING (caching field value 0).
        const MANUAL_CACHING = 0x0000_0000;
        /// SMB2_SHAREFLAG_NO_CACHING (listed first so that `Debug` names the value 0x30 correctly).
        const NO_CACHING = 0x0000_0030;
        /// SMB2_SHAREFLAG_AUTO_CACHING.
        const AUTO_CACHING = 0x0000_0010;
        /// SMB2_SHAREFLAG_VDO_CACHING.
        const VDO_CACHING = 0x0000_0020;
        /// Mask of the caching policy field.
        const CACHING_MASK = 0x0000_0030;
        /// SMB2_SHAREFLAG_DFS.
        const DFS = 0x0000_0001;
        /// SMB2_SHAREFLAG_DFS_ROOT.
        const DFS_ROOT = 0x0000_0002;
        /// SMB2_SHAREFLAG_RESTRICT_EXCLUSIVE_OPENS.
        const RESTRICT_EXCLUSIVE_OPENS = 0x0000_0100;
        /// SMB2_SHAREFLAG_FORCE_SHARED_DELETE.
        const FORCE_SHARED_DELETE = 0x0000_0200;
        /// SMB2_SHAREFLAG_ALLOW_NAMESPACE_CACHING.
        const ALLOW_NAMESPACE_CACHING = 0x0000_0400;
        /// SMB2_SHAREFLAG_ACCESS_BASED_DIRECTORY_ENUM.
        const ACCESS_BASED_DIRECTORY_ENUM = 0x0000_0800;
        /// SMB2_SHAREFLAG_FORCE_LEVELII_OPLOCK.
        const FORCE_LEVELII_OPLOCK = 0x0000_1000;
        /// SMB2_SHAREFLAG_ENABLE_HASH_V1.
        const ENABLE_HASH_V1 = 0x0000_2000;
        /// SMB2_SHAREFLAG_ENABLE_HASH_V2.
        const ENABLE_HASH_V2 = 0x0000_4000;
        /// SMB2_SHAREFLAG_ENCRYPT_DATA: the server requires encryption on this share (3.x).
        const ENCRYPT_DATA = 0x0000_8000;
        /// SMB2_SHAREFLAG_IDENTITY_REMOTING.
        const IDENTITY_REMOTING = 0x0004_0000;
        /// SMB2_SHAREFLAG_COMPRESS_DATA.
        const COMPRESS_DATA = 0x0010_0000;
        /// SMB2_SHAREFLAG_ISOLATED_TRANSPORT.
        const ISOLATED_TRANSPORT = 0x0020_0000;
    }
}

bitflags! {
    /// Capabilities of the TREE_CONNECT response ([MS-SMB2] 2.2.10).
    pub(crate) struct ShareCapabilities(u32) {
        /// SMB2_SHARE_CAP_DFS.
        const DFS = 0x0000_0008;
        /// SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY.
        const CONTINUOUS_AVAILABILITY = 0x0000_0010;
        /// SMB2_SHARE_CAP_SCALEOUT.
        const SCALEOUT = 0x0000_0020;
        /// SMB2_SHARE_CAP_CLUSTER.
        const CLUSTER = 0x0000_0040;
        /// SMB2_SHARE_CAP_ASYMMETRIC.
        const ASYMMETRIC = 0x0000_0080;
        /// SMB2_SHARE_CAP_REDIRECT_TO_OWNER.
        const REDIRECT_TO_OWNER = 0x0000_0100;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_id_round_trip() {
        let id = FileId::new(0x0102_0304_0506_0708, 0x1112_1314_1516_1718);
        assert_eq!(FileId::from_bytes(id.to_bytes()), id);
        assert_eq!(id.to_bytes()[0], 0x08);
        assert_eq!(FileId::ANY.to_bytes(), [0xFF; 16]);
        assert_eq!(format!("{id:?}"), "FileId(0102030405060708:1112131415161718)");
    }

    #[test]
    fn file_time_conversions() {
        assert_eq!(FileTime::ZERO.to_system_time(), None);
        assert!(!FileTime::ZERO.is_set());
        assert_eq!(FileTime::from_raw(FileTime::UNIX_EPOCH).to_system_time(), Some(UNIX_EPOCH));
        assert_eq!(FileTime::from_system_time(UNIX_EPOCH), Some(FileTime::from_raw(116_444_736_000_000_000)));
        // 2015-06-24 from the 3.1.1 pre-auth blog vector (SystemTime 0x01D0AECBADE5DAD8).
        let t = FileTime::from_raw(0x01D0_AECB_ADE5_DAD8);
        let st = t.to_system_time().unwrap();
        assert_eq!(st.duration_since(UNIX_EPOCH).unwrap().as_secs(), 1_435_184_301);
        assert_eq!(FileTime::from_system_time(st), Some(t));
        // Before 1970, truncated towards the past. `SystemTime` has nanosecond precision on Unix but 100 ns on
        // Windows, where subtracting 1 s 50 ns lands exactly on a tick, so derive the expected tick from what it holds.
        let before = UNIX_EPOCH - Duration::new(1, 50);
        let back = UNIX_EPOCH.duration_since(before).unwrap().as_nanos().div_ceil(100);
        let ft = FileTime::from_system_time(before).unwrap();
        assert_eq!(ft.raw(), FileTime::UNIX_EPOCH - u64::try_from(back).unwrap());
        assert!(back == 10_000_001 || (cfg!(windows) && back == 10_000_000), "{back}");
        assert!(ft.to_system_time().unwrap() <= before);
        // Special and out-of-range values.
        assert_eq!(FileTime::from_raw(u64::MAX).to_system_time(), None);
        assert_eq!(FileTime::from_raw(i64::MAX as u64 + 1).to_system_time(), None);
        if let Some(far) = UNIX_EPOCH.checked_add(Duration::from_secs(1 << 40)) {
            assert_eq!(FileTime::from_system_time(far), None, "beyond i64::MAX ticks");
        }
        if let Some(early) = UNIX_EPOCH.checked_sub(Duration::from_secs(400 * 366 * 86_400)) {
            assert_eq!(FileTime::from_system_time(early), None, "before 1601");
        }
        assert_eq!(FileTime::from_raw(1).to_system_time().map(FileTime::from_system_time), Some(Some(FileTime::from_raw(1))));
    }

    #[test]
    fn attributes_and_flags() {
        let a = FileAttributes::DIRECTORY | FileAttributes::HIDDEN;
        assert!(a.is_directory() && a.is_hidden() && !a.is_readonly() && !a.is_reparse_point());
        assert_eq!(format!("{a:?}"), "FileAttributes(HIDDEN | DIRECTORY)");
        assert_eq!(ShareFlags::from_bits(0x8030).difference(ShareFlags::CACHING_MASK), ShareFlags::ENCRYPT_DATA);
        assert_eq!(format!("{:?}", ShareFlags::from_bits(0x8030)), "ShareFlags(NO_CACHING | ENCRYPT_DATA)");
        assert_eq!(format!("{:?}", ShareFlags::from_bits(0x0010)), "ShareFlags(AUTO_CACHING)");
        assert_eq!(ShareType::from_code(2).unwrap(), ShareType::Pipe);
        assert!(ShareType::from_code(0).is_err());
        for t in [ShareType::Disk, ShareType::Pipe, ShareType::Print] {
            assert_eq!(ShareType::from_code(t.code()).unwrap(), t);
        }
    }
}
