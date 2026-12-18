//! Public argument and result types of the client operations.

use crate::crypto::{Cipher, SigningAlgorithm};
use crate::smb2::{CreateAction, FileAttributes, FileId, FileInfo, FileTime, ShareType, access, create_options, disposition, share_access};
use crate::{Dialect, Error, Result};

/// A connected share, as returned by [`Client::tree_connect`](crate::Client::tree_connect).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TreeId(pub(crate) u32);

impl TreeId {
    /// The TreeId the server assigned.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Properties of a connected share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TreeInfo {
    /// Disk, named pipe or printer share.
    pub share_type: ShareType,
    /// Every request on this tree is encrypted (the share requires it, the session requires it, or
    /// [`EncryptionPolicy::Required`](crate::EncryptionPolicy::Required)).
    pub encrypted: bool,
}

/// Properties of the authenticated session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionInfo {
    /// Negotiated dialect.
    pub dialect: Dialect,
    /// SessionId assigned by the server.
    pub session_id: u64,
    /// Algorithm signing every unencrypted message.
    pub signing: SigningAlgorithm,
    /// Negotiated cipher; `None` when the connection cannot encrypt.
    pub cipher: Option<Cipher>,
    /// Every message of the session is encrypted (`SMB2_SESSION_FLAG_ENCRYPT_DATA` or
    /// [`EncryptionPolicy::Required`](crate::EncryptionPolicy::Required)). Individual shares may still require
    /// encryption when this is `false`; see [`TreeInfo::encrypted`].
    pub encrypted: bool,
    /// Largest READ length the client will request.
    pub max_read_size: u32,
    /// Largest WRITE length the client will send.
    pub max_write_size: u32,
    /// Largest IOCTL / QUERY_DIRECTORY output buffer the client will request.
    pub max_transact_size: u32,
    /// The server supports multi-credit (large MTU) requests.
    pub large_mtu: bool,
    /// ServerGuid from the NEGOTIATE response.
    pub server_guid: [u8; 16],
}

/// What CREATE does when the file exists or does not exist ([MS-SMB2] 2.2.13 CreateDisposition).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Disposition {
    /// Open an existing file; fail with `STATUS_OBJECT_NAME_NOT_FOUND` otherwise.
    #[default]
    Open,
    /// Create a new file; fail with `STATUS_OBJECT_NAME_COLLISION` if it exists.
    Create,
    /// Open the file if it exists, otherwise create it.
    OpenIf,
    /// Open and truncate an existing file; fail if it does not exist.
    Overwrite,
    /// Truncate the file if it exists, otherwise create it.
    OverwriteIf,
    /// Replace the file if it exists, otherwise create it.
    Supersede,
}

impl Disposition {
    const fn code(self) -> u32 {
        match self {
            Self::Open => disposition::OPEN,
            Self::Create => disposition::CREATE,
            Self::OpenIf => disposition::OPEN_IF,
            Self::Overwrite => disposition::OVERWRITE,
            Self::OverwriteIf => disposition::OVERWRITE_IF,
            Self::Supersede => disposition::SUPERSEDE,
        }
    }
}

/// Whether CREATE may open a file, a directory, or either.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Kind {
    #[default]
    Any,
    File,
    Directory,
}

/// FILE_GENERIC_READ ([MS-SMB2] 2.2.13.1.1): read data, attributes and extended attributes, READ_CONTROL, SYNCHRONIZE.
const GENERIC_READ_BITS: u32 =
    access::FILE_READ_DATA | access::FILE_READ_ATTRIBUTES | access::FILE_READ_EA | access::READ_CONTROL | access::SYNCHRONIZE;
/// FILE_GENERIC_WRITE: write and append data, write attributes and extended attributes, READ_CONTROL, SYNCHRONIZE.
const GENERIC_WRITE_BITS: u32 = access::FILE_WRITE_DATA
    | access::FILE_APPEND_DATA
    | access::FILE_WRITE_ATTRIBUTES
    | access::FILE_WRITE_EA
    | access::READ_CONTROL
    | access::SYNCHRONIZE;

/// Parameters of a CREATE request: what to open and how.
///
/// The default opens an existing file or directory for reading, sharing read, write and delete access with other
/// opens. No oplock or lease is ever requested.
///
/// ```
/// use simsmb::{CreateOptions, Disposition};
/// let new_file = CreateOptions::new().write(true).disposition(Disposition::Create).file();
/// let new_dir = CreateOptions::new().disposition(Disposition::Create).directory();
/// # let _ = (new_file, new_dir);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CreateOptions {
    read: bool,
    write: bool,
    delete: bool,
    extra_access: u32,
    share: u32,
    disposition: Disposition,
    kind: Kind,
    attributes: FileAttributes,
    reparse_point: bool,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CreateOptions {
    /// Open an existing file or directory for reading.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            read: true,
            write: false,
            delete: false,
            extra_access: 0,
            share: share_access::ALL,
            disposition: Disposition::Open,
            kind: Kind::Any,
            attributes: FileAttributes::empty(),
            reparse_point: false,
        }
    }

    /// Request read access (FILE_GENERIC_READ; for a directory this includes listing it). On by default.
    #[must_use]
    pub const fn read(mut self, on: bool) -> Self {
        self.read = on;
        self
    }

    /// Request write access (FILE_GENERIC_WRITE), needed to write data or change attributes, times and size.
    #[must_use]
    pub const fn write(mut self, on: bool) -> Self {
        self.write = on;
        self
    }

    /// Request DELETE access, needed to delete or rename.
    #[must_use]
    pub const fn delete(mut self, on: bool) -> Self {
        self.delete = on;
        self
    }

    /// Add raw access mask bits ([MS-SMB2] 2.2.13.1).
    #[must_use]
    pub const fn access_mask(mut self, bits: u32) -> Self {
        self.extra_access |= bits;
        self
    }

    /// Which access other opens may have at the same time: read, write, delete. All three by default.
    #[must_use]
    pub const fn share(mut self, read: bool, write: bool, delete: bool) -> Self {
        self.share = (if read { share_access::READ } else { 0 })
            | (if write { share_access::WRITE } else { 0 })
            | (if delete { share_access::DELETE } else { 0 });
        self
    }

    /// What to do when the file exists or not.
    #[must_use]
    pub const fn disposition(mut self, disposition: Disposition) -> Self {
        self.disposition = disposition;
        self
    }

    /// Only open or create a directory (FILE_DIRECTORY_FILE).
    #[must_use]
    pub const fn directory(mut self) -> Self {
        self.kind = Kind::Directory;
        self
    }

    /// Only open or create a non-directory file (FILE_NON_DIRECTORY_FILE).
    #[must_use]
    pub const fn file(mut self) -> Self {
        self.kind = Kind::File;
        self
    }

    /// Open a symbolic link, junction or other reparse point itself instead of what it points to
    /// (FILE_OPEN_REPARSE_POINT). Deleting or renaming through such an open affects the link, never its target.
    /// Ordinary files and directories open as usual.
    #[must_use]
    pub const fn open_reparse_point(mut self) -> Self {
        self.reparse_point = true;
        self
    }

    /// Attributes for a newly created file.
    #[must_use]
    pub const fn attributes(mut self, attributes: FileAttributes) -> Self {
        self.attributes = attributes;
        self
    }

    pub(crate) fn desired_access(&self) -> Result<u32> {
        let mut mask = self.extra_access | access::FILE_READ_ATTRIBUTES;
        if self.read {
            mask |= GENERIC_READ_BITS;
        }
        if self.write {
            mask |= GENERIC_WRITE_BITS;
        }
        if self.delete {
            mask |= access::DELETE;
        }
        // MAXIMUM_ALLOWED and generic bits are fine on the wire, but ACCESS_SYSTEM_SECURITY needs a privilege we never hold.
        if mask & access::ACCESS_SYSTEM_SECURITY != 0 {
            return Err(Error::InvalidArgument("ACCESS_SYSTEM_SECURITY is not supported"));
        }
        Ok(mask)
    }

    pub(crate) const fn share_access(&self) -> u32 {
        self.share
    }

    pub(crate) const fn disposition_code(&self) -> u32 {
        self.disposition.code()
    }

    pub(crate) const fn create_options(&self) -> u32 {
        let kind = match self.kind {
            Kind::Any => 0,
            Kind::File => create_options::NON_DIRECTORY_FILE,
            Kind::Directory => create_options::DIRECTORY_FILE,
        };
        if self.reparse_point { kind | create_options::OPEN_REPARSE_POINT } else { kind }
    }

    pub(crate) const fn file_attributes(&self) -> FileAttributes {
        self.attributes
    }
}

/// Result of [`Client::create`](crate::Client::create).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Open {
    /// Handle for later requests; close it with [`Client::close`](crate::Client::close).
    pub file_id: FileId,
    /// Times, size and attributes from the CREATE response.
    pub info: FileInfo,
    /// Whether the file was opened, created, overwritten or superseded.
    pub create_action: CreateAction,
}

/// New times and attributes for [`Client::set_basic_info`](crate::Client::set_basic_info) ([MS-FSCC] 2.4.7).
///
/// A zero [`FileTime`] or empty [`FileAttributes`] leaves that value unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BasicInfo {
    /// CreationTime.
    pub created: FileTime,
    /// LastAccessTime.
    pub accessed: FileTime,
    /// LastWriteTime.
    pub written: FileTime,
    /// ChangeTime.
    pub changed: FileTime,
    /// FileAttributes.
    pub attributes: FileAttributes,
}

impl BasicInfo {
    /// Change nothing; set the fields to change.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            created: FileTime::ZERO,
            accessed: FileTime::ZERO,
            written: FileTime::ZERO,
            changed: FileTime::ZERO,
            attributes: FileAttributes::empty(),
        }
    }

    /// Sets LastWriteTime.
    #[must_use]
    pub const fn with_written(mut self, time: FileTime) -> Self {
        self.written = time;
        self
    }

    /// Sets FileAttributes.
    #[must_use]
    pub const fn with_attributes(mut self, attributes: FileAttributes) -> Self {
        self.attributes = attributes;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_options_map_to_wire_values() {
        let o = CreateOptions::new();
        assert_eq!(o.desired_access().unwrap(), 0x0012_0089);
        assert_eq!(o.share_access(), 7);
        assert_eq!((o.disposition_code(), o.create_options()), (1, 0));
        let o = CreateOptions::new()
            .read(false)
            .write(true)
            .delete(true)
            .share(true, false, false)
            .disposition(Disposition::OverwriteIf)
            .file();
        assert_eq!(o.desired_access().unwrap(), 0x0012_0116 | 0x0001_0000 | 0x80);
        assert_eq!((o.share_access(), o.disposition_code(), o.create_options()), (1, 5, 0x40));
        assert_eq!(CreateOptions::new().directory().disposition(Disposition::Create).create_options(), 1);
        assert_eq!(CreateOptions::new().open_reparse_point().create_options(), 0x0020_0000);
        assert_eq!(CreateOptions::new().file().open_reparse_point().create_options(), 0x0020_0040);
        assert!(CreateOptions::new().access_mask(access::ACCESS_SYSTEM_SECURITY).desired_access().is_err());
    }
}
