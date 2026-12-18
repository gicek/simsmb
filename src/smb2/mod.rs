//! SMB 2/3 wire codecs ([MS-SMB2] 2.2) and the file information classes we use ([MS-FSCC] 2.4, 2.5).
//!
//! Every message has a request and a response type. Each implements [`Message`], which encodes and decodes the
//! body that follows the 64-byte header. The client uses [`encode_message`] for requests and [`decode_message`]
//! (or [`Header::decode`] followed by [`decode_body`]) for responses; the in-memory test server does the opposite.
//!
//! Conventions shared by every decoder:
//!
//! - All offsets on the wire are relative to the start of the SMB2 header, so decoders read from a [`Reader`] over
//!   the *whole* message.
//! - The body's StructureSize must match the value fixed by [MS-SMB2] 2.2, and the fixed part of the body must be
//!   present. An odd StructureSize means a variable `Buffer` follows. When that buffer is empty, request encoders
//!   still emit one zero byte ([MS-SMB2] 2.2.13 requires it for CREATE, and Samba rejects other odd-sized requests
//!   without it), except QUERY_INFO and IOCTL, which Windows sends without it. Response encoders emit it only for the
//!   ERROR response, matching Windows. Decoders require it only in a CREATE request, where the spec is explicit.
//! - Variable buffers must lie inside the message and must not start inside the header or the fixed part of the
//!   body. A zero length makes the offset irrelevant.
//! - Compounding is never used: a message whose NextCommand is not zero is rejected ([`Header::decode`]).
//! - Allocations are bounded by bytes actually present in the message, never by a peer length field alone.

use crate::codec::{Reader, Writer};
use crate::{Command, Error, Result};

mod create;
mod directory;
mod file;
mod header;
mod info;
mod ioctl;
mod misc;
mod negotiate;
mod session;
mod tree;
mod types;

#[cfg(test)]
mod tests;

// Flat namespace for the client and test server; unused until they are written.
#[allow(unused_imports)]
pub(crate) use {create::*, directory::*, file::*, header::*, info::*, ioctl::*, misc::*, negotiate::*, session::*, tree::*, types::*};
// Value types that are part of the public API (re-exported from the crate root).
pub use {
    create::CreateAction, directory::DirectoryEntry, info::FileInfo, types::FileAttributes, types::FileId, types::FileTime,
    types::ShareType,
};

/// Small bit-flag newtype without an external crate. Unknown bits are preserved.
macro_rules! bitflags {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident($ty:ty) {
            $( $(#[$fmeta:meta])* const $flag:ident = $value:expr; )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
        #[allow(unreachable_pub)]
        $vis struct $name($ty);

        #[allow(unreachable_pub, dead_code)]
        impl $name {
            $( $(#[$fmeta])* $vis const $flag: Self = Self($value); )*

            /// No bits set.
            #[must_use]
            $vis const fn empty() -> Self {
                Self(0)
            }

            /// Wrap a raw value; unknown bits are kept.
            #[must_use]
            $vis const fn from_bits(bits: $ty) -> Self {
                Self(bits)
            }

            /// Raw value.
            #[must_use]
            $vis const fn bits(self) -> $ty {
                self.0
            }

            /// `true` if every bit of `other` is set in `self`.
            #[must_use]
            $vis const fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }

            /// `true` if any bit of `other` is set in `self`.
            #[must_use]
            $vis const fn intersects(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }

            /// `true` if no bit is set.
            #[must_use]
            $vis const fn is_empty(self) -> bool {
                self.0 == 0
            }

            /// Bits set in `self` or `other`.
            #[must_use]
            $vis const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            /// Bits set in `self` but not in `other`.
            #[must_use]
            $vis const fn difference(self, other: Self) -> Self {
                Self(self.0 & !other.0)
            }

            /// Set or clear the bits of `other`.
            $vis fn set(&mut self, other: Self, value: bool) {
                *self = if value { self.union(other) } else { self.difference(other) };
            }

            const NAMES: &'static [(&'static str, $ty)] = &[$((stringify!($flag), $value)),*];
        }

        impl std::ops::BitOr for $name {
            type Output = Self;
            fn bitor(self, rhs: Self) -> Self {
                self.union(rhs)
            }
        }

        impl std::ops::BitOrAssign for $name {
            fn bitor_assign(&mut self, rhs: Self) {
                *self = self.union(rhs);
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let mut rest = self.0;
                let mut first = true;
                write!(f, "{}(", stringify!($name))?;
                for &(name, bit) in Self::NAMES {
                    // Names are matched greedily in definition order; zero-valued names never match.
                    if bit != 0 && rest & bit == bit {
                        write!(f, "{}{name}", if first { "" } else { " | " })?;
                        rest &= !bit;
                        first = false;
                    }
                }
                if rest != 0 {
                    write!(f, "{}{rest:#x}", if first { "" } else { " | " })?;
                }
                write!(f, ")")
            }
        }
    };
}
pub(crate) use bitflags;

/// Length of the SMB2 packet header ([MS-SMB2] 2.2.1).
pub(crate) const HEADER_LEN: usize = 64;

/// A message body that follows the 64-byte header.
pub(crate) trait Message: Sized {
    /// Command carried in the header.
    const COMMAND: Command;
    /// `true` for server-to-client messages: the header's SMB2_FLAGS_SERVER_TO_REDIR bit.
    const RESPONSE: bool;
    /// StructureSize from [MS-SMB2] 2.2. Odd values mean a variable `Buffer` follows the fixed part.
    const STRUCTURE_SIZE: u16;

    /// Write the body after its StructureSize field. `w` already holds the header, so `w.position()` is the
    /// offset from the start of the header.
    ///
    /// # Errors
    /// `InvalidArgument` if a field does not fit its wire representation.
    fn encode_body(&self, w: &mut Writer) -> Result<()>;

    /// Read the body. `r` covers the whole message and is positioned just after StructureSize; the fixed part
    /// of the body is known to be present.
    ///
    /// # Errors
    /// `Malformed` if the body violates [MS-SMB2].
    fn decode_body(r: &mut Reader<'_>) -> Result<Self>;
}

/// Length of the fixed part of a body with the given StructureSize, including the StructureSize field.
const fn fixed_len(structure_size: u16) -> usize {
    (structure_size & !1) as usize
}

/// Encode a complete message. The header's command and SERVER_TO_REDIR flag are taken from `M`, and its
/// ASYNC_COMMAND flag from the header's id form; everything else is written as given.
///
/// # Errors
/// `InvalidArgument` if a field does not fit its wire representation.
pub(crate) fn encode_message<M: Message>(header: &Header, body: &M) -> Result<Vec<u8>> {
    let mut header = header.clone();
    header.command = M::COMMAND;
    header.flags.set(HeaderFlags::SERVER_TO_REDIR, M::RESPONSE);
    let mut w = Writer::with_capacity(HEADER_LEN + fixed_len(M::STRUCTURE_SIZE) + 1);
    header.encode(&mut w);
    w.u16(M::STRUCTURE_SIZE);
    body.encode_body(&mut w)?;
    Ok(w.into_vec())
}

/// Decode a complete message: header checks ([`Header::decode`]), command and direction match `M`, then the body.
///
/// Do not use this for responses that may carry an ERROR body (see [`has_error_body`]); decode the header first.
///
/// # Errors
/// `Malformed` if the header or body is invalid or the message is not an `M`.
pub(crate) fn decode_message<M: Message>(message: &[u8]) -> Result<(Header, M)> {
    let header = Header::decode(message)?;
    if header.command != M::COMMAND {
        return Err(Error::Malformed("unexpected command in header"));
    }
    if header.flags.contains(HeaderFlags::SERVER_TO_REDIR) != M::RESPONSE {
        return Err(Error::Malformed("message direction does not match"));
    }
    Ok((header, decode_body(message)?))
}

/// Decode the body of `message` (header already validated by the caller) as `M`.
///
/// # Errors
/// `Malformed` if the body is invalid.
pub(crate) fn decode_body<M: Message>(message: &[u8]) -> Result<M> {
    let mut r = body_reader(message, M::STRUCTURE_SIZE)?;
    M::decode_body(&mut r)
}

/// Reader over `message` positioned after a StructureSize that has been checked against `expected`, with the fixed
/// part of the body known to be present.
fn body_reader(message: &[u8], expected: u16) -> Result<Reader<'_>> {
    let mut r = Reader::new(message);
    r.seek(HEADER_LEN).map_err(|_| Error::Malformed("message shorter than the SMB2 header"))?;
    if r.u16()? != expected {
        return Err(Error::Malformed("wrong body StructureSize"));
    }
    if message.len() < HEADER_LEN + fixed_len(expected) {
        return Err(Error::Malformed("message body truncated"));
    }
    Ok(r)
}

/// Variable buffer at `offset`/`len` (relative to the header start). Empty when `len` is zero; otherwise it must lie
/// inside the message and start at or after `min_offset`, the end of the fixed part of the body.
fn buffer_at<'a>(r: &Reader<'a>, offset: usize, len: usize, min_offset: usize) -> Result<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if offset < min_offset {
        return Err(Error::Malformed("buffer offset points into the header or fixed body"));
    }
    r.slice_at(offset, len)
}

/// End of the fixed part of a body with this StructureSize, relative to the header start.
const fn body_end(structure_size: u16) -> usize {
    HEADER_LEN + fixed_len(structure_size)
}

/// Write the single byte a variable `Buffer` must contain when it would otherwise be empty ([MS-SMB2] 2.2: "the
/// Buffer field MUST be at least one byte").
fn pad_empty_buffer(w: &mut Writer, structure_size: u16) {
    if w.position() == body_end(structure_size) {
        w.u8(0);
    }
}

/// Fixed-size 16-bit offset for a buffer starting at `pos`, or 0 for an empty buffer.
fn offset_u16(pos: usize, len: usize) -> Result<u16> {
    crate::codec::len_u16(if len == 0 { 0 } else { pos })
}

/// Decode a UTF-16LE name, rejecting odd lengths and unpaired surrogates.
fn read_utf16(bytes: &[u8]) -> Result<String> {
    crate::codec::from_utf16le(bytes)
}

/// `true` if a response with this command and status carries the command's normal body; `false` if it carries an
/// SMB2 ERROR Response body ([MS-SMB2] 3.3.4.4). Interim `STATUS_PENDING` responses carry an ERROR body.
#[must_use]
pub(crate) fn has_normal_body(command: Command, status: crate::NtStatus) -> bool {
    use crate::NtStatus;
    if !status.is_error() && !status.is_warning() && status != NtStatus::PENDING {
        return true;
    }
    matches!(
        (command, status),
        (Command::SessionSetup, NtStatus::MORE_PROCESSING_REQUIRED)
            | (Command::QueryInfo | Command::Read | Command::Ioctl, NtStatus::BUFFER_OVERFLOW)
            | (Command::ChangeNotify, NtStatus::NOTIFY_ENUM_DIR)
    )
}

/// Inverse of [`has_normal_body`].
#[must_use]
pub(crate) fn has_error_body(command: Command, status: crate::NtStatus) -> bool {
    !has_normal_body(command, status)
}
