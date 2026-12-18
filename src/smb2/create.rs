//! CREATE request and response with create contexts ([MS-SMB2] 2.2.13, 2.2.13.2, 2.2.14, 2.2.14.2).

use super::{FileAttributes, FileId, FileTime, Message, body_end, buffer_at, pad_empty_buffer, read_utf16};
use crate::codec::{Reader, Writer, len_u16, len_u32, utf16le};
use crate::{Command, Error, Result};

/// Access mask bits ([MS-SMB2] 2.2.13.1.1 for files and pipes, 2.2.13.1.2 for directories; [MS-DTYP] 2.4.3).
pub(crate) mod access {
    pub(crate) const FILE_READ_DATA: u32 = 0x0000_0001;
    pub(crate) const FILE_WRITE_DATA: u32 = 0x0000_0002;
    pub(crate) const FILE_APPEND_DATA: u32 = 0x0000_0004;
    pub(crate) const FILE_READ_EA: u32 = 0x0000_0008;
    pub(crate) const FILE_WRITE_EA: u32 = 0x0000_0010;
    pub(crate) const FILE_EXECUTE: u32 = 0x0000_0020;
    pub(crate) const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    pub(crate) const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub(crate) const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    /// Directory alias of FILE_READ_DATA.
    pub(crate) const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
    /// Directory alias of FILE_WRITE_DATA.
    pub(crate) const FILE_ADD_FILE: u32 = 0x0000_0002;
    /// Directory alias of FILE_APPEND_DATA.
    pub(crate) const FILE_ADD_SUBDIRECTORY: u32 = 0x0000_0004;
    /// Directory alias of FILE_EXECUTE.
    pub(crate) const FILE_TRAVERSE: u32 = 0x0000_0020;
    pub(crate) const DELETE: u32 = 0x0001_0000;
    pub(crate) const READ_CONTROL: u32 = 0x0002_0000;
    pub(crate) const WRITE_DAC: u32 = 0x0004_0000;
    pub(crate) const WRITE_OWNER: u32 = 0x0008_0000;
    pub(crate) const SYNCHRONIZE: u32 = 0x0010_0000;
    pub(crate) const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    pub(crate) const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    pub(crate) const GENERIC_ALL: u32 = 0x1000_0000;
    pub(crate) const GENERIC_EXECUTE: u32 = 0x2000_0000;
    pub(crate) const GENERIC_WRITE: u32 = 0x4000_0000;
    pub(crate) const GENERIC_READ: u32 = 0x8000_0000;
}

/// ShareAccess bits ([MS-SMB2] 2.2.13).
pub(crate) mod share_access {
    pub(crate) const READ: u32 = 0x0000_0001;
    pub(crate) const WRITE: u32 = 0x0000_0002;
    pub(crate) const DELETE: u32 = 0x0000_0004;
    pub(crate) const ALL: u32 = READ | WRITE | DELETE;
}

/// CreateDisposition values ([MS-SMB2] 2.2.13).
pub(crate) mod disposition {
    pub(crate) const SUPERSEDE: u32 = 0;
    pub(crate) const OPEN: u32 = 1;
    pub(crate) const CREATE: u32 = 2;
    pub(crate) const OPEN_IF: u32 = 3;
    pub(crate) const OVERWRITE: u32 = 4;
    pub(crate) const OVERWRITE_IF: u32 = 5;
}

/// CreateOptions bits ([MS-SMB2] 2.2.13).
pub(crate) mod create_options {
    pub(crate) const DIRECTORY_FILE: u32 = 0x0000_0001;
    pub(crate) const WRITE_THROUGH: u32 = 0x0000_0002;
    pub(crate) const SEQUENTIAL_ONLY: u32 = 0x0000_0004;
    pub(crate) const NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
    pub(crate) const SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;
    pub(crate) const SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    pub(crate) const NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    pub(crate) const COMPLETE_IF_OPLOCKED: u32 = 0x0000_0100;
    pub(crate) const NO_EA_KNOWLEDGE: u32 = 0x0000_0200;
    pub(crate) const OPEN_REMOTE_INSTANCE: u32 = 0x0000_0400;
    pub(crate) const RANDOM_ACCESS: u32 = 0x0000_0800;
    pub(crate) const DELETE_ON_CLOSE: u32 = 0x0000_1000;
    pub(crate) const OPEN_BY_FILE_ID: u32 = 0x0000_2000;
    pub(crate) const OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
    pub(crate) const NO_COMPRESSION: u32 = 0x0000_8000;
    pub(crate) const OPEN_REQUIRING_OPLOCK: u32 = 0x0001_0000;
    pub(crate) const DISALLOW_EXCLUSIVE: u32 = 0x0002_0000;
    pub(crate) const RESERVE_OPFILTER: u32 = 0x0010_0000;
    pub(crate) const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub(crate) const OPEN_NO_RECALL: u32 = 0x0040_0000;
    pub(crate) const OPEN_FOR_FREE_SPACE_QUERY: u32 = 0x0080_0000;
}

/// ImpersonationLevel values ([MS-SMB2] 2.2.13).
pub(crate) mod impersonation {
    pub(crate) const ANONYMOUS: u32 = 0;
    pub(crate) const IDENTIFICATION: u32 = 1;
    pub(crate) const IMPERSONATION: u32 = 2;
    pub(crate) const DELEGATE: u32 = 3;
}

/// RequestedOplockLevel / OplockLevel values ([MS-SMB2] 2.2.13, 2.2.14).
pub(crate) mod oplock_level {
    pub(crate) const NONE: u8 = 0x00;
    pub(crate) const II: u8 = 0x01;
    pub(crate) const EXCLUSIVE: u8 = 0x08;
    pub(crate) const BATCH: u8 = 0x09;
    pub(crate) const LEASE: u8 = 0xFF;
}

/// CREATE response Flags ([MS-SMB2] 2.2.14).
pub(crate) const CREATE_FLAG_REPARSEPOINT: u8 = 0x01;

/// What the server did to satisfy a CREATE ([MS-SMB2] 2.2.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(unreachable_pub)]
pub enum CreateAction {
    /// FILE_SUPERSEDED: an existing file was replaced.
    Superseded,
    /// FILE_OPENED: an existing file was opened.
    Opened,
    /// FILE_CREATED: a new file was created.
    Created,
    /// FILE_OVERWRITTEN: an existing file was overwritten.
    Overwritten,
}

impl CreateAction {
    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::Superseded => 0,
            Self::Opened => 1,
            Self::Created => 2,
            Self::Overwritten => 3,
        }
    }

    pub(crate) fn from_code(code: u32) -> Result<Self> {
        Ok(match code {
            0 => Self::Superseded,
            1 => Self::Opened,
            2 => Self::Created,
            3 => Self::Overwritten,
            _ => return Err(Error::Malformed("unknown create action")),
        })
    }
}

/// A create context ([MS-SMB2] 2.2.13.2), kept opaque: name (usually a 4-byte ASCII tag) and data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateContext {
    pub(crate) name: Vec<u8>,
    pub(crate) data: Vec<u8>,
}

/// Fixed part of SMB2_CREATE_CONTEXT: Next, NameOffset, NameLength, Reserved, DataOffset, DataLength.
const CONTEXT_HEADER: usize = 16;

/// Write create contexts at the current (8-byte aligned) position. Each context is padded to 8 bytes before the
/// next; the name starts at offset 16 and the data at the next 8-byte boundary after the name ([MS-SMB2] 2.2.13.2).
fn encode_create_contexts(w: &mut Writer, contexts: &[CreateContext]) -> Result<()> {
    for (i, ctx) in contexts.iter().enumerate() {
        if ctx.name.is_empty() {
            return Err(Error::InvalidArgument("create context without a name"));
        }
        let start = w.position();
        // DataOffset points at the aligned data position even when there is no data, as Windows does.
        let data_offset = (CONTEXT_HEADER + ctx.name.len()).next_multiple_of(8);
        w.u32(0).u16(CONTEXT_HEADER as u16).u16(len_u16(ctx.name.len())?).u16(0);
        w.u16(len_u16(data_offset)?).u32(len_u32(ctx.data.len())?).bytes(&ctx.name);
        if !ctx.data.is_empty() {
            w.align(8).bytes(&ctx.data);
        }
        if i + 1 < contexts.len() {
            w.align(8);
            w.patch_u32(start, len_u32(w.position() - start)?);
        }
    }
    Ok(())
}

/// Parse a create context chain occupying exactly `buf` ([MS-SMB2] 2.2.13.2).
///
/// Each Next is a non-zero multiple of 8 that keeps the next context inside the buffer (so the walk strictly
/// advances and terminates); each name is non-empty and each name and data region lies within its own context,
/// after the 16-byte fixed part, without overlapping; DataOffset is 8-byte aligned. After the last context (Next =
/// 0) at most 7 bytes of alignment padding may remain.
pub(crate) fn decode_create_contexts(buf: &[u8]) -> Result<Vec<CreateContext>> {
    let mut contexts = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let mut r = Reader::new(&buf[pos..]);
        let next = r.u32()? as usize;
        let (name_offset, name_len) = (usize::from(r.u16()?), usize::from(r.u16()?));
        r.skip(2)?;
        let (data_offset, data_len) = (usize::from(r.u16()?), r.u32()? as usize);
        let extent = if next == 0 { buf.len() - pos } else { next };
        if next != 0 && (!next.is_multiple_of(8) || next >= buf.len() - pos) {
            return Err(Error::Malformed("bad create context Next offset"));
        }
        if name_len == 0 || name_offset < CONTEXT_HEADER || name_offset + name_len > extent {
            return Err(Error::Malformed("create context name out of range"));
        }
        let name = &buf[pos + name_offset..pos + name_offset + name_len];
        let data = if data_len == 0 {
            &[][..]
        } else {
            let end = data_offset.checked_add(data_len).filter(|&end| end <= extent);
            if !data_offset.is_multiple_of(8) || data_offset < name_offset + name_len || end.is_none() {
                return Err(Error::Malformed("create context data out of range"));
            }
            &buf[pos + data_offset..pos + data_offset + data_len]
        };
        contexts.push(CreateContext { name: name.to_vec(), data: data.to_vec() });
        if next == 0 {
            let used = [name_offset + name_len, if data_len == 0 { 0 } else { data_offset + data_len }].into_iter().max().unwrap_or(0);
            if extent - used >= 8 {
                return Err(Error::Malformed("data after the last create context"));
            }
            break;
        }
        pos += next;
    }
    Ok(contexts)
}

/// Locate and parse the CreateContexts region of a request or response.
fn read_contexts(r: &Reader<'_>, offset: u32, len: u32, min_offset: usize) -> Result<Vec<CreateContext>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if !offset.is_multiple_of(8) {
        return Err(Error::Malformed("create contexts are not 8-byte aligned"));
    }
    decode_create_contexts(buffer_at(r, offset as usize, len as usize, min_offset)?)
}

/// Write contexts after the variable data already in `w` and back-patch the offset/length fields at `fields_at`.
fn write_contexts(w: &mut Writer, contexts: &[CreateContext], fields_at: usize) -> Result<()> {
    if contexts.is_empty() {
        return Ok(());
    }
    w.align(8);
    let start = w.position();
    encode_create_contexts(w, contexts)?;
    w.patch_u32(fields_at, len_u32(start)?);
    w.patch_u32(fields_at + 4, len_u32(w.position() - start)?);
    Ok(())
}

/// SMB2 CREATE request ([MS-SMB2] 2.2.13).
///
/// `name` is relative to the share, uses `\` separators and has no leading `\`; the empty name opens the share
/// root. The client sends no create contexts; the generic codec exists for the test server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateRequest {
    pub(crate) requested_oplock_level: u8,
    pub(crate) impersonation_level: u32,
    pub(crate) desired_access: u32,
    pub(crate) file_attributes: FileAttributes,
    pub(crate) share_access: u32,
    pub(crate) create_disposition: u32,
    pub(crate) create_options: u32,
    pub(crate) name: String,
    pub(crate) contexts: Vec<CreateContext>,
}

impl Message for CreateRequest {
    const COMMAND: Command = Command::Create;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 57;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let name = utf16le(&self.name);
        w.u8(0).u8(self.requested_oplock_level).u32(self.impersonation_level).u64(0).u64(0); // SecurityFlags, SmbCreateFlags, Reserved
        w.u32(self.desired_access).u32(self.file_attributes.bits()).u32(self.share_access);
        w.u32(self.create_disposition).u32(self.create_options);
        // NameOffset points at the Buffer even for an empty name, as Windows does.
        w.u16(len_u16(body_end(Self::STRUCTURE_SIZE))?).u16(len_u16(name.len())?);
        let contexts_at = w.position();
        w.u32(0).u32(0).bytes(&name);
        write_contexts(w, &self.contexts, contexts_at)?;
        pad_empty_buffer(w, Self::STRUCTURE_SIZE);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        r.skip(1)?; // SecurityFlags
        let requested_oplock_level = r.u8()?;
        let impersonation_level = r.u32()?;
        r.skip(16)?; // SmbCreateFlags, Reserved
        let desired_access = r.u32()?;
        let file_attributes = FileAttributes::from_bits(r.u32()?);
        let (share_access, create_disposition, create_options) = (r.u32()?, r.u32()?, r.u32()?);
        let (name_offset, name_len) = (r.u16()?, r.u16()?);
        let (contexts_offset, contexts_len) = (r.u32()?, r.u32()?);
        let min = body_end(Self::STRUCTURE_SIZE);
        // "In the request, the Buffer field MUST be at least one byte in length" ([MS-SMB2] 2.2.13).
        if r.buffer().len() <= min {
            return Err(Error::Malformed("CREATE request without a buffer"));
        }
        let name = read_utf16(buffer_at(r, name_offset.into(), name_len.into(), min)?)?;
        let contexts = read_contexts(r, contexts_offset, contexts_len, min)?;
        Ok(Self {
            requested_oplock_level,
            impersonation_level,
            desired_access,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            name,
            contexts,
        })
    }
}

/// SMB2 CREATE response ([MS-SMB2] 2.2.14). Create contexts are validated and kept opaque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateResponse {
    pub(crate) oplock_level: u8,
    pub(crate) flags: u8,
    pub(crate) create_action: CreateAction,
    pub(crate) creation_time: FileTime,
    pub(crate) last_access_time: FileTime,
    pub(crate) last_write_time: FileTime,
    pub(crate) change_time: FileTime,
    pub(crate) allocation_size: u64,
    pub(crate) end_of_file: u64,
    pub(crate) file_attributes: FileAttributes,
    pub(crate) file_id: FileId,
    pub(crate) contexts: Vec<CreateContext>,
}

impl Message for CreateResponse {
    const COMMAND: Command = Command::Create;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 89;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u8(self.oplock_level).u8(self.flags).u32(self.create_action.code());
        for t in [self.creation_time, self.last_access_time, self.last_write_time, self.change_time] {
            w.u64(t.raw());
        }
        w.u64(self.allocation_size).u64(self.end_of_file).u32(self.file_attributes.bits()).u32(0);
        self.file_id.write(w);
        let contexts_at = w.position();
        w.u32(0).u32(0);
        write_contexts(w, &self.contexts, contexts_at)?;
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let oplock_level = r.u8()?;
        let flags = r.u8()?;
        let create_action = CreateAction::from_code(r.u32()?)?;
        let (creation_time, last_access_time) = (FileTime::read(r)?, FileTime::read(r)?);
        let (last_write_time, change_time) = (FileTime::read(r)?, FileTime::read(r)?);
        let (allocation_size, end_of_file) = (r.u64()?, r.u64()?);
        let file_attributes = FileAttributes::from_bits(r.u32()?);
        r.skip(4)?;
        let file_id = FileId::read(r)?;
        let (contexts_offset, contexts_len) = (r.u32()?, r.u32()?);
        let contexts = read_contexts(r, contexts_offset, contexts_len, body_end(Self::STRUCTURE_SIZE))?;
        Ok(Self {
            oplock_level,
            flags,
            create_action,
            creation_time,
            last_access_time,
            last_write_time,
            change_time,
            allocation_size,
            end_of_file,
            file_attributes,
            file_id,
            contexts,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::smb2::{HEADER_LEN, Header, decode_message, encode_message};

    pub(crate) fn sample_request(name: &str) -> CreateRequest {
        CreateRequest {
            requested_oplock_level: oplock_level::NONE,
            impersonation_level: impersonation::IMPERSONATION,
            desired_access: access::GENERIC_READ | access::SYNCHRONIZE,
            file_attributes: FileAttributes::NORMAL,
            share_access: share_access::ALL,
            create_disposition: disposition::OPEN_IF,
            create_options: create_options::NON_DIRECTORY_FILE,
            name: name.into(),
            contexts: vec![],
        }
    }

    pub(crate) fn sample_response() -> CreateResponse {
        CreateResponse {
            oplock_level: oplock_level::NONE,
            flags: 0,
            create_action: CreateAction::Created,
            creation_time: FileTime::from_raw(1),
            last_access_time: FileTime::from_raw(2),
            last_write_time: FileTime::from_raw(3),
            change_time: FileTime::from_raw(4),
            allocation_size: 4096,
            end_of_file: 5,
            file_attributes: FileAttributes::ARCHIVE,
            file_id: FileId::new(0x11, 0x22),
            contexts: vec![
                CreateContext { name: b"MxAc".to_vec(), data: vec![0; 8] },
                CreateContext { name: b"QFid".to_vec(), data: vec![0xAB; 32] },
                CreateContext { name: b"Odd".to_vec(), data: vec![] },
                CreateContext { name: b"Long name".to_vec(), data: vec![1, 2, 3] },
            ],
        }
    }

    fn round_trip<M: Message + PartialEq + std::fmt::Debug>(m: &M) -> Vec<u8> {
        let bytes = encode_message(&Header::new(M::COMMAND), m).unwrap();
        assert_eq!(&decode_message::<M>(&bytes).unwrap().1, m);
        bytes
    }

    #[test]
    fn request_round_trips() {
        let bytes = round_trip(&sample_request(""));
        assert_eq!(bytes.len(), HEADER_LEN + 57, "empty name still has a one-byte buffer");
        assert_eq!(&bytes[HEADER_LEN + 44..HEADER_LEN + 48], &[0x78, 0, 0, 0]);
        round_trip(&sample_request(r"dir\file.txt"));
        round_trip(&sample_request("𝄞 音楽\\ファイル"));
        // Longest name that fits the 16-bit NameLength: 32767 UTF-16 code units.
        round_trip(&sample_request(&"a".repeat(32_767)));
        assert!(encode_message(&Header::new(Command::Create), &sample_request(&"a".repeat(32_768))).is_err());
        let mut with_contexts = sample_request("x");
        with_contexts.contexts = sample_response().contexts;
        let bytes = round_trip(&with_contexts);
        let offset = u32::from_le_bytes(bytes[HEADER_LEN + 48..HEADER_LEN + 52].try_into().unwrap());
        assert_eq!(offset % 8, 0);
    }

    #[test]
    fn request_requires_a_buffer_byte() {
        let bytes = round_trip(&sample_request(""));
        assert!(decode_message::<CreateRequest>(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn response_round_trips() {
        let bytes = round_trip(&sample_response());
        assert_eq!(u32::from_le_bytes(bytes[HEADER_LEN + 88 - 8..HEADER_LEN + 88 - 4].try_into().unwrap()), 0x98);
        let mut plain = sample_response();
        plain.contexts.clear();
        let bytes = round_trip(&plain);
        assert_eq!(bytes.len(), HEADER_LEN + 88, "Windows sends no padding byte without contexts");
        for a in [CreateAction::Superseded, CreateAction::Opened, CreateAction::Overwritten] {
            plain.create_action = a;
            round_trip(&plain);
        }
    }

    fn contexts_of(response: &CreateResponse) -> Vec<u8> {
        let mut w = Writer::new();
        encode_create_contexts(&mut w, &response.contexts).unwrap();
        w.into_vec()
    }

    fn put32(buf: &mut [u8], at: usize, v: u32) {
        buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn rejects_malformed_contexts() {
        let good = contexts_of(&sample_response());
        assert_eq!(decode_create_contexts(&good).unwrap(), sample_response().contexts);
        let first_next = u32::from_le_bytes(good[..4].try_into().unwrap());
        assert_eq!(first_next, 32);
        // Next: misaligned, past the end, u32::MAX, pointing at itself is impossible (0 = last), backwards impossible
        // (unsigned), so also try a Next that lands where fewer than 16 bytes remain.
        for next in [12, 33, good.len() as u32, good.len() as u32 + 8, u32::MAX, good.len() as u32 - 8] {
            let mut bad = good.clone();
            put32(&mut bad, 0, next);
            assert!(decode_create_contexts(&bad).is_err(), "next {next}");
        }
        // Next = 0 on the first context while more contexts follow.
        let mut bad = good.clone();
        put32(&mut bad, 0, 0);
        assert!(decode_create_contexts(&bad).is_err());
        // Name: offset inside the fixed part, empty, past the context.
        for (offset, len) in [(8u16, 4u16), (16, 0), (16, 17), (30, 4), (u16::MAX, 4)] {
            let mut bad = good.clone();
            bad[4..6].copy_from_slice(&offset.to_le_bytes());
            bad[6..8].copy_from_slice(&len.to_le_bytes());
            assert!(decode_create_contexts(&bad).is_err(), "name {offset} {len}");
        }
        // Data: misaligned, overlapping the name, beyond the context.
        for (offset, len) in [(20u16, 8u32), (16, 8), (24, 9), (24, u32::MAX), (u16::MAX, 1)] {
            let mut bad = good.clone();
            bad[10..12].copy_from_slice(&offset.to_le_bytes());
            put32(&mut bad, 12, len);
            assert!(decode_create_contexts(&bad).is_err(), "data {offset} {len}");
        }
        // Truncated chains and short trailing padding.
        for len in 1..good.len() {
            let _ = decode_create_contexts(&good[..len]); // must not panic
        }
        assert!(decode_create_contexts(&good[..good.len() - 1]).is_err());
        let mut padded = good.clone();
        padded.extend_from_slice(&[0; 7]);
        assert!(decode_create_contexts(&padded).is_ok());
        padded.push(0);
        assert!(decode_create_contexts(&padded).is_err());
        assert!(decode_create_contexts(&[]).unwrap().is_empty());
    }

    #[test]
    fn rejects_bad_context_region() {
        let good = encode_message(&Header::new(Command::Create), &sample_response()).unwrap();
        let at = HEADER_LEN + 80;
        for offset in [0u32, 64, 0x99, 0xA0, good.len() as u32, u32::MAX] {
            let mut bad = good.clone();
            put32(&mut bad, at, offset);
            assert!(decode_message::<CreateResponse>(&bad).is_err(), "offset {offset}");
        }
        let mut bad = good.clone();
        put32(&mut bad, at + 4, u32::MAX);
        assert!(decode_message::<CreateResponse>(&bad).is_err());
        let mut bad = good.clone();
        put32(&mut bad, HEADER_LEN + 4, 4);
        assert!(decode_message::<CreateResponse>(&bad).is_err(), "unknown create action");
    }
}
