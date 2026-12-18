//! QUERY_DIRECTORY ([MS-SMB2] 2.2.33, 2.2.34) and the directory information classes ([MS-FSCC] 2.4.8, 2.4.10,
//! 2.4.15, 2.4.22, 2.4.24).

use super::{FileAttributes, FileId, FileTime, Message, body_end, buffer_at, offset_u16, pad_empty_buffer, read_utf16};
use crate::codec::{Reader, Writer, len_u16, len_u32, utf16le};
use crate::{Command, Error, Result};

/// FileInformationClass values for directory queries ([MS-FSCC] 2.4).
pub(crate) mod directory_class {
    pub(crate) const FILE_DIRECTORY_INFORMATION: u8 = 0x01;
    pub(crate) const FILE_FULL_DIRECTORY_INFORMATION: u8 = 0x02;
    pub(crate) const FILE_BOTH_DIRECTORY_INFORMATION: u8 = 0x03;
    pub(crate) const FILE_NAMES_INFORMATION: u8 = 0x0C;
    pub(crate) const FILE_ID_BOTH_DIRECTORY_INFORMATION: u8 = 0x25;
    pub(crate) const FILE_ID_FULL_DIRECTORY_INFORMATION: u8 = 0x26;
}

/// QUERY_DIRECTORY request Flags ([MS-SMB2] 2.2.33).
pub(crate) mod query_directory_flags {
    pub(crate) const RESTART_SCANS: u8 = 0x01;
    pub(crate) const RETURN_SINGLE_ENTRY: u8 = 0x02;
    pub(crate) const INDEX_SPECIFIED: u8 = 0x04;
    pub(crate) const REOPEN: u8 = 0x10;
}

/// SMB2 QUERY_DIRECTORY request ([MS-SMB2] 2.2.33). `pattern` is the search pattern (for example `*`); it may be
/// empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueryDirectoryRequest {
    pub(crate) file_information_class: u8,
    pub(crate) flags: u8,
    pub(crate) file_index: u32,
    pub(crate) file_id: FileId,
    pub(crate) pattern: String,
    pub(crate) output_buffer_length: u32,
}

impl Message for QueryDirectoryRequest {
    const COMMAND: Command = Command::QueryDirectory;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 33;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let pattern = utf16le(&self.pattern);
        w.u8(self.file_information_class).u8(self.flags).u32(self.file_index);
        self.file_id.write(w);
        w.u16(offset_u16(body_end(Self::STRUCTURE_SIZE), pattern.len())?).u16(len_u16(pattern.len())?);
        w.u32(self.output_buffer_length).bytes(&pattern);
        pad_empty_buffer(w, Self::STRUCTURE_SIZE);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let (file_information_class, flags, file_index) = (r.u8()?, r.u8()?, r.u32()?);
        let file_id = FileId::read(r)?;
        let (offset, len) = (r.u16()?, r.u16()?);
        let output_buffer_length = r.u32()?;
        let pattern = read_utf16(buffer_at(r, offset.into(), len.into(), body_end(Self::STRUCTURE_SIZE))?)?;
        Ok(Self { file_information_class, flags, file_index, file_id, pattern, output_buffer_length })
    }
}

/// SMB2 QUERY_DIRECTORY response ([MS-SMB2] 2.2.34). The buffer is parsed with [`decode_directory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueryDirectoryResponse {
    pub(crate) output: Vec<u8>,
}

impl Message for QueryDirectoryResponse {
    const COMMAND: Command = Command::QueryDirectory;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 9;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u16(offset_u16(body_end(Self::STRUCTURE_SIZE), self.output.len())?).u32(len_u32(self.output.len())?);
        w.bytes(&self.output);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let (offset, len) = (r.u16()?, r.u32()?);
        Ok(Self { output: buffer_at(r, offset.into(), len as usize, body_end(Self::STRUCTURE_SIZE))?.to_vec() })
    }
}

/// One entry of a directory listing.
///
/// Built from FileIdBothDirectoryInformation ([MS-FSCC] 2.4.22) and the related directory information classes;
/// fields a class does not carry are zero or empty. [`Client::query_directory`](crate::Client::query_directory)
/// never returns the `.` and `..` pseudo-entries.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[allow(unreachable_pub)]
pub struct DirectoryEntry {
    /// File name (no path), decoded from UTF-16LE.
    pub name: String,
    /// File attributes.
    pub attributes: FileAttributes,
    /// Size of the file data in bytes (EndOfFile).
    pub size: u64,
    /// Space allocated on disk in bytes.
    pub allocation_size: u64,
    /// Creation time.
    pub created: FileTime,
    /// Last access time.
    pub accessed: FileTime,
    /// Last write time.
    pub written: FileTime,
    /// Last change (metadata or data) time.
    pub changed: FileTime,
    /// Server-specific position of the entry in the directory (FileIndex); often 0.
    pub file_index: u32,
    /// Extended attribute size, or the reparse tag when [`FileAttributes::REPARSE_POINT`] is set.
    pub ea_size: u32,
    /// 8.3 short name, empty if absent or not provided by the class.
    pub short_name: String,
    /// Server file id (FileId of the Id* classes), 0 if not provided.
    pub file_id: u64,
}

#[allow(unreachable_pub)]
impl DirectoryEntry {
    /// The entry is a directory.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.attributes.is_directory()
    }

    /// `true` for the `.` and `..` pseudo-entries.
    #[must_use]
    pub fn is_dot_or_dot_dot(&self) -> bool {
        self.name == "." || self.name == ".."
    }

    /// An entry with this name and every other field zero.
    pub(crate) fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attributes: FileAttributes::empty(),
            size: 0,
            allocation_size: 0,
            created: FileTime::ZERO,
            accessed: FileTime::ZERO,
            written: FileTime::ZERO,
            changed: FileTime::ZERO,
            file_index: 0,
            ea_size: 0,
            short_name: String::new(),
            file_id: 0,
        }
    }
}

/// Fields that follow the common prefix (NextEntryOffset .. FileNameLength) in each supported class.
#[derive(Clone, Copy)]
struct Layout {
    /// EaSize present.
    ea: bool,
    /// ShortNameLength, Reserved1 and the 24-byte ShortName present.
    short_name: bool,
    /// Reserved (2 or 4 bytes) then FileId (8) present.
    file_id: Option<usize>,
}

impl Layout {
    fn of(class: u8) -> Result<Self> {
        use directory_class::*;
        Ok(match class {
            FILE_DIRECTORY_INFORMATION => Self { ea: false, short_name: false, file_id: None },
            FILE_FULL_DIRECTORY_INFORMATION => Self { ea: true, short_name: false, file_id: None },
            FILE_BOTH_DIRECTORY_INFORMATION => Self { ea: true, short_name: true, file_id: None },
            FILE_ID_BOTH_DIRECTORY_INFORMATION => Self { ea: true, short_name: true, file_id: Some(2) },
            FILE_ID_FULL_DIRECTORY_INFORMATION => Self { ea: true, short_name: false, file_id: Some(4) },
            _ => return Err(Error::Unsupported("directory information class")),
        })
    }

    /// Size of the fixed part of an entry: 64 for FileDirectoryInformation, 68 Full, 94 Both, 104 IdBoth, 80 IdFull.
    fn fixed_len(self) -> usize {
        64 + if self.ea { 4 } else { 0 } + if self.short_name { 26 } else { 0 } + self.file_id.map_or(0, |reserved| reserved + 8)
    }
}

/// Bytes of 8.3 short name storage ([MS-FSCC] 2.4.22).
const SHORT_NAME_LEN: usize = 24;
/// Longest FileName: 255 UTF-16 code units ([MS-FSCC] 2.1.5.2.1).
const MAX_NAME_BYTES: usize = 255 * 2;

/// Parse a QUERY_DIRECTORY output buffer of the given class ([MS-FSCC] 2.4).
///
/// Rules, chosen to be strict where the spec is normative and tolerant only of padding:
/// - every entry's fixed part and FileName lie inside the buffer, and the name is valid UTF-16;
/// - every name is 1 to 255 UTF-16 code units long and contains no `\`, `/` or NUL ([MS-FSCC] 2.1.5.2,
///   2.1.5.2.1);
/// - NextEntryOffset is either 0 (last entry) or a multiple of 8 ("each MUST be aligned on an 8-byte boundary",
///   [MS-FSCC] 2.4.22) that is at least the entry's own length, so entries never overlap and the walk strictly
///   advances: loops and backward links are impossible;
/// - after the last entry, fewer than 8 bytes may remain (alignment padding some servers include in the
///   OutputBufferLength); 8 or more means a NextEntryOffset of 0 hid further data, which is rejected;
/// - more than `max_entries` entries is `LimitExceeded`.
///
/// # Errors
/// `Malformed` as above, `Unsupported` for other classes, `LimitExceeded` for too many entries.
pub(crate) fn decode_directory(class: u8, buf: &[u8], max_entries: usize) -> Result<Vec<DirectoryEntry>> {
    let layout = Layout::of(class)?;
    let fixed = layout.fixed_len();
    let mut entries = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        if entries.len() == max_entries {
            return Err(Error::LimitExceeded("too many directory entries"));
        }
        let entry = &buf[pos..];
        let mut r = Reader::new(entry);
        if entry.len() < fixed {
            return Err(Error::Malformed("directory entry truncated"));
        }
        let next = r.u32()? as usize;
        let mut e = DirectoryEntry::new(String::new());
        e.file_index = r.u32()?;
        e.created = FileTime::read(&mut r)?;
        e.accessed = FileTime::read(&mut r)?;
        e.written = FileTime::read(&mut r)?;
        e.changed = FileTime::read(&mut r)?;
        e.size = r.u64()?;
        e.allocation_size = r.u64()?;
        e.attributes = FileAttributes::from_bits(r.u32()?);
        let name_len = r.u32()? as usize;
        if layout.ea {
            e.ea_size = r.u32()?;
        }
        if layout.short_name {
            let short_len = usize::from(r.u8()?);
            r.skip(1)?;
            let short = r.bytes(SHORT_NAME_LEN)?;
            if short_len > SHORT_NAME_LEN {
                return Err(Error::Malformed("short name too long"));
            }
            e.short_name = read_utf16(&short[..short_len])?;
        }
        if let Some(reserved) = layout.file_id {
            r.skip(reserved)?;
            e.file_id = r.u64()?;
        }
        // [MS-FSCC] 2.1.5.2.1: a path component is at most 255 UTF-16 code units. Checked before the name is
        // copied, so a page cannot carry one huge name.
        if name_len > MAX_NAME_BYTES {
            return Err(Error::Malformed("directory entry name longer than 255 characters"));
        }
        let name = r.bytes(name_len).map_err(|_| Error::Malformed("directory entry name out of range"))?;
        e.name = read_utf16(name)?;
        // [MS-FSCC] 2.1.5.2: a file name component is never empty and never contains a path separator or NUL.
        if e.name.is_empty() || e.name.contains(['\\', '/', '\0']) {
            return Err(Error::Malformed("invalid directory entry name"));
        }
        let used = fixed + name_len;
        if next == 0 {
            if entry.len() - used >= 8 {
                return Err(Error::Malformed("data after the last directory entry"));
            }
            entries.push(e);
            break;
        }
        if !next.is_multiple_of(8) || next < used || next >= entry.len() {
            return Err(Error::Malformed("bad NextEntryOffset"));
        }
        entries.push(e);
        pos += next;
    }
    Ok(entries)
}

/// Encode as many of `entries` as fit in `max_len` bytes, in the given class, 8-byte aligned with NextEntryOffset
/// links (for the test server). Returns the buffer and the number of entries written.
///
/// # Errors
/// `Unsupported` for other classes; `InvalidArgument` if a name is too long for its field.
pub(crate) fn encode_directory(class: u8, entries: &[DirectoryEntry], max_len: usize) -> Result<(Vec<u8>, usize)> {
    let layout = Layout::of(class)?;
    let mut w = Writer::new();
    let mut last_start = None;
    let mut count = 0;
    for e in entries {
        let name = utf16le(&e.name);
        let short = utf16le(&e.short_name);
        if layout.short_name && short.len() > SHORT_NAME_LEN {
            return Err(Error::InvalidArgument("short name longer than 12 characters"));
        }
        let start = w.position().next_multiple_of(8);
        if start + layout.fixed_len() + name.len() > max_len {
            break;
        }
        w.align(8);
        if let Some(prev) = last_start {
            w.patch_u32(prev, len_u32(start - prev)?);
        }
        last_start = Some(start);
        w.u32(0).u32(e.file_index);
        for t in [e.created, e.accessed, e.written, e.changed] {
            w.u64(t.raw());
        }
        w.u64(e.size).u64(e.allocation_size).u32(e.attributes.bits()).u32(len_u32(name.len())?);
        if layout.ea {
            w.u32(e.ea_size);
        }
        if layout.short_name {
            w.u8(short.len() as u8).u8(0).bytes(&short).zeros(SHORT_NAME_LEN - short.len());
        }
        if let Some(reserved) = layout.file_id {
            w.zeros(reserved).u64(e.file_id);
        }
        w.bytes(&name);
        count += 1;
    }
    Ok((w.into_vec(), count))
}

#[cfg(test)]
mod tests {
    use super::directory_class::*;
    use super::*;
    use crate::smb2::{Header, decode_message, encode_message};

    pub(crate) fn sample_entries() -> Vec<DirectoryEntry> {
        let mut entries = Vec::new();
        for (i, name) in [".", "..", "a", "file.txt", "𝄞 music 音楽.flac", &"n".repeat(255)].into_iter().enumerate() {
            let mut e = DirectoryEntry::new(name);
            e.file_index = i as u32;
            e.attributes = if i < 2 { FileAttributes::DIRECTORY } else { FileAttributes::ARCHIVE };
            e.size = i as u64 * 1000;
            e.allocation_size = 4096;
            e.created = FileTime::from_raw(0x01D0_0000_0000_0000 + i as u64);
            e.accessed = FileTime::from_raw(2);
            e.written = FileTime::from_raw(3);
            e.changed = FileTime::from_raw(4);
            entries.push(e);
        }
        entries
    }

    /// The entry as decoded through `class`: fields the class lacks are dropped.
    fn project(class: u8, e: &DirectoryEntry) -> DirectoryEntry {
        let layout = Layout::of(class).unwrap();
        let mut e = e.clone();
        if !layout.ea {
            e.ea_size = 0;
        }
        if !layout.short_name {
            e.short_name.clear();
        }
        if layout.file_id.is_none() {
            e.file_id = 0;
        }
        e
    }

    #[test]
    fn every_class_round_trips() {
        let mut entries = sample_entries();
        entries[3].short_name = "FILE~1.TXT".into();
        entries[3].ea_size = 0xA000_000C;
        entries[3].file_id = 0x0123_4567_89AB_CDEF;
        entries[3].attributes = FileAttributes::REPARSE_POINT;
        for class in [
            FILE_DIRECTORY_INFORMATION,
            FILE_FULL_DIRECTORY_INFORMATION,
            FILE_BOTH_DIRECTORY_INFORMATION,
            FILE_ID_BOTH_DIRECTORY_INFORMATION,
            FILE_ID_FULL_DIRECTORY_INFORMATION,
        ] {
            let (buf, n) = encode_directory(class, &entries, usize::MAX).unwrap();
            assert_eq!(n, entries.len());
            let decoded = decode_directory(class, &buf, 100).unwrap();
            let expected: Vec<_> = entries.iter().map(|e| project(class, e)).collect();
            assert_eq!(decoded, expected, "class {class:#x}");
            assert!(decode_directory(class, &buf, entries.len() - 1).is_err_and(|e| matches!(e, Error::LimitExceeded(_))));
            for len in 0..buf.len() {
                let _ = decode_directory(class, &buf[..len], 100); // never panics
            }
            assert!(decode_directory(class, &buf[..buf.len() - 1], 100).is_err());
        }
        assert_eq!(Layout::of(FILE_ID_BOTH_DIRECTORY_INFORMATION).unwrap().fixed_len(), 104);
        assert_eq!(Layout::of(FILE_BOTH_DIRECTORY_INFORMATION).unwrap().fixed_len(), 94);
        assert_eq!(Layout::of(FILE_ID_FULL_DIRECTORY_INFORMATION).unwrap().fixed_len(), 80);
        assert_eq!(Layout::of(FILE_FULL_DIRECTORY_INFORMATION).unwrap().fixed_len(), 68);
        assert!(matches!(decode_directory(FILE_NAMES_INFORMATION, &[], 1), Err(Error::Unsupported(_))));
        assert!(decode_directory(FILE_ID_BOTH_DIRECTORY_INFORMATION, &[], 0).unwrap().is_empty());
    }

    #[test]
    fn encode_respects_the_output_length() {
        let entries = sample_entries();
        let (full, _) = encode_directory(FILE_ID_BOTH_DIRECTORY_INFORMATION, &entries, usize::MAX).unwrap();
        let (part, n) = encode_directory(FILE_ID_BOTH_DIRECTORY_INFORMATION, &entries, full.len() - 1).unwrap();
        assert_eq!(n, entries.len() - 1);
        assert!(part.len() < full.len());
        assert_eq!(decode_directory(FILE_ID_BOTH_DIRECTORY_INFORMATION, &part, 100).unwrap().len(), n);
        assert_eq!(encode_directory(FILE_ID_BOTH_DIRECTORY_INFORMATION, &entries, 50).unwrap(), (vec![], 0));
        let mut long = DirectoryEntry::new("x");
        long.short_name = "ABCDEFGH.IJKL".into();
        assert!(encode_directory(FILE_BOTH_DIRECTORY_INFORMATION, &[long], usize::MAX).is_err());
    }

    fn put32(buf: &mut [u8], at: usize, v: u32) {
        buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn rejects_bad_links() {
        let class = FILE_ID_BOTH_DIRECTORY_INFORMATION;
        let entries = sample_entries();
        let (good, _) = encode_directory(class, &entries[..3], usize::MAX).unwrap();
        // Entry 0 is "." (104 + 2 bytes -> next 112); entry 1 is ".." at 112 (104 + 4 -> next 112) -> 224.
        assert_eq!(u32::from_le_bytes(good[..4].try_into().unwrap()), 112);
        for next in [
            1u32,                   // misaligned and overlapping
            104,                    // aligned but overlaps the name
            108,                    // misaligned
            good.len() as u32,      // points at the end
            good.len() as u32 + 8,  // past the end
            u32::MAX,               // overflow
            good.len() as u32 - 16, // too short for the next entry
        ] {
            let mut bad = good.clone();
            put32(&mut bad, 0, next);
            assert!(decode_directory(class, &bad, 100).is_err(), "next {next}");
        }
        // Zero with more data following.
        let mut bad = good.clone();
        put32(&mut bad, 0, 0);
        assert!(decode_directory(class, &bad, 100).is_err());
        // Name length: odd, past the buffer, u32::MAX.
        for len in [1u32, 3, 1000, u32::MAX] {
            let mut bad = good.clone();
            put32(&mut bad, 60, len);
            assert!(decode_directory(class, &bad, 100).is_err(), "name length {len}");
        }
        // Unpaired surrogate in the name.
        let mut bad = good.clone();
        bad[104..106].copy_from_slice(&[0x00, 0xDC]);
        assert!(decode_directory(class, &bad, 100).is_err());
        // Short name length beyond its field.
        let mut bad = good.clone();
        bad[68] = 25;
        assert!(decode_directory(class, &bad, 100).is_err());
        // Up to 7 bytes of padding after the last entry are tolerated.
        let mut padded = good.clone();
        padded.extend_from_slice(&[0; 7]);
        assert_eq!(decode_directory(class, &padded, 100).unwrap().len(), 3);
        padded.push(0);
        assert!(decode_directory(class, &padded, 100).is_err());
    }

    #[test]
    fn rejects_overlong_and_invalid_names() {
        for class in [FILE_DIRECTORY_INFORMATION, FILE_ID_BOTH_DIRECTORY_INFORMATION] {
            // 255 UTF-16 code units (also as 127 surrogate pairs plus one unit) is the longest valid name.
            for name in ["n".repeat(255), format!("{}x", "😀".repeat(127))] {
                let (buf, _) = encode_directory(class, &[DirectoryEntry::new(name.clone())], usize::MAX).unwrap();
                assert_eq!(decode_directory(class, &buf, 10).unwrap()[0].name, name);
            }
            // [MS-FSCC] 2.1.5.2.1: one code unit more is malformed, however much data the buffer holds.
            for name in ["n".repeat(256), "😀".repeat(128), "n".repeat(30_000)] {
                let (buf, _) = encode_directory(class, &[DirectoryEntry::new(name)], usize::MAX).unwrap();
                assert!(matches!(decode_directory(class, &buf, 10), Err(Error::Malformed(_))));
            }
            // [MS-FSCC] 2.1.5.2: empty names and names with a separator or NUL, alone or after a valid entry.
            for name in ["", "a\\b", "\\", "a/b", "/", "..\\x", "a\0b", "\0"] {
                for entries in [vec![DirectoryEntry::new(name)], vec![DirectoryEntry::new("ok"), DirectoryEntry::new(name)]] {
                    let (buf, _) = encode_directory(class, &entries, usize::MAX).unwrap();
                    assert!(matches!(decode_directory(class, &buf, 10), Err(Error::Malformed(_))), "{name:?}");
                }
            }
        }
    }

    #[test]
    fn query_directory_messages_round_trip() {
        for pattern in ["*", "", "*.txt", "𝄞*"] {
            let req = QueryDirectoryRequest {
                file_information_class: FILE_ID_BOTH_DIRECTORY_INFORMATION,
                flags: query_directory_flags::RESTART_SCANS,
                file_index: 0,
                file_id: FileId::new(1, 2),
                pattern: pattern.into(),
                output_buffer_length: 65536,
            };
            let bytes = encode_message(&Header::new(Command::QueryDirectory), &req).unwrap();
            assert_eq!(decode_message::<QueryDirectoryRequest>(&bytes).unwrap().1, req);
        }
        let (output, _) = encode_directory(FILE_ID_BOTH_DIRECTORY_INFORMATION, &sample_entries(), usize::MAX).unwrap();
        for output in [output, vec![]] {
            let resp = QueryDirectoryResponse { output };
            let bytes = encode_message(&Header::new(Command::QueryDirectory), &resp).unwrap();
            assert_eq!(decode_message::<QueryDirectoryResponse>(&bytes).unwrap().1, resp);
        }
    }
}
