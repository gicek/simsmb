//! QUERY_INFO and SET_INFO ([MS-SMB2] 2.2.37 - 2.2.40) and the file and file-system information classes we use
//! ([MS-FSCC] 2.4, 2.5).

use super::{FileAttributes, FileId, FileTime, Message, body_end, buffer_at, offset_u16, pad_empty_buffer, read_utf16};
use crate::codec::{Reader, Writer, len_u32, utf16le};
use crate::{Command, Error, Result};

/// InfoType values ([MS-SMB2] 2.2.37).
pub(crate) mod info_type {
    pub(crate) const FILE: u8 = 0x01;
    pub(crate) const FILESYSTEM: u8 = 0x02;
    pub(crate) const SECURITY: u8 = 0x03;
    pub(crate) const QUOTA: u8 = 0x04;
}

/// SMB2 QUERY_INFO request ([MS-SMB2] 2.2.37).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueryInfoRequest {
    pub(crate) info_type: u8,
    pub(crate) file_info_class: u8,
    pub(crate) output_buffer_length: u32,
    pub(crate) additional_information: u32,
    pub(crate) flags: u32,
    pub(crate) file_id: FileId,
    pub(crate) input: Vec<u8>,
}

impl QueryInfoRequest {
    /// Query of information class `I` on `file_id`.
    pub(crate) fn for_class<I: InfoClass>(file_id: FileId, output_buffer_length: u32) -> Self {
        Self {
            info_type: I::INFO_TYPE,
            file_info_class: I::CLASS,
            output_buffer_length,
            additional_information: 0,
            flags: 0,
            file_id,
            input: Vec::new(),
        }
    }
}

impl Message for QueryInfoRequest {
    const COMMAND: Command = Command::QueryInfo;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 41;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let len = self.input.len();
        w.u8(self.info_type).u8(self.file_info_class).u32(self.output_buffer_length);
        // InputBufferOffset points at the Buffer even when it is empty, as Windows does.
        w.u16(body_end(Self::STRUCTURE_SIZE) as u16).u16(0).u32(len_u32(len)?);
        w.u32(self.additional_information).u32(self.flags);
        self.file_id.write(w);
        w.bytes(&self.input);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let (info_type, file_info_class, output_buffer_length) = (r.u8()?, r.u8()?, r.u32()?);
        let offset = r.u16()?;
        r.skip(2)?;
        let len = r.u32()?;
        let (additional_information, flags) = (r.u32()?, r.u32()?);
        let file_id = FileId::read(r)?;
        let input = buffer_at(r, offset.into(), len as usize, body_end(Self::STRUCTURE_SIZE))?.to_vec();
        Ok(Self { info_type, file_info_class, output_buffer_length, additional_information, flags, file_id, input })
    }
}

/// SMB2 QUERY_INFO response ([MS-SMB2] 2.2.38). Also carried with STATUS_BUFFER_OVERFLOW (truncated output).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueryInfoResponse {
    pub(crate) output: Vec<u8>,
}

impl Message for QueryInfoResponse {
    const COMMAND: Command = Command::QueryInfo;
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

/// SMB2 SET_INFO request ([MS-SMB2] 2.2.39).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetInfoRequest {
    pub(crate) info_type: u8,
    pub(crate) file_info_class: u8,
    pub(crate) additional_information: u32,
    pub(crate) file_id: FileId,
    pub(crate) buffer: Vec<u8>,
}

impl SetInfoRequest {
    /// Set information class `I` on `file_id`.
    pub(crate) fn for_class<I: InfoClass>(file_id: FileId, info: &I) -> Result<Self> {
        Ok(Self { info_type: I::INFO_TYPE, file_info_class: I::CLASS, additional_information: 0, file_id, buffer: info.encode()? })
    }
}

impl Message for SetInfoRequest {
    const COMMAND: Command = Command::SetInfo;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 33;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let len = self.buffer.len();
        w.u8(self.info_type).u8(self.file_info_class).u32(len_u32(len)?);
        w.u16(offset_u16(body_end(Self::STRUCTURE_SIZE), len)?).u16(0).u32(self.additional_information);
        self.file_id.write(w);
        w.bytes(&self.buffer);
        pad_empty_buffer(w, Self::STRUCTURE_SIZE);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let (info_type, file_info_class, len, offset) = (r.u8()?, r.u8()?, r.u32()?, r.u16()?);
        r.skip(2)?;
        let additional_information = r.u32()?;
        let file_id = FileId::read(r)?;
        let buffer = buffer_at(r, offset.into(), len as usize, body_end(Self::STRUCTURE_SIZE))?.to_vec();
        Ok(Self { info_type, file_info_class, additional_information, file_id, buffer })
    }
}

/// SMB2 SET_INFO response ([MS-SMB2] 2.2.40): StructureSize 2 and nothing else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SetInfoResponse;

impl Message for SetInfoResponse {
    const COMMAND: Command = Command::SetInfo;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 2;

    fn encode_body(&self, _: &mut Writer) -> Result<()> {
        Ok(())
    }

    fn decode_body(_: &mut Reader<'_>) -> Result<Self> {
        Ok(Self)
    }
}

/// A file or file-system information class ([MS-FSCC] 2.4, 2.5).
///
/// Decoders require the class's fixed size and ignore trailing bytes (servers may pad the output buffer).
pub(crate) trait InfoClass: Sized {
    const INFO_TYPE: u8;
    const CLASS: u8;

    /// # Errors
    /// `InvalidArgument` if a field does not fit its wire representation.
    fn encode(&self) -> Result<Vec<u8>>;

    /// # Errors
    /// `Malformed` if the buffer is too short or invalid.
    fn decode(buf: &[u8]) -> Result<Self>;
}

fn too_short(_: Error) -> Error {
    Error::Malformed("information class buffer too short")
}

fn read_times(r: &mut Reader<'_>) -> Result<[FileTime; 4]> {
    Ok([FileTime::read(r)?, FileTime::read(r)?, FileTime::read(r)?, FileTime::read(r)?])
}

fn write_times(w: &mut Writer, times: [FileTime; 4]) {
    times.into_iter().for_each(|t| _ = w.u64(t.raw()));
}

/// FileBasicInformation ([MS-FSCC] 2.4.7): 40 bytes including 4 reserved. In SET_INFO a zero time or attribute
/// value leaves the field unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileBasicInformation {
    pub(crate) creation_time: FileTime,
    pub(crate) last_access_time: FileTime,
    pub(crate) last_write_time: FileTime,
    pub(crate) change_time: FileTime,
    pub(crate) file_attributes: FileAttributes,
}

impl InfoClass for FileBasicInformation {
    const INFO_TYPE: u8 = info_type::FILE;
    const CLASS: u8 = 0x04;

    fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(40);
        write_times(&mut w, [self.creation_time, self.last_access_time, self.last_write_time, self.change_time]);
        w.u32(self.file_attributes.bits()).u32(0);
        Ok(w.into_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let parse = |r: &mut Reader<'_>| -> Result<Self> {
            let [creation_time, last_access_time, last_write_time, change_time] = read_times(r)?;
            let file_attributes = FileAttributes::from_bits(r.u32()?);
            r.skip(4)?;
            Ok(Self { creation_time, last_access_time, last_write_time, change_time, file_attributes })
        };
        parse(&mut r).map_err(too_short)
    }
}

/// FileStandardInformation ([MS-FSCC] 2.4.47): 24 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileStandardInformation {
    pub(crate) allocation_size: u64,
    pub(crate) end_of_file: u64,
    pub(crate) number_of_links: u32,
    pub(crate) delete_pending: bool,
    pub(crate) directory: bool,
}

impl InfoClass for FileStandardInformation {
    const INFO_TYPE: u8 = info_type::FILE;
    const CLASS: u8 = 0x05;

    fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(24);
        w.u64(self.allocation_size).u64(self.end_of_file).u32(self.number_of_links);
        w.u8(self.delete_pending.into()).u8(self.directory.into()).u16(0);
        Ok(w.into_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let parse = |r: &mut Reader<'_>| -> Result<Self> {
            let (allocation_size, end_of_file, number_of_links) = (r.u64()?, r.u64()?, r.u32()?);
            let (delete_pending, directory) = (r.u8()? != 0, r.u8()? != 0);
            r.skip(2)?;
            Ok(Self { allocation_size, end_of_file, number_of_links, delete_pending, directory })
        };
        parse(&mut Reader::new(buf)).map_err(too_short)
    }
}

/// FileNetworkOpenInformation ([MS-FSCC] 2.4.34): 56 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileNetworkOpenInformation {
    pub(crate) creation_time: FileTime,
    pub(crate) last_access_time: FileTime,
    pub(crate) last_write_time: FileTime,
    pub(crate) change_time: FileTime,
    pub(crate) allocation_size: u64,
    pub(crate) end_of_file: u64,
    pub(crate) file_attributes: FileAttributes,
}

impl InfoClass for FileNetworkOpenInformation {
    const INFO_TYPE: u8 = info_type::FILE;
    const CLASS: u8 = 0x22;

    fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(56);
        write_times(&mut w, [self.creation_time, self.last_access_time, self.last_write_time, self.change_time]);
        w.u64(self.allocation_size).u64(self.end_of_file).u32(self.file_attributes.bits()).u32(0);
        Ok(w.into_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let parse = |r: &mut Reader<'_>| -> Result<Self> {
            let [creation_time, last_access_time, last_write_time, change_time] = read_times(r)?;
            let (allocation_size, end_of_file) = (r.u64()?, r.u64()?);
            let file_attributes = FileAttributes::from_bits(r.u32()?);
            r.skip(4)?;
            Ok(Self { creation_time, last_access_time, last_write_time, change_time, allocation_size, end_of_file, file_attributes })
        };
        parse(&mut Reader::new(buf)).map_err(too_short)
    }
}

/// FileEndOfFileInformation ([MS-FSCC] 2.4.14): 8 bytes, set only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileEndOfFileInformation {
    pub(crate) end_of_file: u64,
}

impl InfoClass for FileEndOfFileInformation {
    const INFO_TYPE: u8 = info_type::FILE;
    const CLASS: u8 = 0x14;

    fn encode(&self) -> Result<Vec<u8>> {
        Ok(self.end_of_file.to_le_bytes().to_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        Ok(Self { end_of_file: Reader::new(buf).u64().map_err(too_short)? })
    }
}

/// FileDispositionInformation ([MS-FSCC] 2.4.11): 1 byte, set only. Deletes the file when the last handle closes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileDispositionInformation {
    pub(crate) delete_pending: bool,
}

impl InfoClass for FileDispositionInformation {
    const INFO_TYPE: u8 = info_type::FILE;
    const CLASS: u8 = 0x0D;

    fn encode(&self) -> Result<Vec<u8>> {
        Ok(vec![self.delete_pending.into()])
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        Ok(Self { delete_pending: Reader::new(buf).u8().map_err(too_short)? != 0 })
    }
}

/// FileRenameInformation, SMB2 form ([MS-FSCC] 2.4.42.2): ReplaceIfExists (1), Reserved (7), RootDirectory (8, zero
/// for network operations), FileNameLength (4), FileName. The name is the full path relative to the share root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileRenameInformation {
    pub(crate) replace_if_exists: bool,
    pub(crate) file_name: String,
}

impl InfoClass for FileRenameInformation {
    const INFO_TYPE: u8 = info_type::FILE;
    const CLASS: u8 = 0x0A;

    fn encode(&self) -> Result<Vec<u8>> {
        let name = utf16le(&self.file_name);
        let mut w = Writer::with_capacity(20 + name.len());
        w.u8(self.replace_if_exists.into()).zeros(7).u64(0).u32(len_u32(name.len())?).bytes(&name);
        Ok(w.into_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let replace_if_exists = r.u8().map_err(too_short)? != 0;
        r.skip(7).map_err(too_short)?;
        if r.u64().map_err(too_short)? != 0 {
            // [MS-SMB2] 3.3.5.21.1: RootDirectory must be zero for network operations.
            return Err(Error::Malformed("rename with a RootDirectory handle"));
        }
        let len = r.u32().map_err(too_short)? as usize;
        let file_name = read_utf16(r.bytes(len).map_err(too_short)?)?;
        Ok(Self { replace_if_exists, file_name })
    }
}

/// FileAllInformation ([MS-FSCC] 2.4.2), query only. Internal, EA, access, position, mode and alignment
/// information are kept as raw fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileAllInformation {
    pub(crate) basic: FileBasicInformation,
    pub(crate) standard: FileStandardInformation,
    pub(crate) index_number: u64,
    pub(crate) ea_size: u32,
    pub(crate) access_flags: u32,
    pub(crate) current_byte_offset: u64,
    pub(crate) mode: u32,
    pub(crate) alignment_requirement: u32,
    pub(crate) file_name: String,
}

impl InfoClass for FileAllInformation {
    const INFO_TYPE: u8 = info_type::FILE;
    const CLASS: u8 = 0x12;

    fn encode(&self) -> Result<Vec<u8>> {
        let name = utf16le(&self.file_name);
        let mut w = Writer::with_capacity(100 + name.len());
        w.bytes(&self.basic.encode()?).bytes(&self.standard.encode()?);
        w.u64(self.index_number).u32(self.ea_size).u32(self.access_flags).u64(self.current_byte_offset);
        w.u32(self.mode).u32(self.alignment_requirement).u32(len_u32(name.len())?).bytes(&name);
        Ok(w.into_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let basic = FileBasicInformation::decode(r.bytes(40).map_err(too_short)?)?;
        let standard = FileStandardInformation::decode(r.bytes(24).map_err(too_short)?)?;
        let parse = |r: &mut Reader<'_>| -> Result<(u64, u32, u32, u64, u32, u32, usize)> {
            Ok((r.u64()?, r.u32()?, r.u32()?, r.u64()?, r.u32()?, r.u32()?, r.u32()? as usize))
        };
        let (index_number, ea_size, access_flags, current_byte_offset, mode, alignment_requirement, name_len) =
            parse(&mut r).map_err(too_short)?;
        // With STATUS_BUFFER_OVERFLOW the name may be cut short; callers that accept that pass the truncated
        // buffer and get an error here rather than a partial name.
        let file_name = read_utf16(r.bytes(name_len).map_err(too_short)?)?;
        Ok(Self { basic, standard, index_number, ea_size, access_flags, current_byte_offset, mode, alignment_requirement, file_name })
    }
}

/// FileFsSizeInformation ([MS-FSCC] 2.5.8): 24 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileFsSizeInformation {
    pub(crate) total_allocation_units: u64,
    pub(crate) available_allocation_units: u64,
    pub(crate) sectors_per_allocation_unit: u32,
    pub(crate) bytes_per_sector: u32,
}

impl InfoClass for FileFsSizeInformation {
    const INFO_TYPE: u8 = info_type::FILESYSTEM;
    const CLASS: u8 = 0x03;

    fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(24);
        w.u64(self.total_allocation_units).u64(self.available_allocation_units);
        w.u32(self.sectors_per_allocation_unit).u32(self.bytes_per_sector);
        Ok(w.into_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let parse = |r: &mut Reader<'_>| -> Result<Self> {
            Ok(Self {
                total_allocation_units: r.u64()?,
                available_allocation_units: r.u64()?,
                sectors_per_allocation_unit: r.u32()?,
                bytes_per_sector: r.u32()?,
            })
        };
        parse(&mut Reader::new(buf)).map_err(too_short)
    }
}

/// FileFsFullSizeInformation ([MS-FSCC] 2.5.4): 32 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileFsFullSizeInformation {
    pub(crate) total_allocation_units: u64,
    pub(crate) caller_available_allocation_units: u64,
    pub(crate) actual_available_allocation_units: u64,
    pub(crate) sectors_per_allocation_unit: u32,
    pub(crate) bytes_per_sector: u32,
}

impl InfoClass for FileFsFullSizeInformation {
    const INFO_TYPE: u8 = info_type::FILESYSTEM;
    const CLASS: u8 = 0x07;

    fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(32);
        w.u64(self.total_allocation_units).u64(self.caller_available_allocation_units).u64(self.actual_available_allocation_units);
        w.u32(self.sectors_per_allocation_unit).u32(self.bytes_per_sector);
        Ok(w.into_vec())
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        let parse = |r: &mut Reader<'_>| -> Result<Self> {
            Ok(Self {
                total_allocation_units: r.u64()?,
                caller_available_allocation_units: r.u64()?,
                actual_available_allocation_units: r.u64()?,
                sectors_per_allocation_unit: r.u32()?,
                bytes_per_sector: r.u32()?,
            })
        };
        parse(&mut Reader::new(buf)).map_err(too_short)
    }
}

/// Metadata of a file or directory: FileBasicInformation, FileStandardInformation and FileNetworkOpenInformation
/// merged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[allow(unreachable_pub)]
pub struct FileInfo {
    /// Creation time.
    pub created: FileTime,
    /// Last access time.
    pub accessed: FileTime,
    /// Last write time.
    pub written: FileTime,
    /// Last change (metadata or data) time.
    pub changed: FileTime,
    /// Size of the file data in bytes (EndOfFile).
    pub size: u64,
    /// Space allocated on disk in bytes.
    pub allocation_size: u64,
    /// File attributes.
    pub attributes: FileAttributes,
}

#[allow(unreachable_pub)]
impl FileInfo {
    /// The file is a directory.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.attributes.is_directory()
    }
}

impl From<&FileNetworkOpenInformation> for FileInfo {
    fn from(i: &FileNetworkOpenInformation) -> Self {
        Self {
            created: i.creation_time,
            accessed: i.last_access_time,
            written: i.last_write_time,
            changed: i.change_time,
            size: i.end_of_file,
            allocation_size: i.allocation_size,
            attributes: i.file_attributes,
        }
    }
}

impl From<(&FileBasicInformation, &FileStandardInformation)> for FileInfo {
    fn from((basic, standard): (&FileBasicInformation, &FileStandardInformation)) -> Self {
        Self {
            created: basic.creation_time,
            accessed: basic.last_access_time,
            written: basic.last_write_time,
            changed: basic.change_time,
            size: standard.end_of_file,
            allocation_size: standard.allocation_size,
            attributes: basic.file_attributes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb2::{HEADER_LEN, Header, decode_message, encode_message};

    fn class_round_trip<I: InfoClass + PartialEq + std::fmt::Debug>(info: &I, expected_len: usize) {
        let bytes = info.encode().unwrap();
        assert_eq!(bytes.len(), expected_len);
        assert_eq!(&I::decode(&bytes).unwrap(), info);
        for len in 0..bytes.len() {
            assert!(I::decode(&bytes[..len]).is_err(), "truncated at {len}");
        }
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0xEE; 8]);
        assert_eq!(&I::decode(&padded).unwrap(), info, "trailing bytes are ignored");
    }

    fn times() -> [FileTime; 4] {
        [1, 2, 3, u64::MAX].map(FileTime::from_raw)
    }

    #[test]
    fn info_classes_round_trip() {
        let [a, b, c, d] = times();
        let basic = FileBasicInformation {
            creation_time: a,
            last_access_time: b,
            last_write_time: c,
            change_time: d,
            file_attributes: FileAttributes::HIDDEN,
        };
        class_round_trip(&basic, 40);
        let standard = FileStandardInformation {
            allocation_size: 8192,
            end_of_file: 5000,
            number_of_links: 1,
            delete_pending: true,
            directory: false,
        };
        class_round_trip(&standard, 24);
        class_round_trip(
            &FileNetworkOpenInformation {
                creation_time: a,
                last_access_time: b,
                last_write_time: c,
                change_time: d,
                allocation_size: 1,
                end_of_file: 2,
                file_attributes: FileAttributes::DIRECTORY,
            },
            56,
        );
        class_round_trip(&FileEndOfFileInformation { end_of_file: u64::MAX }, 8);
        class_round_trip(&FileDispositionInformation { delete_pending: true }, 1);
        class_round_trip(&FileRenameInformation { replace_if_exists: true, file_name: r"dir\new 𝄞.txt".into() }, 20 + 28);
        class_round_trip(&FileRenameInformation { replace_if_exists: false, file_name: String::new() }, 20);
        class_round_trip(
            &FileAllInformation {
                basic,
                standard,
                index_number: 7,
                ea_size: 0,
                access_flags: 0x0012_019F,
                current_byte_offset: 0,
                mode: 0x20,
                alignment_requirement: 0,
                file_name: r"\dir\file".into(),
            },
            100 + 18,
        );
        class_round_trip(
            &FileFsSizeInformation {
                total_allocation_units: 100,
                available_allocation_units: 50,
                sectors_per_allocation_unit: 8,
                bytes_per_sector: 512,
            },
            24,
        );
        class_round_trip(
            &FileFsFullSizeInformation {
                total_allocation_units: 100,
                caller_available_allocation_units: 40,
                actual_available_allocation_units: 50,
                sectors_per_allocation_unit: 8,
                bytes_per_sector: 4096,
            },
            32,
        );
    }

    #[test]
    fn rename_layout_and_validation() {
        let bytes = FileRenameInformation { replace_if_exists: true, file_name: "ab".into() }.encode().unwrap();
        assert_eq!(bytes, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, b'a', 0, b'b', 0]);
        let mut bad = bytes.clone();
        bad[8] = 1;
        assert!(FileRenameInformation::decode(&bad).is_err(), "RootDirectory must be zero");
        let mut bad = bytes.clone();
        bad[16] = 3;
        assert!(FileRenameInformation::decode(&bad).is_err(), "odd name length");
        let mut bad = bytes.clone();
        bad[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(FileRenameInformation::decode(&bad).is_err());
        let mut bad = bytes;
        bad[20..22].copy_from_slice(&[0x00, 0xDB]);
        assert!(FileRenameInformation::decode(&bad).is_err(), "unpaired surrogate");
    }

    #[test]
    fn messages_round_trip() {
        let id = FileId::new(5, 6);
        let mut q = QueryInfoRequest::for_class::<FileNetworkOpenInformation>(id, 56);
        let bytes = encode_message(&Header::new(Command::QueryInfo), &q).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 40, "no padding byte, as Windows sends");
        assert_eq!(decode_message::<QueryInfoRequest>(&bytes).unwrap().1, q);
        q.input = vec![1, 2, 3];
        q.info_type = info_type::QUOTA;
        let bytes = encode_message(&Header::new(Command::QueryInfo), &q).unwrap();
        assert_eq!(decode_message::<QueryInfoRequest>(&bytes).unwrap().1, q);
        for output in [vec![], vec![9; 56]] {
            let resp = QueryInfoResponse { output };
            let bytes = encode_message(&Header::new(Command::QueryInfo), &resp).unwrap();
            assert_eq!(decode_message::<QueryInfoResponse>(&bytes).unwrap().1, resp);
        }
        let set = SetInfoRequest::for_class(id, &FileDispositionInformation { delete_pending: true }).unwrap();
        let bytes = encode_message(&Header::new(Command::SetInfo), &set).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 32 + 1);
        assert_eq!(decode_message::<SetInfoRequest>(&bytes).unwrap().1, set);
        let bytes = encode_message(&Header::new(Command::SetInfo), &SetInfoResponse).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 2);
        assert_eq!(decode_message::<SetInfoResponse>(&bytes).unwrap().1, SetInfoResponse);
    }

    #[test]
    fn file_info_merges() {
        let open = FileNetworkOpenInformation { end_of_file: 3, file_attributes: FileAttributes::DIRECTORY, ..Default::default() };
        let info = FileInfo::from(&open);
        assert!(info.is_directory());
        assert_eq!(info.size, 3);
        let basic = FileBasicInformation { creation_time: FileTime::from_raw(9), ..Default::default() };
        let standard = FileStandardInformation { end_of_file: 4, allocation_size: 8, ..Default::default() };
        let info = FileInfo::from((&basic, &standard));
        assert_eq!((info.created, info.size, info.allocation_size), (FileTime::from_raw(9), 4, 8));
    }
}
