//! CLOSE, FLUSH, READ and WRITE ([MS-SMB2] 2.2.15 - 2.2.22).

use super::{FileAttributes, FileId, FileTime, Message, body_end, buffer_at, empty_body, pad_empty_buffer};
use crate::codec::{Reader, Writer, len_u32};
use crate::{Command, Error, Result};

/// SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB ([MS-SMB2] 2.2.15): return the file's attributes in the CLOSE response.
pub(crate) const CLOSE_FLAG_POSTQUERY_ATTRIB: u16 = 0x0001;

/// READ request Flags ([MS-SMB2] 2.2.19).
pub(crate) mod read_flags {
    pub(crate) const READ_UNBUFFERED: u8 = 0x01;
    pub(crate) const REQUEST_COMPRESSED: u8 = 0x02;
}

/// WRITE request Flags ([MS-SMB2] 2.2.21).
pub(crate) mod write_flags {
    pub(crate) const WRITE_THROUGH: u32 = 0x0000_0001;
    pub(crate) const WRITE_UNBUFFERED: u32 = 0x0000_0002;
}

/// Channel value SMB2_CHANNEL_NONE: no RDMA ([MS-SMB2] 2.2.19, 2.2.21). Other channels are not supported.
const CHANNEL_NONE: u32 = 0;

/// SMB2 CLOSE request ([MS-SMB2] 2.2.15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CloseRequest {
    pub(crate) flags: u16,
    pub(crate) file_id: FileId,
}

impl Message for CloseRequest {
    const COMMAND: Command = Command::Close;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 24;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u16(self.flags).u32(0);
        self.file_id.write(w);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u16()?;
        r.skip(4)?;
        Ok(Self { flags, file_id: FileId::read(r)? })
    }
}

/// SMB2 CLOSE response ([MS-SMB2] 2.2.16). The attribute fields are zero unless POSTQUERY_ATTRIB was requested
/// and echoed in `flags`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CloseResponse {
    pub(crate) flags: u16,
    pub(crate) creation_time: FileTime,
    pub(crate) last_access_time: FileTime,
    pub(crate) last_write_time: FileTime,
    pub(crate) change_time: FileTime,
    pub(crate) allocation_size: u64,
    pub(crate) end_of_file: u64,
    pub(crate) file_attributes: FileAttributes,
}

impl Message for CloseResponse {
    const COMMAND: Command = Command::Close;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 60;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u16(self.flags).u32(0);
        for t in [self.creation_time, self.last_access_time, self.last_write_time, self.change_time] {
            w.u64(t.raw());
        }
        w.u64(self.allocation_size).u64(self.end_of_file).u32(self.file_attributes.bits());
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u16()?;
        r.skip(4)?;
        Ok(Self {
            flags,
            creation_time: FileTime::read(r)?,
            last_access_time: FileTime::read(r)?,
            last_write_time: FileTime::read(r)?,
            change_time: FileTime::read(r)?,
            allocation_size: r.u64()?,
            end_of_file: r.u64()?,
            file_attributes: FileAttributes::from_bits(r.u32()?),
        })
    }
}

/// SMB2 FLUSH request ([MS-SMB2] 2.2.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlushRequest {
    pub(crate) file_id: FileId,
}

impl Message for FlushRequest {
    const COMMAND: Command = Command::Flush;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 24;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u16(0).u32(0);
        self.file_id.write(w);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        r.skip(6)?;
        Ok(Self { file_id: FileId::read(r)? })
    }
}

empty_body!(
    /// SMB2 FLUSH response ([MS-SMB2] 2.2.18).
    FlushResponse,
    Flush,
    true
);

/// SMB2 READ request ([MS-SMB2] 2.2.19) on channel SMB2_CHANNEL_NONE.
///
/// `padding` is the offset from the header start at which the client would like the data placed in the
/// response; it is advisory. 0x50 places the data directly after the response's fixed part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadRequest {
    pub(crate) padding: u8,
    pub(crate) flags: u8,
    pub(crate) length: u32,
    pub(crate) offset: u64,
    pub(crate) file_id: FileId,
    pub(crate) minimum_count: u32,
    pub(crate) remaining_bytes: u32,
}

impl Message for ReadRequest {
    const COMMAND: Command = Command::Read;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 49;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u8(self.padding).u8(self.flags).u32(self.length).u64(self.offset);
        self.file_id.write(w);
        w.u32(self.minimum_count).u32(CHANNEL_NONE).u32(self.remaining_bytes).u16(0).u16(0);
        pad_empty_buffer(w, Self::STRUCTURE_SIZE);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let (padding, flags, length, offset) = (r.u8()?, r.u8()?, r.u32()?, r.u64()?);
        let file_id = FileId::read(r)?;
        let minimum_count = r.u32()?;
        if r.u32()? != CHANNEL_NONE {
            return Err(Error::Unsupported("RDMA channel"));
        }
        let remaining_bytes = r.u32()?;
        // ReadChannelInfoOffset/Length describe RDMA descriptors; with SMB2_CHANNEL_NONE they are ignored.
        r.skip(4)?;
        Ok(Self { padding, flags, length, offset, file_id, minimum_count, remaining_bytes })
    }
}

/// SMB2 READ response ([MS-SMB2] 2.2.20). Also carried with STATUS_BUFFER_OVERFLOW on named pipes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReadResponse {
    pub(crate) data_remaining: u32,
    pub(crate) data: Vec<u8>,
}

impl Message for ReadResponse {
    const COMMAND: Command = Command::Read;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 17;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u8(body_end(Self::STRUCTURE_SIZE) as u8).u8(0).u32(len_u32(self.data.len())?).u32(self.data_remaining).u32(0);
        w.bytes(&self.data);
        Ok(())
    }

    /// The data must lie inside the message, after the fixed part of the body.
    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let data_offset = r.u8()?;
        r.skip(1)?;
        let data_len = r.u32()?;
        let data_remaining = r.u32()?;
        r.skip(4)?; // Flags (3.1.1) / Reserved2
        let data = buffer_at(r, data_offset.into(), data_len as usize, body_end(Self::STRUCTURE_SIZE))?.to_vec();
        Ok(Self { data_remaining, data })
    }
}

/// SMB2 WRITE request ([MS-SMB2] 2.2.21) on channel SMB2_CHANNEL_NONE. The data follows the fixed part (offset
/// 0x70).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WriteRequest {
    pub(crate) offset: u64,
    pub(crate) file_id: FileId,
    pub(crate) remaining_bytes: u32,
    pub(crate) flags: u32,
    pub(crate) data: Vec<u8>,
}

impl Message for WriteRequest {
    const COMMAND: Command = Command::Write;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 49;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u16(body_end(Self::STRUCTURE_SIZE) as u16).u32(len_u32(self.data.len())?).u64(self.offset);
        self.file_id.write(w);
        // There is no channel information: WriteChannelInfoLength is 0. Windows points WriteChannelInfoOffset at the
        // Buffer anyway; we do the same so that our requests match Windows byte for byte.
        let buffer = body_end(Self::STRUCTURE_SIZE) as u16;
        w.u32(CHANNEL_NONE).u32(self.remaining_bytes).u16(buffer).u16(0).u32(self.flags);
        w.bytes(&self.data);
        pad_empty_buffer(w, Self::STRUCTURE_SIZE);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let (data_offset, length, offset) = (r.u16()?, r.u32()?, r.u64()?);
        let file_id = FileId::read(r)?;
        if r.u32()? != CHANNEL_NONE {
            return Err(Error::Unsupported("RDMA channel"));
        }
        let remaining_bytes = r.u32()?;
        r.skip(4)?; // WriteChannelInfoOffset/Length: ignored with SMB2_CHANNEL_NONE
        let flags = r.u32()?;
        let data = buffer_at(r, data_offset.into(), length as usize, body_end(Self::STRUCTURE_SIZE))?.to_vec();
        Ok(Self { offset, file_id, remaining_bytes, flags, data })
    }
}

/// SMB2 WRITE response ([MS-SMB2] 2.2.22). It has no Buffer despite the odd StructureSize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WriteResponse {
    pub(crate) count: u32,
    pub(crate) remaining: u32,
}

impl Message for WriteResponse {
    const COMMAND: Command = Command::Write;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 17;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u16(0).u32(self.count).u32(self.remaining).u16(0).u16(0);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        r.skip(2)?;
        let (count, remaining) = (r.u32()?, r.u32()?);
        r.skip(4)?;
        Ok(Self { count, remaining })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb2::{HEADER_LEN, Header, decode_message, encode_message};

    fn round_trip<M: Message + PartialEq + std::fmt::Debug>(m: &M) -> Vec<u8> {
        let bytes = encode_message(&Header::new(M::COMMAND), m).unwrap();
        assert_eq!(&decode_message::<M>(&bytes).unwrap().1, m);
        bytes
    }

    const ID: FileId = FileId::new(0x0000_0115_0200_0039, 0x0000_0239_0000_0001);

    #[test]
    fn round_trips() {
        assert_eq!(round_trip(&CloseRequest { flags: CLOSE_FLAG_POSTQUERY_ATTRIB, file_id: ID }).len(), HEADER_LEN + 24);
        let close = CloseResponse {
            flags: CLOSE_FLAG_POSTQUERY_ATTRIB,
            creation_time: FileTime::from_raw(10),
            last_access_time: FileTime::from_raw(11),
            last_write_time: FileTime::from_raw(12),
            change_time: FileTime::from_raw(13),
            allocation_size: 1 << 20,
            end_of_file: 12345,
            file_attributes: FileAttributes::ARCHIVE | FileAttributes::READONLY,
        };
        assert_eq!(round_trip(&close).len(), HEADER_LEN + 60);
        round_trip(&FlushRequest { file_id: ID });
        round_trip(&FlushResponse);
        let read =
            ReadRequest { padding: 0x50, flags: 0, length: 65536, offset: u64::MAX, file_id: ID, minimum_count: 0, remaining_bytes: 0 };
        assert_eq!(round_trip(&read).len(), HEADER_LEN + 49);
        for data in [vec![], vec![0x42], vec![7; 70_000]] {
            let bytes = round_trip(&ReadResponse { data_remaining: 3, data: data.clone() });
            assert_eq!(bytes.len(), HEADER_LEN + 16 + data.len());
            round_trip(&WriteRequest { offset: 9, file_id: ID, remaining_bytes: 0, flags: write_flags::WRITE_THROUGH, data });
        }
        assert_eq!(round_trip(&WriteResponse { count: 23, remaining: 0 }).len(), HEADER_LEN + 16);
    }

    #[test]
    fn read_response_data_must_be_inside_the_message() {
        let good = encode_message(&Header::new(Command::Read), &ReadResponse { data_remaining: 0, data: vec![1, 2, 3, 4] }).unwrap();
        for (offset, len) in [(0u8, 4u32), (0x40, 4), (0x4F, 4), (0x51, 4), (0x50, 5), (0xFF, 1), (0x50, u32::MAX)] {
            let mut bad = good.clone();
            bad[HEADER_LEN + 2] = offset;
            bad[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&len.to_le_bytes());
            assert!(decode_message::<ReadResponse>(&bad).is_err(), "{offset:#x} {len}");
        }
        // A zero-length read is accepted with any offset and without the padding byte.
        let empty = encode_message(&Header::new(Command::Read), &ReadResponse { data_remaining: 0, data: vec![] }).unwrap();
        assert_eq!(empty.len(), HEADER_LEN + 16);
        let mut short = empty.clone();
        short[HEADER_LEN + 2] = 0;
        assert_eq!(decode_message::<ReadResponse>(&short).unwrap().1.data, Vec::<u8>::new());
    }

    #[test]
    fn rejects_rdma_channels() {
        let read = ReadRequest { padding: 0, flags: 0, length: 1, offset: 0, file_id: ID, minimum_count: 0, remaining_bytes: 0 };
        let mut bytes = encode_message(&Header::new(Command::Read), &read).unwrap();
        bytes[HEADER_LEN + 36] = 1;
        assert!(matches!(decode_message::<ReadRequest>(&bytes), Err(Error::Unsupported(_))));
        let write = WriteRequest { offset: 0, file_id: ID, remaining_bytes: 0, flags: 0, data: vec![1] };
        let mut bytes = encode_message(&Header::new(Command::Write), &write).unwrap();
        bytes[HEADER_LEN + 32] = 2;
        assert!(matches!(decode_message::<WriteRequest>(&bytes), Err(Error::Unsupported(_))));
    }
}
