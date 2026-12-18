//! ECHO, CANCEL, the ERROR response and oplock/lease break notifications ([MS-SMB2] 2.2.2, 2.2.23, 2.2.28 - 2.2.30).

use super::{FileId, HEADER_LEN, Header, HeaderFlags, Message, body_reader, empty_body};
use crate::codec::{Reader, Writer, len_u32};
use crate::{Command, Error, Result};

empty_body!(
    /// SMB2 ECHO request ([MS-SMB2] 2.2.28).
    EchoRequest,
    Echo,
    false
);
empty_body!(
    /// SMB2 ECHO response ([MS-SMB2] 2.2.29).
    EchoResponse,
    Echo,
    true
);
empty_body!(
    /// SMB2 CANCEL request ([MS-SMB2] 2.2.30).
    CancelRequest,
    Cancel,
    false
);

/// ErrorId of an SMB2 ERROR Context ([MS-SMB2] 2.2.2.1).
pub(crate) mod error_id {
    pub(crate) const DEFAULT: u32 = 0x0000_0000;
    pub(crate) const SHARE_REDIRECT: u32 = 0x7264_5253;
}

/// One SMB2 ERROR Context ([MS-SMB2] 2.2.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ErrorContext {
    pub(crate) error_id: u32,
    pub(crate) data: Vec<u8>,
}

/// SMB2 ERROR response body ([MS-SMB2] 2.2.2), sent with any failure status ([MS-SMB2] 3.3.4.4) and with interim
/// STATUS_PENDING responses.
///
/// With ErrorContextCount = 0 (always, before 3.1.1) the ByteCount bytes of ErrorData are kept raw in `data`
/// ([MS-SMB2] 2.2.2.2 formats; not interpreted here). Otherwise ErrorData is parsed into `contexts`, each starting
/// at an 8-byte boundary relative to the start of the ERROR response, and `data` is empty.
///
/// On the wire the body is never shorter than 9 bytes: when ByteCount is 0, one padding byte follows. The encoder
/// writes it; the decoder tolerates its absence (an 8-byte body), since a missing padding byte carries no
/// information and rejecting it would only hide the server's status code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ErrorResponse {
    pub(crate) contexts: Vec<ErrorContext>,
    pub(crate) data: Vec<u8>,
}

impl ErrorResponse {
    pub(crate) const STRUCTURE_SIZE: u16 = 9;

    /// Encode a complete ERROR response with `header` (SERVER_TO_REDIR is set; the command is kept).
    ///
    /// # Errors
    /// `InvalidArgument` if both contexts and raw data are given, or if a length does not fit.
    pub(crate) fn encode(&self, header: &Header) -> Result<Vec<u8>> {
        if !self.contexts.is_empty() && !self.data.is_empty() {
            return Err(Error::InvalidArgument("error contexts and raw error data are exclusive"));
        }
        let count = u8::try_from(self.contexts.len()).map_err(|_| Error::InvalidArgument("too many error contexts"))?;
        let mut header = header.clone();
        header.flags.set(HeaderFlags::SERVER_TO_REDIR, true);
        let mut w = Writer::new();
        header.encode(&mut w);
        w.u16(Self::STRUCTURE_SIZE).u8(count).u8(0);
        let byte_count_at = w.position();
        w.u32(0);
        let start = w.position();
        for (i, ctx) in self.contexts.iter().enumerate() {
            if i > 0 {
                w.align(8);
            }
            w.u32(len_u32(ctx.data.len())?).u32(ctx.error_id).bytes(&ctx.data);
        }
        w.bytes(&self.data);
        w.patch_u32(byte_count_at, len_u32(w.position() - start)?);
        if w.position() == start {
            w.u8(0);
        }
        Ok(w.into_vec())
    }

    /// Decode the ERROR body of `message` (header already validated).
    ///
    /// # Errors
    /// `Malformed` if StructureSize is not 9, ByteCount exceeds the message, or the context array is malformed.
    pub(crate) fn decode(message: &[u8]) -> Result<Self> {
        let mut r = body_reader(message, Self::STRUCTURE_SIZE)?;
        let count = r.u8()?;
        r.skip(1)?;
        let byte_count = r.u32()? as usize;
        let error_data = r.bytes(byte_count).map_err(|_| Error::Malformed("ERROR response ByteCount exceeds the message"))?;
        if count == 0 {
            return Ok(Self { contexts: Vec::new(), data: error_data.to_vec() });
        }
        // Contexts are aligned relative to the ERROR response (offset 64, itself 8-aligned), so alignment relative
        // to the whole message is equivalent. ErrorData starts at 64 + 8.
        let mut cursor = Reader::new(&message[..HEADER_LEN + 8 + byte_count]);
        cursor.seek(HEADER_LEN + 8)?;
        let mut contexts = Vec::new();
        for i in 0..count {
            if i > 0 {
                cursor.align(8).map_err(|_| Error::Malformed("error context count exceeds ErrorData"))?;
            }
            let len = cursor.u32()? as usize;
            let error_id = cursor.u32()?;
            let data = cursor.bytes(len).map_err(|_| Error::Malformed("error context exceeds ErrorData"))?;
            contexts.push(ErrorContext { error_id, data: data.to_vec() });
        }
        Ok(Self { contexts, data: Vec::new() })
    }
}

/// Decode a header and ERROR body together.
///
/// # Errors
/// As [`Header::decode`] and [`ErrorResponse::decode`].
pub(crate) fn decode_error_message(message: &[u8]) -> Result<(Header, ErrorResponse)> {
    let header = Header::decode(message)?;
    if !header.is_response() {
        return Err(Error::Malformed("message direction does not match"));
    }
    Ok((header, ErrorResponse::decode(message)?))
}

/// Oplock break notification ([MS-SMB2] 2.2.23.1), sent unsolicited with MessageId 0xFFFFFFFFFFFFFFFF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OplockBreakNotification {
    pub(crate) oplock_level: u8,
    pub(crate) file_id: FileId,
}

impl Message for OplockBreakNotification {
    const COMMAND: Command = Command::OplockBreak;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 24;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u8(self.oplock_level).u8(0).u32(0);
        self.file_id.write(w);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let oplock_level = r.u8()?;
        r.skip(5)?;
        Ok(Self { oplock_level, file_id: FileId::read(r)? })
    }
}

/// Lease break notification ([MS-SMB2] 2.2.23.2): 44 bytes, kept opaque. This client never requests leases, so it
/// only needs to recognise and discard one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeaseBreakNotification {
    /// The 42 bytes after StructureSize.
    pub(crate) body: Vec<u8>,
}

impl Message for LeaseBreakNotification {
    const COMMAND: Command = Command::OplockBreak;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 44;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        if self.body.len() != 42 {
            return Err(Error::InvalidArgument("lease break body must be 42 bytes"));
        }
        w.bytes(&self.body);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self { body: r.bytes(42)?.to_vec() })
    }
}

/// A server-to-client OPLOCK_BREAK message: either form of notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BreakNotification {
    Oplock(OplockBreakNotification),
    Lease(LeaseBreakNotification),
}

impl BreakNotification {
    /// Decode the body of an OPLOCK_BREAK message, choosing the form by StructureSize (24 or 44).
    ///
    /// # Errors
    /// `Malformed` for any other StructureSize or a truncated body.
    pub(crate) fn decode(message: &[u8]) -> Result<Self> {
        let size = Reader::new(message).slice_at(HEADER_LEN, 2).map(|s| u16::from_le_bytes([s[0], s[1]]))?;
        match size {
            OplockBreakNotification::STRUCTURE_SIZE => super::decode_body(message).map(Self::Oplock),
            LeaseBreakNotification::STRUCTURE_SIZE => super::decode_body(message).map(Self::Lease),
            _ => Err(Error::Malformed("wrong body StructureSize")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NtStatus;
    use crate::smb2::{HeaderId, UNSOLICITED_MESSAGE_ID, decode_message, encode_message, has_error_body};

    fn error_header() -> Header {
        let mut h = Header::new(Command::Create);
        h.status = NtStatus::OBJECT_NAME_NOT_FOUND;
        h
    }

    #[test]
    fn error_response_round_trips() {
        for resp in [
            ErrorResponse::default(),
            ErrorResponse { contexts: vec![], data: vec![1, 2, 3, 4, 5] },
            ErrorResponse { contexts: vec![ErrorContext { error_id: error_id::DEFAULT, data: vec![] }], data: vec![] },
            ErrorResponse {
                contexts: vec![
                    ErrorContext { error_id: error_id::DEFAULT, data: vec![1, 2, 3] },
                    ErrorContext { error_id: error_id::SHARE_REDIRECT, data: vec![9; 16] },
                    ErrorContext { error_id: 7, data: vec![] },
                ],
                data: vec![],
            },
        ] {
            let bytes = resp.encode(&error_header()).unwrap();
            assert!(bytes.len() >= HEADER_LEN + 9);
            let (header, decoded) = decode_error_message(&bytes).unwrap();
            assert_eq!(header.status, NtStatus::OBJECT_NAME_NOT_FOUND);
            assert_eq!(header.command, Command::Create);
            assert_eq!(decoded, resp);
        }
        let bytes = ErrorResponse::default().encode(&error_header()).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 9, "ByteCount 0 still has one byte");
        assert_eq!(ErrorResponse::decode(&bytes[..HEADER_LEN + 8]).unwrap(), ErrorResponse::default(), "missing pad byte tolerated");
        assert!(
            ErrorResponse { contexts: vec![ErrorContext { error_id: 0, data: vec![] }], data: vec![1] }.encode(&error_header()).is_err()
        );
    }

    #[test]
    fn error_response_rejects_malformed() {
        let resp = ErrorResponse {
            contexts: vec![ErrorContext { error_id: 0, data: vec![1, 2, 3] }, ErrorContext { error_id: 1, data: vec![4; 8] }],
            data: vec![],
        };
        let good = resp.encode(&error_header()).unwrap();
        for len in 0..good.len() {
            assert!(ErrorResponse::decode(&good[..len]).is_err(), "truncated at {len}");
        }
        let mut bad = good.clone();
        bad[HEADER_LEN + 2] = 3; // more contexts than ErrorData holds
        assert!(ErrorResponse::decode(&bad).is_err());
        bad[HEADER_LEN + 2] = 0xFF;
        assert!(ErrorResponse::decode(&bad).is_err());
        let mut bad = good.clone();
        bad[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(ErrorResponse::decode(&bad).is_err());
        let mut bad = good.clone();
        bad[HEADER_LEN + 8..HEADER_LEN + 12].copy_from_slice(&100u32.to_le_bytes()); // context longer than ErrorData
        assert!(ErrorResponse::decode(&bad).is_err());
        let mut bad = good;
        bad[HEADER_LEN] = 8;
        assert!(ErrorResponse::decode(&bad).is_err());
    }

    #[test]
    fn notifications() {
        let mut h = Header::new(Command::OplockBreak);
        h.message_id = UNSOLICITED_MESSAGE_ID;
        h.id = HeaderId::Sync { reserved: 0, tree_id: 0 };
        let oplock = OplockBreakNotification { oplock_level: 1, file_id: FileId::new(1, 2) };
        let bytes = encode_message(&h, &oplock).unwrap();
        assert_eq!(decode_message::<OplockBreakNotification>(&bytes).unwrap().1, oplock);
        assert_eq!(BreakNotification::decode(&bytes).unwrap(), BreakNotification::Oplock(oplock));
        let lease = LeaseBreakNotification { body: (0..42).collect() };
        let bytes = encode_message(&h, &lease).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 44);
        assert_eq!(BreakNotification::decode(&bytes).unwrap(), BreakNotification::Lease(lease.clone()));
        for len in 0..bytes.len() {
            assert!(BreakNotification::decode(&bytes[..len]).is_err());
        }
        let mut bad = bytes;
        bad[HEADER_LEN] = 25;
        assert!(BreakNotification::decode(&bad).is_err());
        assert!(encode_message(&h, &LeaseBreakNotification { body: vec![] }).is_err());
    }

    #[test]
    fn echo_and_cancel() {
        for bytes in [
            encode_message(&Header::new(Command::Echo), &EchoRequest).unwrap(),
            encode_message(&Header::new(Command::Echo), &EchoResponse).unwrap(),
            encode_message(&Header::new(Command::Cancel), &CancelRequest).unwrap(),
        ] {
            assert_eq!(bytes.len(), HEADER_LEN + 4);
        }
        let bytes = encode_message(&Header::new(Command::Echo), &EchoResponse).unwrap();
        assert_eq!(decode_message::<EchoResponse>(&bytes).unwrap().1, EchoResponse);
        assert!(decode_message::<EchoResponse>(&bytes[..HEADER_LEN + 3]).is_err());
    }

    #[test]
    fn error_body_selection() {
        use Command::*;
        assert!(!has_error_body(Read, NtStatus::SUCCESS));
        assert!(has_error_body(Read, NtStatus::END_OF_FILE));
        assert!(has_error_body(Create, NtStatus::PENDING));
        assert!(has_error_body(QueryDirectory, NtStatus::NO_MORE_FILES));
        assert!(has_error_body(Create, NtStatus::BUFFER_OVERFLOW));
        assert!(!has_error_body(SessionSetup, NtStatus::MORE_PROCESSING_REQUIRED));
        assert!(has_error_body(TreeConnect, NtStatus::MORE_PROCESSING_REQUIRED));
        for c in [QueryInfo, Read, Ioctl] {
            assert!(!has_error_body(c, NtStatus::BUFFER_OVERFLOW));
        }
        assert!(!has_error_body(ChangeNotify, NtStatus::NOTIFY_ENUM_DIR));
        assert!(has_error_body(SessionSetup, NtStatus::LOGON_FAILURE));
    }
}
