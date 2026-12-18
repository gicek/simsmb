//! SESSION_SETUP and LOGOFF ([MS-SMB2] 2.2.5 - 2.2.8).

use super::{Capabilities, Message, SessionFlags, body_end, buffer_at, offset_u16, pad_empty_buffer};
use crate::codec::{Reader, Writer, len_u16};
use crate::{Command, Result};

/// SESSION_SETUP request Flags ([MS-SMB2] 2.2.5).
pub(crate) const SESSION_FLAG_BINDING: u8 = 0x01;

/// SMB2 SESSION_SETUP request ([MS-SMB2] 2.2.5). `security_mode` is the 8-bit form of SecurityMode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionSetupRequest {
    pub(crate) flags: u8,
    pub(crate) security_mode: u8,
    pub(crate) capabilities: Capabilities,
    pub(crate) previous_session_id: u64,
    pub(crate) security_buffer: Vec<u8>,
}

impl Message for SessionSetupRequest {
    const COMMAND: Command = Command::SessionSetup;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 25;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let len = self.security_buffer.len();
        w.u8(self.flags).u8(self.security_mode).u32(self.capabilities.bits()).u32(0); // Channel MUST be 0
        w.u16(offset_u16(body_end(Self::STRUCTURE_SIZE), len)?).u16(len_u16(len)?).u64(self.previous_session_id);
        w.bytes(&self.security_buffer);
        pad_empty_buffer(w, Self::STRUCTURE_SIZE);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u8()?;
        let security_mode = r.u8()?;
        let capabilities = Capabilities::from_bits(r.u32()?);
        r.skip(4)?; // Channel: "MUST be 0" but ignored by servers
        let (offset, len) = (r.u16()?, r.u16()?);
        let previous_session_id = r.u64()?;
        let security_buffer = buffer_at(r, offset.into(), len.into(), body_end(Self::STRUCTURE_SIZE))?.to_vec();
        Ok(Self { flags, security_mode, capabilities, previous_session_id, security_buffer })
    }
}

/// SMB2 SESSION_SETUP response ([MS-SMB2] 2.2.6). Carried with STATUS_SUCCESS or
/// STATUS_MORE_PROCESSING_REQUIRED.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionSetupResponse {
    pub(crate) session_flags: SessionFlags,
    pub(crate) security_buffer: Vec<u8>,
}

impl Message for SessionSetupResponse {
    const COMMAND: Command = Command::SessionSetup;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 9;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let len = self.security_buffer.len();
        w.u16(self.session_flags.bits()).u16(offset_u16(body_end(Self::STRUCTURE_SIZE), len)?).u16(len_u16(len)?);
        w.bytes(&self.security_buffer);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let session_flags = SessionFlags::from_bits(r.u16()?);
        let (offset, len) = (r.u16()?, r.u16()?);
        let security_buffer = buffer_at(r, offset.into(), len.into(), body_end(Self::STRUCTURE_SIZE))?.to_vec();
        Ok(Self { session_flags, security_buffer })
    }
}

/// Body with only StructureSize and a 2-byte Reserved field: LOGOFF, TREE_DISCONNECT, ECHO and FLUSH responses
/// ([MS-SMB2] 2.2.7, 2.2.8, 2.2.11, 2.2.12, 2.2.17, 2.2.28, 2.2.29).
macro_rules! empty_body {
    ($(#[$meta:meta])* $name:ident, $command:ident, $response:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub(crate) struct $name;

        impl Message for $name {
            const COMMAND: Command = Command::$command;
            const RESPONSE: bool = $response;
            const STRUCTURE_SIZE: u16 = 4;

            fn encode_body(&self, w: &mut Writer) -> Result<()> {
                w.u16(0);
                Ok(())
            }

            fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
                r.skip(2)?; // Reserved
                Ok(Self)
            }
        }
    };
}
pub(crate) use empty_body;

empty_body!(
    /// SMB2 LOGOFF request ([MS-SMB2] 2.2.7).
    LogoffRequest,
    Logoff,
    false
);
empty_body!(
    /// SMB2 LOGOFF response ([MS-SMB2] 2.2.8).
    LogoffResponse,
    Logoff,
    true
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb2::{HEADER_LEN, Header, decode_message, encode_message};

    #[test]
    fn round_trips() {
        let req = SessionSetupRequest {
            flags: 0,
            security_mode: 1,
            capabilities: Capabilities::DFS,
            previous_session_id: 0x1234,
            security_buffer: vec![0x60, 0x48, 6, 6],
        };
        let bytes = encode_message(&Header::new(Command::SessionSetup), &req).unwrap();
        assert_eq!(&bytes[HEADER_LEN + 12..HEADER_LEN + 16], &[0x58, 0, 4, 0]);
        assert_eq!(decode_message::<SessionSetupRequest>(&bytes).unwrap().1, req);
        let empty = SessionSetupRequest { security_buffer: vec![], ..req };
        let bytes = encode_message(&Header::new(Command::SessionSetup), &empty).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 25);
        assert_eq!(decode_message::<SessionSetupRequest>(&bytes).unwrap().1, empty);

        for resp in [
            SessionSetupResponse { session_flags: SessionFlags::ENCRYPT_DATA, security_buffer: vec![0xA1; 29] },
            SessionSetupResponse { session_flags: SessionFlags::IS_GUEST | SessionFlags::IS_NULL, security_buffer: vec![] },
        ] {
            let bytes = encode_message(&Header::new(Command::SessionSetup), &resp).unwrap();
            assert_eq!(decode_message::<SessionSetupResponse>(&bytes).unwrap().1, resp);
        }
        for bytes in [
            encode_message(&Header::new(Command::Logoff), &LogoffRequest).unwrap(),
            encode_message(&Header::new(Command::Logoff), &LogoffResponse).unwrap(),
        ] {
            assert_eq!(bytes.len(), HEADER_LEN + 4);
        }
        let bytes = encode_message(&Header::new(Command::Logoff), &LogoffResponse).unwrap();
        assert_eq!(decode_message::<LogoffResponse>(&bytes).unwrap().1, LogoffResponse);
        assert!(decode_message::<LogoffRequest>(&bytes).is_err(), "direction is checked");
    }

    #[test]
    fn rejects_bad_buffers() {
        let resp = SessionSetupResponse { session_flags: SessionFlags::empty(), security_buffer: vec![1, 2, 3, 4] };
        let good = encode_message(&Header::new(Command::SessionSetup), &resp).unwrap();
        for (offset, len) in [(0u16, 4u16), (64, 4), (71, 4), (72, 5), (u16::MAX, 4), (72, u16::MAX)] {
            let mut bad = good.clone();
            bad[HEADER_LEN + 4..HEADER_LEN + 6].copy_from_slice(&offset.to_le_bytes());
            bad[HEADER_LEN + 6..HEADER_LEN + 8].copy_from_slice(&len.to_le_bytes());
            assert!(decode_message::<SessionSetupResponse>(&bad).is_err(), "{offset} {len}");
        }
        // Zero length with any offset is accepted.
        let mut ok = good.clone();
        ok[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&[0xFF, 0xFF, 0, 0]);
        assert!(decode_message::<SessionSetupResponse>(&ok).unwrap().1.security_buffer.is_empty());
        let mut bad = good.clone();
        bad[HEADER_LEN] = 8;
        assert!(decode_message::<SessionSetupResponse>(&bad).is_err(), "wrong StructureSize");
    }
}
