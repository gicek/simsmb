//! SMB2 packet header ([MS-SMB2] 2.2.1).

use super::{HEADER_LEN, bitflags};
use crate::codec::{Reader, Writer};
use crate::{Command, Error, NtStatus, Result};

/// ProtocolId of every SMB2 message: 0xFE 'S' 'M' 'B' ([MS-SMB2] 2.2.1.1).
pub(crate) const PROTOCOL_ID: [u8; 4] = *b"\xFESMB";

/// Byte range of the Signature field within the header ([MS-SMB2] 2.2.1.1).
pub(crate) const SIGNATURE_RANGE: std::ops::Range<usize> = 48..64;

/// Offset of the Flags field within the header.
pub(crate) const FLAGS_OFFSET: usize = 16;

/// MessageId of an unsolicited oplock or lease break notification ([MS-SMB2] 3.3.4.6).
pub(crate) const UNSOLICITED_MESSAGE_ID: u64 = u64::MAX;

bitflags! {
    /// Header Flags ([MS-SMB2] 2.2.1.1).
    pub(crate) struct HeaderFlags(u32) {
        /// The message is a response.
        const SERVER_TO_REDIR = 0x0000_0001;
        /// The header is the async form.
        const ASYNC_COMMAND = 0x0000_0002;
        /// Related compound operation (never used by this crate).
        const RELATED_OPERATIONS = 0x0000_0004;
        /// The message is signed.
        const SIGNED = 0x0000_0008;
        /// 3.1.1 message priority (three bits).
        const PRIORITY_MASK = 0x0000_0070;
        /// DFS operation.
        const DFS_OPERATIONS = 0x1000_0000;
        /// Replayed request (3.x).
        const REPLAY_OPERATION = 0x2000_0000;
    }
}

impl HeaderFlags {
    /// Priority value (0..=7) carried in PRIORITY_MASK.
    pub(crate) const fn priority(self) -> u8 {
        ((self.0 & Self::PRIORITY_MASK.0) >> 4) as u8
    }
}

/// The part of the header that differs between the sync and async forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderId {
    /// Sync header ([MS-SMB2] 2.2.1.2): Reserved (historically a process id; echoed back by servers) and TreeId.
    Sync { reserved: u32, tree_id: u32 },
    /// Async header ([MS-SMB2] 2.2.1.1), selected by SMB2_FLAGS_ASYNC_COMMAND.
    Async { async_id: u64 },
}

/// SMB2 packet header in either form ([MS-SMB2] 2.2.1.1, 2.2.1.2).
///
/// `status` is the Status field of a response. In a 3.x request the same four bytes are ChannelSequence (low 16
/// bits) and Reserved; this crate sends zero there and exposes the raw value through [`Header::channel_sequence`].
/// NextCommand is not stored: we never compound, so it is always written as 0 and must be 0 on receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) credit_charge: u16,
    pub(crate) status: NtStatus,
    pub(crate) command: Command,
    /// CreditRequest in requests, CreditResponse in responses.
    pub(crate) credits: u16,
    pub(crate) flags: HeaderFlags,
    pub(crate) message_id: u64,
    pub(crate) id: HeaderId,
    pub(crate) session_id: u64,
    pub(crate) signature: [u8; 16],
}

impl Header {
    /// A sync header for `command` with every other field zero.
    pub(crate) const fn new(command: Command) -> Self {
        Self {
            credit_charge: 0,
            status: NtStatus::SUCCESS,
            command,
            credits: 0,
            flags: HeaderFlags::empty(),
            message_id: 0,
            id: HeaderId::Sync { reserved: 0, tree_id: 0 },
            session_id: 0,
            signature: [0; 16],
        }
    }

    /// TreeId of a sync header.
    pub(crate) const fn tree_id(&self) -> Option<u32> {
        match self.id {
            HeaderId::Sync { tree_id, .. } => Some(tree_id),
            HeaderId::Async { .. } => None,
        }
    }

    /// AsyncId of an async header.
    pub(crate) const fn async_id(&self) -> Option<u64> {
        match self.id {
            HeaderId::Async { async_id } => Some(async_id),
            HeaderId::Sync { .. } => None,
        }
    }

    /// ChannelSequence of a 3.x request (the low 16 bits of the Status field).
    pub(crate) const fn channel_sequence(&self) -> u16 {
        self.status.0 as u16
    }

    /// `true` for responses (SMB2_FLAGS_SERVER_TO_REDIR).
    pub(crate) const fn is_response(&self) -> bool {
        self.flags.contains(HeaderFlags::SERVER_TO_REDIR)
    }

    /// Write the 64-byte header. The ASYNC_COMMAND flag follows the id form; NextCommand is 0.
    pub(crate) fn encode(&self, w: &mut Writer) {
        let mut flags = self.flags;
        flags.set(HeaderFlags::ASYNC_COMMAND, matches!(self.id, HeaderId::Async { .. }));
        w.bytes(&PROTOCOL_ID).u16(HEADER_LEN as u16).u16(self.credit_charge).u32(self.status.0);
        w.u16(self.command.code()).u16(self.credits).u32(flags.bits()).u32(0).u64(self.message_id);
        match self.id {
            HeaderId::Sync { reserved, tree_id } => w.u32(reserved).u32(tree_id),
            HeaderId::Async { async_id } => w.u64(async_id),
        };
        w.u64(self.session_id).bytes(&self.signature);
    }

    /// Parse the header at the start of `message`.
    ///
    /// # Errors
    /// `Malformed` if the message is shorter than 64 bytes, the ProtocolId or StructureSize is wrong, the command
    /// is unknown, or NextCommand is not zero (compounded messages are never requested by this client, and
    /// [MS-SMB2] 3.2.5.1.9 lets the client treat each response individually; rejecting them avoids having to
    /// apply per-message signature and session checks to a chain).
    pub(crate) fn decode(message: &[u8]) -> Result<Self> {
        let mut r = Reader::new(message);
        if message.len() < HEADER_LEN {
            return Err(Error::Malformed("message shorter than the SMB2 header"));
        }
        if r.array::<4>()? != PROTOCOL_ID {
            return Err(Error::Malformed("not an SMB2 message"));
        }
        if r.u16()? != HEADER_LEN as u16 {
            return Err(Error::Malformed("wrong SMB2 header StructureSize"));
        }
        let credit_charge = r.u16()?;
        let status = NtStatus(r.u32()?);
        let command = Command::from_code(r.u16()?).ok_or(Error::Malformed("unknown SMB2 command"))?;
        let credits = r.u16()?;
        let flags = HeaderFlags::from_bits(r.u32()?);
        if r.u32()? != 0 {
            return Err(Error::Malformed("compounded messages are not supported"));
        }
        let message_id = r.u64()?;
        let id = if flags.contains(HeaderFlags::ASYNC_COMMAND) {
            HeaderId::Async { async_id: r.u64()? }
        } else {
            HeaderId::Sync { reserved: r.u32()?, tree_id: r.u32()? }
        };
        Ok(Self { credit_charge, status, command, credits, flags, message_id, id, session_id: r.u64()?, signature: r.array()? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            credit_charge: 1,
            status: NtStatus::PENDING,
            command: Command::Read,
            credits: 31,
            flags: HeaderFlags::SERVER_TO_REDIR | HeaderFlags::SIGNED,
            message_id: 0x0102_0304_0506_0708,
            id: HeaderId::Sync { reserved: 0xFEFF, tree_id: 7 },
            session_id: 0x1122_3344_5566_7788,
            signature: [0xAB; 16],
        }
    }

    #[test]
    fn sync_and_async_round_trip() {
        let mut h = sample();
        let mut w = Writer::new();
        h.encode(&mut w);
        let bytes = w.into_vec();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(&bytes[..4], b"\xFESMB");
        assert_eq!(&bytes[SIGNATURE_RANGE], &[0xAB; 16]);
        assert_eq!(Header::decode(&bytes).unwrap(), h);
        assert_eq!(Header::decode(&bytes).unwrap().tree_id(), Some(7));

        h.id = HeaderId::Async { async_id: 0xDEAD_BEEF_0000_0001 };
        let mut w = Writer::new();
        h.encode(&mut w);
        let bytes = w.into_vec();
        let flags = u32::from_le_bytes(bytes[FLAGS_OFFSET..FLAGS_OFFSET + 4].try_into().unwrap());
        assert_eq!(flags & HeaderFlags::ASYNC_COMMAND.bits(), HeaderFlags::ASYNC_COMMAND.bits());
        let decoded = Header::decode(&bytes).unwrap();
        assert_eq!(decoded.async_id(), Some(0xDEAD_BEEF_0000_0001));
        assert_eq!(decoded.tree_id(), None);
        assert!(decoded.is_response());
    }

    #[test]
    fn rejects_bad_headers() {
        let mut w = Writer::new();
        sample().encode(&mut w);
        let good = w.into_vec();
        for len in 0..HEADER_LEN {
            assert!(Header::decode(&good[..len]).is_err(), "truncated at {len}");
        }
        let mut bad = good.clone();
        bad[0] = 0xFD; // transform header is not an SMB2 header
        assert!(Header::decode(&bad).is_err());
        let mut bad = good.clone();
        bad[4] = 65;
        assert!(Header::decode(&bad).is_err());
        let mut bad = good.clone();
        bad[12] = 19; // command 19 does not exist
        assert!(Header::decode(&bad).is_err());
        let mut bad = good.clone();
        bad[20] = 0x68; // NextCommand
        assert!(matches!(Header::decode(&bad), Err(Error::Malformed("compounded messages are not supported"))));
    }

    #[test]
    fn flags_helpers() {
        let f = HeaderFlags::from_bits(0x0000_0058);
        assert_eq!(f.priority(), 5);
        assert!(f.contains(HeaderFlags::SIGNED));
        assert_eq!(format!("{:?}", HeaderFlags::SIGNED | HeaderFlags::SERVER_TO_REDIR), "HeaderFlags(SERVER_TO_REDIR | SIGNED)");
        assert_eq!(format!("{f:?}"), "HeaderFlags(SIGNED | 0x50)");
        let mut g = HeaderFlags::empty();
        g.set(HeaderFlags::DFS_OPERATIONS, true);
        assert_eq!(g.bits(), 0x1000_0000);
        g.set(HeaderFlags::DFS_OPERATIONS, false);
        assert!(g.is_empty());
    }
}
