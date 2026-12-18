//! TREE_CONNECT and TREE_DISCONNECT ([MS-SMB2] 2.2.9 - 2.2.12).

use super::{Message, ShareCapabilities, ShareFlags, ShareType, body_end, buffer_at, empty_body, offset_u16, pad_empty_buffer, read_utf16};
use crate::codec::{Reader, Writer, len_u16, utf16le};
use crate::{Command, Error, Result};

/// TREE_CONNECT request Flags (3.1.1, [MS-SMB2] 2.2.9).
pub(crate) mod tree_connect_flags {
    pub(crate) const CLUSTER_RECONNECT: u16 = 0x0001;
    pub(crate) const REDIRECT_TO_OWNER: u16 = 0x0002;
    pub(crate) const EXTENSION_PRESENT: u16 = 0x0004;
}

/// SMB2 TREE_CONNECT request ([MS-SMB2] 2.2.9) without the 3.1.1 extension. `path` is `\\server\share`.
///
/// `flags` is the 3.1.1 Flags field (Reserved before 3.1.1); this crate sends 0. A request with
/// SMB2_TREE_CONNECT_FLAG_EXTENSION_PRESENT is rejected as unsupported on decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TreeConnectRequest {
    pub(crate) flags: u16,
    pub(crate) path: String,
}

impl Message for TreeConnectRequest {
    const COMMAND: Command = Command::TreeConnect;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 9;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        if self.flags & tree_connect_flags::EXTENSION_PRESENT != 0 {
            return Err(Error::InvalidArgument("tree connect extension is not supported"));
        }
        let path = utf16le(&self.path);
        w.u16(self.flags).u16(offset_u16(body_end(Self::STRUCTURE_SIZE), path.len())?).u16(len_u16(path.len())?);
        w.bytes(&path);
        pad_empty_buffer(w, Self::STRUCTURE_SIZE);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u16()?;
        if flags & tree_connect_flags::EXTENSION_PRESENT != 0 {
            return Err(Error::Unsupported("tree connect extension"));
        }
        let (offset, len) = (r.u16()?, r.u16()?);
        let path = read_utf16(buffer_at(r, offset.into(), len.into(), body_end(Self::STRUCTURE_SIZE))?)?;
        Ok(Self { flags, path })
    }
}

/// SMB2 TREE_CONNECT response ([MS-SMB2] 2.2.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TreeConnectResponse {
    pub(crate) share_type: ShareType,
    pub(crate) share_flags: ShareFlags,
    pub(crate) capabilities: ShareCapabilities,
    pub(crate) maximal_access: u32,
}

impl Message for TreeConnectResponse {
    const COMMAND: Command = Command::TreeConnect;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 16;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        w.u8(self.share_type.code()).u8(0).u32(self.share_flags.bits()).u32(self.capabilities.bits()).u32(self.maximal_access);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        let share_type = ShareType::from_code(r.u8()?)?;
        r.skip(1)?;
        Ok(Self {
            share_type,
            share_flags: ShareFlags::from_bits(r.u32()?),
            capabilities: ShareCapabilities::from_bits(r.u32()?),
            maximal_access: r.u32()?,
        })
    }
}

empty_body!(
    /// SMB2 TREE_DISCONNECT request ([MS-SMB2] 2.2.11).
    TreeDisconnectRequest,
    TreeDisconnect,
    false
);
empty_body!(
    /// SMB2 TREE_DISCONNECT response ([MS-SMB2] 2.2.12).
    TreeDisconnectResponse,
    TreeDisconnect,
    true
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb2::{HEADER_LEN, Header, decode_message, encode_message};

    #[test]
    fn round_trips() {
        for path in [r"\\server\share", r"\\𝄞\音楽", ""] {
            let req = TreeConnectRequest { flags: 0, path: path.into() };
            let bytes = encode_message(&Header::new(Command::TreeConnect), &req).unwrap();
            assert_eq!(decode_message::<TreeConnectRequest>(&bytes).unwrap().1, req);
        }
        let resp = TreeConnectResponse {
            share_type: ShareType::Disk,
            share_flags: ShareFlags::ENCRYPT_DATA | ShareFlags::NO_CACHING,
            capabilities: ShareCapabilities::DFS,
            maximal_access: 0x001F_01FF,
        };
        let bytes = encode_message(&Header::new(Command::TreeConnect), &resp).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 16);
        assert_eq!(decode_message::<TreeConnectResponse>(&bytes).unwrap().1, resp);
        let mut bad = bytes.clone();
        bad[HEADER_LEN + 2] = 4;
        assert!(decode_message::<TreeConnectResponse>(&bad).is_err(), "unknown share type");
        let bytes = encode_message(&Header::new(Command::TreeDisconnect), &TreeDisconnectRequest).unwrap();
        assert_eq!(decode_message::<TreeDisconnectRequest>(&bytes).unwrap().1, TreeDisconnectRequest);
        let bytes = encode_message(&Header::new(Command::TreeDisconnect), &TreeDisconnectResponse).unwrap();
        assert_eq!(decode_message::<TreeDisconnectResponse>(&bytes).unwrap().1, TreeDisconnectResponse);
    }

    #[test]
    fn rejects_extension_and_bad_paths() {
        let ext = TreeConnectRequest { flags: tree_connect_flags::EXTENSION_PRESENT, path: "x".into() };
        assert!(encode_message(&Header::new(Command::TreeConnect), &ext).is_err());
        let mut bytes = encode_message(&Header::new(Command::TreeConnect), &TreeConnectRequest { flags: 0, path: "ab".into() }).unwrap();
        bytes[HEADER_LEN + 2] = 4;
        assert!(matches!(decode_message::<TreeConnectRequest>(&bytes), Err(Error::Unsupported(_))));
        bytes[HEADER_LEN + 2] = 0;
        bytes[HEADER_LEN + 6] = 3; // odd length
        assert!(decode_message::<TreeConnectRequest>(&bytes).is_err());
        bytes[HEADER_LEN + 6] = 2;
        bytes[HEADER_LEN + 8..HEADER_LEN + 10].copy_from_slice(&[0x00, 0xD8]); // lone high surrogate
        assert!(decode_message::<TreeConnectRequest>(&bytes).is_err());
    }
}
