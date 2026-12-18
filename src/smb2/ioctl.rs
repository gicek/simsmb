//! IOCTL request and response ([MS-SMB2] 2.2.31, 2.2.32) and FSCTL_VALIDATE_NEGOTIATE_INFO payloads (2.2.31.4,
//! 2.2.32.6).

use super::{Capabilities, FileId, Message, SecurityMode, body_end, buffer_at};
use crate::codec::{Reader, Writer, len_u16, len_u32};
use crate::{Command, Error, Result};

/// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.31).
pub(crate) const FSCTL_VALIDATE_NEGOTIATE_INFO: u32 = 0x0014_0204;
/// FSCTL_PIPE_TRANSCEIVE ([MS-SMB2] 2.2.31; [MS-FSCC] 2.3.48).
pub(crate) const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;
/// SMB2_0_IOCTL_IS_FSCTL: the request is an FSCTL ([MS-SMB2] 2.2.31).
pub(crate) const IOCTL_IS_FSCTL: u32 = 0x0000_0001;

/// SMB2 IOCTL request ([MS-SMB2] 2.2.31). Requests carry only input data: OutputCount is sent as 0, and OutputOffset
/// and OutputCount are ignored on receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IoctlRequest {
    pub(crate) ctl_code: u32,
    pub(crate) file_id: FileId,
    pub(crate) input: Vec<u8>,
    pub(crate) max_input_response: u32,
    pub(crate) max_output_response: u32,
    pub(crate) flags: u32,
}

impl Message for IoctlRequest {
    const COMMAND: Command = Command::Ioctl;
    const RESPONSE: bool = false;
    const STRUCTURE_SIZE: u16 = 57;

    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        // Windows points both InputOffset and OutputOffset at the Buffer, even when empty; servers ignore offsets of
        // empty buffers ([MS-SMB2] 2.2.31).
        let buffer = len_u32(body_end(Self::STRUCTURE_SIZE))?;
        w.u16(0).u32(self.ctl_code);
        self.file_id.write(w);
        w.u32(buffer).u32(len_u32(self.input.len())?).u32(self.max_input_response);
        w.u32(buffer).u32(0).u32(self.max_output_response).u32(self.flags).u32(0);
        w.bytes(&self.input);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        r.skip(2)?;
        let ctl_code = r.u32()?;
        let file_id = FileId::read(r)?;
        let (input_offset, input_count, max_input_response) = (r.u32()?, r.u32()?, r.u32()?);
        r.skip(8)?; // OutputOffset, OutputCount
        let (max_output_response, flags) = (r.u32()?, r.u32()?);
        r.skip(4)?;
        let input = buffer_at(r, input_offset as usize, input_count as usize, body_end(Self::STRUCTURE_SIZE))?.to_vec();
        Ok(Self { ctl_code, file_id, input, max_input_response, max_output_response, flags })
    }
}

/// SMB2 IOCTL response ([MS-SMB2] 2.2.32). Also carried with STATUS_BUFFER_OVERFLOW for FSCTL_PIPE_TRANSCEIVE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IoctlResponse {
    pub(crate) ctl_code: u32,
    pub(crate) file_id: FileId,
    pub(crate) input: Vec<u8>,
    pub(crate) output: Vec<u8>,
}

impl Message for IoctlResponse {
    const COMMAND: Command = Command::Ioctl;
    const RESPONSE: bool = true;
    const STRUCTURE_SIZE: u16 = 49;

    /// InputOffset points at the Buffer; OutputOffset is InputOffset + InputCount rounded up to 8, or 0 without
    /// output ([MS-SMB2] 2.2.32).
    fn encode_body(&self, w: &mut Writer) -> Result<()> {
        let input_offset = body_end(Self::STRUCTURE_SIZE);
        let output_offset = if self.output.is_empty() { 0 } else { (input_offset + self.input.len()).next_multiple_of(8) };
        w.u16(0).u32(self.ctl_code);
        self.file_id.write(w);
        w.u32(len_u32(input_offset)?).u32(len_u32(self.input.len())?);
        w.u32(len_u32(output_offset)?).u32(len_u32(self.output.len())?).u32(0).u32(0);
        w.bytes(&self.input);
        if !self.output.is_empty() {
            w.align(8).bytes(&self.output);
        }
        Ok(())
    }

    /// Both buffers must lie inside the message after the fixed part and must not overlap.
    fn decode_body(r: &mut Reader<'_>) -> Result<Self> {
        r.skip(2)?;
        let ctl_code = r.u32()?;
        let file_id = FileId::read(r)?;
        let (input_offset, input_count, output_offset, output_count) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        r.skip(8)?; // Flags, Reserved2
        let min = body_end(Self::STRUCTURE_SIZE);
        let input = buffer_at(r, input_offset as usize, input_count as usize, min)?;
        let output = buffer_at(r, output_offset as usize, output_count as usize, min)?;
        if !input.is_empty() && !output.is_empty() {
            let (i, o) = (input_offset as usize, output_offset as usize);
            if i < o + output.len() && o < i + input.len() {
                return Err(Error::Malformed("IOCTL input and output buffers overlap"));
            }
        }
        Ok(Self { ctl_code, file_id, input: input.to_vec(), output: output.to_vec() })
    }
}

/// VALIDATE_NEGOTIATE_INFO request payload ([MS-SMB2] 2.2.31.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidateNegotiateInfoRequest {
    pub(crate) capabilities: Capabilities,
    pub(crate) guid: [u8; 16],
    pub(crate) security_mode: SecurityMode,
    pub(crate) dialects: Vec<u16>,
}

impl ValidateNegotiateInfoRequest {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::with_capacity(24 + 2 * self.dialects.len());
        w.u32(self.capabilities.bits()).bytes(&self.guid).u16(self.security_mode.bits()).u16(len_u16(self.dialects.len())?);
        self.dialects.iter().for_each(|&d| _ = w.u16(d));
        Ok(w.into_vec())
    }

    /// # Errors
    /// `Malformed` if the payload is truncated or the dialect list is empty. Trailing bytes are ignored: Windows pads
    /// the payload (an InputCount of 32 for three dialects in the `smb2_dac_sample` capture).
    pub(crate) fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let capabilities = Capabilities::from_bits(r.u32()?);
        let guid = r.array()?;
        let security_mode = SecurityMode::from_bits(r.u16()?);
        let count = usize::from(r.u16()?);
        if count == 0 || r.remaining() < 2 * count {
            return Err(Error::Malformed("bad VALIDATE_NEGOTIATE_INFO dialect list"));
        }
        let dialects = (0..count).map(|_| r.u16()).collect::<Result<_>>()?;
        Ok(Self { capabilities, guid, security_mode, dialects })
    }
}

/// VALIDATE_NEGOTIATE_INFO response payload ([MS-SMB2] 2.2.32.6): exactly 24 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ValidateNegotiateInfoResponse {
    pub(crate) capabilities: Capabilities,
    pub(crate) guid: [u8; 16],
    pub(crate) security_mode: SecurityMode,
    pub(crate) dialect: u16,
}

impl ValidateNegotiateInfoResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(24);
        w.u32(self.capabilities.bits()).bytes(&self.guid).u16(self.security_mode.bits()).u16(self.dialect);
        w.into_vec()
    }

    /// # Errors
    /// `Malformed` unless the payload is exactly 24 bytes.
    pub(crate) fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != 24 {
            return Err(Error::Malformed("VALIDATE_NEGOTIATE_INFO response must be 24 bytes"));
        }
        let mut r = Reader::new(buf);
        Ok(Self {
            capabilities: Capabilities::from_bits(r.u32()?),
            guid: r.array()?,
            security_mode: SecurityMode::from_bits(r.u16()?),
            dialect: r.u16()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb2::{HEADER_LEN, Header, decode_message, encode_message};

    fn put32(buf: &mut [u8], at: usize, v: u32) {
        buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn round_trips() {
        let vni = ValidateNegotiateInfoRequest {
            capabilities: Capabilities::DFS | Capabilities::LARGE_MTU,
            guid: [3; 16],
            security_mode: SecurityMode::SIGNING_ENABLED,
            dialects: vec![0x0202, 0x0210, 0x0300, 0x0302],
        };
        let payload = vni.encode().unwrap();
        assert_eq!(payload.len(), 24 + 8);
        assert_eq!(ValidateNegotiateInfoRequest::decode(&payload).unwrap(), vni);
        let req = IoctlRequest {
            ctl_code: FSCTL_VALIDATE_NEGOTIATE_INFO,
            file_id: FileId::ANY,
            input: payload,
            max_input_response: 0,
            max_output_response: 24,
            flags: IOCTL_IS_FSCTL,
        };
        let bytes = encode_message(&Header::new(Command::Ioctl), &req).unwrap();
        assert_eq!(decode_message::<IoctlRequest>(&bytes).unwrap().1, req);
        let empty = IoctlRequest { input: vec![], ..req };
        let bytes = encode_message(&Header::new(Command::Ioctl), &empty).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 56, "no padding byte, as Windows sends");
        assert_eq!(decode_message::<IoctlRequest>(&bytes).unwrap().1, empty);

        let vni_resp = ValidateNegotiateInfoResponse {
            capabilities: Capabilities::empty(),
            guid: [4; 16],
            security_mode: SecurityMode::empty(),
            dialect: 0x0302,
        };
        assert_eq!(ValidateNegotiateInfoResponse::decode(&vni_resp.encode()).unwrap(), vni_resp);
        for (input, output) in [(vec![], vni_resp.encode()), (vec![1, 2, 3], vec![4; 100]), (vec![5; 8], vec![]), (vec![], vec![])] {
            let resp = IoctlResponse { ctl_code: FSCTL_PIPE_TRANSCEIVE, file_id: FileId::new(1, 2), input, output };
            let bytes = encode_message(&Header::new(Command::Ioctl), &resp).unwrap();
            assert_eq!(decode_message::<IoctlResponse>(&bytes).unwrap().1, resp);
        }
    }

    #[test]
    fn rejects_bad_buffers() {
        let resp = IoctlResponse { ctl_code: FSCTL_PIPE_TRANSCEIVE, file_id: FileId::ANY, input: vec![1; 8], output: vec![2; 16] };
        let good = encode_message(&Header::new(Command::Ioctl), &resp).unwrap();
        let (input_at, output_at) = (HEADER_LEN + 24, HEADER_LEN + 32);
        // Output overlapping the input.
        let mut bad = good.clone();
        put32(&mut bad, output_at, 0x74);
        assert!(matches!(decode_message::<IoctlResponse>(&bad), Err(Error::Malformed("IOCTL input and output buffers overlap"))));
        // Offsets into the header, past the end, u32::MAX; counts too large.
        for (at, value) in [(output_at, 0), (output_at, 0x20), (output_at, good.len() as u32), (output_at, u32::MAX), (input_at, 0x60)] {
            let mut bad = good.clone();
            put32(&mut bad, at, value);
            assert!(decode_message::<IoctlResponse>(&bad).is_err(), "{at} {value:#x}");
        }
        for at in [input_at + 4, output_at + 4] {
            let mut bad = good.clone();
            put32(&mut bad, at, u32::MAX);
            assert!(decode_message::<IoctlResponse>(&bad).is_err());
        }
    }

    #[test]
    fn rejects_bad_validate_negotiate_payloads() {
        let ok = ValidateNegotiateInfoResponse {
            capabilities: Capabilities::empty(),
            guid: [0; 16],
            security_mode: SecurityMode::empty(),
            dialect: 0x0300,
        }
        .encode();
        assert!(ValidateNegotiateInfoResponse::decode(&ok[..23]).is_err());
        let mut long = ok.clone();
        long.push(0);
        assert!(ValidateNegotiateInfoResponse::decode(&long).is_err());
        let req = ValidateNegotiateInfoRequest {
            capabilities: Capabilities::empty(),
            guid: [0; 16],
            security_mode: SecurityMode::empty(),
            dialects: vec![0x0300],
        };
        let mut payload = req.encode().unwrap();
        for len in 0..payload.len() {
            assert!(ValidateNegotiateInfoRequest::decode(&payload[..len]).is_err());
        }
        payload.extend_from_slice(&[0, 0]);
        assert_eq!(ValidateNegotiateInfoRequest::decode(&payload).unwrap(), req, "padding ignored");
        let mut bad = payload.clone();
        bad[22] = 0;
        assert!(ValidateNegotiateInfoRequest::decode(&bad).is_err(), "zero dialects");
        bad[22] = 0xFF;
        assert!(ValidateNegotiateInfoRequest::decode(&bad).is_err(), "count larger than data");
    }
}
