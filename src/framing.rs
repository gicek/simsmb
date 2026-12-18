//! Direct TCP transport framing ([MS-SMB2] 2.1).
//!
//! Over TCP port 445 every SMB message is preceded by a four-byte header: a zero byte and a 24-bit big-endian
//! length. [`Transport`](crate::Transport) implementations carry unframed messages; use these helpers to add and
//! remove the header.

use crate::{Error, Result};

/// Largest message the 24-bit length field can describe.
pub const MAX_FRAME_LEN: usize = 0x00FF_FFFF;

/// Prefix `message` with the Direct TCP header.
///
/// # Errors
/// Returns `InvalidArgument` if the message is empty or longer than [`MAX_FRAME_LEN`].
pub fn frame(message: &[u8]) -> Result<Vec<u8>> {
    if message.is_empty() || message.len() > MAX_FRAME_LEN {
        return Err(Error::InvalidArgument("SMB message length out of range"));
    }
    let mut out = Vec::with_capacity(4 + message.len());
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

/// Parse a Direct TCP header and return the length of the message that follows.
///
/// # Errors
/// Returns `Malformed` if the first byte is not zero or the length is zero, and `LimitExceeded` if the length is
/// above `max_len`. Check the length before allocating or reading the body.
pub fn frame_len(header: [u8; 4], max_len: usize) -> Result<usize> {
    if header[0] != 0 {
        return Err(Error::Malformed("invalid Direct TCP header"));
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(Error::Malformed("empty SMB message"));
    }
    if len > max_len {
        return Err(Error::LimitExceeded("SMB message larger than allowed"));
    }
    Ok(len)
}

/// Incremental decoder for a byte stream of framed messages.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    /// Bytes at the front of `buf` already returned as messages.
    start: usize,
    max_len: usize,
}

impl FrameDecoder {
    /// Accept messages of at most `max_len` bytes (capped at [`MAX_FRAME_LEN`]).
    #[must_use]
    pub fn new(max_len: usize) -> Self {
        Self { buf: Vec::new(), start: 0, max_len: max_len.min(MAX_FRAME_LEN) }
    }

    /// Append bytes received from the stream.
    pub fn extend(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Bytes buffered but not yet returned as a message.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.start
    }

    /// Next complete message, if one is buffered.
    ///
    /// # Errors
    /// Returns the [`frame_len`] error for an invalid header; the stream cannot be resynchronised afterwards.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>> {
        let pending = &self.buf[self.start..];
        let Some(header) = pending.first_chunk::<4>() else { return Ok(None) };
        let len = frame_len(*header, self.max_len)?;
        let Some(message) = pending.get(4..4 + len) else { return Ok(None) };
        let message = message.to_vec();
        self.start += 4 + len;
        // Drop consumed bytes only once they are at least half the buffer, so the bytes moved are bounded by the
        // bytes consumed: linear time however many messages one `extend` delivered.
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        } else if self.start >= self.buf.len() / 2 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        Ok(Some(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_across_chunks() {
        let a = frame(b"hello").unwrap();
        let b = frame(&[7; 300]).unwrap();
        assert_eq!(&a[..4], &[0, 0, 0, 5]);
        let stream: Vec<u8> = a.iter().chain(&b).copied().collect();
        let mut d = FrameDecoder::new(1024);
        let mut out = Vec::new();
        for chunk in stream.chunks(3) {
            d.extend(chunk);
            while let Some(m) = d.next_message().unwrap() {
                out.push(m);
            }
        }
        assert_eq!(out, vec![b"hello".to_vec(), vec![7; 300]]);
        assert_eq!(d.buffered(), 0);
    }

    /// Decode `n` four-byte messages delivered in one buffer; the fastest of three runs.
    fn decode_time(n: usize) -> std::time::Duration {
        let stream: Vec<u8> = (0..n as u32).flat_map(|i| frame(&i.to_le_bytes()).unwrap()).collect();
        (0..3)
            .map(|_| {
                let started = std::time::Instant::now();
                let mut d = FrameDecoder::new(64);
                d.extend(&stream);
                d.extend(&frame(b"tail").unwrap()[..3]);
                let mut count = 0u32;
                while let Some(m) = d.next_message().unwrap() {
                    assert_eq!(m, count.to_le_bytes());
                    count += 1;
                }
                assert_eq!(count as usize, n);
                assert_eq!(d.buffered(), 3, "a partial frame stays buffered");
                d.extend(&frame(b"tail").unwrap()[3..]);
                assert_eq!(d.next_message().unwrap().unwrap(), b"tail");
                assert_eq!(d.buffered(), 0);
                started.elapsed()
            })
            .min()
            .unwrap()
    }

    #[test]
    fn many_small_frames_decode_in_linear_time() {
        // Copying the remaining buffer after every message is quadratic: four times the frames took 13 times as long
        // (200 000 frames: over 2 s). Linear decoding takes about 4 times as long; allow 8, or any time that is
        // plainly fast, so that timer noise on slow CI machines cannot fail the test.
        let (one, four) = (decode_time(50_000), decode_time(200_000));
        assert!(four < one * 8 || four < std::time::Duration::from_millis(100), "50 000 frames: {one:?}, 200 000 frames: {four:?}");
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(frame(&[]).is_err());
        assert!(frame_len([1, 0, 0, 1], 100).is_err());
        assert!(frame_len([0, 0, 0, 0], 100).is_err());
        assert!(matches!(frame_len([0, 0, 1, 0], 100), Err(Error::LimitExceeded(_))));
        assert_eq!(frame_len([0, 0xFF, 0xFF, 0xFF], MAX_FRAME_LEN).unwrap(), MAX_FRAME_LEN);
    }
}
