//! Bounded little-endian readers and writers shared by every wire codec.
//!
//! A [`Reader`] never panics: every access is bounds-checked and returns `Error::Malformed`.
//! Offsets in SMB messages are usually relative to the start of the SMB2 header; create the reader over the whole
//! message and use [`Reader::slice_at`] to follow them.

use crate::{Error, Result};

/// Cursor over untrusted bytes.
#[derive(Clone, Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Whole underlying buffer.
    pub(crate) const fn buffer(&self) -> &'a [u8] {
        self.buf
    }

    pub(crate) const fn position(&self) -> usize {
        self.pos
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Rest of the buffer, without consuming it.
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Move to an absolute position within the buffer.
    pub(crate) fn seek(&mut self, pos: usize) -> Result<()> {
        if pos > self.buf.len() {
            return Err(Error::Malformed("offset beyond end of message"));
        }
        self.pos = pos;
        Ok(())
    }

    pub(crate) fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(drop)
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|&end| end <= self.buf.len()).ok_or(Error::Malformed("truncated message"))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_le_bytes)
    }

    pub(crate) fn u16_be(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32_be(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// Advance to the next multiple of `align` measured from the start of the buffer.
    pub(crate) fn align(&mut self, align: usize) -> Result<()> {
        let pad = (align - self.pos % align) % align;
        self.skip(pad)
    }

    /// `len` bytes at absolute `offset` in the underlying buffer, independent of the cursor.
    pub(crate) fn slice_at(&self, offset: usize, len: usize) -> Result<&'a [u8]> {
        offset
            .checked_add(len)
            .filter(|&end| end <= self.buf.len())
            .map(|end| &self.buf[offset..end])
            .ok_or(Error::Malformed("buffer offset or length out of range"))
    }

    /// Like [`Self::slice_at`], but a zero length is accepted with any offset (servers often send offset 0).
    pub(crate) fn optional_slice_at(&self, offset: usize, len: usize) -> Result<&'a [u8]> {
        if len == 0 { Ok(&[]) } else { self.slice_at(offset, len) }
    }
}

/// Growable little-endian writer.
#[derive(Clone, Debug, Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self { buf: Vec::with_capacity(capacity) }
    }

    pub(crate) fn position(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn bytes(&mut self, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(data);
        self
    }

    pub(crate) fn zeros(&mut self, n: usize) -> &mut Self {
        self.buf.resize(self.buf.len() + n, 0);
        self
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn u16_be(&mut self, v: u16) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }

    pub(crate) fn u32_be(&mut self, v: u32) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }

    /// Pad with zeros to the next multiple of `align` measured from the start of the buffer.
    pub(crate) fn align(&mut self, align: usize) -> &mut Self {
        let pad = (align - self.buf.len() % align) % align;
        self.zeros(pad)
    }

    /// Overwrite a previously written little-endian u16 (for back-patched offsets and lengths).
    pub(crate) fn patch_u16(&mut self, at: usize, v: u16) {
        self.buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn patch_u32(&mut self, at: usize, v: u32) {
        self.buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn patch_u32_be(&mut self, at: usize, v: u32) {
        self.buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
    }
}

/// Encode a string as UTF-16LE without a terminator.
pub(crate) fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Number of UTF-16 code units in `s`.
pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Decode UTF-16LE, rejecting odd lengths and unpaired surrogates.
pub(crate) fn from_utf16le(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::Malformed("odd UTF-16 length"));
    }
    char::decode_utf16(bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)))
        .collect::<Result<String, _>>()
        .map_err(|_| Error::Malformed("invalid UTF-16"))
}

/// Narrow a length to a wire field, failing instead of truncating.
pub(crate) fn len_u16(n: usize) -> Result<u16> {
    u16::try_from(n).map_err(|_| Error::InvalidArgument("value too large for a 16-bit field"))
}

/// Narrow a length to a wire field, failing instead of truncating.
pub(crate) fn len_u32(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| Error::InvalidArgument("value too large for a 32-bit field"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_is_bounded() {
        let data = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        let mut r = Reader::new(&data);
        assert_eq!(r.u16().unwrap(), 0x0201);
        assert_eq!(r.u32_be().unwrap(), 0x0304_0506);
        assert!(r.u32().is_err());
        assert_eq!(r.position(), 6, "failed reads do not advance");
        assert_eq!(r.bytes(3).unwrap(), &[7, 8, 9]);
        assert!(r.is_empty());
        assert!(r.u8().is_err());
        assert!(r.slice_at(8, 2).is_err());
        assert!(r.slice_at(usize::MAX, 2).is_err());
        assert_eq!(r.optional_slice_at(usize::MAX, 0).unwrap(), &[] as &[u8]);
        assert!(r.seek(10).is_err());
        r.seek(1).unwrap();
        r.align(4).unwrap();
        assert_eq!(r.position(), 4);
    }

    #[test]
    fn writer_aligns_and_patches() {
        let mut w = Writer::new();
        w.u8(1).align(8).u16(0xBEEF);
        w.patch_u16(0, 0x1234);
        assert_eq!(w.as_slice(), &[0x34, 0x12, 0, 0, 0, 0, 0, 0, 0xEF, 0xBE]);
    }

    #[test]
    fn utf16_round_trip_and_rejection() {
        let s = "音楽/𝄞 file";
        assert_eq!(from_utf16le(&utf16le(s)).unwrap(), s);
        assert_eq!(utf16_len("𝄞"), 2);
        assert!(from_utf16le(&[0x41]).is_err());
        assert!(from_utf16le(&[0x00, 0xD8]).is_err(), "unpaired high surrogate");
        assert!(len_u16(70_000).is_err());
    }
}
