//! NDR 2.0 subset (C706 chapter 14) over [`Reader`] and [`Writer`].
//!
//! Both work on a buffer that starts at the first stub byte, so alignment is relative to the stub start as NDR
//! requires (C706 14.2.2). The stub of a REQUEST/RESPONSE begins at PDU offset 24, which is 8-aligned, and the
//! fragmenter keeps fragments at multiples of 8, so alignment also holds on the reassembled stub.
//!
//! Strings are conformant varying arrays of UTF-16 code units (`[string] wchar_t*`, C706 14.3.4.2):
//! `max_count`, `offset`, `actual_count`, then `actual_count` units. Decoding policy:
//! - `offset` must be 0 and `actual_count <= max_count`; `max_count` never drives an allocation;
//! - `actual_count` is checked against the bytes present before anything is read;
//! - one trailing NUL terminator is stripped if present; a string without a terminator is accepted (some servers
//!   omit it), but a NUL anywhere else is rejected so a name cannot be silently truncated;
//! - unpaired surrogates are rejected.

use crate::codec::{Reader, Writer, from_utf16le, len_u32};
use crate::{Error, Result};

/// First referent id written by [`NdrWriter`], matching Windows.
const FIRST_REFERENT: u32 = 0x0002_0000;

/// Bounded NDR decoder.
#[derive(Debug)]
pub(crate) struct NdrReader<'a> {
    r: Reader<'a>,
}

impl<'a> NdrReader<'a> {
    pub(crate) const fn new(stub: &'a [u8]) -> Self {
        Self { r: Reader::new(stub) }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.r.remaining()
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.r.is_empty()
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        self.r.align(2)?;
        self.r.u16()
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.r.align(4)?;
        self.r.u32()
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.r.align(8)?;
        self.r.u64()
    }

    /// Unique pointer (C706 14.3.10): the referent id, `None` when null. The referent follows later.
    pub(crate) fn unique_ptr(&mut self) -> Result<Option<u32>> {
        self.u32().map(|id| (id != 0).then_some(id))
    }

    /// Embedded reference pointer: must not be null.
    pub(crate) fn ref_ptr(&mut self) -> Result<u32> {
        self.unique_ptr()?.ok_or(Error::Malformed("null NDR reference pointer"))
    }

    /// Conformance (`max_count`) of a conformant array whose elements occupy at least `min_element_size` bytes.
    ///
    /// Fails with `LimitExceeded` above `limit` and with `Malformed` when the elements cannot fit in the remaining
    /// bytes, so the result can safely size an allocation.
    pub(crate) fn conformance(&mut self, limit: usize, min_element_size: usize) -> Result<usize> {
        let count = usize::try_from(self.u32()?).map_err(|_| Error::Malformed("NDR array too large"))?;
        if count > limit {
            return Err(Error::LimitExceeded("NDR array has too many elements"));
        }
        if count.checked_mul(min_element_size).is_none_or(|n| n > self.remaining()) {
            return Err(Error::Malformed("NDR array count exceeds the remaining bytes"));
        }
        Ok(count)
    }

    /// Conformant varying UTF-16 string, see the module documentation for the exact policy.
    pub(crate) fn string(&mut self) -> Result<String> {
        let (max_count, offset, actual_count) = (self.u32()?, self.u32()?, self.u32()?);
        if offset != 0 {
            return Err(Error::Malformed("NDR string offset is not zero"));
        }
        if actual_count > max_count {
            return Err(Error::Malformed("NDR string actual count exceeds maximum count"));
        }
        let byte_len = usize::try_from(actual_count)
            .ok()
            .and_then(|n| n.checked_mul(2))
            .filter(|&n| n <= self.remaining())
            .ok_or(Error::Malformed("NDR string longer than the remaining bytes"))?;
        let mut bytes = self.r.bytes(byte_len)?;
        if let Some(body) = bytes.strip_suffix(&[0, 0]) {
            bytes = body;
        }
        if bytes.as_chunks::<2>().0.contains(&[0, 0]) {
            return Err(Error::Malformed("NUL inside NDR string"));
        }
        from_utf16le(bytes)
    }
}

/// NDR encoder. Referent ids start at 0x00020000 and advance by 4, like Windows.
#[derive(Debug)]
pub(crate) struct NdrWriter {
    w: Writer,
    next_referent: u32,
}

impl Default for NdrWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl NdrWriter {
    pub(crate) const fn new() -> Self {
        Self { w: Writer::new(), next_referent: FIRST_REFERENT }
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.w.into_vec()
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.w.align(2).u16(v);
        self
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.w.align(4).u32(v);
        self
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.w.align(8).u64(v);
        self
    }

    /// Unique pointer: a fresh referent id when `present`, else null. The caller writes the referent later.
    pub(crate) fn unique_ptr(&mut self, present: bool) -> &mut Self {
        let id = if present { self.referent() } else { 0 };
        self.u32(id)
    }

    fn referent(&mut self) -> u32 {
        let id = self.next_referent;
        self.next_referent = self.next_referent.wrapping_add(4).max(FIRST_REFERENT);
        id
    }

    /// Conformant varying string with a NUL terminator (`max_count == actual_count == len + 1`, `offset == 0`).
    pub(crate) fn string(&mut self, s: &str) -> Result<&mut Self> {
        if s.contains('\0') {
            return Err(Error::InvalidArgument("string contains NUL"));
        }
        let units: Vec<u16> = s.encode_utf16().chain([0]).collect();
        let count = len_u32(units.len())?;
        self.u32(count).u32(0).u32(count);
        units.iter().for_each(|u| {
            self.w.u16(*u);
        });
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string_bytes(max: u32, offset: u32, actual: u32, units: &[u16]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(max).u32(offset).u32(actual);
        units.iter().for_each(|u| {
            w.u16(*u);
        });
        w.into_vec()
    }

    #[test]
    fn scalars_are_aligned_relative_to_stub_start() {
        let mut w = NdrWriter::new();
        w.u16(1).u32(2).u16(3).u64(4).u16(5);
        let bytes = w.into_vec();
        #[rustfmt::skip]
        assert_eq!(bytes, [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 5, 0]);
        let mut r = NdrReader::new(&bytes);
        assert_eq!((r.u16().unwrap(), r.u32().unwrap(), r.u16().unwrap(), r.u64().unwrap(), r.u16().unwrap()), (1, 2, 3, 4, 5));
        assert!(r.is_empty());
        assert!(r.u16().is_err());
    }

    #[test]
    fn pointers() {
        let mut w = NdrWriter::new();
        w.unique_ptr(true).unique_ptr(false).unique_ptr(true);
        let bytes = w.into_vec();
        assert_eq!(bytes, [0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 2, 0]);
        let mut r = NdrReader::new(&bytes);
        assert_eq!(r.unique_ptr().unwrap(), Some(0x20000));
        assert!(r.ref_ptr().is_err(), "null ref pointer");
        assert_eq!(r.ref_ptr().unwrap(), 0x20004);
    }

    #[test]
    fn string_round_trips() {
        for s in ["", "a", "IPC$", "Remote Admin", "音楽", "𝄞 share 😀", "\u{FFFD}"] {
            let mut w = NdrWriter::new();
            w.u16(7).string(s).unwrap().u32(9);
            let bytes = w.into_vec();
            let mut r = NdrReader::new(&bytes);
            assert_eq!(r.u16().unwrap(), 7);
            assert_eq!(r.string().unwrap(), s);
            assert_eq!(r.u32().unwrap(), 9);
            assert!(r.is_empty());
        }
        assert!(NdrWriter::new().string("a\0b").is_err());
    }

    #[test]
    fn string_terminator_policy() {
        let parse = |b: Vec<u8>| NdrReader::new(&b).string();
        assert_eq!(parse(string_bytes(3, 0, 3, &[0x41, 0x42, 0])).unwrap(), "AB");
        assert_eq!(parse(string_bytes(2, 0, 2, &[0x41, 0x42])).unwrap(), "AB", "no terminator is tolerated");
        assert_eq!(parse(string_bytes(9, 0, 2, &[0x41, 0x42])).unwrap(), "AB", "max_count above actual_count");
        assert_eq!(parse(string_bytes(0, 0, 0, &[])).unwrap(), "");
        assert_eq!(parse(string_bytes(1, 0, 1, &[0])).unwrap(), "");
        assert!(parse(string_bytes(3, 0, 3, &[0x41, 0, 0x42])).is_err(), "embedded NUL");
        assert!(parse(string_bytes(2, 0, 2, &[0, 0])).is_err(), "two terminators");
        assert!(parse(string_bytes(2, 0, 2, &[0xD800, 0])).is_err(), "unpaired surrogate");
    }

    #[test]
    fn malformed_strings() {
        let parse = |b: Vec<u8>| NdrReader::new(&b).string();
        assert!(parse(string_bytes(3, 1, 2, &[0x41, 0])).is_err(), "offset != 0");
        assert!(parse(string_bytes(1, 0, 2, &[0x41, 0])).is_err(), "actual > max");
        assert!(parse(string_bytes(u32::MAX, 0, u32::MAX, &[0x41, 0])).is_err(), "count beyond remaining");
        assert!(parse(string_bytes(3, 0, 3, &[0x41, 0])).is_err(), "truncated");
        let mut odd = string_bytes(2, 0, 2, &[0x41]);
        odd.push(0);
        assert!(parse(odd).is_err(), "odd byte length");
        let full = string_bytes(3, 0, 3, &[0x41, 0x42, 0]);
        for cut in 0..full.len() {
            assert!(parse(full[..cut].to_vec()).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn conformance_is_bounded() {
        let bytes = [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(NdrReader::new(&bytes).conformance(3, 2).unwrap(), 3);
        assert!(matches!(NdrReader::new(&bytes).conformance(2, 2), Err(Error::LimitExceeded(_))));
        assert!(matches!(NdrReader::new(&bytes).conformance(3, 3), Err(Error::Malformed(_))));
        let huge = [0xFF, 0xFF, 0xFF, 0xFF];
        assert!(NdrReader::new(&huge).conformance(usize::MAX, 12).is_err());
        assert!(NdrReader::new(&huge[..3]).conformance(usize::MAX, 0).is_err());
    }
}
