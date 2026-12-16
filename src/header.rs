// SPDX-License-Identifier: MIT

//! header definition of generic netlink packet
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Generic netlink message header (`struct genlmsghdr`).
///
/// The header is four bytes on the wire: `cmd`, `version`, and a reserved
/// `u16` that the kernel requires to be zero. The reserved field is not
/// exposed and is ignored when parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenlHeader {
    /// Command code within the generic netlink family.
    pub cmd: u8,
    /// Family-specific protocol version.
    pub version: u8,
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct GenlHeaderBuffer {
    cmd: u8,
    version: u8,
    reserved: u16,
}

impl Emitable for GenlHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = GenlHeaderBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl GenlHeader {
    /// Length of the generic netlink header in bytes.
    pub const LEN: usize = 4;

    /// Parse a generic netlink header from the beginning of `payload`.
    ///
    /// Only the first [`GenlHeader::LEN`] bytes are read; trailing bytes and
    /// the reserved field are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] when `payload` contains fewer than
    /// [`GenlHeader::LEN`] bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            GenlHeaderBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), Self::LEN)
            })?;
        Ok(Self {
            cmd: raw.cmd,
            version: raw.version,
        })
    }
}

impl Parseable<[u8]> for GenlHeader {
    /// Parse a generic netlink header; see [`GenlHeader::parse()`].
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        GenlHeader::parse(buf)
    }
}

impl From<&GenlHeader> for GenlHeaderBuffer {
    fn from(header: &GenlHeader) -> Self {
        Self {
            cmd: header.cmd,
            version: header.version,
            // The kernel expects the reserved field to always be zero.
            reserved: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let header = GenlHeader { cmd: 7, version: 3 };
        let mut buf = Vec::new();
        header.emit(&mut buf).unwrap();

        assert_eq!(buf.len(), GenlHeader::LEN);
        assert_eq!(buf, [7, 3, 0, 0]);
        assert_eq!(GenlHeader::parse(&buf).unwrap(), header);
    }

    #[test]
    fn header_parseable_trait() {
        fn parse<T: Parseable<[u8]>>(buf: &[u8]) -> T {
            T::parse(buf).unwrap()
        }

        let header: GenlHeader = parse(&[7, 3, 0, 0]);
        assert_eq!(header, GenlHeader { cmd: 7, version: 3 });
    }

    #[test]
    fn header_parse_too_short() {
        let err = GenlHeader::parse(&[1, 2, 3]).unwrap_err();
        assert!(err.is_buffer_too_small());
    }

    #[test]
    fn header_ignores_reserved_bytes() {
        let header = GenlHeader::parse(&[1, 2, 0xff, 0xff]).unwrap();
        assert_eq!(header, GenlHeader { cmd: 1, version: 2 });
    }
}
