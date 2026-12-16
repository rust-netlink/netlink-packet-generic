// SPDX-License-Identifier: MIT

use super::attr::{append_nl_string, check_nla_index, parse_nl_string};
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

/// A nested multicast group entry in [`super::GenlCtrlAttr::McastGroups`].
///
/// `index` is the attribute type used by the kernel for the nested container.
/// The kernel numbers multicast groups starting from 1.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenlCtrlMcastGroupSet {
    /// Nested attribute type for this group, numbered from 1 by the kernel.
    ///
    /// Must not exceed `NLA_TYPE_MASK` (`0x3fff`); emission fails otherwise.
    pub index: u16,
    /// Attributes describing the multicast group.
    pub attrs: Vec<GenlCtrlMcastGroupAttr>,
}

impl GenlCtrlMcastGroupSet {
    /// Create a multicast group entry with the given nested attribute type and
    /// attributes.
    pub fn new(index: u16, attrs: Vec<GenlCtrlMcastGroupAttr>) -> Self {
        Self { index, attrs }
    }
}

impl Nla for GenlCtrlMcastGroupSet {
    fn kind(&self) -> u16 {
        self.index
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        check_nla_index(self.index, "GenlCtrlMcastGroupSet")?;
        self.attrs.as_slice().emit_nested(out)
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for GenlCtrlMcastGroupSet {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind_bare(),
            attrs: Vec::<GenlCtrlMcastGroupAttr>::parse(buf)
                .context("failed to parse multicast group")?,
        })
    }
}

/// An attribute of a target family multicast group in
/// `GenlCtrlMcastGroupSet` (`CTRL_ATTR_MCAST_GRP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenlCtrlMcastGroupAttr {
    /// Multicast group name (`CTRL_ATTR_MCAST_GRP_NAME`).
    ///
    /// Names longer than `GENL_NAMSIZ - 1` bytes are rejected on parsing and
    /// emission.
    Name(String),
    /// Multicast group ID (`CTRL_ATTR_MCAST_GRP_ID`).
    Id(u32),
    /// An attribute type not known to this crate, preserved verbatim.
    Other(DefaultNla),
}

impl Nla for GenlCtrlMcastGroupAttr {
    fn kind(&self) -> u16 {
        use GenlCtrlMcastGroupAttr::*;
        match self {
            Name(_) => CTRL_ATTR_MCAST_GRP_NAME,
            Id(_) => CTRL_ATTR_MCAST_GRP_ID,
            Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use GenlCtrlMcastGroupAttr::*;
        match self {
            Name(s) => append_nl_string(out, s)?,
            Id(v) => append_u32(out, *v),
            Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for GenlCtrlMcastGroupAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTRL_ATTR_MCAST_GRP_NAME => Self::Name(
                parse_nl_string(payload)
                    .context("invalid CTRL_ATTR_MCAST_GRP_NAME value")?,
            ),
            CTRL_ATTR_MCAST_GRP_ID => Self::Id(
                parse_u32(payload)
                    .context("invalid CTRL_ATTR_MCAST_GRP_ID value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
