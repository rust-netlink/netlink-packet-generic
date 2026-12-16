// SPDX-License-Identifier: MIT

use super::attr::check_nla_index;
use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

const CTRL_ATTR_OP_ID: u16 = 1;
const CTRL_ATTR_OP_FLAGS: u16 = 2;

const GENL_ADMIN_PERM: u32 = 0x01;
const GENL_CMD_CAP_DO: u32 = 0x02;
const GENL_CMD_CAP_DUMP: u32 = 0x04;
const GENL_CMD_CAP_HASPOL: u32 = 0x08;
const GENL_UNS_ADMIN_PERM: u32 = 0x10;

bitflags! {
    /// Flags of a generic netlink operation.
    ///
    /// Unknown bits are retained when parsing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct GenlCtrlOpFlags: u32 {
        /// Requires `CAP_NET_ADMIN`.
        const AdminPerm = GENL_ADMIN_PERM;
        /// The operation supports a `doit` callback.
        const CmdCapDo = GENL_CMD_CAP_DO;
        /// The operation supports a `dumpit` callback.
        const CmdCapDump = GENL_CMD_CAP_DUMP;
        /// The operation has a policy.
        const CmdCapHasPol = GENL_CMD_CAP_HASPOL;
        /// Requires `CAP_NET_ADMIN` in the initial user namespace.
        const UnsAdminPerm = GENL_UNS_ADMIN_PERM;
        const _ = !0;
    }
}

/// A nested operation entry in [`super::GenlCtrlAttr::Ops`].
///
/// `index` is the attribute type used by the kernel for the nested container.
/// The kernel numbers operations starting from 1.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenlCtrlOpSet {
    /// Nested attribute type for this operation, numbered from 1 by the
    /// kernel.
    ///
    /// Must not exceed `NLA_TYPE_MASK` (`0x3fff`); emission fails otherwise.
    pub index: u16,
    /// Attributes describing the operation.
    pub attrs: Vec<GenlCtrlOpAttr>,
}

impl GenlCtrlOpSet {
    /// Create an operation entry with the given nested attribute type and
    /// attributes.
    pub fn new(index: u16, attrs: Vec<GenlCtrlOpAttr>) -> Self {
        Self { index, attrs }
    }
}

impl Nla for GenlCtrlOpSet {
    fn kind(&self) -> u16 {
        self.index
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        check_nla_index(self.index, "GenlCtrlOpSet")?;
        self.attrs.as_slice().emit_nested(out)
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for GenlCtrlOpSet {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind_bare(),
            attrs: Vec::<GenlCtrlOpAttr>::parse(buf)
                .context("failed to parse generic netlink operation")?,
        })
    }
}

/// An attribute of a target family operation in `GenlCtrlOpSet`
/// (`CTRL_ATTR_OP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenlCtrlOpAttr {
    /// Target family operation code (`CTRL_ATTR_OP_ID`).
    Id(u32),
    /// Operation capability and permission flags (`CTRL_ATTR_OP_FLAGS`).
    Flags(GenlCtrlOpFlags),
    /// An attribute type not known to this crate, preserved verbatim.
    Other(DefaultNla),
}

impl Nla for GenlCtrlOpAttr {
    fn kind(&self) -> u16 {
        use GenlCtrlOpAttr::*;
        match self {
            Id(_) => CTRL_ATTR_OP_ID,
            Flags(_) => CTRL_ATTR_OP_FLAGS,
            Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use GenlCtrlOpAttr::*;
        match self {
            Id(v) => append_u32(out, *v),
            Flags(v) => append_u32(out, v.bits()),
            Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for GenlCtrlOpAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTRL_ATTR_OP_ID => Self::Id(
                parse_u32(payload).context("invalid CTRL_ATTR_OP_ID value")?,
            ),
            CTRL_ATTR_OP_FLAGS => {
                Self::Flags(GenlCtrlOpFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid CTRL_ATTR_OP_FLAGS value")?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
