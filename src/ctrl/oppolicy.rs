// SPDX-License-Identifier: MIT

use super::message::GenlCtrlCmd;
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator,
    Parseable,
};

const CTRL_ATTR_POLICY_DO: u16 = 1;
const CTRL_ATTR_POLICY_DUMP: u16 = 2;

/// Policy indices for one operation of the target family in
/// [`super::GenlCtrlAttr::OpPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenlCtrlOpPolicy {
    /// Operation code of the target family operation.
    ///
    /// It is used as the nested attribute type in the kernel's
    /// `CTRL_ATTR_OP_POLICY` dump.
    pub cmd: GenlCtrlCmd,
    /// Policy index attributes for the operation's `doit` and `dumpit`
    /// callbacks.
    pub attrs: Vec<GenlCtrlOpPolicyIndex>,
}

impl GenlCtrlOpPolicy {
    /// Create an operation policy mapping from an operation code and policy
    /// index attributes.
    pub fn new(cmd: GenlCtrlCmd, attrs: Vec<GenlCtrlOpPolicyIndex>) -> Self {
        Self { cmd, attrs }
    }
}

impl Nla for GenlCtrlOpPolicy {
    fn kind(&self) -> u16 {
        u8::from(self.cmd) as u16
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attrs.as_slice().emit_nested(out)
    }

    fn is_nested(&self) -> bool {
        true
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for GenlCtrlOpPolicy {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let attrs = NlasIterator::new(buf.value())?
            .map(|nla| GenlCtrlOpPolicyIndex::parse(&nla))
            .collect::<Result<Vec<_>, _>>()
            .context("failed to parse GenlCtrlOpPolicy")?;

        Ok(Self {
            cmd: GenlCtrlCmd::from(u8::try_from(buf.kind_bare()).map_err(
                |_| {
                    DecodeError::from(format!(
                        "invalid op policy command attribute: {}",
                        buf.kind_bare()
                    ))
                },
            )?),
            attrs,
        })
    }
}

/// A policy reference attribute in `GenlCtrlOpPolicy`
/// (`CTRL_ATTR_POLICY_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenlCtrlOpPolicyIndex {
    /// Policy index for the operation's `doit` callback
    /// (`CTRL_ATTR_POLICY_DO`).
    Do(u32),
    /// Policy index for the operation's `dumpit` callback
    /// (`CTRL_ATTR_POLICY_DUMP`).
    Dump(u32),
    /// An attribute type not known to this crate, preserved verbatim.
    Other(DefaultNla),
}

impl Nla for GenlCtrlOpPolicyIndex {
    fn kind(&self) -> u16 {
        use GenlCtrlOpPolicyIndex::*;
        match self {
            Do(_) => CTRL_ATTR_POLICY_DO,
            Dump(_) => CTRL_ATTR_POLICY_DUMP,
            Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use GenlCtrlOpPolicyIndex::*;
        match self {
            Do(v) => append_u32(out, *v),
            Dump(v) => append_u32(out, *v),
            Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for GenlCtrlOpPolicyIndex {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTRL_ATTR_POLICY_DO => Self::Do(
                parse_u32(payload)
                    .context("invalid CTRL_ATTR_POLICY_DO value")?,
            ),
            CTRL_ATTR_POLICY_DUMP => Self::Dump(
                parse_u32(payload)
                    .context("invalid CTRL_ATTR_POLICY_DUMP value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
