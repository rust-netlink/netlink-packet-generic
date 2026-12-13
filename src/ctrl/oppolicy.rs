// SPDX-License-Identifier: MIT

use super::message::GenlCtrlCmd;
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator,
    Parseable,
};

const CTRL_ATTR_POLICY_DO: u16 = 1;
const CTRL_ATTR_POLICY_DUMP: u16 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenlCtrlOpPolicy {
    pub cmd: GenlCtrlCmd,
    pub policy_idx: Vec<GenlCtrlOpPolicyIndex>,
}

impl GenlCtrlOpPolicy {
    pub fn new(
        cmd: GenlCtrlCmd,
        policy_idx: Vec<GenlCtrlOpPolicyIndex>,
    ) -> Self {
        Self { cmd, policy_idx }
    }
}

impl Nla for GenlCtrlOpPolicy {
    fn kind(&self) -> u16 {
        u8::from(self.cmd) as u16
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.policy_idx.as_slice().emit_nested(out)
    }

    fn is_nested(&self) -> bool {
        true
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for GenlCtrlOpPolicy {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let policy_idx = NlasIterator::new(buf.value())?
            .map(|nla| GenlCtrlOpPolicyIndex::parse(&nla))
            .collect::<Result<Vec<_>, _>>()
            .context("failed to parse GenlCtrlOpPolicy")?;

        Ok(Self {
            cmd: GenlCtrlCmd::try_from(
                u8::try_from(buf.kind_bare()).map_err(|_| {
                    DecodeError::from(format!(
                        "invalid op policy command attribute: {}",
                        buf.kind_bare()
                    ))
                })?,
            )?,
            policy_idx,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenlCtrlOpPolicyIndex {
    Do(u32),
    Dump(u32),
    Unknown(DefaultNla),
}

impl Nla for GenlCtrlOpPolicyIndex {
    fn kind(&self) -> u16 {
        use GenlCtrlOpPolicyIndex::*;
        match self {
            Do(_) => CTRL_ATTR_POLICY_DO,
            Dump(_) => CTRL_ATTR_POLICY_DUMP,
            Unknown(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use GenlCtrlOpPolicyIndex::*;
        match self {
            Do(v) => append_u32(out, *v),
            Dump(v) => append_u32(out, *v),
            Unknown(nla) => append_bytes(out, nla.value()),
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
            _ => Self::Unknown(DefaultNla::parse(buf)?),
        })
    }
}
