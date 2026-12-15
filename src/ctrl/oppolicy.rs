// SPDX-License-Identifier: MIT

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
    /// Operation code of the target-family operation described by this entry.
    ///
    /// This is the target family's `genlmsghdr.cmd` value (for example, an
    /// `nl80211` or `ethtool` operation code), not a [`crate::GenlCtrlCmd`].
    /// The kernel uses it as the nested attribute type under
    /// `CTRL_ATTR_OP_POLICY`.
    pub cmd: u8,
    /// Policy index attributes for the operation's `doit` and `dumpit`
    /// callbacks.
    pub attrs: Vec<GenlCtrlOpPolicyIndex>,
}

impl GenlCtrlOpPolicy {
    /// Create an operation policy mapping from a target-family operation code
    /// and policy index attributes.
    pub fn new(cmd: u8, attrs: Vec<GenlCtrlOpPolicyIndex>) -> Self {
        Self { cmd, attrs }
    }
}

impl Nla for GenlCtrlOpPolicy {
    fn kind(&self) -> u16 {
        u16::from(self.cmd)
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
            cmd: u8::try_from(buf.kind_bare()).map_err(|_| {
                DecodeError::from(format!(
                    "invalid target-family operation code in op policy: {}",
                    buf.kind_bare()
                ))
            })?,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_policy_preserves_target_family_op_code() {
        for cmd in [1u8, 3, 10, 42, u8::MAX] {
            let policy =
                GenlCtrlOpPolicy::new(cmd, vec![GenlCtrlOpPolicyIndex::Do(1)]);
            let mut buf = Vec::new();
            policy.emit(&mut buf).unwrap();

            let parsed =
                GenlCtrlOpPolicy::parse(&NlaBuffer::new(&buf).unwrap())
                    .unwrap();
            assert_eq!(parsed, policy);
        }
    }

    #[test]
    fn op_policy_rejects_kind_outside_u8() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&8u16.to_ne_bytes());
        bytes.extend_from_slice(&300u16.to_ne_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0]);

        assert!(
            GenlCtrlOpPolicy::parse(&NlaBuffer::new(&bytes).unwrap()).is_err()
        );
    }
}
