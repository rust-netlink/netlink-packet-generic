// SPDX-License-Identifier: MIT

use crate::header::GenlHeader;
use crate::traits::GenlFamily;
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, NlasIterator,
    Parseable, ParseableParametrized,
};

use super::attr::GenlCtrlAttr;

const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_DELFAMILY: u8 = 2;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_CMD_NEWOPS: u8 = 4;
const CTRL_CMD_DELOPS: u8 = 5;
const CTRL_CMD_GETOPS: u8 = 6;
const CTRL_CMD_NEWMCAST_GRP: u8 = 7;
const CTRL_CMD_DELMCAST_GRP: u8 = 8;
const CTRL_CMD_GETMCAST_GRP: u8 = 9;
const CTRL_CMD_GETPOLICY: u8 = 10;

/// Commands and notifications of the generic netlink controller (`nlctrl`)
/// family (`CTRL_CMD_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenlCtrlCmd {
    /// Notification that a family was registered (`CTRL_CMD_NEWFAMILY`).
    NewFamily,
    /// Notification that a family was unregistered (`CTRL_CMD_DELFAMILY`).
    DelFamily,
    /// Request information about a family or dump all families
    /// (`CTRL_CMD_GETFAMILY`).
    GetFamily,
    /// Reserved controller command; not implemented by the kernel
    /// (`CTRL_CMD_NEWOPS`).
    NewOps,
    /// Reserved controller command; not implemented by the kernel
    /// (`CTRL_CMD_DELOPS`).
    DelOps,
    /// Reserved controller command; not implemented by the kernel
    /// (`CTRL_CMD_GETOPS`).
    GetOps,
    /// Notification that a multicast group was added
    /// (`CTRL_CMD_NEWMCAST_GRP`).
    NewMcastGrp,
    /// Notification that a multicast group was removed
    /// (`CTRL_CMD_DELMCAST_GRP`).
    DelMcastGrp,
    /// Reserved controller command; not implemented by the kernel
    /// (`CTRL_CMD_GETMCAST_GRP`).
    GetMcastGrp,
    /// Request the attribute policy of a family or operation
    /// (`CTRL_CMD_GETPOLICY`).
    GetPolicy,
    /// A command code not known to this crate, preserved verbatim.
    Other(u8),
}

impl From<GenlCtrlCmd> for u8 {
    fn from(cmd: GenlCtrlCmd) -> u8 {
        use GenlCtrlCmd::*;
        match cmd {
            NewFamily => CTRL_CMD_NEWFAMILY,
            DelFamily => CTRL_CMD_DELFAMILY,
            GetFamily => CTRL_CMD_GETFAMILY,
            NewOps => CTRL_CMD_NEWOPS,
            DelOps => CTRL_CMD_DELOPS,
            GetOps => CTRL_CMD_GETOPS,
            NewMcastGrp => CTRL_CMD_NEWMCAST_GRP,
            DelMcastGrp => CTRL_CMD_DELMCAST_GRP,
            GetMcastGrp => CTRL_CMD_GETMCAST_GRP,
            GetPolicy => CTRL_CMD_GETPOLICY,
            Other(cmd) => cmd,
        }
    }
}

impl From<u8> for GenlCtrlCmd {
    fn from(value: u8) -> Self {
        use GenlCtrlCmd::*;
        match value {
            CTRL_CMD_NEWFAMILY => NewFamily,
            CTRL_CMD_DELFAMILY => DelFamily,
            CTRL_CMD_GETFAMILY => GetFamily,
            CTRL_CMD_NEWOPS => NewOps,
            CTRL_CMD_DELOPS => DelOps,
            CTRL_CMD_GETOPS => GetOps,
            CTRL_CMD_NEWMCAST_GRP => NewMcastGrp,
            CTRL_CMD_DELMCAST_GRP => DelMcastGrp,
            CTRL_CMD_GETMCAST_GRP => GetMcastGrp,
            CTRL_CMD_GETPOLICY => GetPolicy,
            cmd => Other(cmd),
        }
    }
}

/// Payload of the generic netlink controller (`nlctrl`) family.
///
/// The kernel's controller family has version 2, but outgoing controller
/// requests use version 0, matching iproute2.
/// [`GenlFamily::outbound_version()`] for this type therefore returns 0.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenlCtrlMessage {
    /// Controller command or notification code.
    pub cmd: GenlCtrlCmd,
    /// Controller attributes carried by this message.
    pub attrs: Vec<GenlCtrlAttr>,
}

impl GenlCtrlMessage {
    /// Reserved family ID of the generic netlink controller
    /// (`GENL_ID_CTRL`, 16).
    pub const FAMILY_ID: u16 = 16;

    /// Create a controller message from a command and attributes.
    pub fn new(cmd: GenlCtrlCmd, attrs: Vec<GenlCtrlAttr>) -> Self {
        Self { cmd, attrs }
    }
}

impl GenlFamily for GenlCtrlMessage {
    fn family_name() -> &'static str {
        "nlctrl"
    }

    fn static_family_id() -> Option<u16> {
        Some(Self::FAMILY_ID)
    }

    fn command(&self) -> u8 {
        self.cmd.into()
    }

    fn outbound_version() -> u8 {
        0
    }
}

impl Emitable for GenlCtrlMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attrs.as_slice().emit_nested(out)
    }
}

impl ParseableParametrized<[u8], GenlHeader> for GenlCtrlMessage {
    fn parse_with_param(
        buf: &[u8],
        header: GenlHeader,
    ) -> Result<Self, DecodeError> {
        Ok(Self {
            cmd: header.cmd.into(),
            attrs: parse_ctrl_attrs(buf)?,
        })
    }
}

fn parse_ctrl_attrs(buf: &[u8]) -> Result<Vec<GenlCtrlAttr>, DecodeError> {
    let attrs = NlasIterator::new(buf)?
        .map(|nla| GenlCtrlAttr::parse(&nla))
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse control message attributes")?;

    Ok(attrs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GenlMessage;

    #[test]
    fn ctrl_family_id_is_static() {
        assert_eq!(GenlCtrlMessage::FAMILY_ID, 16);
        assert_eq!(
            GenlCtrlMessage::static_family_id(),
            Some(GenlCtrlMessage::FAMILY_ID)
        );
        assert_eq!(
            GenlMessage::from_payload(GenlCtrlMessage::new(
                GenlCtrlCmd::GetFamily,
                Vec::new()
            ))
            .family_id(),
            GenlCtrlMessage::FAMILY_ID
        );
    }

    #[test]
    fn ctrl_cmd_round_trip() {
        for cmd in [
            GenlCtrlCmd::NewFamily,
            GenlCtrlCmd::DelFamily,
            GenlCtrlCmd::GetFamily,
            GenlCtrlCmd::NewOps,
            GenlCtrlCmd::DelOps,
            GenlCtrlCmd::GetOps,
            GenlCtrlCmd::NewMcastGrp,
            GenlCtrlCmd::DelMcastGrp,
            GenlCtrlCmd::GetMcastGrp,
            GenlCtrlCmd::GetPolicy,
        ] {
            assert_eq!(GenlCtrlCmd::from(u8::from(cmd)), cmd);
        }
    }

    #[test]
    fn unknown_ctrl_cmd_is_preserved() {
        for value in [0, 200] {
            let cmd = GenlCtrlCmd::from(value);
            assert_eq!(cmd, GenlCtrlCmd::Other(value));
            assert_eq!(u8::from(cmd), value);
        }
    }

    #[test]
    fn message_with_unknown_ctrl_cmd_parses() {
        let parsed = GenlCtrlMessage::parse_with_param(
            &[],
            GenlHeader {
                cmd: 200,
                version: 0,
            },
        )
        .unwrap();
        assert_eq!(parsed.cmd, GenlCtrlCmd::Other(200));
        assert!(parsed.attrs.is_empty());
    }
}
