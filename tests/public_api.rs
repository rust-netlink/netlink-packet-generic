// SPDX-License-Identifier: MIT

use netlink_packet_generic::{
    DecodeError, EmitWriter, Emitable, EncodeError, GenlCtrlMessage,
    GenlFamily, GenlHeader, GenlMessage, ParseableParametrized,
};

#[test]
fn parseable_parametrized_is_reexported() {
    fn assert_parseable<T: ParseableParametrized<[u8], GenlHeader>>() {}

    assert_parseable::<GenlCtrlMessage>();
}

// A family payload can be implemented using only crate-root imports.
#[derive(Debug, PartialEq, Eq)]
struct Empty;

impl GenlFamily for Empty {
    fn family_name() -> &'static str {
        "empty"
    }

    fn command(&self) -> u8 {
        1
    }

    fn outbound_version() -> u8 {
        1
    }
}

impl Emitable for Empty {
    fn emit_value(&self, _out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        Ok(())
    }
}

impl ParseableParametrized<[u8], GenlHeader> for Empty {
    fn parse_with_param(
        _buf: &[u8],
        _header: GenlHeader,
    ) -> Result<Self, DecodeError> {
        Ok(Empty)
    }
}

#[test]
fn family_can_be_implemented_from_crate_root() {
    let mut message = GenlMessage::from_payload(Empty);
    message.set_resolved_family_id(30);
    let mut buf = Vec::new();
    message.emit(&mut buf).unwrap();

    let parsed = GenlMessage::<Empty>::parse_with_param(&buf, 30).unwrap();
    assert_eq!(parsed, message);
}
