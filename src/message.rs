// SPDX-License-Identifier: MIT

//! Message definition and method implementations

use crate::header::GenlHeader;
use crate::traits::*;
#[cfg(doc)]
use netlink_packet_core::NetlinkMessage;
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, NetlinkDeserializable,
    NetlinkHeader, NetlinkMessagePayload, ParseableParametrized,
};

/// A generic netlink message wrapping a family-specific payload.
///
/// `F` is the family payload type. `GenlMessage<F>` can be serialized when
/// `F` implements [`GenlFamily`] and [`Emitable`], and deserialized when `F`
/// implements [`ParseableParametrized<[u8], GenlHeader>`](ParseableParametrized).
///
/// # Equality
///
/// The derived `PartialEq` and `Eq` implementations compare every field,
/// including the resolved family ID. Two messages that differ only in their
/// resolved family ID are therefore not equal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenlMessage<F> {
    /// Generic netlink header for this message.
    pub header: GenlHeader,
    /// Family-specific message payload.
    pub payload: F,
    resolved_family_id: u16,
}

impl<F> GenlMessage<F> {
    /// Construct a message from its header, payload, and resolved family ID.
    ///
    /// `resolved_family_id` is only used when the payload's
    /// [`GenlFamily::static_family_id()`] returns `None`; a static family ID
    /// takes precedence.
    pub fn new(
        header: GenlHeader,
        payload: F,
        resolved_family_id: u16,
    ) -> Self {
        Self {
            header,
            payload,
            resolved_family_id,
        }
    }

    /// Consume this message and return its header, payload, and resolved
    /// family ID as `(header, payload, resolved_family_id)`.
    pub fn into_parts(self) -> (GenlHeader, F, u16) {
        (self.header, self.payload, self.resolved_family_id)
    }

    /// Return the family ID stored in this message.
    ///
    /// For a statically identified family, this is initialized from
    /// [`GenlFamily::static_family_id()`] and is also the effective message
    /// type. For a dynamically identified family, this stores the ID resolved
    /// by a higher-level library or read from an incoming netlink header.
    pub fn resolved_family_id(&self) -> u16 {
        self.resolved_family_id
    }

    /// Set the resolved dynamic family ID of the message.
    ///
    /// This is intended for high-level generic netlink libraries that resolve
    /// a kernel-assigned family ID before serialization. The value is ignored
    /// when the payload's [`GenlFamily::static_family_id()`] returns a static
    /// ID.
    ///
    /// Normally callers do not need to invoke this directly when using a
    /// library that handles dynamic family ID resolution.
    pub fn set_resolved_family_id(&mut self, family_id: u16) {
        self.resolved_family_id = family_id;
    }
}

impl<F> GenlMessage<F>
where
    F: GenlFamily,
{
    /// Build a message from a family payload.
    ///
    /// Fills the generic netlink header command and version from
    /// [`GenlFamily`]. The stored family ID is initialized from the payload's
    /// static family ID, or `0` for a dynamic family. The message can be
    /// emitted directly without calling [`finalize()`](Self::finalize).
    pub fn from_payload(payload: F) -> Self {
        Self {
            header: GenlHeader {
                cmd: payload.command(),
                version: F::version(),
            },
            payload,
            resolved_family_id: F::static_family_id().unwrap_or(0),
        }
    }

    /// Synchronize the header with the payload's [`GenlFamily`] metadata.
    ///
    /// Copies [`GenlFamily::command()`] and [`GenlFamily::version()`] into
    /// the header. [`GenlMessage::from_payload()`] already performs this, but
    /// call this method if the payload was mutated or the header was replaced
    /// afterwards.
    pub fn finalize(&mut self) {
        self.header.cmd = self.payload.command();
        self.header.version = F::version();
    }

    /// Return the effective family ID used as the netlink message type.
    ///
    /// A static ID from [`GenlFamily::static_family_id()`] takes precedence;
    /// otherwise the resolved family ID is returned.
    ///
    /// [`NetlinkMessagePayload::message_type()`] uses this value, so
    /// [`NetlinkMessage`] writes it to the netlink header's `message_type`
    /// field when emitting the message.
    pub fn family_id(&self) -> u16 {
        F::static_family_id().unwrap_or(self.resolved_family_id)
    }
}

impl<F> Emitable for GenlMessage<F>
where
    F: GenlFamily + Emitable,
{
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.payload.emit_nested(out)
    }
}

impl<F> NetlinkMessagePayload for GenlMessage<F>
where
    F: GenlFamily + Emitable,
{
    fn message_type(&self) -> u16 {
        self.family_id()
    }
}

impl<F> NetlinkDeserializable for GenlMessage<F>
where
    F: ParseableParametrized<[u8], GenlHeader>,
{
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError> {
        GenlMessage::parse_with_param(payload, header.message_type)
    }
}

impl<F> ParseableParametrized<[u8], u16> for GenlMessage<F>
where
    F: ParseableParametrized<[u8], GenlHeader>,
{
    fn parse_with_param(
        buf: &[u8],
        message_type: u16,
    ) -> Result<Self, DecodeError> {
        let header = GenlHeader::parse(buf)?;
        let payload_buf = &buf[GenlHeader::LEN..];
        Ok(GenlMessage::new(
            header,
            F::parse_with_param(payload_buf, header)?,
            message_type,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GenlCtrlCmd, GenlCtrlMessage};
    use netlink_packet_core::{append_u32, parse_u32};

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestPayload {
        cmd: u8,
        value: u32,
    }

    impl GenlFamily for TestPayload {
        fn family_name() -> &'static str {
            "test"
        }

        fn command(&self) -> u8 {
            self.cmd
        }

        fn version() -> u8 {
            1
        }
    }

    impl Emitable for TestPayload {
        fn emit_value(
            &self,
            out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            append_u32(out, self.value);
            Ok(())
        }
    }

    impl ParseableParametrized<[u8], GenlHeader> for TestPayload {
        fn parse_with_param(
            buf: &[u8],
            header: GenlHeader,
        ) -> Result<Self, DecodeError> {
            Ok(Self {
                cmd: header.cmd,
                value: parse_u32(buf)?,
            })
        }
    }

    fn test_payload() -> TestPayload {
        TestPayload {
            cmd: 9,
            value: 0x1234,
        }
    }

    #[test]
    fn message_round_trip() {
        let message = GenlMessage::new(
            GenlHeader { cmd: 9, version: 1 },
            test_payload(),
            42,
        );

        let mut buf = Vec::new();
        message.emit(&mut buf).unwrap();

        let parsed =
            GenlMessage::<TestPayload>::parse_with_param(&buf, 42).unwrap();
        assert_eq!(parsed, message);
    }

    #[test]
    fn family_id_resolution() {
        let mut message = GenlMessage::new(
            GenlHeader { cmd: 9, version: 1 },
            test_payload(),
            42,
        );
        assert_eq!(message.family_id(), 42);
        assert_eq!(message.message_type(), 42);

        message.set_resolved_family_id(43);
        assert_eq!(message.resolved_family_id(), 43);
        assert_eq!(message.family_id(), 43);
        assert_eq!(message.message_type(), 43);
    }

    #[test]
    fn static_family_id_wins() {
        let payload = GenlCtrlMessage::new(GenlCtrlCmd::GetFamily, Vec::new());
        let message =
            GenlMessage::new(GenlHeader { cmd: 0, version: 0 }, payload, 42);
        assert_eq!(message.family_id(), GenlCtrlMessage::FAMILY_ID);
        assert_eq!(message.message_type(), GenlCtrlMessage::FAMILY_ID);
    }

    #[test]
    fn from_payload_static_family_id_matches_parsed() {
        let message = GenlMessage::from_payload(GenlCtrlMessage::new(
            GenlCtrlCmd::GetFamily,
            Vec::new(),
        ));
        let mut buf = Vec::new();
        message.emit(&mut buf).unwrap();

        let parsed = GenlMessage::<GenlCtrlMessage>::parse_with_param(
            &buf,
            GenlCtrlMessage::FAMILY_ID,
        )
        .unwrap();

        assert_eq!(message.resolved_family_id(), GenlCtrlMessage::FAMILY_ID);
        assert_eq!(parsed, message);
    }

    #[test]
    fn into_parts_preserves_resolved_family_id() {
        let message = GenlMessage::new(
            GenlHeader { cmd: 9, version: 1 },
            test_payload(),
            42,
        );
        let expected = message.clone();

        let (header, payload, family_id) = message.into_parts();

        assert_eq!(family_id, 42);
        assert_eq!(GenlMessage::new(header, payload, family_id), expected);
    }

    #[test]
    fn from_payload_and_finalize_update_header() {
        let payload = TestPayload {
            cmd: 5,
            ..test_payload()
        };
        let mut message = GenlMessage::from_payload(payload);
        assert_eq!(message.header, GenlHeader { cmd: 5, version: 1 });

        message.header = GenlHeader { cmd: 0, version: 0 };
        message.finalize();
        assert_eq!(message.header, GenlHeader { cmd: 5, version: 1 });
    }
}
