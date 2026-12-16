// SPDX-License-Identifier: MIT

//! Message definition and method implementations

use crate::header::GenlHeader;
use crate::traits::*;
#[cfg(doc)]
use netlink_packet_core::NetlinkMessage;
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, EncodeErrorKind,
    NetlinkDeserializable, NetlinkHeader, NetlinkMessagePayload,
    ParseableParametrized,
};

/// A generic netlink message wrapping a family-specific payload.
///
/// `F` is the family payload type. `GenlMessage<F>` can be serialized when
/// `F` implements [`GenlFamily`] and [`Emitable`], and deserialized when `F`
/// implements [`GenlFamily`] and
/// [`ParseableParametrized<[u8], GenlHeader>`](ParseableParametrized).
///
/// # Header command
///
/// The emitted generic netlink header always takes its `cmd` field from
/// [`GenlFamily::command()`] of [`payload`](Self::payload), so mutating the
/// payload cannot produce a stale command on the wire. [`header`](Self::header)
/// still holds the command received from the peer for parsed messages, and its
/// `version` field is emitted as-is.
///
/// # Family ID resolution
///
/// A message for a dynamic family built with
/// [`from_payload()`](Self::from_payload) has no family ID yet. Emitting it
/// fails with an [`EncodeErrorKind::InvalidValue`] [`EncodeError`] until the
/// kernel-assigned ID is set with
/// [`set_resolved_family_id()`](Self::set_resolved_family_id), so an
/// unresolved message can never be sent with netlink message type `0`.
///
/// # Equality
///
/// The derived `PartialEq` and `Eq` implementations compare every field,
/// including the effective family ID. Static family IDs are canonicalized when
/// messages are constructed, and parsing rejects a netlink message type that
/// differs from the static ID, so equivalent static-family messages compare
/// equal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenlMessage<F> {
    /// Generic netlink header for this message.
    ///
    /// Its `cmd` field is ignored when emitting; the command is taken from
    /// [`GenlFamily::command()`] of the payload instead.
    pub header: GenlHeader,
    /// Family-specific message payload.
    pub payload: F,
    family_id: u16,
}

impl<F> GenlMessage<F> {
    /// Consume this message and return its header, payload, and effective
    /// family ID as `(header, payload, family_id)`.
    ///
    /// The family ID is `0` for an unresolved dynamic family.
    pub fn into_parts(self) -> (GenlHeader, F, u16) {
        (self.header, self.payload, self.family_id)
    }
}

impl<F> GenlMessage<F>
where
    F: GenlFamily,
{
    /// Construct a message from its header, payload, and resolved family ID.
    ///
    /// `header.version` is emitted as-is, while `header.cmd` is ignored on
    /// emission in favor of [`GenlFamily::command()`].
    ///
    /// `resolved_family_id` is used only when the payload's
    /// [`GenlFamily::static_family_id()`] returns `None`. For a static family,
    /// the static ID is stored as the effective family ID.
    pub fn new(
        header: GenlHeader,
        payload: F,
        resolved_family_id: u16,
    ) -> Self {
        Self {
            header,
            payload,
            family_id: F::static_family_id().unwrap_or(resolved_family_id),
        }
    }

    /// Build a message from a family payload.
    ///
    /// Fills the generic netlink header command and version from
    /// [`GenlFamily`]. The stored family ID is initialized from the payload's
    /// static family ID, or `0` for a dynamic family. A dynamic-family message
    /// must have its family ID set with
    /// [`set_resolved_family_id()`](Self::set_resolved_family_id) before it can
    /// be emitted.
    pub fn from_payload(payload: F) -> Self {
        Self {
            header: GenlHeader {
                cmd: payload.command(),
                version: F::outbound_version(),
            },
            payload,
            family_id: F::static_family_id().unwrap_or(0),
        }
    }

    /// Set the resolved dynamic family ID of the message.
    ///
    /// This is intended for high-level generic netlink libraries that resolve
    /// a kernel-assigned family ID before serialization. The value is ignored
    /// when the payload's [`GenlFamily::static_family_id()`] returns a static
    /// ID.
    ///
    /// Normally callers do not need to invoke this directly when using a
    /// library that handles dynamic family ID resolution. Emitting a
    /// dynamic-family message fails until this is called with a non-zero ID.
    pub fn set_resolved_family_id(&mut self, family_id: u16) {
        self.family_id = F::static_family_id().unwrap_or(family_id);
    }

    /// Synchronize the header with the payload's [`GenlFamily`] metadata.
    ///
    /// Copies [`GenlFamily::command()`] and
    /// [`GenlFamily::outbound_version()`] into the header.
    /// [`GenlMessage::from_payload()`] already performs this. Emission always
    /// uses the payload command, so this is only needed to reset the header
    /// version or to keep [`header`](Self::header) consistent for inspection
    /// after the payload was mutated or the header was replaced.
    pub fn finalize(&mut self) {
        self.header.cmd = self.payload.command();
        self.header.version = F::outbound_version();
    }

    /// Return the effective family ID used as the netlink message type.
    ///
    /// [`NetlinkMessagePayload::message_type()`] uses this value, so
    /// [`NetlinkMessage`] writes it to the netlink header's `message_type`
    /// field when emitting the message.
    pub fn family_id(&self) -> u16 {
        self.family_id
    }

    /// Return whether this message still needs dynamic family ID resolution.
    ///
    /// Static families and dynamic families with an already resolved ID return
    /// `false`; an unresolved dynamic family returns `true`. Emitting a message
    /// for which this returns `true` fails with an [`EncodeError`].
    pub fn needs_family_id_resolution(&self) -> bool {
        self.family_id == 0
    }
}

impl<F> Emitable for GenlMessage<F>
where
    F: GenlFamily + Emitable,
{
    /// Emit the generic netlink header followed by the payload.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeErrorKind::InvalidValue`] [`EncodeError`] when
    /// [`needs_family_id_resolution()`](GenlMessage::needs_family_id_resolution)
    /// is `true`, or any error returned by the payload.
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.needs_family_id_resolution() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "generic netlink family ID of {} is not resolved",
                    F::family_name()
                ),
            ));
        }
        GenlHeader {
            cmd: self.payload.command(),
            version: self.header.version,
        }
        .emit_nested(out)?;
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
    F: GenlFamily + ParseableParametrized<[u8], GenlHeader>,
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
    F: GenlFamily + ParseableParametrized<[u8], GenlHeader>,
{
    /// Parse a generic netlink message whose netlink `message_type` is
    /// `message_type`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the buffer is too short, the payload fails
    /// to parse, or the payload has a [`GenlFamily::static_family_id()`] that
    /// differs from `message_type`.
    fn parse_with_param(
        buf: &[u8],
        message_type: u16,
    ) -> Result<Self, DecodeError> {
        if let Some(static_id) = F::static_family_id() {
            if static_id != message_type {
                return Err(DecodeError::from(format!(
                    "generic netlink family ID mismatch for {}: expected \
                     static ID {static_id}, got message type {message_type}",
                    F::family_name()
                )));
            }
        }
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

        fn outbound_version() -> u8 {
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
        let unresolved = GenlMessage::from_payload(test_payload());
        assert!(unresolved.needs_family_id_resolution());
        assert_eq!(unresolved.family_id(), 0);
        let mut buf = Vec::new();
        let err = unresolved.emit(&mut buf).unwrap_err();
        assert_eq!(err.kind(), EncodeErrorKind::InvalidValue);
        assert!(buf.is_empty());

        let mut message = GenlMessage::new(
            GenlHeader { cmd: 9, version: 1 },
            test_payload(),
            42,
        );
        assert!(!message.needs_family_id_resolution());
        assert_eq!(message.family_id(), 42);
        assert_eq!(message.message_type(), 42);

        message.set_resolved_family_id(43);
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
        assert!(!message.needs_family_id_resolution());
        assert_eq!(message.into_parts().2, GenlCtrlMessage::FAMILY_ID);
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

        assert_eq!(message.family_id(), GenlCtrlMessage::FAMILY_ID);
        assert_eq!(parsed, message);
    }

    #[test]
    fn parse_rejects_static_family_id_mismatch() {
        let message = GenlMessage::from_payload(GenlCtrlMessage::new(
            GenlCtrlCmd::GetFamily,
            Vec::new(),
        ));
        let mut buf = Vec::new();
        message.emit(&mut buf).unwrap();

        assert!(
            GenlMessage::<GenlCtrlMessage>::parse_with_param(&buf, 42).is_err()
        );
    }

    #[test]
    fn new_static_family_id_matches_parsed() {
        let message = GenlMessage::new(
            GenlHeader {
                cmd: GenlCtrlCmd::GetFamily.into(),
                version: 0,
            },
            GenlCtrlMessage::new(GenlCtrlCmd::GetFamily, Vec::new()),
            42,
        );
        let mut buf = Vec::new();
        message.emit(&mut buf).unwrap();

        let parsed = GenlMessage::<GenlCtrlMessage>::parse_with_param(
            &buf,
            GenlCtrlMessage::FAMILY_ID,
        )
        .unwrap();

        assert_eq!(parsed, message);
    }

    #[test]
    fn set_resolved_family_id_does_not_override_static_family_id() {
        let mut message = GenlMessage::from_payload(GenlCtrlMessage::new(
            GenlCtrlCmd::GetFamily,
            Vec::new(),
        ));
        message.set_resolved_family_id(42);
        let mut buf = Vec::new();
        message.emit(&mut buf).unwrap();

        let parsed = GenlMessage::<GenlCtrlMessage>::parse_with_param(
            &buf,
            GenlCtrlMessage::FAMILY_ID,
        )
        .unwrap();

        assert_eq!(parsed, message);
    }

    #[test]
    fn into_parts_preserves_family_id() {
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
    fn emit_takes_command_from_payload() {
        let mut message = GenlMessage::from_payload(test_payload());
        message.set_resolved_family_id(42);
        message.payload.cmd = 5;
        message.header.cmd = 7;

        let mut buf = Vec::new();
        message.emit(&mut buf).unwrap();

        assert_eq!(&buf[..GenlHeader::LEN], [5, 1, 0, 0]);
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
