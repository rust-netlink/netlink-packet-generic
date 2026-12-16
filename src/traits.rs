// SPDX-License-Identifier: MIT

//! Traits for implementing generic netlink family

/// Trait implemented by generic netlink family payloads.
///
/// A family payload provides the metadata needed to build the netlink
/// (`nlmsghdr`) and generic netlink (`genlmsghdr`) headers: the family name,
/// optional static family ID, and the protocol version written to outbound
/// messages, plus the command for each message.
///
/// See [`crate::GenlCtrlMessage`] for an example implementation.
pub trait GenlFamily {
    /// Return the family name registered in the kernel.
    ///
    /// Resolvers use this name to look up dynamically assigned family IDs.
    fn family_name() -> &'static str;

    /// Return a statically assigned family ID.
    ///
    /// Returning `None`, the default, means the kernel dynamically assigns the
    /// family ID (`GENL_ID_GENERATE`). Implement this method only for families
    /// with a reserved static ID, such as the `nlctrl` controller family
    /// (ID 16).
    ///
    /// For dynamic families, [`crate::GenlMessage`] cannot be emitted until
    /// [`crate::GenlMessage::set_resolved_family_id()`] has been called.
    ///
    /// When set, parsing a [`crate::GenlMessage`] fails if the netlink message
    /// type differs from this ID.
    fn static_family_id() -> Option<u16> {
        None
    }

    /// Return the operation code of the current message.
    ///
    /// The value is always written to the generic netlink header's `cmd` field
    /// when a [`crate::GenlMessage`] is emitted.
    fn command(&self) -> u8;

    /// Return the protocol version written to the generic netlink header of
    /// outbound messages.
    ///
    /// This is not necessarily the family version registered in the kernel
    /// (reported as `CTRL_ATTR_VERSION`). For example, the kernel registers
    /// `nlctrl` with version 2, but controller requests conventionally use
    /// version 0. Parsed messages keep the version received from the peer in
    /// [`crate::GenlHeader::version`].
    fn outbound_version() -> u8;
}
