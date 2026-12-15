// SPDX-License-Identifier: MIT

//! Traits for implementing generic netlink family

/// Trait implemented by generic netlink family payloads.
///
/// A family payload provides the metadata needed to build the netlink
/// (`nlmsghdr`) and generic netlink (`genlmsghdr`) headers: the family name
/// and optional static family ID, plus the command and version for each
/// message.
///
/// See [`crate::GenlCtrlMessage`] for an example implementation.
pub trait GenlFamily {
    /// Return the family name registered in the kernel.
    ///
    /// Resolvers use this name to look up dynamically assigned family IDs.
    fn family_name() -> &'static str;

    /// Return a statically assigned family ID.
    ///
    /// The default implementation returns `0` (`GENL_ID_GENERATE`), meaning
    /// the kernel dynamically assigns the family ID. Implement this method
    /// only for families with a reserved static ID, such as the `nlctrl`
    /// controller family (ID 16).
    fn family_id(&self) -> u16 {
        0
    }

    /// Return the operation code of the current message.
    ///
    /// The value is written to the generic netlink header's `cmd` field.
    fn command(&self) -> u8;

    /// Return the protocol version used in the generic netlink header.
    fn version(&self) -> u8;
}
