// SPDX-License-Identifier: MIT

//! Generic netlink packet definitions and controller (`nlctrl`) support.
//!
//! [`GenlMessage`] wraps a family-specific payload and implements the netlink
//! message traits from `netlink-packet-core`, so it can be used with
//! `netlink-proto` and higher-level libraries.
//!
//! The crate also provides packet types for the generic netlink controller
//! (`nlctrl`) family, starting with [`GenlCtrlMessage`], [`GenlCtrlCmd`], and
//! [`GenlCtrlAttr`].
//!
//! # Implementing a generic netlink family
//!
//! A generic netlink family contains several commands and a version number in
//! its generic netlink header. The payload usually consists of netlink
//! attributes carrying the messages to and from the peer.
//!
//! This crate requires information about the family ID and the generic
//! netlink header, so family payload types implement [`GenlFamily`] and the
//! serialization traits from `netlink-packet-core`. All payload attributes
//! and any optional family-specific header are handled by the family
//! implementation.
//!
//! ## Serialization and deserialization
//!
//! Implement [`Emitable`] for the payload type to emit its family-specific
//! header and netlink attributes.
//!
//! For deserialization, implement [`GenlFamily`] and
//! [`ParseableParametrized<[u8], GenlHeader>`]. The payload parser receives
//! the bytes after the generic netlink header as `&[u8]`.
//!
//! The `netlink-packet-core` items needed for these implementations
//! ([`Emitable`], [`EmitWriter`], [`EncodeError`], [`DecodeError`], and
//! [`ParseableParametrized`]) are re-exported from the crate root, together
//! with [`Parseable`], which [`GenlHeader`] implements for `[u8]`.
//!
//! ## `GenlFamily` trait
//!
//! [`GenlFamily`] provides the metadata needed to build the netlink
//! (`nlmsghdr`) and generic netlink (`genlmsghdr`) headers.
//!
//! ### `family_name()`
//!
//! Returns the family name registered in the kernel so a resolver can look up
//! the dynamically assigned family ID.
//!
//! ### `static_family_id()`
//!
//! A few netlink families have a static family ID, such as the controller
//! (`nlctrl`, ID 16). Implement this method only for those families. The
//! default implementation returns `None`, meaning the kernel allocates the
//! family ID dynamically (`GENL_ID_GENERATE`). A message for a dynamic family
//! cannot be emitted until its resolved ID is set with
//! [`GenlMessage::set_resolved_family_id()`]; emitting it earlier returns an
//! [`EncodeError`].
//!
//! ### `command()`
//!
//! Returns the generic netlink command ID for the packet. The value is used to
//! fill the `cmd` field in the generic netlink header; emission always uses
//! this value rather than [`GenlMessage::header`]`.cmd`.
//!
//! ### `outbound_version()`
//!
//! Returns the protocol version for outbound messages. The value is used to
//! fill the `version` field in the generic netlink header. It may differ from
//! the family version registered in the kernel; parsed messages keep the
//! version sent by the peer.
//!
//! ## Family header
//!
//! Families that use a family-specific message header handle it as part of
//! the payload: define the header type in the payload and serialize or parse
//! it there.
//!
//! ## Preserving unknown values
//!
//! Controller attributes, policy properties, and numeric command or policy
//! enum values that are not known to this crate are preserved in `Other`
//! variants so messages from newer kernels can still be parsed and
//! re-emitted.

/// Maximum length of a generic netlink family or multicast group name,
/// including the trailing NUL (`GENL_NAMSIZ` in Linux UAPI).
pub const GENL_NAMSIZ: usize = 16;

mod ctrl;
mod header;
mod message;
mod traits;

pub use self::ctrl::{
    GenlCtrlAttr, GenlCtrlCmd, GenlCtrlMcastGroupAttr, GenlCtrlMcastGroupSet,
    GenlCtrlMessage, GenlCtrlOpAttr, GenlCtrlOpFlags, GenlCtrlOpPolicy,
    GenlCtrlOpPolicyIndex, GenlCtrlOpSet, GenlCtrlPolicy,
    GenlCtrlPolicyByteOrder, GenlCtrlPolicyEntry, GenlCtrlPolicySet,
    GenlCtrlPolicyType,
};
pub use self::header::GenlHeader;
pub use self::message::GenlMessage;
pub use self::traits::GenlFamily;
pub use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
    ParseableParametrized,
};
