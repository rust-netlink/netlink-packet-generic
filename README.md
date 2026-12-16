# netlink-packet-generic

Generic netlink packet types for the
[rust-netlink](https://github.com/rust-netlink) project.

This crate provides the generic netlink header and message envelope
(`GenlHeader`, `GenlMessage`), the `GenlFamily` trait used by family payload
implementations, and packet definitions for the generic netlink controller
(`nlctrl`) family. It only handles packet parsing and emission; use
`netlink-proto` or a higher-level crate such as `genetlink` to communicate
with the kernel.

## Implementing a generic netlink family

Implement `GenlFamily`, `Emitable`, and
`ParseableParametrized<[u8], GenlHeader>` for the family payload type, then
wrap it in `GenlMessage`. These traits, along with `EmitWriter`,
`EncodeError`, and `DecodeError`, are re-exported from the crate root. See
the crate documentation for the required family metadata and header handling.

## Controller messages

Controller messages use `GenlCtrlMessage` and `GenlCtrlAttr`:

```rust
use netlink_packet_generic::{
    GenlCtrlAttr, GenlCtrlCmd, GenlCtrlMessage, GenlMessage,
};

let message = GenlCtrlMessage::new(
    GenlCtrlCmd::GetFamily,
    vec![GenlCtrlAttr::FamilyName("nlctrl".to_string())],
);
let genl_message = GenlMessage::from_payload(message);
```

Unknown attribute types and numeric enum values are preserved in `Other`
variants, and all expandable public types are `#[non_exhaustive]`.

License: MIT
