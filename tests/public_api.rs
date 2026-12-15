// SPDX-License-Identifier: MIT

use netlink_packet_generic::{
    GenlCtrlMessage, GenlHeader, ParseableParametrized,
};

#[test]
fn parseable_parametrized_is_reexported() {
    fn assert_parseable<T: ParseableParametrized<[u8], GenlHeader>>() {}

    assert_parseable::<GenlCtrlMessage>();
}
