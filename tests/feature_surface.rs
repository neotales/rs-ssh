//! Compile-time checks for the explicitly opt-in `test-support` feature.
#![allow(missing_docs)]

#[cfg(feature = "test-support")]
#[test]
fn test_support_exposes_the_rekey_ignorable_hook() {
    use std::io::Cursor;

    type Transport = neotales_ssh::ServerTransport<Cursor<Vec<u8>>>;
    const _: fn(&mut Transport, &[u8]) -> Result<(), neotales_ssh::server::ServerTransportError> =
        Transport::write_rekey_ignorable;
}

/// The read-side half of the same feature: without it there is no way to observe
/// how many protected packets a server transport has consumed, which is what the
/// rekey tests use to prove the peer's NEWKEYS was reached.
#[cfg(feature = "test-support")]
#[test]
fn test_support_exposes_the_protected_packet_counter() {
    use std::io::Cursor;

    type Transport = neotales_ssh::ServerTransport<Cursor<Vec<u8>>>;
    const _: fn(&Transport) -> Option<u64> = Transport::protected_packets_read;
}
