// `missing_docs` is a workspace lint aimed at the published API. An integration
// test binary has no public API to document, so the lint firing here is noise
// rather than a finding, and leaving it in makes the real count on the library
// unreadable. Scoped to this file: an undocumented public item in the crate is
// still reported.
#![allow(missing_docs, unreachable_pub)]

#[path = "../src/msg/mod.rs"]
mod msg;

#[allow(dead_code, unused_imports)]
#[path = "../src/kex/mod.rs"]
mod kex;

#[path = "../src/cipher.rs"]
mod cipher;

use cipher::{
    AlignmentError, PacketAlignment, PacketKeyMaterial, PacketProtectionError, PacketProtector,
    PacketSuite, PlaintextBytes, PlaintextDrop, PlaintextSlot, take_plaintext_drop,
};
use kex::DerivedKeys;
use msg::kexinit::{
    AES128_CTR, AES128_GCM_OPENSSH, AES256_CTR, AES256_GCM_OPENSSH,
    ENCRYPTION_CHACHA20_POLY1305_OPENSSH, HMAC_SHA2_256, HMAC_SHA2_256_ETM_OPENSSH, HMAC_SHA2_512,
    HMAC_SHA2_512_ETM_OPENSSH,
};
use neotales_ssh::MAX_PACKET_CONTENT;
#[cfg(feature = "compression")]
use neotales_ssh::compression::CompressionAlgorithm;

use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::Mac;

const PAYLOAD: &[u8] = b"payload";
/// The keys the GCM vectors were produced with, as hex.
const AES128_VECTOR_KEY: &str = "000102030405060708090a0b0c0d0e0f";
const AES256_VECTOR_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const EAM_PADDING: &[u8] = &[0xa5; 4];
const BODY_PADDING: &[u8] = &[0xa5; 8];
const SEQUENCE: u32 = 7;

#[cfg(feature = "legacy-algorithms")]
#[test]
fn legacy_cipher_and_sha1_packets_match_openssl_and_python_vectors() {
    // Independent oracle: OpenSSL enc -nopad, and Python hmac/hashlib SHA-1.
    // Clear packet 0000000c047061796c6f6164a5a5a5a5; MAC input prepends
    // sequence 00000007. Keys and IVs are increasing bytes starting at zero.
    for (name, key_size, iv_size, expected) in [
        (
            "aes128-cbc",
            16,
            16,
            "cfe2eb0859f9f6586313aa41ba0a452c642d9de99bfcd83bced7bf5196ef5a0a29b0fb04",
        ),
        (
            "aes256-cbc",
            32,
            16,
            "9cb56585f9b70d47841f90efa1b876c5642d9de99bfcd83bced7bf5196ef5a0a29b0fb04",
        ),
        (
            "3des-cbc",
            24,
            8,
            "d4d3bc468b18b8ff2081ac11596126bb642d9de99bfcd83bced7bf5196ef5a0a29b0fb04",
        ),
    ] {
        assert!(PacketSuite::new(name, Some("hmac-sha1")).is_err());
        let suite = PacketSuite::new_with_legacy(name, Some("hmac-sha1"), true).expect("opt in");
        let key: Vec<u8> = (0..key_size).collect();
        let iv: Vec<u8> = (0..iv_size).collect();
        let mac: Vec<u8> = (0..20).collect();
        let material = || PacketKeyMaterial::hmac(&iv, &key, &mac);
        let mut sender = PacketProtector::new(suite, material()).expect("sender");
        let mut receiver = PacketProtector::new(suite, material()).expect("receiver");
        let packet = sender.seal(SEQUENCE, PAYLOAD, EAM_PADDING).expect("seal");
        assert_eq!(packet, hex(expected), "{name}");
        let probe = suite.length_probe_size();
        assert_eq!(
            receiver
                .decrypt_length(SEQUENCE, &packet[..probe])
                .expect("probe"),
            12
        );
        let mut corrupt = packet.clone();
        *corrupt.last_mut().expect("tag") ^= 1;
        assert_eq!(
            receiver.open(SEQUENCE, &corrupt),
            Err(PacketProtectionError::AuthenticationFailed)
        );
        assert_eq!(receiver.open(SEQUENCE, &packet).expect("open"), PAYLOAD);
        // Chaining survives packets; failed opens above did not advance it.
        let next = sender.seal(8, PAYLOAD, EAM_PADDING).expect("next");
        assert_ne!(next[..16], packet[..16]);
        assert_eq!(receiver.open(8, &next).expect("next open"), PAYLOAD);
        sender.rekey(suite, material()).expect("rekey sender");
        receiver.rekey(suite, material()).expect("rekey receiver");
        assert_eq!(
            sender.seal(SEQUENCE, PAYLOAD, EAM_PADDING).expect("fresh"),
            packet
        );
        assert_eq!(
            receiver.open(SEQUENCE, &packet).expect("fresh open"),
            PAYLOAD
        );
    }
}

#[cfg(feature = "legacy-algorithms")]
#[test]
fn sha1_etm_and_eam_round_trip_with_modern_and_legacy_ciphers() {
    for (cipher, key_size, iv_size) in [
        ("aes128-ctr", 16, 16),
        ("aes128-cbc", 16, 16),
        ("aes256-cbc", 32, 16),
        ("3des-cbc", 24, 8),
    ] {
        for mac in ["hmac-sha1", "hmac-sha1-etm@openssh.com"] {
            let suite = PacketSuite::new_with_legacy(cipher, Some(mac), true).expect("suite");
            let material =
                || PacketKeyMaterial::hmac(&vec![1; iv_size], &vec![2; key_size], &[3; 20]);
            let mut sender = PacketProtector::new(suite, material()).expect("sender");
            let mut receiver = PacketProtector::new(suite, material()).expect("receiver");
            for length in [0, 1, 7, 8, 16, 31, 64] {
                let sequence = u32::try_from(length).expect("sequence");
                let payload = vec![0x5e; length];
                let padding = PacketAlignment::for_suite(suite)
                    .padding_pattern(payload.len(), &[0xa5])
                    .expect("padding");
                let packet = sender.seal(sequence, &payload, &padding).expect("seal");
                let mut corrupt = packet.clone();
                corrupt[5] ^= 1;
                assert!(receiver.open(sequence, &corrupt).is_err());
                assert_eq!(receiver.open(sequence, &packet).expect("open"), payload);
            }
        }
    }
}

#[cfg(feature = "compression")]
#[test]
fn delayed_compression_leaves_authentication_uncompressed() {
    let suite = PacketSuite::new(AES128_GCM_OPENSSH, None).expect("suite");
    let material = || PacketKeyMaterial::gcm(&[0x56; 12], &[0x45; 16]);
    let mut sender = PacketProtector::new_with_delayed_compression(
        suite,
        material(),
        CompressionAlgorithm::Zlib,
    )
    .expect("sender");
    let mut receiver = PacketProtector::new(suite, material()).expect("receiver");
    // Both an authentication request and success travel as literal payload bytes.
    for (sequence, payload) in [b"\x32authentication request".as_slice(), &[52]]
        .into_iter()
        .enumerate()
    {
        let padding = PacketAlignment::for_suite(suite)
            .padding_pattern(payload.len(), &[0xa5])
            .expect("padding");
        let sequence = u32::try_from(sequence).expect("sequence");
        let packet = sender.seal(sequence, payload, &padding).expect("seal");
        assert_eq!(
            receiver.open(sequence, &packet).expect("uncompressed auth"),
            payload
        );
    }
    sender.activate_compression();
    let payload = b"authenticated traffic".repeat(64);
    let packet = sender.seal(2, &payload, &[0xa5; 8]).expect("seal");
    let compressed = receiver.open(2, &packet).expect("open framing");
    let mut output = Vec::with_capacity(payload.len() + 64);
    let mut oracle = flate2::Decompress::new(true);
    oracle
        .decompress_vec(&compressed, &mut output, flate2::FlushDecompress::Sync)
        .expect("independent decode");
    assert_eq!(output, payload);
}

#[cfg(feature = "compression")]
#[test]
fn immediate_zlib_compresses_authentication_and_retains_its_dictionary() {
    let suite = PacketSuite::new(AES128_GCM_OPENSSH, None).expect("suite");
    let material = || PacketKeyMaterial::gcm(&[0x56; 12], &[0x45; 16]);
    // This is the constructor used by handshakes at NEWKEYS, before auth success.
    let mut sender = PacketProtector::new_with_delayed_compression(
        suite,
        material(),
        CompressionAlgorithm::ImmediateZlib,
    )
    .expect("sender");
    let mut framing = PacketProtector::new(suite, material()).expect("framing");
    let mut receiver = PacketProtector::new_with_delayed_compression(
        suite,
        material(),
        CompressionAlgorithm::ImmediateZlib,
    )
    .expect("receiver");
    let mut auth = vec![50]; // SSH_MSG_USERAUTH_REQUEST, with password method.
    for field in [b"fixture".as_slice(), b"ssh-connection", b"password"] {
        auth.extend_from_slice(&u32::try_from(field.len()).expect("length").to_be_bytes());
        auth.extend_from_slice(field);
    }
    auth.push(0);
    let password = b"shared authentication dictionary".repeat(64);
    auth.extend_from_slice(&u32::try_from(password.len()).expect("length").to_be_bytes());
    auth.extend_from_slice(&password);
    let mut reader = flate2::Decompress::new(true);
    let mut chunks = Vec::new();
    for sequence in 0..2 {
        let packet = sender.seal(sequence, &auth, &[0xa5; 8]).expect("seal auth");
        assert_eq!(
            receiver
                .open(sequence, &packet)
                .expect("immediate inbound auth"),
            auth
        );
        let compressed = framing.open(sequence, &packet).expect("decrypt only");
        assert_ne!(compressed, auth);
        let mut decoded = Vec::with_capacity(auth.len() + 64);
        reader
            .decompress_vec(&compressed, &mut decoded, flate2::FlushDecompress::Sync)
            .expect("independent zlib reader");
        assert_eq!(decoded, auth);
        chunks.push(compressed);
    }
    assert!(chunks[1].len() < chunks[0].len());
    // Raw DEFLATE removes the missing-zlib-header explanation: the second
    // chunk actually refers to dictionary bytes from the first packet.
    let mut without_dictionary = Vec::with_capacity(auth.len() + 64);
    let result = flate2::Decompress::new(false).decompress_vec(
        &chunks[1],
        &mut without_dictionary,
        flate2::FlushDecompress::Sync,
    );
    assert!(result.is_err() || without_dictionary != auth);
    sender.rekey(suite, material()).expect("rekey");
    framing.rekey(suite, material()).expect("framing rekey");
    let packet = sender.seal(2, &auth, &[0xa5; 8]).expect("seal after rekey");
    assert_eq!(framing.open(2, &packet).expect("decrypt"), chunks[0]);
}

#[cfg(feature = "compression")]
#[test]
fn zlib_packets_share_an_independent_stream_and_rekey_resets_it() {
    use flate2::{Compression, Decompress, FlushDecompress, write::ZlibEncoder};
    use std::io::Write;
    let suite = PacketSuite::new(AES128_GCM_OPENSSH, None).expect("suite");
    let material = || PacketKeyMaterial::gcm(&[0x56; 12], &[0x45; 16]);
    let mut sender =
        PacketProtector::new_with_compression(suite, material(), CompressionAlgorithm::Zlib)
            .expect("sender");
    let mut clear_receiver = PacketProtector::new(suite, material()).expect("receiver");
    let payload = b"a shared dictionary across SSH packet boundaries".repeat(128);
    let mut oracle = Decompress::new(true);
    let mut encoded = Vec::new();
    for sequence in 0..2 {
        let packet = sender.seal(sequence, &payload, &[0xa5; 8]).expect("seal");
        let compressed = clear_receiver
            .open(sequence, &packet)
            .expect("open framing");
        let mut decoded = Vec::with_capacity(payload.len() + 64);
        oracle
            .decompress_vec(&compressed, &mut decoded, FlushDecompress::Sync)
            .expect("independent decode");
        assert_eq!(decoded, payload);
        encoded.push(compressed);
    }
    assert!(encoded[1].len() < encoded[0].len());
    let mut fresh = Decompress::new(true);
    assert!(
        fresh
            .decompress_vec(
                &encoded[1],
                &mut Vec::with_capacity(payload.len() + 64),
                FlushDecompress::Sync
            )
            .is_err()
    );

    // A separate writer supplies inbound bytes; it is not this crate's encoder.
    let mut oracle = ZlibEncoder::new(Vec::new(), Compression::default());
    let mut receiver =
        PacketProtector::new_with_compression(suite, material(), CompressionAlgorithm::Zlib)
            .expect("receiver");
    let mut clear_sender = PacketProtector::new(suite, material()).expect("sender");
    for sequence in 0..2 {
        oracle.write_all(&payload).expect("encode");
        oracle.flush().expect("sync flush");
        let compressed = std::mem::take(oracle.get_mut());
        let padding = PacketAlignment::for_suite(suite)
            .padding_pattern(compressed.len(), &[0xa5])
            .expect("padding");
        let packet = clear_sender
            .seal(sequence, &compressed, &padding)
            .expect("seal framing");
        let mut tampered = packet.clone();
        *tampered.last_mut().expect("tag") ^= 1;
        assert!(receiver.open(sequence, &tampered).is_err());
        assert_eq!(
            receiver.open(sequence, &packet).expect("stream decode"),
            payload
        );
    }
    sender.rekey(suite, material()).expect("rekey");
    clear_receiver.rekey(suite, material()).expect("rekey");
    let packet = sender.seal(2, &payload, &[0xa5; 8]).expect("seal");
    assert_eq!(clear_receiver.open(2, &packet).expect("open"), encoded[0]);
    receiver.rekey(suite, material()).expect("inbound rekey");
    clear_sender
        .rekey(suite, material())
        .expect("framing rekey");
    let mut oracle = ZlibEncoder::new(Vec::new(), Compression::default());
    oracle.write_all(&payload).expect("fresh stream");
    oracle.flush().expect("flush");
    let compressed = oracle.get_ref();
    let padding = PacketAlignment::for_suite(suite)
        .padding_pattern(compressed.len(), &[0xa5])
        .expect("padding");
    let packet = clear_sender.seal(2, compressed, &padding).expect("seal");
    assert_eq!(
        receiver.open(2, &packet).expect("fresh inbound dictionary"),
        payload
    );
}

#[test]
fn suite_names_and_invalid_combinations_are_explicit() {
    let cases = [
        (AES128_CTR, Some(HMAC_SHA2_256), Some(HMAC_SHA2_256)),
        (AES256_CTR, Some(HMAC_SHA2_256), Some(HMAC_SHA2_256)),
        (AES256_CTR, Some(HMAC_SHA2_512), Some(HMAC_SHA2_512)),
        (
            AES128_CTR,
            Some(HMAC_SHA2_256_ETM_OPENSSH),
            Some(HMAC_SHA2_256_ETM_OPENSSH),
        ),
        (
            AES256_CTR,
            Some(HMAC_SHA2_512_ETM_OPENSSH),
            Some(HMAC_SHA2_512_ETM_OPENSSH),
        ),
        (AES128_GCM_OPENSSH, None, None),
        (AES256_GCM_OPENSSH, None, None),
    ];

    for (cipher, integrity, expected_integrity) in cases {
        let suite = PacketSuite::new(cipher, integrity).expect("known suite");
        assert_eq!(suite.encryption_name(), cipher);
        assert_eq!(suite.integrity_name(), expected_integrity);
    }

    for (cipher, integrity) in [
        (AES128_CTR, None),
        (AES128_GCM_OPENSSH, Some(HMAC_SHA2_256)),
        (AES256_GCM_OPENSSH, Some(HMAC_SHA2_512)),
        (AES128_CTR, Some(AES128_GCM_OPENSSH)),
        (AES256_CTR, Some(AES256_GCM_OPENSSH)),
        ("aes192-ctr", Some(HMAC_SHA2_256)),
        (AES128_CTR, Some("hmac-sha1")),
    ] {
        assert_eq!(
            PacketSuite::new(cipher, integrity),
            Err(PacketProtectionError::UnsupportedSuite)
        );
    }
}

/// PROVENANCE: **generated by this crate**.
///
/// "openssh" is gone from this test's name because the bytes it asserts did not
/// come from OpenSSH. What it establishes is narrower and is worth having:
/// `PacketProtector`'s *framing* agrees, byte for byte, with
/// `chacha_cipher::ChaChaCipher` sealing a cleartext block this test assembles by
/// hand. Two paths in this crate, checked against each other.
///
/// That is a change detector, not parity. The tests that compare against a real
/// implementation are `tests/openssh_interop.rs`, which runs a live `sshd` over
/// four negotiated ciphers — chacha20-poly1305, aes128-gcm, aes256-gcm and
/// aes128-ctr+etm — each carrying 400 protected packets, and
/// `tests/chacha_cipher.rs`, which pins the published draft-04 vectors.
#[test]
fn chacha_protector_emits_exactly_what_the_cipher_seals_over_hand_assembled_cleartext()
-> Result<(), Box<dyn std::error::Error>> {
    let suite = PacketSuite::new(ENCRYPTION_CHACHA20_POLY1305_OPENSSH, None)?;
    assert!(suite.is_chacha());
    let key = vec![0x33_u8; 64];
    let iv = [0_u8; 8];
    let mut sender = PacketProtector::new(suite, PacketKeyMaterial::new(&iv, &key, None))?;
    let mut receiver = PacketProtector::new(suite, PacketKeyMaterial::new(&iv, &key, None))?;
    let padding = chacha_padding(suite, PAYLOAD.len());
    let packet = sender.seal(SEQUENCE, PAYLOAD, &padding)?;

    let clear_length = receiver.decrypt_length(
        SEQUENCE,
        packet
            .get(..4)
            .ok_or(PacketProtectionError::InvalidPacket)?,
    )?;
    let clear_length = usize::try_from(clear_length)?;
    assert_eq!(packet.len(), 4 + clear_length + 16);
    // `packet_length` alone is the aligned quantity under an AEAD: the
    // four-byte length field is authenticated but not encrypted, so it is not
    // part of the ciphertext. This assertion used to read `(4 + clear_length)
    // % 8`, which is the rule OpenSSH rejects.
    assert_eq!(clear_length % 8, 0);
    // The old rule, stated so the difference is explicit: under the AEAD the
    // length field is not part of the ciphertext, so `4 + clear_length` is
    // *not* on the boundary.
    assert_eq!((4 + clear_length) % 8, 4);
    let _ = take_plaintext_drop(PlaintextSlot::ClearPacket);
    let retained = receiver.open(SEQUENCE, &packet)?;
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::ClearPacket),
        Some(PlaintextDrop::Wiped)
    );
    assert_eq!(retained, PAYLOAD);

    let mut clear = Vec::new();
    clear.extend_from_slice(&u32::try_from(PAYLOAD.len() + padding.len() + 1)?.to_be_bytes());
    clear.push(u8::try_from(padding.len())?);
    clear.extend_from_slice(PAYLOAD);
    clear.extend_from_slice(&padding);
    let expected = neotales_ssh::chacha_cipher::ChaChaCipher::new(&key)?.seal(SEQUENCE, &clear)?;
    assert_eq!(packet, expected);
    Ok(())
}

#[cfg(feature = "compression")]
#[test]
fn zlib_compression_is_applied_after_decryption_and_before_framing()
-> Result<(), PacketProtectionError> {
    let suite = PacketSuite::new(AES256_GCM_OPENSSH, None)?;
    let key = vec![0x44_u8; 32];
    let iv = vec![0x55_u8; 12];
    let mut sender = PacketProtector::new_with_compression(
        suite,
        PacketKeyMaterial::gcm(&iv, &key),
        CompressionAlgorithm::Zlib,
    )?;
    let mut receiver = PacketProtector::new_with_compression(
        suite,
        PacketKeyMaterial::gcm(&iv, &key),
        CompressionAlgorithm::Zlib,
    )?;
    assert_eq!(receiver.compression(), CompressionAlgorithm::Zlib);
    let payload = b"compressible application payload ".repeat(16);
    let packet = sender.seal(SEQUENCE, &payload, &[0x11; 8])?;
    assert_eq!(receiver.open(SEQUENCE, &packet)?, payload);
    Ok(())
}

#[test]
fn every_ctr_and_etm_variant_round_trips_multiple_lengths() -> Result<(), PacketProtectionError> {
    let variants = [
        (AES128_CTR, HMAC_SHA2_256),
        (AES256_CTR, HMAC_SHA2_256),
        (AES256_CTR, HMAC_SHA2_512),
        (AES128_CTR, HMAC_SHA2_256_ETM_OPENSSH),
        (AES256_CTR, HMAC_SHA2_256_ETM_OPENSSH),
        (AES256_CTR, HMAC_SHA2_512_ETM_OPENSSH),
    ];
    let payloads: [&[u8]; 5] = [b"", b"x", PAYLOAD, &[0x55; 16], &[0x66; 31]];

    for (variant, (cipher, integrity)) in variants.into_iter().enumerate() {
        let suite = PacketSuite::new(cipher, Some(integrity))?;
        let seed = u8::try_from(variant).map_err(|_error| PacketProtectionError::InvalidPacket)?;
        let (mut sender, mut receiver) = protectors(suite, seed)?;
        for (sequence, payload) in payloads.into_iter().enumerate() {
            let sequence =
                u32::try_from(sequence).map_err(|_error| PacketProtectionError::InvalidPacket)?;
            let padding = padding_for(suite, payload.len());
            let packet = sender.seal(sequence, payload, &padding)?;
            assert_eq!(receiver.open(sequence, &packet)?, payload);
        }
    }
    Ok(())
}

#[test]
fn owned_seal_input_reuses_capacity_for_short_maximum_and_failed_packets()
-> Result<(), Box<dyn std::error::Error>> {
    for (cipher, integrity) in [
        (AES128_CTR, Some(HMAC_SHA2_256)),
        (AES256_CTR, Some(HMAC_SHA2_512_ETM_OPENSSH)),
        (AES256_GCM_OPENSSH, None),
        (ENCRYPTION_CHACHA20_POLY1305_OPENSSH, None),
    ] {
        let suite = PacketSuite::new(cipher, integrity)?;
        let (mut sender, mut receiver) = if suite.is_chacha() {
            let material = || PacketKeyMaterial::new(&[0_u8; 8], &[0x61_u8; 64], None);
            (
                PacketProtector::new(suite, material())?,
                PacketProtector::new(suite, material())?,
            )
        } else {
            protectors(suite, 0x61)?
        };
        // Largest legal payload for this suite, including mandatory padding.
        let size = (MAX_PACKET_CONTENT - 255..MAX_PACKET_CONTENT)
            .rev()
            .find(|size| size + padding_length(suite, *size) <= MAX_PACKET_CONTENT)
            .ok_or("no maximum packet")?;
        let maximum = vec![0x73; size];
        let _ = take_plaintext_drop(PlaintextSlot::SealInput);
        let _ = take_plaintext_drop(PlaintextSlot::ClearPacket);
        let short = b"short secret";
        let packet = sender.seal(0, short, &padding_for(suite, short.len()))?;
        assert_eq!(receiver.open(0, &packet)?, short);
        assert!(
            sender.seal_input_allocation().1 >= short.len(),
            "seal must retain its input allocation, not allocate/discard a Vec per packet"
        );
        for (sequence, payload) in [
            (1, maximum.as_slice()),
            (2, short.as_slice()),
            (3, maximum.as_slice()),
        ] {
            let before = sender.seal_input_allocation();
            let packet = sender.seal(sequence, payload, &padding_for(suite, payload.len()))?;
            assert_eq!(receiver.open(sequence, &packet)?, payload);
            let after = sender.seal_input_allocation();
            assert_eq!(after.2, 0, "no live plaintext remains between seals");
            if before.1 >= payload.len() {
                assert_eq!(
                    after, before,
                    "capacity sufficient: allocation must be reused"
                );
            }
            assert_eq!(
                take_plaintext_drop(PlaintextSlot::SealInput),
                Some(PlaintextDrop::Wiped)
            );
            let _ = take_plaintext_drop(PlaintextSlot::ClearPacket);
        }
        let allocation = sender.seal_input_allocation();
        assert!(matches!(
            sender.seal(4, short, &[0; 3]),
            Err(PacketProtectionError::InvalidPadding)
        ));
        assert_eq!(
            take_plaintext_drop(PlaintextSlot::SealInput),
            Some(PlaintextDrop::Wiped),
            "failure must wipe the owned buffer before clearing it"
        );
        assert_eq!(sender.seal_input_allocation(), allocation);
        // A failed seal must leave both the allocation and cipher state usable.
        let packet = sender.seal(4, short, &padding_for(suite, short.len()))?;
        assert_eq!(receiver.open(4, &packet)?, short);
        assert_eq!(sender.seal_input_allocation(), allocation);
        assert_eq!(
            take_plaintext_drop(PlaintextSlot::SealInput),
            Some(PlaintextDrop::Wiped)
        );
        let _ = take_plaintext_drop(PlaintextSlot::ClearPacket);
    }
    Ok(())
}

#[test]
fn fixed_encrypt_and_mac_vectors_match_independent_bytes() -> Result<(), PacketProtectionError> {
    let iv = hex("101112131415161718191a1b1c1d1e1f");
    let aes128_key = hex("000102030405060708090a0b0c0d0e0f");
    let aes256_key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let sha256_key = hex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    let sha256_key_2 = hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    let sha512_key = hex(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    );
    let vectors = [
        (
            AES128_CTR,
            aes128_key.clone(),
            sha256_key.clone(),
            "07feef78e5a56217fc618f752b31373613714c52e136a9137d31a23336e13edf2951fdb0ccd868ac52a82c57491b7a56",
        ),
        (
            AES256_CTR,
            aes256_key.clone(),
            sha256_key_2.clone(),
            "e9c3ef86b644329f9c1bfdb293420d2b7ebe488f6b5123b9547cc3dc72f7c1da859ecd22460ac942e855b70383f62b30",
        ),
        (
            AES256_CTR,
            aes256_key.clone(),
            sha512_key,
            "e9c3ef86b644329f9c1bfdb293420d2b7681c780d67cc42e055fcdfa5d78b87e35ea349f382013f51368a2225aae9a7a72bf25ba62f5962cce202a83c7b4eb2a34f6a39493d3ca5dfe55c20e56b3e093",
        ),
    ];

    for (cipher, key, mac_key, expected) in vectors {
        let integrity = if mac_key.len() == 64 {
            HMAC_SHA2_512
        } else {
            HMAC_SHA2_256
        };
        let suite = PacketSuite::new(cipher, Some(integrity))?;
        let mut sender = PacketProtector::new(suite, PacketKeyMaterial::hmac(&iv, &key, &mac_key))?;
        let mut receiver =
            PacketProtector::new(suite, PacketKeyMaterial::hmac(&iv, &key, &mac_key))?;
        let packet = sender.seal(SEQUENCE, PAYLOAD, EAM_PADDING)?;
        assert_eq!(packet, hex(expected));
        assert_ne!(&packet[..4], &[0, 0, 0, 12]);
        assert_eq!(receiver.open(SEQUENCE, &packet)?, PAYLOAD);
    }

    let sha512_suite = PacketSuite::new(AES256_CTR, Some(HMAC_SHA2_512))?;
    let sha512_iv = hex("101112131415161718191a1b1c1d1e1f");
    let sha512_encryption_key =
        hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let sha512_mac_key = hex(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    );
    let mut sender = PacketProtector::new(
        sha512_suite,
        PacketKeyMaterial::hmac(&sha512_iv, &sha512_encryption_key, &sha512_mac_key),
    )?;
    let mut receiver = PacketProtector::new(
        sha512_suite,
        PacketKeyMaterial::hmac(&sha512_iv, &sha512_encryption_key, &sha512_mac_key),
    )?;
    let packet = sender.seal(SEQUENCE, PAYLOAD, EAM_PADDING)?;
    assert_eq!(receiver.open(SEQUENCE, &packet)?, PAYLOAD);
    Ok(())
}

#[test]
fn fixed_etm_vectors_keep_length_clear_and_authenticate_ciphertext()
-> Result<(), PacketProtectionError> {
    let iv = hex("101112131415161718191a1b1c1d1e1f");
    let aes128_key = hex(AES128_VECTOR_KEY);
    let aes256_key = hex(AES256_VECTOR_KEY);
    let sha256_key = hex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    let sha256_key_2 = hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    let sha512_key = hex(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    );
    let vectors = [
        (
            AES128_CTR,
            aes128_key,
            HMAC_SHA2_256_ETM_OPENSSH,
            sha256_key,
            "000000100f8e8e0d8dba620a35ab4bb42b313736fc4bfdba54410e6b5824726422b8d4b27809a36dc67eff904cb2a6425105c303",
        ),
        (
            AES256_CTR,
            aes256_key.clone(),
            HMAC_SHA2_256_ETM_OPENSSH,
            sha256_key_2,
            "00000010e1b38ef3de5b328255d1397393420d2bc73d52852c88e2943c5d620cad25001f0da27d44252f45ed617d6ee4f8000c38",
        ),
        (
            AES256_CTR,
            aes256_key,
            HMAC_SHA2_512_ETM_OPENSSH,
            sha512_key,
            "00000010e1b38ef3de5b328255d1397393420d2beda49d7105f5b7dbc7f13b5a858349f2fdba1ea3912d418ab3e32d5d37da68a03807fb5361d1e9f9ac0ef59c27276824c77d7d63294d9db2959a0a43d8ca5401",
        ),
    ];

    for (cipher, key, integrity, mac_key, expected) in vectors {
        let suite = PacketSuite::new(cipher, Some(integrity))?;
        let mut sender = PacketProtector::new(suite, PacketKeyMaterial::hmac(&iv, &key, &mac_key))?;
        let mut receiver =
            PacketProtector::new(suite, PacketKeyMaterial::hmac(&iv, &key, &mac_key))?;
        let packet = sender.seal(SEQUENCE, PAYLOAD, BODY_PADDING)?;
        assert_eq!(packet, hex(expected));
        assert_eq!(&packet[..4], &[0, 0, 0, 16]);
        assert_ne!(packet[4], 8);
        assert_eq!(receiver.open(SEQUENCE, &packet)?, PAYLOAD);
    }
    Ok(())
}

/// One cipher's worth of OpenSSL-derived AES-GCM vectors: the IV as hex, the
/// cipher name, the key as hex, and `(invocation count, expected packet as hex)`
/// pairs.
type GcmVectorSet = (
    &'static str,
    &'static str,
    &'static str,
    &'static [(u64, &'static str)],
);

/// The OpenSSL-derived AES-GCM packet vectors.
///
/// Two IVs, because one IV cannot straddle both carry boundaries this crate has
/// to get right, and the two readings that are easy to confuse only separate
/// when the counter's low four octets overflow.
///
///   * `101112131415161718191a1b` has `IV[11] = 0x1b = 27`, so a one-octet counter
///     first diverges from a correct one at invocation `256 - 27 = 229`.
///     Invocation 228 is the last that agrees and 229 the first that does not;
///     256 and 257 are where a one-octet counter repeats; 65535 and 65536 are
///     the same boundary one byte further up, where a two-octet counter would go
///     wrong instead.
///   * `0000000000000000fffffffe` puts the counter's low four octets two below
///     their maximum, so they overflow at invocation 2. From there a counter that is
///     only four octets wide wraps to zero and drops the carry, while the real
///     eight-octet counter advances octets 4 through 7 as well.
const GCM_OPENSSH_VECTORS: [GcmVectorSet; 4] = [
    (
        "101112131415161718191a1b",
        AES128_GCM_OPENSSH,
        AES128_VECTOR_KEY,
        &[
            (
                0,
                "00000010cc5e62d66320d78bb278f85062824e9b5bcc450165fc9364b264bbfa810184b5",
            ),
            (
                1,
                "00000010fd3009ab2f62591c2153773ba47de358af8543304e873b512eb51aeafe20827a",
            ),
            (
                2,
                "000000100d8c2d07c2c79c8ae8d7eef639c0e19200d78af20d276c0338aa6415f671955c",
            ),
            (
                228,
                "00000010731a5576b6dd5439f27e3e03dba34933cbf0ce902a5cdecc48bb030f78fe9763",
            ),
            (
                229,
                "000000107cde7528f929751441c0694a7f4f3d5bb9b9f6f2990f1aad6a8d4f6c5f62291f",
            ),
            (
                255,
                "0000001052bcdf97939342392f63efd46c3448625c394a3aeb95f37a820210228ea56044",
            ),
            (
                256,
                "000000103b298c2d87006cc70a52603bb0dcdf92dfc84db6b036c78eae94a9a856039f6b",
            ),
            (
                257,
                "00000010dfe76015c6165ff45c582047202005b77ca3207885229b9705c91dc8247ca3f0",
            ),
            (
                65535,
                "000000107f2b66447af5b00004c7b2d83af06b8579110a1c6248761d89c5904fba387afd",
            ),
            (
                65536,
                "000000100707fc14f32abc225e964deb24829768046c2e923866c2ffcac76e1a4d441edd",
            ),
        ],
    ),
    (
        "101112131415161718191a1b",
        AES256_GCM_OPENSSH,
        AES256_VECTOR_KEY,
        &[
            (
                0,
                "00000010758ef96f25a65bd76fd0adb8aadcccf681bb3e20232b6990cc701b9193b9f745",
            ),
            (
                1,
                "000000105ffdba8a96fa7f72f17af8f220c8a9c128acdaea17ba1c2ee39e53231cff8373",
            ),
            (
                2,
                "0000001042c04a468216be61ea2ce52a4ad72826d2996e303dafd0740cac39cb01a95c55",
            ),
            (
                228,
                "0000001069f17e484b8c3cfdd6e363c5ff9573c9dc245a55235c22bcd04bc7cb5c03d502",
            ),
            (
                229,
                "000000100f0059aef802d4000edac938e5205f379f2a099a611df9af644462035e5198af",
            ),
            (
                255,
                "00000010f869f8813b23761479d79f8d59ee27c493e58e32dab3b2b1cf052abc9181bf0f",
            ),
            (
                256,
                "00000010cc9b260d86d9e03becc46304edd68d4226aa7a894ff470a5d8bb61933466be4b",
            ),
            (
                257,
                "0000001063752d2ee174f72fb4e8b81ca4f309e76dcfac06b4ce456f82453e3f6f74e84f",
            ),
            (
                65535,
                "000000109008937bfbbcfcaf6ff29a0166ca05c943659456e839cca9c75bea82bc6bf207",
            ),
            (
                65536,
                "000000109a48cf373236e1d166f99793d1583c76f84424b0b099ca361ce63340ce00671d",
            ),
        ],
    ),
    (
        "0000000000000000fffffffe",
        AES128_GCM_OPENSSH,
        AES128_VECTOR_KEY,
        &[
            (
                0,
                "000000109efd86c3c04e1d252ba46ae04171fb8d462d6da32be656b3afd7b196d617dcc7",
            ),
            (
                1,
                "0000001049c28c8cecf83836632958dc063e632a331d32bc09d77f961e6ca6fd30b2f0ca",
            ),
            (
                2,
                "000000109c24274d700038155bab13c7145e3cf502f8a387e25fc3ebb0036ad5fdd7bde3",
            ),
            (
                3,
                "00000010c934f0ccc09611fe787e9941164a64146f33964e0deff5cc4e01de332c38f977",
            ),
            (
                4,
                "0000001032db2ca98238fc0c6c9c2a1a6da964a830f491e311db1bf45abed038ad702477",
            ),
            (
                255,
                "000000106e4b7b0a5d5b94a187847a33ef67f25d3f9f844c6dbd2b7716edf48c80a36705",
            ),
            (
                256,
                "0000001075888c20ed6efc037fabe855a88e2a601926463529556aeb470cd9659577ef0b",
            ),
        ],
    ),
    (
        "0000000000000000fffffffe",
        AES256_GCM_OPENSSH,
        AES256_VECTOR_KEY,
        &[
            (
                0,
                "0000001095969cb8bbc8e85db65f5b0885d8c658a48353d01a02d361be27970e0a1b2e91",
            ),
            (
                1,
                "00000010574ad412cbdb5788495d2fecbd69949589267902291a89496b444fc0aa97c946",
            ),
            (
                2,
                "00000010397b05045df2bdf641f63b3e1b92a228595663e398fb04cab9714a883d4514a8",
            ),
            (
                3,
                "000000109e3b10940532bc6704dac75d9f42cc4209ef9d70326f69138d5d5f37ea6e95c2",
            ),
            (
                4,
                "0000001032ca42aad0dc5c34d4b00ca28e53d6f6685a18bf926de9f24dcbe77aed24ab6f",
            ),
            (
                255,
                "000000105ee379c06b321260c274ef021456394c6aa2deeb2c3102057a254d2730dab4b3",
            ),
            (
                256,
                "00000010cbc2e950bd1717257b6e516982cd366bd56bdc9e87d341129833e560d372d4df",
            ),
        ],
    ),
];

#[test]
fn gcm_vectors_match_openssh_across_carries() -> Result<(), PacketProtectionError> {
    // Provenance, stated because getting this wrong is how the two previous
    // versions of this test came to assert constructions neither could refute.
    //
    // The bytes come from OpenSSL, driven through the exact call sequence in
    // OpenSSH's `cipher.c` for `aes128-gcm@openssh.com` and
    // `aes256-gcm@openssh.com`: `cipher_init` hands the derived IV to OpenSSL,
    // `cipher_crypt` advances the counter once per packet, and the four-octet
    // packet length goes in as AAD. Every vector was cross-checked against a
    // from-scratch AES-GCM, itself checked against the NIST GCM test vectors, so
    // the bytes are OpenSSL's and not this crate agreeing with itself.
    //
    // Which invocation counts, and why, is on `GCM_OPENSSH_VECTORS`. The short
    // version: vectors cross the carries where narrower counters would reuse or
    // miscompute a nonce. The SSH sequence numbers used below intentionally do
    // not identify the invocation count.
    //
    // A vector derived from a specification rather than from the peer is only as
    // good as the reading behind it: the two earlier versions of this test were
    // each computed from a different misreading of RFC 5647, and each passed.
    for (iv, cipher, key, cases) in GCM_OPENSSH_VECTORS {
        let iv = hex(iv);
        let key = hex(key);
        let suite = PacketSuite::new(cipher, None)?;
        let mut sender = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
        let mut receiver = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
        let mut packets_processed = 0_u64;
        for &(invocation, expected) in cases {
            while packets_processed < invocation {
                // The SSH sequence number deliberately does not track the GCM
                // invocation counter: KEX traffic can make them differ.
                let invocation =
                    u32::try_from(packets_processed).expect("test invocation fits in SSH sequence");
                let ssh_sequence = 0xa500_0000_u32.wrapping_add(invocation);
                let preceding = sender.seal(ssh_sequence, PAYLOAD, BODY_PADDING)?;
                assert_eq!(receiver.open(ssh_sequence, &preceding)?, PAYLOAD);
                packets_processed += 1;
            }
            let ssh_sequence = 0xdead_beef;
            let packet = sender.seal(ssh_sequence, PAYLOAD, BODY_PADDING)?;
            assert_eq!(
                packet,
                hex(expected),
                "{cipher} at invocation {invocation} did not match the OpenSSL bytes"
            );
            assert_eq!(&packet[..4], &[0, 0, 0, 16]);
            assert_eq!(packet.len(), 4 + 16 + 16);
            assert_eq!(receiver.open(ssh_sequence, &packet)?, PAYLOAD);
            packets_processed += 1;
        }
    }
    Ok(())
}

/// Distinct protected packets use distinct GCM nonces, even with repeated SSH
/// sequence numbers.
///
/// A one-octet counter emits the same nonce twice, which under AES-GCM leaks the
/// GHASH authentication key and permits tag forgery. This is the property the
/// carry-boundary vectors above pin numerically, asserted directly so the reason
/// is visible without recomputing a vector.
#[test]
fn gcm_nonce_advances_independently_of_ssh_sequence() -> Result<(), PacketProtectionError> {
    let iv = hex("101112131415161718191a1b");
    let key = hex("000102030405060708090a0b0c0d0e0f");
    let suite = PacketSuite::new(AES128_GCM_OPENSSH, None)?;
    let mut sender = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
    let mut sealed = Vec::new();
    for invocation in 0..=257_u32 {
        let packet = sender.seal(7, PAYLOAD, BODY_PADDING)?;
        if [0, 1, 227, 228, 229, 255, 256, 257].contains(&invocation) {
            sealed.push(packet);
        }
    }
    for (index, left) in sealed.iter().enumerate() {
        for right in &sealed[index + 1..] {
            assert_ne!(
                left, right,
                "two sequence numbers produced a byte-identical packet, so the same nonce"
            );
        }
    }
    Ok(())
}

#[test]
fn ctr_authentication_failure_does_not_commit_state() -> Result<(), PacketProtectionError> {
    for (cipher, integrity) in [
        (AES128_CTR, HMAC_SHA2_256),
        (AES256_CTR, HMAC_SHA2_512_ETM_OPENSSH),
    ] {
        let suite = PacketSuite::new(cipher, Some(integrity))?;
        let (mut sender, mut receiver) = protectors(suite, 0x31)?;
        let padding = padding_for(suite, PAYLOAD.len());
        let first = sender.seal(10, PAYLOAD, &padding)?;
        let mut damaged = first.clone();
        damaged[4] ^= 1;
        assert_eq!(
            receiver.open(10, &damaged),
            Err(PacketProtectionError::AuthenticationFailed)
        );
        assert_eq!(receiver.open(10, &first)?, PAYLOAD);
        let second = sender.seal(11, PAYLOAD, &padding)?;
        assert_eq!(receiver.open(11, &second)?, PAYLOAD);
    }
    Ok(())
}

#[test]
fn ctr_state_continues_and_rekey_is_the_only_explicit_reset() -> Result<(), PacketProtectionError> {
    let suite = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256_ETM_OPENSSH))?;
    let (mut sender, mut receiver) = protectors(suite, 0x42)?;
    let padding = padding_for(suite, PAYLOAD.len());
    let first = sender.seal(3, PAYLOAD, &padding)?;
    let second = sender.seal(4, PAYLOAD, &padding)?;
    let mut fresh_sender = PacketProtector::new(suite, material_for(suite, 0x42))?;
    let mut fresh_receiver = PacketProtector::new(suite, material_for(suite, 0x42))?;
    let fresh_first = fresh_sender.seal(3, PAYLOAD, &padding)?;
    assert_eq!(first, fresh_first);
    assert_eq!(receiver.open(3, &first)?, PAYLOAD);
    assert_eq!(receiver.open(4, &second)?, PAYLOAD);
    assert_eq!(fresh_receiver.open(3, &fresh_first)?, PAYLOAD);

    let mut same_sequence_sender = PacketProtector::new(suite, material_for(suite, 0x43))?;
    let mut same_sequence_receiver = PacketProtector::new(suite, material_for(suite, 0x43))?;
    let repeated_a = same_sequence_sender.seal(9, PAYLOAD, &padding)?;
    let repeated_b = same_sequence_sender.seal(9, PAYLOAD, &padding)?;
    assert_ne!(repeated_a, repeated_b);
    assert_eq!(same_sequence_receiver.open(9, &repeated_a)?, PAYLOAD);
    assert_eq!(same_sequence_receiver.open(9, &repeated_b)?, PAYLOAD);

    let new_suite = PacketSuite::new(AES256_CTR, Some(HMAC_SHA2_256))?;
    sender.rekey(new_suite, material_for(new_suite, 0x44))?;
    receiver.rekey(new_suite, material_for(new_suite, 0x44))?;
    assert_eq!(sender.suite(), new_suite);
    assert!(receiver.open(5, &first).is_err());
    let rekeyed = sender.seal(5, PAYLOAD, &[0x31; 4])?;
    assert_eq!(receiver.open(5, &rekeyed)?, PAYLOAD);
    Ok(())
}

#[test]
fn invalid_rekey_keeps_the_previous_context() -> Result<(), PacketProtectionError> {
    let suite = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?;
    let (mut sender, mut receiver) = protectors(suite, 0x51)?;
    let packet = sender.seal(0, PAYLOAD, EAM_PADDING)?;
    let replacement = PacketSuite::new(AES256_GCM_OPENSSH, None)?;
    assert_eq!(
        sender.rekey(replacement, PacketKeyMaterial::gcm(&[0; 11], &[0; 16])),
        Err(PacketProtectionError::InvalidKeyMaterial)
    );
    assert_eq!(sender.suite(), suite);
    assert_eq!(receiver.open(0, &packet)?, PAYLOAD);
    Ok(())
}

#[test]
fn gcm_rejects_length_nonce_ciphertext_and_tag_changes() -> Result<(), PacketProtectionError> {
    let suite = PacketSuite::new(AES128_GCM_OPENSSH, None)?;
    let iv = hex("aabbccddeeff001122334455");
    let key = hex("000102030405060708090a0b0c0d0e0f");
    let mut sender = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
    let mut receiver = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
    let packet = sender.seal(100, PAYLOAD, BODY_PADDING)?;

    let mut length_change = packet.clone();
    length_change[3] ^= 1;
    assert!(receiver.open(100, &length_change).is_err());
    // RFC 5647's GCM tag binds the clear packet length, not the SSH sequence
    // number. Supplying a different sequence number must not change its nonce.
    assert_eq!(receiver.open(101, &packet)?, PAYLOAD);
    let mut receiver = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
    let mut ciphertext_change = packet.clone();
    ciphertext_change[8] ^= 1;
    assert_eq!(
        receiver.open(100, &ciphertext_change),
        Err(PacketProtectionError::AuthenticationFailed)
    );
    let mut tag_change = packet.clone();
    let last = tag_change
        .len()
        .checked_sub(1)
        .ok_or(PacketProtectionError::InvalidPacket)?;
    tag_change[last] ^= 1;
    assert_eq!(
        receiver.open(100, &tag_change),
        Err(PacketProtectionError::AuthenticationFailed)
    );
    assert_eq!(receiver.open(100, &packet)?, PAYLOAD);
    Ok(())
}

#[test]
fn gcm_is_deterministic_on_a_fresh_protector_and_rekey_replaces_its_context()
-> Result<(), PacketProtectionError> {
    let suite = PacketSuite::new(AES256_GCM_OPENSSH, None)?;
    let iv = hex("aabbccddeeff001122334455");
    let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let mut first = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
    let mut second = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
    let first_packet = first.seal(17, PAYLOAD, BODY_PADDING)?;
    let second_packet = second.seal(17, PAYLOAD, BODY_PADDING)?;
    assert_eq!(first_packet, second_packet);

    let mut failed_seal = PacketProtector::new(suite, PacketKeyMaterial::gcm(&iv, &key))?;
    assert_eq!(
        failed_seal.seal(17, PAYLOAD, &[0; 3]),
        Err(PacketProtectionError::InvalidPadding)
    );
    assert_eq!(
        failed_seal.seal(999, PAYLOAD, BODY_PADDING)?,
        first_packet,
        "a rejected seal must not consume an invocation counter"
    );

    let new_key = hex("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100");
    first.rekey(suite, PacketKeyMaterial::gcm(&iv, &new_key))?;
    second.rekey(suite, PacketKeyMaterial::gcm(&iv, &new_key))?;
    let new_packet = first.seal(17, PAYLOAD, BODY_PADDING)?;
    assert_ne!(new_packet, first_packet);
    assert_eq!(second.open(17, &new_packet)?, PAYLOAD);
    Ok(())
}

#[test]
fn malformed_lengths_alignment_padding_and_truncation_are_rejected()
-> Result<(), PacketProtectionError> {
    let encrypt_then_mac = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?;
    let encrypt_then_mac_etm = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256_ETM_OPENSSH))?;
    let gcm = PacketSuite::new(AES128_GCM_OPENSSH, None)?;
    let mut encrypt_mac_sender =
        PacketProtector::new(encrypt_then_mac, material_for(encrypt_then_mac, 0x61))?;
    let mut etm_sender = PacketProtector::new(
        encrypt_then_mac_etm,
        material_for(encrypt_then_mac_etm, 0x62),
    )?;
    let mut gcm_sender = PacketProtector::new(gcm, material_for(gcm, 0x63))?;

    assert_eq!(
        encrypt_mac_sender.seal(0, PAYLOAD, &[0; 3]),
        Err(PacketProtectionError::InvalidPadding)
    );
    assert_eq!(
        encrypt_mac_sender.seal(0, b"x", &[0; 4]),
        Err(PacketProtectionError::InvalidAlignment)
    );
    assert_eq!(
        etm_sender.seal(0, b"x", &[0; 4]),
        Err(PacketProtectionError::InvalidAlignment)
    );
    assert_eq!(
        gcm_sender.seal(0, b"x", &[0; 4]),
        Err(PacketProtectionError::InvalidAlignment)
    );
    assert_eq!(
        encrypt_mac_sender.seal(0, PAYLOAD, &[0; 256]),
        Err(PacketProtectionError::InvalidPadding)
    );
    assert_eq!(
        encrypt_mac_sender.seal(0, &vec![0; MAX_PACKET_CONTENT], &[0; 4]),
        Err(PacketProtectionError::LimitExceeded)
    );

    let encrypt_mac_packet = encrypt_mac_sender.seal(0, PAYLOAD, EAM_PADDING)?;
    let etm_packet = etm_sender.seal(0, PAYLOAD, BODY_PADDING)?;
    let gcm_packet = gcm_sender.seal(0, PAYLOAD, BODY_PADDING)?;
    for packet in [&etm_packet, &gcm_packet] {
        let truncated = packet
            .get(..packet.len().saturating_sub(1))
            .ok_or(PacketProtectionError::Truncated)?;
        let mut receiver = PacketProtector::new(
            if packet.len() == etm_packet.len() {
                encrypt_then_mac_etm
            } else {
                gcm
            },
            material_for(
                if packet.len() == etm_packet.len() {
                    encrypt_then_mac_etm
                } else {
                    gcm
                },
                0x64,
            ),
        )?;
        assert_eq!(
            receiver.open(0, truncated),
            Err(PacketProtectionError::Truncated)
        );
        let mut extra = packet.clone();
        extra.push(0);
        assert_eq!(
            receiver.open(0, &extra),
            Err(PacketProtectionError::InvalidPacket)
        );
    }
    assert!(encrypt_mac_packet.len() > 16);
    Ok(())
}

#[test]
fn invalid_key_material_is_rejected_without_editing_kex() -> Result<(), PacketProtectionError> {
    let ctr = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?;
    assert_eq!(
        PacketProtector::new(ctr, PacketKeyMaterial::hmac(&[0; 15], &[0; 16], &[0; 32])).err(),
        Some(PacketProtectionError::InvalidKeyMaterial)
    );
    assert_eq!(
        PacketProtector::new(ctr, PacketKeyMaterial::hmac(&[0; 16], &[0; 15], &[0; 32])).err(),
        Some(PacketProtectionError::InvalidKeyMaterial)
    );
    assert_eq!(
        PacketProtector::new(ctr, PacketKeyMaterial::hmac(&[0; 16], &[0; 16], &[0; 31])).err(),
        Some(PacketProtectionError::InvalidKeyMaterial)
    );
    assert_eq!(
        PacketProtector::new(ctr, PacketKeyMaterial::new(&[0; 16], &[0; 16], None)).err(),
        Some(PacketProtectionError::InvalidKeyMaterial)
    );

    let gcm = PacketSuite::new(AES256_GCM_OPENSSH, None)?;
    assert_eq!(
        PacketProtector::new(gcm, PacketKeyMaterial::gcm(&[0; 11], &[0; 32])).err(),
        Some(PacketProtectionError::InvalidKeyMaterial)
    );
    assert_eq!(
        PacketProtector::new(
            gcm,
            PacketKeyMaterial::new(&[0; 12], &[0; 32], Some(&[0; 32]))
        )
        .err(),
        Some(PacketProtectionError::InvalidKeyMaterial)
    );
    assert_eq!(
        PacketProtector::new(gcm, PacketKeyMaterial::gcm(&[0; 12], &[0; 31])).err(),
        Some(PacketProtectionError::InvalidKeyMaterial)
    );
    Ok(())
}

#[test]
fn authenticated_eam_length_and_padding_are_checked_before_state_commit()
-> Result<(), PacketProtectionError> {
    let suite = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?;
    let iv = [0x11_u8; 16];
    let key = [0x22_u8; 16];
    let mac_key = [0x33_u8; 32];
    let mut receiver = PacketProtector::new(suite, PacketKeyMaterial::hmac(&iv, &key, &mac_key))?;

    let mut short_padding_body = vec![3_u8];
    short_padding_body.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    short_padding_body.extend_from_slice(&[0, 0, 0]);
    let short_padding = authenticated_eam_packet(&key, &iv, &mac_key, 0, &short_padding_body);
    assert_eq!(
        receiver.open(0, &short_padding),
        Err(PacketProtectionError::InvalidPadding)
    );

    let mut inconsistent_body = vec![4_u8];
    inconsistent_body.extend_from_slice(&[0x55; 23]);
    inconsistent_body.extend_from_slice(&[0x66; 4]);
    let inconsistent_length =
        authenticated_eam_packet_with_length(&key, &iv, &mac_key, 0, 12, &inconsistent_body);
    assert_eq!(
        receiver.open(0, &inconsistent_length),
        Err(PacketProtectionError::InvalidPacket)
    );

    let mut sender = PacketProtector::new(suite, PacketKeyMaterial::hmac(&iv, &key, &mac_key))?;
    let valid = sender.seal(0, PAYLOAD, EAM_PADDING)?;
    assert_eq!(receiver.open(0, &valid)?, PAYLOAD);
    Ok(())
}

#[test]
fn raw_key_material_can_be_fed_from_the_completed_kex_type() -> Result<(), PacketProtectionError> {
    let derived = DerivedKeys {
        iv_client_to_server: vec![0x11; 16].into(),
        iv_server_to_client: vec![0x22; 16].into(),
        encryption_key_client_to_server: vec![0x33; 16].into(),
        encryption_key_server_to_client: vec![0x44; 32].into(),
        integrity_key_client_to_server: vec![0x55; 32].into(),
        integrity_key_server_to_client: vec![0x66; 64].into(),
    };
    let suite = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?;
    let mut sender = PacketProtector::new(
        suite,
        PacketKeyMaterial::new(
            &derived.iv_client_to_server,
            &derived.encryption_key_client_to_server,
            Some(&derived.integrity_key_client_to_server),
        ),
    )?;
    let mut receiver = PacketProtector::new(
        suite,
        PacketKeyMaterial::new(
            &derived.iv_client_to_server,
            &derived.encryption_key_client_to_server,
            Some(&derived.integrity_key_client_to_server),
        ),
    )?;
    let packet = sender.seal(0, PAYLOAD, EAM_PADDING)?;
    assert_eq!(receiver.open(0, &packet)?, PAYLOAD);
    Ok(())
}

/// All suites encrypt the clear packet in place and hand on its ciphertext.
/// The intermediate payload copy must still be wiped before it is released.
#[cfg(feature = "compression")]
#[test]
fn a_seal_wipes_every_plaintext_buffer_it_made() -> Result<(), Box<dyn std::error::Error>> {
    const SECRET: &[u8] = b"hunter2";

    // A record left by an earlier test on this thread would make the assertions
    // below unfalsifiable, so each lane starts from none.
    assert_eq!(take_plaintext_drop(PlaintextSlot::SealInput), None);
    assert_eq!(take_plaintext_drop(PlaintextSlot::ClearPacket), None);
    let chacha = PacketSuite::new(ENCRYPTION_CHACHA20_POLY1305_OPENSSH, None)?;
    // Not `protectors`, which derives its key and IV sizes from the suite name
    // and gets both wrong for the 64-byte key and 8-byte IV this suite takes.
    let chacha_key = [0x41_u8; 64];
    let chacha_material = || PacketKeyMaterial::new(&[0_u8; 8], &chacha_key, None);
    let mut sender = PacketProtector::new(chacha, chacha_material())?;
    let padding = chacha_padding(chacha, SECRET.len());
    let sealed = sender.seal(SEQUENCE, SECRET, &padding)?;
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::ClearPacket),
        Some(PlaintextDrop::HandedOn),
        "the in-place ChaCha seal hands on ciphertext, not discarded plaintext"
    );
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::SealInput),
        Some(PlaintextDrop::Wiped),
        "the copy the seal worked from must be wiped"
    );
    // The bytes that went to the wire are ciphertext, so this lane also shows
    // the wipe is not applied to them.
    assert!(sealed.windows(SECRET.len()).all(|window| window != SECRET));

    for (suite, integrity) in [
        (
            PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?,
            AES128_CTR,
        ),
        (
            PacketSuite::new(AES128_GCM_OPENSSH, None)?,
            AES128_GCM_OPENSSH,
        ),
    ] {
        assert_eq!(take_plaintext_drop(PlaintextSlot::SealInput), None);
        assert_eq!(take_plaintext_drop(PlaintextSlot::ClearPacket), None);
        let (mut sender, mut receiver) = protectors(suite, 0x42)?;
        let padding = padding_for(suite, SECRET.len());
        let packet = sender.seal(SEQUENCE, SECRET, &padding)?;
        assert_eq!(
            receiver.open(SEQUENCE, &packet)?,
            SECRET,
            "{integrity} must still round trip"
        );
        assert_eq!(
            take_plaintext_drop(PlaintextSlot::ClearPacket),
            Some(PlaintextDrop::HandedOn),
            "{integrity} encrypts in place, so its clear packet is the sealed \
             packet and must not be wiped"
        );
        assert_eq!(
            take_plaintext_drop(PlaintextSlot::SealInput),
            Some(PlaintextDrop::Wiped),
            "{integrity}: the copy the seal worked from must be wiped"
        );
    }

    // The zlib branch replaces the caller's bytes with a compressed copy, which
    // is a different allocation on a different path. It is taken here so the
    // wipe this assertion is about is the one on that path, rather than the
    // no-compression copy the lanes above drive.
    assert_eq!(take_plaintext_drop(PlaintextSlot::SealInput), None);
    let suite = PacketSuite::new(AES256_GCM_OPENSSH, None)?;
    let zlib_key = [0x45_u8; 32];
    let mut sender = PacketProtector::new_with_compression(
        suite,
        PacketKeyMaterial::gcm(&[0x56_u8; 12], &zlib_key),
        CompressionAlgorithm::Zlib,
    )?;
    let packet = sender.seal(SEQUENCE, SECRET, &[0x11; 8])?;
    assert!(packet.windows(SECRET.len()).all(|window| window != SECRET));
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::SealInput),
        Some(PlaintextDrop::Wiped),
        "the compressed copy a zlib seal works from must be wiped"
    );
    Ok(())
}

/// A seal that fails after it has taken a plaintext copy wipes that copy.
///
/// An error path is the one place a `?` releases a buffer that is still in the
/// clear. The CTR case below has already assembled the clear packet and is
/// refused by `validate_ctr_range` for an IV at the top of the range; the zlib
/// case has already compressed the payload and is refused by
/// `padding_for_payload` for an empty padding pattern.
#[cfg(feature = "compression")]
#[test]
fn a_seal_that_fails_midway_wipes_the_plaintext_it_built() -> Result<(), Box<dyn std::error::Error>>
{
    let suite = PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?;
    let key = vec![0x51_u8; 16];
    let integrity_key = vec![0x52_u8; 32];
    let mut protector = PacketProtector::new(
        suite,
        PacketKeyMaterial::new(&[0xff_u8; 16], &key, Some(&integrity_key)),
    )?;
    // More than one AES block, so the range check has a second block to add to
    // a counter that is already at the top of the range. One block adds zero.
    let body = [b'p'; 40];
    let padding = padding_for(suite, body.len());

    assert_eq!(take_plaintext_drop(PlaintextSlot::ClearPacket), None);
    assert!(matches!(
        protector.seal(SEQUENCE, &body, &padding),
        Err(PacketProtectionError::CounterExhausted)
    ));
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::ClearPacket),
        Some(PlaintextDrop::Wiped),
        "a failed seal must not release the clear packet it built"
    );
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::SealInput),
        Some(PlaintextDrop::Wiped),
        "a failed seal must not release the copy it worked from"
    );

    // The zlib branch, where the fallible call sits *after* the payload has been
    // copied. An empty padding pattern is refused by `padding_for_payload`,
    // which runs after `compress_payload` has already produced a copy of the
    // caller's bytes: the one place a `Vec` held across a `?` would have been
    // released in the clear. The no-compression branch has no such call — its
    // framing check is inside `build_clear_packet`, downstream of the wrap.
    let suite = PacketSuite::new(AES256_GCM_OPENSSH, None)?;
    let mut protector = PacketProtector::new_with_compression(
        suite,
        PacketKeyMaterial::gcm(&[0x57_u8; 12], &[0x58_u8; 32]),
        CompressionAlgorithm::Zlib,
    )?;
    assert_eq!(take_plaintext_drop(PlaintextSlot::SealInput), None);
    assert!(matches!(
        protector.seal(SEQUENCE, PAYLOAD, &[]),
        Err(PacketProtectionError::InvalidCompression)
    ));
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::SealInput),
        Some(PlaintextDrop::Wiped),
        "a zlib seal that fails after compressing must wipe the compressed copy"
    );
    Ok(())
}

/// The witness cannot be satisfied by a buffer that had nothing to destroy.
///
/// Every other wipe test would also pass against a destructor that reported a
/// wipe for a buffer it never changed, if that buffer happened to be all zeroes
/// to begin with. This drives the three cases directly, per slot: an empty
/// buffer, a non-empty all-zero buffer, and a buffer with one live byte. Only
/// the third may be reported, and the first two must leave the slot as they
/// found it.
#[test]
fn a_buffer_with_nothing_to_destroy_cannot_be_reported_as_wiped() {
    for slot in [
        PlaintextSlot::AuthRequest,
        PlaintextSlot::SealInput,
        PlaintextSlot::ClearPacket,
        PlaintextSlot::PendingPayload,
    ] {
        let _ = take_plaintext_drop(slot);
        drop(PlaintextBytes::new(slot, Vec::new()));
        assert_eq!(
            take_plaintext_drop(slot),
            None,
            "{slot:?}: an empty buffer must leave no record"
        );

        let _ = take_plaintext_drop(slot);
        drop(PlaintextBytes::new(slot, vec![0_u8; 64]));
        assert_eq!(
            take_plaintext_drop(slot),
            None,
            "{slot:?}: an all-zero buffer must not read as a wipe"
        );

        let _ = take_plaintext_drop(slot);
        let mut live = vec![0_u8; 64];
        live[17] = 0xa5;
        drop(PlaintextBytes::new(slot, live));
        assert_eq!(
            take_plaintext_drop(slot),
            Some(PlaintextDrop::Wiped),
            "{slot:?}: a buffer with a live byte must report the wipe"
        );

        // The last case is the one the other tests depend on, so it is stated
        // here as well: a buffer whose wipe is skipped has to be distinguishable
        // from one that was wiped, not merely absent.
        let _ = take_plaintext_drop(slot);
        let mut unwiped = PlaintextBytes::new(slot, vec![0_u8; 64]);
        unwiped.as_mut_slice()[17] = 0xa5;
        std::mem::forget(unwiped);
        assert_eq!(
            take_plaintext_drop(slot),
            None,
            "{slot:?}: a leaked buffer must leave no record rather than a wipe"
        );
    }
}

fn protectors(
    suite: PacketSuite,
    seed: u8,
) -> Result<(PacketProtector, PacketProtector), PacketProtectionError> {
    Ok((
        PacketProtector::new(suite, material_for(suite, seed))?,
        PacketProtector::new(suite, material_for(suite, seed))?,
    ))
}

fn material_for(suite: PacketSuite, seed: u8) -> PacketKeyMaterial {
    let key_size = if suite.encryption_name().contains("256") {
        32
    } else {
        16
    };
    let iv_size = if suite.integrity_name().is_none() {
        12
    } else {
        16
    };
    let key = vec![seed; key_size];
    let iv = vec![seed.wrapping_add(1); iv_size];
    let integrity = suite.integrity_name().map(|name| {
        let size = if name.contains("sha2-512") { 64 } else { 32 };
        vec![seed.wrapping_add(2); size]
    });
    PacketKeyMaterial::new(&iv, &key, integrity.as_deref())
}

/// Padding for one payload, taken from the crate's own alignment rule.
///
/// These used to be copies of the arithmetic, one of them keyed off the
/// integrity name string and another keyed off a bare `body_is_aligned` flag.
/// A copy is not a derivation: it agrees with itself and disagrees with the
/// code the moment either one changes.
fn chacha_padding(suite: PacketSuite, payload_size: usize) -> Vec<u8> {
    vec![0xa5; padding_length(suite, payload_size)]
}

fn padding_for(suite: PacketSuite, payload_size: usize) -> Vec<u8> {
    vec![0xa5; padding_length(suite, payload_size)]
}

fn padding_length(suite: PacketSuite, payload_size: usize) -> usize {
    PacketAlignment::for_suite(suite)
        .padding_length(payload_size)
        .expect("alignment rule must produce a padding length")
}

/// The block-alignment rule, pinned per suite against OpenSSH's source.
///
/// The two numbers per case come from OpenSSH 10.5p1. `block_size` is the
/// second field of `static const struct sshcipher ciphers[]` in `cipher.c`
/// (field order `name, block_size, key_len, iv_len, auth_len, flags`), copied
/// into the key context by `kex.c` line 821,
/// `enc->block_size = cipher_blocksize(enc->cipher);`:
///
/// ```text
/// { "aes128-gcm@openssh.com",       16, 16, 12, 16, 0, EVP_aes_128_gcm },
/// { "chacha20-poly1305@openssh.com", 8, 64, 0, 16, CFLAG_CHACHAPOLY, NULL },
/// ```
///
/// `aligns_packet_length` is OpenSSH's `aadlen != 0` case, from `packet.c` line
/// 1244 -- `aadlen = (mac && mac->enabled && mac->etm) || authlen ? 4 : 0` --
/// read back on the receive side at `packet.c` lines 1702-1711, where
/// `need = state->packlen` when `aadlen` is set and
/// `need = 4 + state->packlen - block_size` when it is not, and the packet is
/// rejected unless `need % block_size == 0`.
///
/// Pinning it as a table means a later change to the rule has to change this
/// test too. That is the whole reason the rule is a function of
/// `(suite, payload_len)` and not four separate pieces of arithmetic.
#[test]
fn block_alignment_is_pinned_per_suite_against_openssh() -> Result<(), PacketProtectionError> {
    let cases: [(&str, PacketSuite, usize, bool); 7] = [
        (
            "chacha20-poly1305@openssh.com",
            PacketSuite::new(ENCRYPTION_CHACHA20_POLY1305_OPENSSH, None)?,
            8,
            true,
        ),
        (
            "aes128-gcm@openssh.com",
            PacketSuite::new(AES128_GCM_OPENSSH, None)?,
            16,
            true,
        ),
        (
            "aes256-gcm@openssh.com",
            PacketSuite::new(AES256_GCM_OPENSSH, None)?,
            16,
            true,
        ),
        (
            "aes128-ctr + hmac-sha2-256-etm@openssh.com",
            PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256_ETM_OPENSSH))?,
            16,
            true,
        ),
        (
            "aes256-ctr + hmac-sha2-512-etm@openssh.com",
            PacketSuite::new(AES256_CTR, Some(HMAC_SHA2_512_ETM_OPENSSH))?,
            16,
            true,
        ),
        (
            "aes128-ctr + hmac-sha2-256",
            PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?,
            16,
            false,
        ),
        (
            "aes256-ctr + hmac-sha2-512",
            PacketSuite::new(AES256_CTR, Some(HMAC_SHA2_512))?,
            16,
            false,
        ),
    ];

    for (name, suite, block_size, aligns_packet_length) in cases {
        let alignment = PacketAlignment::for_suite(suite);
        assert_eq!(alignment.block_size(), block_size, "block size for {name}");
        assert_eq!(
            alignment.aligns_packet_length(),
            aligns_packet_length,
            "which length is aligned, for {name}"
        );
        assert_eq!(
            alignment.header_length(),
            if aligns_packet_length { 1 } else { 5 },
            "framing header counted in the alignment, for {name}"
        );

        for payload_length in 0..96_usize {
            let packet_length = aligned_packet_length(&alignment, payload_length, name)?;
            let aligned = if aligns_packet_length {
                packet_length
            } else {
                4 + packet_length
            };
            assert_eq!(
                aligned % block_size,
                0,
                "{name} does not land on its block boundary"
            );
            // The padding is also the smallest legal one, which is what makes
            // the rule a bijection rather than merely a valid choice.
            let shorter = alignment.padding_length(payload_length)? - 4;
            if shorter >= 4 {
                let shorter_packet_length = 1 + payload_length + shorter;
                assert!(
                    alignment
                        .validate_packet_length(shorter_packet_length)
                        .is_err(),
                    "{name} must not leave a shorter legal padding for {payload_length}"
                );
            }
        }
    }
    Ok(())
}

/// The `packet_length` the rule produces for one payload, checked against it.
fn aligned_packet_length(
    alignment: &PacketAlignment,
    payload_length: usize,
    name: &str,
) -> Result<usize, PacketProtectionError> {
    let padding = alignment.padding_length(payload_length)?;
    assert!(padding >= 4, "OpenSSH requires at least four, for {name}");
    let packet_length = 1_usize
        .checked_add(payload_length)
        .and_then(|size| size.checked_add(padding))
        .ok_or(PacketProtectionError::LimitExceeded)?;
    alignment
        .validate_packet_length(packet_length)
        .map_err(|_error| PacketProtectionError::InvalidAlignment)?;
    Ok(packet_length)
}

/// The two suites that are not negotiated: the pre-NEWKEYS stream, and the rule
/// reached from its halves rather than from a suite.
#[test]
fn unprotected_and_explicit_alignments_follow_the_same_rule() -> Result<(), PacketProtectionError> {
    // The pre-NEWKEYS stream is the same rule with no key context: `packet.c`
    // line 1243 falls back to `block_size = 8` and line 1244 leaves `aadlen` at
    // zero, so it is the encrypt-and-MAC branch on an eight-byte block.
    let unprotected = PacketAlignment::UNPROTECTED;
    assert_eq!(unprotected.block_size(), 8);
    assert!(!unprotected.aligns_packet_length());
    assert_eq!(unprotected.header_length(), 5);
    // `packet_length` is `1 + payload + padding` and `4 + packet_length` must
    // be a multiple of eight, with at least four bytes of padding.
    assert_eq!(unprotected.padding_length(0)?, 11);
    assert_eq!(unprotected.padding_length(1)?, 10);
    assert_eq!(unprotected.padding_length(2)?, 9);
    assert_eq!(unprotected.padding_length(3)?, 8);
    assert_eq!(
        unprotected.padding_pattern(2, &[0xa5, 0x5a])?,
        vec![0xa5, 0x5a, 0xa5, 0x5a, 0xa5, 0x5a, 0xa5, 0x5a, 0xa5]
    );
    assert_eq!(
        unprotected.padding_pattern(2, &[]),
        Err(AlignmentError::EmptyPattern)
    );

    // `new` is the same rule from its two halves, which is how the public
    // `compression::padding_for_payload` reaches it.
    for block_size in [8_usize, 16] {
        for aligns_packet_length in [true, false] {
            let alignment = PacketAlignment::new(block_size, aligns_packet_length);
            let packet_length = 8 + alignment.padding_length(7)?;
            alignment.validate_packet_length(packet_length)?;
            let aligned = if aligns_packet_length {
                packet_length
            } else {
                4 + packet_length
            };
            assert_eq!(aligned % block_size, 0);
        }
    }
    assert_eq!(PacketAlignment::new(16, false).header_length(), 5);
    assert_eq!(PacketAlignment::new(16, true).header_length(), 1);
    Ok(())
}

fn authenticated_eam_packet(
    key: &[u8; 16],
    iv: &[u8; 16],
    mac_key: &[u8; 32],
    sequence: u32,
    body: &[u8],
) -> Vec<u8> {
    let length = u32::try_from(body.len()).expect("test body fits a packet length");
    authenticated_eam_packet_with_length(key, iv, mac_key, sequence, length, body)
}

fn authenticated_eam_packet_with_length(
    key: &[u8; 16],
    iv: &[u8; 16],
    mac_key: &[u8; 32],
    sequence: u32,
    packet_length: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut clear = Vec::with_capacity(4 + body.len() + 32);
    clear.extend_from_slice(&packet_length.to_be_bytes());
    clear.extend_from_slice(body);
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(mac_key)
        .expect("test HMAC key is valid");
    mac.update(&sequence.to_be_bytes());
    mac.update(&clear);
    let tag = mac.finalize();
    let mut stream = ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, iv)
        .expect("test CTR key and IV are valid");
    stream.apply_keystream(&mut clear);
    clear.extend_from_slice(tag.as_bytes());
    clear
}

fn hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0, "hex input must have even length");
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex input must be ASCII");
            u8::from_str_radix(text, 16).expect("hex input must be hexadecimal")
        })
        .collect()
}
