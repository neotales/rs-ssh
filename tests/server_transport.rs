// `missing_docs` is a workspace lint aimed at the published API. An integration
// test binary has no public API to document, so the lint firing here is noise
// rather than a finding, and leaving it in makes the real count on the library
// unreadable. Scoped to this file: an undocumented public item in the crate is
// still reported.
#![allow(missing_docs, unreachable_pub)]

pub use neotales_ssh::MAX_PACKET_CONTENT;

type KexInitConstructor = (&'static str, fn([u8; 16]) -> KexInit);

#[path = "../src/msg/mod.rs"]
mod msg;

#[allow(dead_code, unused_imports)]
#[path = "../src/kex/mod.rs"]
mod kex;

#[allow(dead_code, unused_imports)]
#[path = "../src/cipher.rs"]
mod cipher;

#[allow(dead_code, unused_imports)]
#[path = "../src/sequence.rs"]
mod sequence;

#[allow(dead_code, unused_imports)]
#[path = "../src/hostkey.rs"]
mod hostkey;

#[path = "../src/security_key.rs"]
#[allow(dead_code)]
mod security_key;

#[allow(dead_code, unused_imports)]
#[path = "../src/transport.rs"]
mod transport;

#[allow(dead_code, unused_imports)]
#[path = "../src/client/mod.rs"]
mod client;

#[allow(dead_code, unused_imports)]
#[path = "../src/server/mod.rs"]
mod server;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::io::{self, Cursor, Read, Write};
use std::rc::Rc;

use crate::client::{ClientConfig, HandshakeError as ClientHandshakeError};
use cipher::{
    PacketKeyMaterial, PacketProtector, PacketSuite, PlaintextDrop, PlaintextSlot,
    take_plaintext_drop,
};
use hostkey::{Ed25519PublicKey, Ed25519Signer, verify_host_key_signature};
use kex::mlkem768_x25519::ClientKex as MlKemClientKex;
use kex::{Curve25519, DerivationLengths, DerivedKeys, KexContext, KeyExchange, derive_keys};
use msg::kexinit::{
    AES128_CTR, AES128_GCM_OPENSSH, AES256_CTR, AES256_GCM_OPENSSH, COMPRESSION_NONE,
    CURVE25519_SHA256, CURVE25519_SHA256_LIBSSH, ECDH_SHA2_NISTP256,
    ENCRYPTION_CHACHA20_POLY1305_OPENSSH, HMAC_SHA2_256, HMAC_SHA2_256_ETM_OPENSSH, HMAC_SHA2_512,
    HMAC_SHA2_512_ETM_OPENSSH, HOST_KEY_SSH_ED25519, KEX_DIFFIE_HELLMAN_GROUP16_SHA512,
    KEX_MLKEM768X25519_SHA256, KEX_STRICT_C_V00_OPENSSH, KexInit,
};
use neotales_ssh::build_packet_default;
use neotales_ssh::compression::CompressionAlgorithm;
use neotales_ssh::keepalive::TransportPing;
use sequence::SequenceState;
use server::{
    HandshakeError, IdentificationError, ServerConfig, ServerHandshake, ServerTransport,
    ServerTransportError, TransportError,
};

const CLIENT_PAYLOAD: &[u8] = &[5, 0, 0, 0, 4, b'a', b'u', b't', b'h'];
const SERVER_PAYLOAD: &[u8] = &[52];

#[test]
fn client_and_server_complete_a_strict_handshake_and_exchange_auth_packets()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(11);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer).with_server_version("SSH-2.0-neotales-ssh_test");
    let (mut client_stream, server_stream, client_to_server) = duplex_pair();
    let server_stream_for_handshake = server_stream.clone();
    let server_handshake = Rc::new(RefCell::new(None));
    let server_error = Rc::new(RefCell::new(None));
    let server_handshake_for_callback = Rc::clone(&server_handshake);
    let server_error_for_callback = Rc::clone(&server_error);
    let client_to_server_for_callback = Rc::clone(&client_to_server);
    let config_for_callback = &config;
    let driver: Driver<'_> = Rc::new(RefCell::new(move || {
        advance_server(
            config_for_callback,
            server_stream_for_handshake.clone(),
            &server_handshake_for_callback,
            &server_error_for_callback,
            &client_to_server_for_callback,
        );
    }));
    client_stream.set_driver(driver);

    let mut client = ClientConfig::new().connect(client_stream, |key| {
        assert_eq!(key, &expected_key);
        Ok::<(), Infallible>(())
    })?;
    let mut server = server_handshake
        .borrow_mut()
        .take()
        .ok_or("server handshake did not complete")?
        .into_transport()?;

    assert!(!server.is_authenticated());
    assert!(server.is_unauthenticated());
    assert!(client.is_established());
    assert!(server.is_established());
    assert!(client.strict_kex());
    assert!(server.strict_kex());
    assert_eq!(client.session_id(), server.session_id());
    assert_eq!(client.inbound_sequence(), 0);
    assert_eq!(client.outbound_sequence(), 0);
    assert_eq!(server.inbound_sequence(), 0);
    assert_eq!(server.outbound_sequence(), 0);

    client.write_payload(CLIENT_PAYLOAD)?;
    assert_eq!(server.read_auth_packet()?, CLIENT_PAYLOAD);
    server.write_payload(SERVER_PAYLOAD)?;
    assert_eq!(client.read_payload()?, SERVER_PAYLOAD);
    assert_eq!(client.inbound_sequence(), 1);
    assert_eq!(client.outbound_sequence(), 1);
    assert_eq!(server.inbound_sequence(), 1);
    assert_eq!(server.outbound_sequence(), 1);

    if let Some(error) = server_error.borrow_mut().take() {
        return Err(Box::new(error));
    }
    Ok(())
}

fn public_rekey(algorithm: &str) -> Result<(), Box<dyn std::error::Error>> {
    for strict in [false, true] {
        public_rekey_mode(algorithm, strict)?;
    }
    Ok(())
}

fn public_rekey_mode(algorithm: &str, strict: bool) -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    let config = ServerConfig::new(signer(49));
    let mut server_proposal = config.kexinit().clone();
    server_proposal.kex_algorithms = vec![algorithm.to_owned()];
    let mut client_proposal = client::ClientConfig::new().kexinit().clone();
    client_proposal.kex_algorithms = vec![algorithm.to_owned()];
    if strict {
        server_proposal
            .kex_algorithms
            .push("kex-strict-s-v00@openssh.com".to_owned());
        client_proposal
            .kex_algorithms
            .push("kex-strict-c-v00@openssh.com".to_owned());
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || -> Result<Vec<u8>, String> {
        let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        let mut transport = config
            .with_kexinit(server_proposal)
            .accept(stream)
            .map_err(|e| e.to_string())?;
        let sid = transport.session_id().to_vec();
        transport.write_payload(&[52]).map_err(|e| e.to_string())?;
        transport.mark_authenticated();
        // Simultaneous initiation, then client-only and server-only initiation.
        for round in 0..3 {
            if round != 1 {
                transport.rekey().map_err(|e| e.to_string())?;
            }
            if round == 2 {
                transport
                    .write_payload(&[94, 2])
                    .map_err(|e| e.to_string())?;
            }
            if transport.session_id() != sid {
                return Err("session identity changed".to_owned());
            }
            if transport.read_payload().map_err(|e| e.to_string())? != [94, 1] {
                return Err("bad request".to_owned());
            }
            if round != 2 {
                transport
                    .write_payload(&[94, 2])
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(sid)
    });
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut transport = client::ClientConfig::with_kexinit(client_proposal)
        .connect(stream, |_| Ok::<(), ()>(()))?;
    let sid = transport.session_id().to_vec();
    assert_eq!(transport.read_payload()?, [52]);
    transport.authenticated = true;
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        for round in 0..3 {
            if round != 2 {
                transport.rekey()?;
            }
            if round == 2 {
                assert_eq!(transport.read_payload()?, [94, 2]);
            }
            assert_eq!(transport.session_id(), sid);
            transport.write_payload(&[94, 1])?;
            if round != 2 {
                assert_eq!(transport.read_payload()?, [94, 2]);
            }
        }
        Ok(())
    })();
    drop(transport);
    let server_result = server.join().map_err(|_| "server panicked")?;
    result?;
    assert_eq!(server_result?, sid);
    Ok(())
}

#[test]
fn curve25519_rekey() -> Result<(), Box<dyn std::error::Error>> {
    public_rekey("curve25519-sha256")
}

#[test]
fn hybrid_public_rekey() -> Result<(), Box<dyn std::error::Error>> {
    public_rekey("mlkem768x25519-sha256")
}

#[test]
fn nist_curve_rekey() -> Result<(), Box<dyn std::error::Error>> {
    for algorithm in [
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
    ] {
        public_rekey(algorithm)?;
    }
    Ok(())
}

#[test]
fn finite_field_rekey() -> Result<(), Box<dyn std::error::Error>> {
    for algorithm in [
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group-exchange-sha256",
    ] {
        public_rekey(algorithm)?;
    }
    Ok(())
}

#[test]
fn server_rekeys_hybrid_with_old_keys_until_newkeys_and_keeps_session_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(41);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();
    #[cfg(feature = "test-support")]
    let packets_before_rekey = server.protected_packets_read();

    server.begin_rekey()?;
    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let server_kexinit_message = KexInit::decode(&server_kexinit)?;
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x72; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;

    server.advance_rekey()?;
    assert!(server.rekey_active());
    let context = KexContext::new(
        &peer.client_version,
        &peer.server_version,
        client_kexinit_payload.as_slice(),
        server_kexinit.as_slice(),
        KEX_MLKEM768X25519_SHA256,
    )?;
    let client_kex = MlKemClientKex::from_seeds(&[0x81; 64], &[0x82; 32]);
    peer.send_rekey(&client_kex.init_message()?, 30)?;
    server.advance_rekey()?;
    let reply = peer.receive_protected()?;
    assert_eq!(reply.first(), Some(&31));
    let completion = client_kex.complete(&context, &reply)?;
    verify_host_key_signature(
        &expected_key,
        &completion.signature_blob,
        &completion.exchange_hash,
    )?;
    let derived = derive_keys(
        &completion.shared_secret,
        &completion.exchange_hash,
        &original_session_id,
        raw_derivation_lengths(),
    )?;
    let server_newkeys = peer.receive_protected()?;
    assert_eq!(server_newkeys, [21]);
    peer.send_rekey(&[21], 21)?;
    peer.complete_rekey()?;

    server.advance_rekey()?;
    assert!(!server.rekey_active());
    assert_eq!(server.inbound_sequence(), 0);
    assert_eq!(server.outbound_sequence(), 0);
    assert!(server.rekey_reset_applied(sequence::Direction::Inbound));
    assert!(server.rekey_reset_applied(sequence::Direction::Outbound));
    // The wire sequence reset to 0, but the monotonic packet counter did not:
    // it saw every rekey packet and remains usable as a boundary count.
    #[cfg(feature = "test-support")]
    let packets_after_rekey = server.protected_packets_read();
    #[cfg(feature = "test-support")]
    assert!(
        packets_after_rekey > packets_before_rekey,
        "the monotonic packet counter must survive a strict-rekey sequence reset"
    );
    assert_eq!(server.session_id(), original_session_id.as_slice());
    assert_eq!(server.host_key(), &expected_key);
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 1, 2, 3])?;
    assert_eq!(server.read_auth_packet()?, [50, 1, 2, 3]);
    #[cfg(feature = "test-support")]
    assert!(
        server.protected_packets_read() > packets_after_rekey,
        "the counter must advance for the first post-rekey application packet"
    );
    server.write_payload(&[94, 9, 8, 7])?;
    assert_eq!(peer.receive_protected()?, [94, 9, 8, 7]);
    assert_eq!(
        server_kexinit_message.kex_algorithms,
        vec![KEX_MLKEM768X25519_SHA256.to_owned()]
    );
    Ok(())
}

/// Sends the peer's ML-KEM init message for a rekey that is already open.
///
/// Kept separate from the completion half so a test can put another packet in
/// front of the real method, which is what a wrong `first_kex_packet_follows`
/// guess produces.
fn peer_sends_raw_mlkem_init(
    peer: &mut RawPeer<Stream<'_>>,
    seed: u8,
) -> Result<MlKemClientKex, Box<dyn std::error::Error>> {
    let client_kex = MlKemClientKex::from_seeds(&[seed; 64], &[seed.wrapping_add(1); 32]);
    peer.send_rekey(&client_kex.init_message()?, 30)?;
    Ok(client_kex)
}

/// Completes the peer side of an already-open ML-KEM rekey whose init message
/// has been sent, up to and including the peer `NEWKEYS`. The caller still
/// advances the server past that `NEWKEYS`.
fn peer_completes_raw_mlkem_rekey(
    server: &mut ServerTransport<Stream<'_>>,
    peer: &mut RawPeer<Stream<'_>>,
    server_kexinit: &[u8],
    client_kexinit_payload: &[u8],
    session_id: &[u8],
    expected_key: &Ed25519PublicKey,
    client_kex: MlKemClientKex,
) -> Result<DerivedKeys, Box<dyn std::error::Error>> {
    server.advance_rekey()?;
    peer_completes_after_server_method(
        peer,
        server_kexinit,
        client_kexinit_payload,
        session_id,
        expected_key,
        client_kex,
    )
}

/// Completes the peer side once the server has already processed the init
/// message, which is what a direct `read_payload` call does internally.
fn peer_completes_after_server_method(
    peer: &mut RawPeer<Stream<'_>>,
    server_kexinit: &[u8],
    client_kexinit_payload: &[u8],
    session_id: &[u8],
    expected_key: &Ed25519PublicKey,
    client_kex: MlKemClientKex,
) -> Result<DerivedKeys, Box<dyn std::error::Error>> {
    let context = KexContext::new(
        &peer.client_version,
        &peer.server_version,
        client_kexinit_payload,
        server_kexinit,
        KEX_MLKEM768X25519_SHA256,
    )?;
    let reply = peer.receive_protected()?;
    assert_eq!(reply.first(), Some(&31));
    let completion = client_kex.complete(&context, &reply)?;
    verify_host_key_signature(
        expected_key,
        &completion.signature_blob,
        &completion.exchange_hash,
    )?;
    let derived = derive_keys(
        &completion.shared_secret,
        &completion.exchange_hash,
        session_id,
        raw_derivation_lengths(),
    )?;
    assert_eq!(peer.receive_protected()?, [21]);
    peer.send_rekey(&[21], 21)?;
    peer.complete_rekey()?;
    Ok(derived)
}

#[test]
fn server_rekey_reads_in_flight_application_data_before_the_peer_kexinit()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(52);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    server.begin_rekey()?;

    // Both packets were sent before the peer read (let alone sent) a KEXINIT,
    // which is exactly the window RFC 4253 §7.1 says must be processed.
    peer.send_application(&[94, 1, 1])?;
    peer.send_application(&[94, 2, 2])?;

    // The outbound half of §7.1 is unchanged: no application data may be sent
    // after this server's KEXINIT, and reading the peer's data does not lift it.
    assert!(matches!(
        server.write_payload(&[94, 3, 3]),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(server.is_established());

    // Arrival order, one commit per packet, and the rekey is still open.
    let inbound_before = server.inbound_sequence();
    assert_eq!(server.read_payload()?, [94, 1, 1]);
    assert_eq!(server.inbound_sequence(), inbound_before + 1);
    assert_eq!(server.read_payload()?, [94, 2, 2]);
    assert_eq!(server.inbound_sequence(), inbound_before + 2);
    assert!(server.rekey_active());

    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x74; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x83)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    assert_eq!(server.inbound_sequence(), 0);
    assert_eq!(server.outbound_sequence(), 0);
    assert_eq!(server.session_id(), original_session_id.as_slice());

    // Post-rekey traffic uses the reset sequence numbers on both sides.
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[94, 4, 4])?;
    assert_eq!(server.read_payload()?, [94, 4, 4]);
    server.write_payload(&[94, 5, 5])?;
    assert_eq!(peer.receive_protected()?, [94, 5, 5]);
    Ok(())
}

#[test]
fn server_advance_rekey_retains_one_in_flight_packet_and_refuses_a_second()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(53);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    // Unauthenticated on purpose: the retained packets must still be delivered
    // by `read_auth_packet`, which applies the boundary at delivery time.
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();

    server.begin_rekey()?;
    peer.send_application(&[50, 1])?;
    peer.send_application(&[50, 2])?;

    let inbound_before = server.inbound_sequence();
    let _ = take_plaintext_drop(PlaintextSlot::RetainedInbound);
    assert!(server.advance_rekey()?);
    assert!(server.rekey_active());
    assert_eq!(
        server.inbound_sequence(),
        inbound_before,
        "a retained packet is committed only when a read method returns it"
    );
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        None,
        "a retained packet is still owned by the transport, not dropped"
    );

    // The slot holds one packet, so a second step refuses without reading,
    // committing, or failing the exchange.
    assert!(matches!(
        server.advance_rekey(),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(server.is_established());
    assert!(server.rekey_active());
    assert_eq!(server.inbound_sequence(), inbound_before);
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        None,
        "a refused step neither reads nor drops the retained packet"
    );

    assert_eq!(server.read_auth_packet()?, [50, 1]);
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        Some(PlaintextDrop::Wiped),
        "the retained plaintext must be wiped once a read has returned a copy"
    );
    assert_eq!(server.inbound_sequence(), inbound_before + 1);
    assert!(server.advance_rekey()?);
    assert_eq!(server.read_auth_packet()?, [50, 2]);
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        Some(PlaintextDrop::Wiped),
        "the second retained plaintext must be wiped too"
    );
    assert_eq!(server.inbound_sequence(), inbound_before + 2);

    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x75; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x84)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    peer.install_rekey_protectors(&derived)?;
    // The caller kept the answer to the retained request and sends it only
    // after the exchange, which is the documented pattern for this API.
    server.write_payload(&[52, 1])?;
    assert_eq!(peer.receive_protected()?, [52, 1]);
    peer.send_application(&[50, 3])?;
    assert_eq!(server.read_auth_packet()?, [50, 3]);
    Ok(())
}

#[test]
fn server_advance_rekey_checks_the_auth_boundary_when_it_returns_in_flight_data()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(60);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;

    server.begin_rekey()?;
    // Channel data before authentication. Receiving it during the RFC 4253
    // §7.1 window is legal; handing it to an authentication read is not.
    peer.send_application(&[94, 1])?;
    let _ = take_plaintext_drop(PlaintextSlot::RetainedInbound);
    assert!(server.advance_rekey()?);
    assert!(matches!(
        server.read_auth_packet(),
        Err(ServerTransportError::UnauthenticatedMessage)
    ));
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        Some(PlaintextDrop::Wiped),
        "a retained packet refused by the authentication boundary must be wiped"
    );
    assert!(!server.is_established());
    assert!(server.rekey_is_terminal());
    Ok(())
}

/// Valid wire encodings for the three RFC 4253 §11 transport messages.
fn transport_generic_payloads() -> [Vec<u8>; 3] {
    [
        // SSH_MSG_IGNORE (2) with an empty string.
        vec![2, 0, 0, 0, 0],
        // SSH_MSG_UNIMPLEMENTED (3) for sequence number 1.
        vec![3, 0, 0, 0, 1],
        // SSH_MSG_DEBUG (4): always_display set, empty message and language.
        vec![4, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    ]
}

#[test]
fn server_rekey_accepts_transport_messages_before_the_peer_kexinit()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(61);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    server.begin_rekey()?;
    // RFC 4253 §7.1 permits transport-generic messages from a party that has
    // sent a KEXINIT, and the strict-KEX rule is initial-exchange only, so a
    // strict rekey accepts them. A ping gets no reply: OpenSSH PROTOCOL §1.8
    // sends none while rekeying.
    let mut payloads = transport_generic_payloads().to_vec();
    payloads.push(TransportPing::Ping(b"q".to_vec()).encode()?);
    let inbound_before = server.inbound_sequence();
    for payload in &payloads {
        peer.send_application(payload)?;
        assert!(server.advance_rekey()?);
        assert!(server.is_established());
        assert!(server.rekey_active());
    }
    assert_eq!(
        server.inbound_sequence(),
        inbound_before + u32::try_from(payloads.len())?,
        "accepted transport messages are committed once each"
    );

    // A PONG is different: it is the peer's reply to a probe and the public
    // read contract surfaces it, so it is retained by a staged step and then
    // returned once, with one commit.
    let pong = TransportPing::Pong(b"q".to_vec()).encode()?;
    peer.send_application(&pong)?;
    assert!(server.advance_rekey()?);
    assert_eq!(
        server.inbound_sequence(),
        inbound_before + u32::try_from(payloads.len())?,
        "a retained PONG is committed only when a read returns it"
    );
    assert_eq!(server.read_payload()?, pong);
    assert_eq!(
        server.inbound_sequence(),
        inbound_before + u32::try_from(payloads.len())? + 1
    );
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(server.rekey_active());

    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x77; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    // The exchange's own packets arrive in order: a PONG written while the
    // server's KEXINIT was outstanding would appear here or fail the peer's
    // rekey classification instead of being read as the reply.
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x85)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());

    // After the exchange a ping is answered again, so the silent window is the
    // rekey and not a lost reply path.
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&TransportPing::Ping(b"r".to_vec()).encode()?)?;
    // The ping is consumed and the pong written before the read runs out of
    // bytes, so the reply is on the wire and the error is only the fixture's
    // would-block.
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert_eq!(
        peer.receive_protected()?,
        TransportPing::Pong(b"r".to_vec()).encode()?
    );
    Ok(())
}

#[test]
fn server_rekey_accepts_transport_messages_after_the_peer_kexinit()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(62);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();

    server.begin_rekey()?;
    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x78; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    assert!(server.rekey_active());

    // Between the peer's KEXINIT and its method message, RFC 4253 §7.1 still
    // allows transport-generic messages from it, and the keepalive extension
    // stays tolerable without a reply.
    let mut payloads = transport_generic_payloads().to_vec();
    payloads.push(TransportPing::Ping(b"s".to_vec()).encode()?);
    let inbound_before = server.inbound_sequence();
    for payload in &payloads {
        peer.send_application(payload)?;
        assert!(server.advance_rekey()?);
        assert!(server.is_established());
    }
    assert_eq!(
        server.inbound_sequence(),
        inbound_before + u32::try_from(payloads.len())?
    );

    // A PONG is still returned to the caller after the peer KEXINIT recorded
    // it, because the transport surfaces keepalive replies in every state.
    let pong = TransportPing::Pong(b"s".to_vec()).encode()?;
    peer.send_application(&pong)?;
    assert!(server.advance_rekey()?);
    assert_eq!(server.read_payload()?, pong);
    assert_eq!(
        server.inbound_sequence(),
        inbound_before + u32::try_from(payloads.len())? + 1
    );

    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x86)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 4])?;
    assert_eq!(server.read_auth_packet()?, [50, 4]);
    Ok(())
}

#[test]
fn server_rekey_returns_an_in_flight_pong_once() -> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(63);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    // The server probes the peer, so the reply that is in flight is the answer
    // to a ping this side actually sent.
    server.send_ping(b"probe")?;
    assert_eq!(
        peer.receive_protected()?,
        TransportPing::Ping(b"probe".to_vec()).encode()?
    );
    server.begin_rekey()?;

    let pong = TransportPing::Pong(b"probe".to_vec()).encode()?;
    peer.send_application(&pong)?;
    let inbound_before = server.inbound_sequence();
    // The in-flight PONG is returned by the ordinary read just as it is outside
    // a rekey, and committed exactly once.
    assert_eq!(server.read_payload()?, pong);
    assert_eq!(server.inbound_sequence(), inbound_before + 1);
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(server.rekey_active());

    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x79; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x87)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 7])?;
    assert_eq!(server.read_auth_packet()?, [50, 7]);
    Ok(())
}

/// A PONG that arrives inside a peer-initiated exchange which
/// `read_payload_step` drives to completion in the same step is committed
/// when it is read, before the next exchange packet is read.
#[test]
fn server_read_payload_step_commits_a_retained_pong_before_the_next_rekey_packet()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(64);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    // The peer initiates the rekey and queues its whole exchange — KEXINIT,
    // a PONG, the method message, and NEWKEYS, all under the old keys —
    // before the server reads anything. Completing the exchange in one
    // step therefore reads the method message immediately after the PONG,
    // with the next wire sequence number: retaining the PONG uncommitted
    // would make that read fail, and delivering it afterwards must not
    // commit it a second time.
    peer.begin_rekey()?;
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x7a; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    let pong = TransportPing::Pong(b"mid-rekey".to_vec()).encode()?;
    peer.send_application(&pong)?;
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x88)?;
    peer.send_rekey(&[21], 21)?;

    assert_eq!(
        server.read_payload_step()?,
        None,
        "the step completes the peer-initiated exchange and reports no payload"
    );
    assert!(!server.rekey_active());
    assert_eq!(
        server.inbound_sequence(),
        0,
        "the strict-KEX reset at NEWKEYS leaves the happily-synchronised counter at 0"
    );
    assert_eq!(server.read_payload()?, pong);
    assert_eq!(
        server.inbound_sequence(),
        0,
        "the retained PONG was committed when read, not again on delivery"
    );

    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let context = KexContext::new(
        &peer.client_version,
        &peer.server_version,
        client_kexinit_payload.as_slice(),
        server_kexinit.as_slice(),
        KEX_MLKEM768X25519_SHA256,
    )?;
    let reply = peer.receive_protected()?;
    assert_eq!(reply.first(), Some(&31));
    let completion = client_kex.complete(&context, &reply)?;
    verify_host_key_signature(
        &expected_key,
        &completion.signature_blob,
        &completion.exchange_hash,
    )?;
    let derived = derive_keys(
        &completion.shared_secret,
        &completion.exchange_hash,
        &original_session_id,
        raw_derivation_lengths(),
    )?;
    assert_eq!(peer.receive_protected()?, [21]);
    peer.complete_rekey()?;
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 8])?;
    assert_eq!(server.read_auth_packet()?, [50, 8]);
    assert_eq!(
        server.inbound_sequence(),
        1,
        "the first post-rekey packet follows the reset sequence exactly once"
    );
    Ok(())
}

/// Two PONGs arriving inside one peer-initiated exchange driven to completion
/// by `read_payload_step` are both retained, in exact FIFO arrival order:
/// the second must not overwrite the first, and neither delivery commits its
/// already-committed sequence number again.
#[test]
fn server_read_payload_step_retains_multiple_mid_rekey_pongs_in_fifo_order()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(65);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    // The peer queues its whole exchange — KEXINIT, two distinct PONGs, the
    // method message, and NEWKEYS, all under the old keys — before the server
    // reads anything, so a single step reads both PONGs mid-exchange.
    peer.begin_rekey()?;
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x7b; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    let first_pong = TransportPing::Pong(b"first-mid-rekey".to_vec()).encode()?;
    let second_pong = TransportPing::Pong(b"second-mid-rekey".to_vec()).encode()?;
    peer.send_application(&first_pong)?;
    peer.send_application(&second_pong)?;
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x89)?;
    peer.send_rekey(&[21], 21)?;

    assert_eq!(
        server.read_payload_step()?,
        None,
        "the step completes the peer-initiated exchange and reports no payload"
    );
    assert!(!server.rekey_active());
    assert_eq!(
        server.inbound_sequence(),
        0,
        "the strict-KEX reset at NEWKEYS leaves the sequence at 0"
    );
    // Both PONGs are delivered in exact arrival order, neither overwritten.
    assert_eq!(server.read_payload()?, first_pong);
    assert_eq!(
        server.inbound_sequence(),
        0,
        "the first retained PONG was committed when read, not again on delivery"
    );
    assert_eq!(server.read_payload()?, second_pong);
    assert_eq!(
        server.inbound_sequence(),
        0,
        "the second retained PONG was committed when read, not again on delivery"
    );

    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let context = KexContext::new(
        &peer.client_version,
        &peer.server_version,
        client_kexinit_payload.as_slice(),
        server_kexinit.as_slice(),
        KEX_MLKEM768X25519_SHA256,
    )?;
    let reply = peer.receive_protected()?;
    assert_eq!(reply.first(), Some(&31));
    let completion = client_kex.complete(&context, &reply)?;
    verify_host_key_signature(
        &expected_key,
        &completion.signature_blob,
        &completion.exchange_hash,
    )?;
    let derived = derive_keys(
        &completion.shared_secret,
        &completion.exchange_hash,
        &original_session_id,
        raw_derivation_lengths(),
    )?;
    assert_eq!(peer.receive_protected()?, [21]);
    peer.complete_rekey()?;
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 8])?;
    assert_eq!(server.read_auth_packet()?, [50, 8]);
    assert_eq!(
        server.inbound_sequence(),
        1,
        "post-rekey packets stay sequence-synchronized after both retained PONGs"
    );
    Ok(())
}

/// A client rekey proposal whose first kex algorithm is not the one negotiation
/// selects, so a `first_kex_packet_follows` guess is wrong.
fn wrong_guess_proposal(cookie: [u8; 16]) -> KexInit {
    let mut proposal = proposal(CURVE25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    proposal.kex_algorithms = vec![
        CURVE25519_SHA256.to_owned(),
        KEX_MLKEM768X25519_SHA256.to_owned(),
    ];
    proposal.first_kex_packet_follows = true;
    proposal.cookie = cookie;
    proposal
}

#[test]
fn server_rekey_discards_the_packet_after_a_wrong_guess() -> Result<(), Box<dyn std::error::Error>>
{
    // Every class that reaches a type-based branch must be consumed by the
    // guess discard first, whatever the peer put in the optimistic packet.
    let optimistic_packets = [
        // A message number this transport knows nothing about. Without the
        // discard it is a protocol error after the peer's KEXINIT, so this is
        // the case where "silently ignored" and "rejected" differ most.
        vec![200, 1, 2, 3],
        vec![2, 0, 0, 0, 0],
        TransportPing::Ping(b"guess".to_vec()).encode()?,
        TransportPing::Pong(b"guess".to_vec()).encode()?,
        // Not a valid ML-KEM init, and it must not be parsed as one.
        vec![30, 1, 2, 3],
    ];
    for (index, optimistic) in optimistic_packets.iter().enumerate() {
        let seed = 90 + u8::try_from(index)?;
        let signer = signer(seed);
        let expected_key = *signer.public_key();
        let config = ServerConfig::new(signer);
        let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
        let original_session_id = server.session_id().to_vec();

        server.begin_rekey()?;
        peer.begin_rekey()?;
        let server_kexinit = peer.receive_protected()?;
        assert_eq!(server_kexinit.first(), Some(&20));
        let client_kexinit = wrong_guess_proposal([0x80 + u8::try_from(index)?; 16]);
        let client_kexinit_payload = client_kexinit.encode()?;
        peer.send_rekey(&client_kexinit_payload, 20)?;
        server.advance_rekey()?;
        assert!(server.rekey_active());

        // The optimistic packet is sent before the peer can know the guess was
        // wrong, so it does not advance the peer's own KEX state either.
        let inbound_before = server.inbound_sequence();
        peer.send_application(optimistic)?;
        assert!(server.advance_rekey()?);
        assert_eq!(
            server.inbound_sequence(),
            inbound_before + 1,
            "the guessed packet is committed exactly once"
        );
        assert!(server.is_established());
        assert!(server.rekey_active());
        // Nothing was delivered either: the discard is not an application read.
        assert!(matches!(
            server.read_payload(),
            Err(ServerTransportError::Transport(TransportError::Io(error)))
                if error.kind() == io::ErrorKind::WouldBlock
        ));

        // The real method still follows and completes the exchange, so the
        // discard consumed the optimistic packet and not the method.
        let client_kex = peer_sends_raw_mlkem_init(&mut peer, seed)?;
        let derived = peer_completes_raw_mlkem_rekey(
            &mut server,
            &mut peer,
            &server_kexinit,
            &client_kexinit_payload,
            &original_session_id,
            &expected_key,
            client_kex,
        )?;
        server.advance_rekey()?;
        assert!(!server.rekey_active());
        peer.install_rekey_protectors(&derived)?;
        peer.send_application(&[50, 8])?;
        assert_eq!(server.read_auth_packet()?, [50, 8]);
    }
    Ok(())
}

#[test]
fn server_write_retry_requires_the_same_payload() -> Result<(), Box<dyn std::error::Error>> {
    // The same bytes resume the packet that is already partly on the wire.
    {
        let signer = signer(86);
        let expected_key = *signer.public_key();
        let config = ServerConfig::new(signer);
        let gate = Rc::new(RefCell::new(WriteGate::default()));
        let (mut server, mut peer) =
            complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
        gate.borrow_mut().arm(3);
        assert!(matches!(
            server.write_payload(&[94, 1, 2]),
            Err(ServerTransportError::Transport(TransportError::Io(error)))
                if error.kind() == io::ErrorKind::WouldBlock
        ));
        gate.borrow_mut().open();
        server.write_payload(&[94, 1, 2])?;
        assert_eq!(peer.receive_protected()?, [94, 1, 2]);
        assert!(server.is_established());
    }

    // Different bytes are a caller error: a half-sent packet cannot be
    // discarded, so the retry poisons the write buffer and fails closed.
    {
        let signer = signer(87);
        let expected_key = *signer.public_key();
        let config = ServerConfig::new(signer);
        let gate = Rc::new(RefCell::new(WriteGate::default()));
        let (mut server, _peer) =
            complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
        gate.borrow_mut().arm(3);
        assert!(matches!(
            server.write_payload(&[94, 1, 2]),
            Err(ServerTransportError::Transport(TransportError::Io(error)))
                if error.kind() == io::ErrorKind::WouldBlock
        ));
        assert!(matches!(
            server.write_payload(&[94, 1, 3]),
            Err(ServerTransportError::Transport(
                TransportError::InvalidMessage
            ))
        ));
        assert!(!server.is_established());
        // Both directions are unusable afterwards, which is what failing closed
        // means here.
        assert!(matches!(
            server.read_payload(),
            Err(ServerTransportError::NotEstablished)
        ));
        assert!(matches!(
            server.write_payload(&[94, 1, 3]),
            Err(ServerTransportError::NotEstablished)
        ));
    }
    Ok(())
}

#[test]
fn server_read_waits_for_the_callers_partial_write_then_answers_a_ping()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(83);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
    server.mark_authenticated();

    // The caller owns a half-written packet.
    gate.borrow_mut().arm(3);
    assert!(matches!(
        server.write_payload(&[94, 1]),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    let outbound_before = server.outbound_sequence();
    let inbound_before = server.inbound_sequence();

    // A ping arrives. Reading it would have to queue and write a PONG behind
    // the caller's packet, and that write cannot be reordered, so nothing is
    // read at all: no state, no packet, no counter moves.
    let ping = TransportPing::Ping(b"n".to_vec()).encode()?;
    peer.send_application(&ping)?;
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(server.is_established());
    assert_eq!(server.inbound_sequence(), inbound_before);
    assert_eq!(server.outbound_sequence(), outbound_before);

    // Finishing the caller's packet frees the transport; the ping is then read
    // and answered behind it, in that order.
    gate.borrow_mut().open();
    server.write_payload(&[94, 1])?;
    assert_eq!(server.outbound_sequence(), outbound_before + 1);
    assert_eq!(peer.receive_protected()?, [94, 1]);
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert_eq!(server.inbound_sequence(), inbound_before + 1);
    assert_eq!(
        peer.receive_protected()?,
        TransportPing::Pong(b"n".to_vec()).encode()?
    );
    Ok(())
}

#[test]
fn server_peer_kexinit_waits_for_the_callers_partial_write()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(84);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    gate.borrow_mut().arm(3);
    assert!(matches!(
        server.write_payload(&[94, 1]),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    let outbound_before = server.outbound_sequence();
    let inbound_before = server.inbound_sequence();

    // A peer-initiated rekey arrives while the caller's packet is half sent.
    // The fixture writes the proposal without advancing its own KEX state,
    // because the exchange has not started on this side either.
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x8f; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_application(&client_kexinit_payload)?;

    // The KEXINIT is not read: consuming it would start an exchange whose local
    // KEXINIT cannot be written behind the caller's packet.
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(!server.rekey_active());
    assert_eq!(server.inbound_sequence(), inbound_before);
    assert_eq!(server.outbound_sequence(), outbound_before);
    assert!(server.is_established());

    // The caller's packet goes first; the server KEXINIT follows it.
    gate.borrow_mut().open();
    server.write_payload(&[94, 1])?;
    assert_eq!(peer.receive_protected()?, [94, 1]);
    // The peer's proposal is already sent, so its policy enters the cycle at
    // the method phase and waits for the server proposal.
    peer.sequence
        .begin_rekey_direction(sequence::Direction::Outbound)?;
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(server.rekey_active());
    assert_eq!(server.inbound_sequence(), inbound_before + 1);
    assert_eq!(
        server.outbound_sequence(),
        outbound_before + 2,
        "the caller's packet and then the server KEXINIT"
    );
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));

    // The exchange completes normally from there.
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x91)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 2])?;
    assert_eq!(server.read_auth_packet()?, [50, 2]);
    Ok(())
}

#[test]
fn server_read_payload_discards_the_packet_after_a_wrong_guess()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(85);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    server.begin_rekey()?;
    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let client_kexinit = wrong_guess_proposal([0x93; 16]);
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;

    // One direct read consumes both packets the peer sent: the optimistic
    // packet is discarded by the guard, the real method is processed, and the
    // read then blocks with nothing left.
    let inbound_before = server.inbound_sequence();
    peer.send_application(&[200, 1, 2, 3])?;
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x94)?;
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(server.rekey_active());
    assert_eq!(
        server.inbound_sequence(),
        inbound_before + 3,
        "KEXINIT, the discarded packet and the method, one commit each"
    );
    let derived = peer_completes_after_server_method(
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 9])?;
    assert_eq!(server.read_auth_packet()?, [50, 9]);
    Ok(())
}

#[test]
fn server_rekey_processes_a_disconnect_after_a_wrong_guess()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(80);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;

    server.begin_rekey()?;
    peer.begin_rekey()?;
    assert_eq!(peer.receive_protected()?.first(), Some(&20));
    let client_kexinit = wrong_guess_proposal([0x8c; 16]);
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    assert!(server.rekey_active());

    // RFC 4253 §7.1 says the packet after a wrong guess is "silently ignored".
    // This transport deliberately excepts SSH_MSG_DISCONNECT from that literal
    // requirement: dropping a disconnect would leave a half-dead connection
    // until the peer's socket closed, and OpenSSH reads one before its skip
    // counter can apply.
    let disconnect = [1, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0];
    peer.send_application(&disconnect)?;
    assert!(matches!(
        server.advance_rekey(),
        Err(ServerTransportError::Transport(
            TransportError::PeerDisconnected
        ))
    ));
    assert!(!server.is_established());
    assert!(server.rekey_is_terminal());
    Ok(())
}

#[test]
fn server_rekey_finishes_a_partial_pong_before_the_kexinit()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(81);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
    let original_session_id = server.session_id().to_vec();
    server.mark_authenticated();

    // A ping queues a PONG, and this stream then stops part-way through it.
    let pong = TransportPing::Pong(b"p".to_vec()).encode()?;
    peer.send_application(&TransportPing::Ping(b"p".to_vec()).encode()?)?;
    gate.borrow_mut().arm(3);
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(server.is_established());
    assert!(!server.rekey_active());

    // Starting the exchange must not jump the half-written packet. The reply is
    // this transport's own packet, so the start finishes it first and, while
    // the stream still has no room, returns the I/O error with no rekey state
    // created and the same bytes pending.
    assert!(matches!(
        server.begin_rekey(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(!server.rekey_active());
    assert!(server.is_established());

    // Once the stream drains, the retry completes the PONG and only then sends
    // the KEXINIT, in that order.
    gate.borrow_mut().open();
    server.begin_rekey()?;
    assert!(server.rekey_active());
    assert_eq!(peer.receive_protected()?, pong);
    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));

    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x8d; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x8e)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 6])?;
    assert_eq!(server.read_auth_packet()?, [50, 6]);
    Ok(())
}

#[test]
fn server_rekey_refuses_over_a_partial_application_write() -> Result<(), Box<dyn std::error::Error>>
{
    let signer = signer(82);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
    server.mark_authenticated();

    // A caller's own packet is half written. Only that caller's retry can
    // finish it, so the rekey start refuses without touching rekey state
    // instead of reordering it or poisoning the write buffer.
    gate.borrow_mut().arm(3);
    assert!(matches!(
        server.write_payload(&[94, 1]),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(matches!(
        server.begin_rekey(),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(!server.rekey_active());
    assert!(server.is_established());

    // Finishing the write keeps the packet and its place, and the exchange then
    // starts after it.
    gate.borrow_mut().open();
    server.write_payload(&[94, 1])?;
    assert_eq!(peer.receive_protected()?, [94, 1]);
    server.begin_rekey()?;
    assert!(server.rekey_active());
    assert_eq!(peer.receive_protected()?.first(), Some(&20));
    Ok(())
}

#[test]
fn server_rekey_processes_the_packet_after_a_correct_guess()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(74);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
    let original_session_id = server.session_id().to_vec();

    server.begin_rekey()?;
    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    // First algorithm is the negotiated one, so the optimistic packet is the
    // real method and must be processed rather than discarded.
    client_kexinit.first_kex_packet_follows = true;
    client_kexinit.cookie = [0x8b; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;

    let inbound_before = server.inbound_sequence();
    let client_kex = peer_sends_raw_mlkem_init(&mut peer, 0x88)?;
    let derived = peer_completes_raw_mlkem_rekey(
        &mut server,
        &mut peer,
        &server_kexinit,
        &client_kexinit_payload,
        &original_session_id,
        &expected_key,
        client_kex,
    )?;
    assert_eq!(
        server.inbound_sequence(),
        inbound_before + 1,
        "the correctly guessed packet is processed and committed once"
    );
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    peer.install_rekey_protectors(&derived)?;
    peer.send_application(&[50, 5])?;
    assert_eq!(server.read_auth_packet()?, [50, 5]);
    Ok(())
}

#[test]
fn server_retained_payload_wipes_when_the_transport_is_dropped()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(75);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;

    server.begin_rekey()?;
    peer.send_application(&[50, 1])?;
    let _ = take_plaintext_drop(PlaintextSlot::RetainedInbound);
    assert!(server.advance_rekey()?);
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        None,
        "a retained packet is still owned by the transport"
    );
    drop(server);
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        Some(PlaintextDrop::Wiped),
        "dropping the transport must wipe a payload it never returned"
    );
    Ok(())
}

#[test]
fn server_retained_payload_wipes_when_the_transport_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(76);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;

    server.begin_rekey()?;
    peer.send_application(&[50, 1])?;
    let _ = take_plaintext_drop(PlaintextSlot::RetainedInbound);
    assert!(server.advance_rekey()?);

    // No packet is read while the slot is held, so a protocol failure cannot
    // reach a full slot by itself. The reachable fail-close is a caller starting
    // a second exchange, which aborts this one through the same helper that
    // protocol failures use.
    assert!(matches!(
        server.begin_rekey(),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(!server.is_established());
    assert!(server.rekey_is_terminal());
    assert_eq!(
        take_plaintext_drop(PlaintextSlot::RetainedInbound),
        Some(PlaintextDrop::Wiped),
        "the fail-close path must wipe the retained payload"
    );
    Ok(())
}

#[test]
fn server_rekey_rejects_a_malformed_keepalive_packet() -> Result<(), Box<dyn std::error::Error>> {
    // Both keepalive paths validate framing wherever they are accepted: the
    // ping through the rekey dispatch, the pong through the read that returns
    // it, and the pong through the staged step that retains it.
    for (seed, malformed, staged) in [
        (77, vec![192, 0, 0, 0, 4, b'x'], true),
        (78, vec![193, 0, 0, 0, 4, b'x'], false),
        (79, vec![193, 0, 0, 0, 4, b'x'], true),
    ] {
        let signer = signer(seed);
        let expected_key = *signer.public_key();
        let config = ServerConfig::new(signer);
        let (mut server, mut peer) = complete_raw_initial(&config, expected_key, true)?;
        server.begin_rekey()?;
        peer.send_application(&malformed)?;
        let wire_error = if staged {
            server.advance_rekey().err()
        } else {
            server.read_payload().err()
        };
        assert!(matches!(
            wire_error,
            Some(ServerTransportError::Transport(TransportError::Wire(_)))
        ));
        assert!(!server.is_established());
        assert!(server.rekey_is_terminal());
    }
    Ok(())
}

#[test]
fn server_rekey_rejects_application_data_after_the_peer_kexinit()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(55);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    // Non-strict, so the rejection is the §7.1 ordering rule and not the
    // strict-KEX policy.
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, false)?;
    server.mark_authenticated();

    server.begin_rekey()?;
    assert_eq!(peer.receive_protected()?.first(), Some(&20));
    peer.begin_rekey()?;
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x76; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;
    assert!(server.rekey_active());

    // The peer KEXINIT closed the in-flight window: application data now
    // violates RFC 4253 §7.1 and must fail the exchange closed.
    peer.send_application(&[94, 9])?;
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::Transport(
            TransportError::UnexpectedMessage
        ))
    ));
    assert!(!server.is_established());
    assert!(server.rekey_is_terminal());
    assert!(matches!(
        server.read_payload(),
        Err(ServerTransportError::NotEstablished)
    ));
    Ok(())
}

#[test]
fn server_initial_kex_rejects_application_data_and_strict_ignores()
-> Result<(), Box<dyn std::error::Error>> {
    // Initial-KEX policy is not the rekey window: before NEWKEYS there is no
    // established application traffic, so an application packet is refused in
    // both modes, and an ignorable transport message is refused only when
    // strict-KEX was negotiated.
    let initial_input =
        |strict: bool, injected: Vec<u8>| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut client_kexinit = ClientConfig::new().kexinit().clone();
            client_kexinit.kex_algorithms = vec![CURVE25519_SHA256.to_owned()];
            if strict {
                client_kexinit
                    .kex_algorithms
                    .push(KEX_STRICT_C_V00_OPENSSH.to_owned());
            }
            client_kexinit.cookie = [21; 16];
            let mechanism = Curve25519::standard();
            let ephemeral = mechanism.generate_ephemeral()?;
            let init = mechanism.encode_init_message(&ephemeral)?;
            let mut input = b"SSH-2.0-neotales_ssh_0.1\r\n".to_vec();
            for payload in [client_kexinit.encode()?, injected, init, vec![21]] {
                input.extend_from_slice(&build_packet_default(&payload, |padding| {
                    padding.fill(0xa5);
                })?);
            }
            Ok(input)
        };

    for strict in [false, true] {
        let mut stream = BlockingStream {
            input: Cursor::new(initial_input(
                strict,
                vec![50, 0, 0, 0, 4, b'a', b'u', b't', b'h'],
            )?),
            output: Vec::new(),
        };
        assert!(matches!(
            ServerConfig::new(signer(56)).connect(&mut stream),
            Err(HandshakeError::Transport(TransportError::Sequence(
                sequence::SequenceError::UnexpectedPacket
            )))
        ));
    }

    let mut strict_ignore = BlockingStream {
        input: Cursor::new(initial_input(true, vec![2, 0, 0, 0, 0])?),
        output: Vec::new(),
    };
    assert!(matches!(
        ServerConfig::new(signer(57)).connect(&mut strict_ignore),
        Err(HandshakeError::Transport(TransportError::Sequence(
            sequence::SequenceError::StrictViolation
        )))
    ));

    let mut lenient_ignore = BlockingStream {
        input: Cursor::new(initial_input(false, vec![2, 0, 0, 0, 0])?),
        output: Vec::new(),
    };
    let transport = ServerConfig::new(signer(58)).connect(&mut lenient_ignore)?;
    assert!(transport.is_established());
    assert!(!transport.strict_kex());
    Ok(())
}

#[test]
fn server_strict_kex_rejects_ignorable_packets_before_kexinit()
-> Result<(), Box<dyn std::error::Error>> {
    for injected in [vec![2, 0, 0, 0, 0], vec![4, 0, 0, 0, 0, 0, 0]] {
        let mut client_kexinit = ClientConfig::new().kexinit().clone();
        client_kexinit.kex_algorithms = vec![
            CURVE25519_SHA256.to_owned(),
            KEX_STRICT_C_V00_OPENSSH.to_owned(),
        ];
        client_kexinit.cookie = [23; 16];
        let mechanism = Curve25519::standard();
        let ephemeral = mechanism.generate_ephemeral()?;
        let init = mechanism.encode_init_message(&ephemeral)?;
        let mut input = b"SSH-2.0-neotales_ssh_0.1\r\n".to_vec();
        for payload in [injected, client_kexinit.encode()?, init, vec![21]] {
            input.extend_from_slice(&build_packet_default(&payload, |padding| {
                padding.fill(0xa5);
            })?);
        }
        let mut stream = BlockingStream {
            input: Cursor::new(input),
            output: Vec::new(),
        };
        assert!(matches!(
            ServerConfig::new(signer(60)).connect(&mut stream),
            Err(HandshakeError::Transport(TransportError::Sequence(
                sequence::SequenceError::StrictViolation
            )))
        ));
    }
    Ok(())
}

#[test]
fn server_initiated_rekey_survives_in_flight_client_data_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let config = ServerConfig::new(signer(59));
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || -> Result<Vec<u8>, String> {
        let (stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        let mut transport = config.accept(stream).map_err(|error| error.to_string())?;
        let session_id = transport.session_id().to_vec();
        transport
            .write_payload(&[52])
            .map_err(|error| error.to_string())?;
        transport.mark_authenticated();
        transport.begin_rekey().map_err(|error| error.to_string())?;

        // The client wrote these before it could have read this KEXINIT.
        for expected in [[94_u8, 1], [94, 2]] {
            let payload = transport
                .read_payload()
                .map_err(|error| error.to_string())?;
            if payload != expected {
                return Err(format!("unexpected in-flight payload {payload:?}"));
            }
        }
        while transport.rekey_active() {
            transport
                .advance_rekey()
                .map_err(|error| error.to_string())?;
        }
        if transport.session_id() != session_id.as_slice() {
            return Err("session identity changed".to_owned());
        }
        if transport
            .read_payload()
            .map_err(|error| error.to_string())?
            != [94, 3]
        {
            return Err("missing post-rekey payload".to_owned());
        }
        transport
            .write_payload(&[94, 4])
            .map_err(|error| error.to_string())?;
        Ok(session_id)
    });

    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut transport = ClientConfig::new().connect(stream, |_| Ok::<(), Infallible>(()))?;
    let session_id = transport.session_id().to_vec();
    assert_eq!(transport.read_payload()?, [52]);
    transport.authenticated = true;
    // Both writes precede the client's first read, so they are in flight when
    // the server opens its rekey.
    transport.write_payload(&[94, 1])?;
    transport.write_payload(&[94, 2])?;
    transport.rekey()?;
    transport.write_payload(&[94, 3])?;
    assert_eq!(transport.read_payload()?, [94, 4]);
    let server_session_id = server.join().map_err(|_| "server panicked")?;
    assert_eq!(server_session_id?, session_id);
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn test_support_rekey_ignorable_requires_active_non_strict_rekey()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(43);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, false)?;

    assert!(matches!(
        server.write_rekey_ignorable(b"x"),
        Err(ServerTransportError::UnauthenticatedMessage)
    ));
    assert!(server.is_established());
    server.mark_authenticated();
    assert!(matches!(
        server.write_rekey_ignorable(b"x"),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(server.is_established());
    server.write_payload(&[94, 1])?;
    assert_eq!(peer.receive_protected()?, [94, 1]);

    server.begin_rekey()?;
    peer.begin_rekey()?;
    assert_eq!(peer.receive_protected()?.first(), Some(&20));
    let outbound_before = server.outbound_sequence();
    server.write_rekey_ignorable(b"x")?;
    assert_eq!(server.outbound_sequence(), outbound_before + 1);
    assert_eq!(peer.receive_protected()?, [2, 0, 0, 0, 1, b'x']);
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn test_support_rekey_ignorable_active_unauthenticated_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(48);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, _peer) = complete_raw_initial(&config, expected_key, false)?;

    server.begin_rekey()?;
    assert!(matches!(
        server.write_rekey_ignorable(b"x"),
        Err(ServerTransportError::UnauthenticatedMessage)
    ));
    assert!(server.rekey_is_terminal());
    assert!(!server.is_established());
    assert!(matches!(
        server.write_payload(&[94]),
        Err(ServerTransportError::NotEstablished)
    ));
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn test_support_rekey_ignorable_strict_rekey_fails_closed() -> Result<(), Box<dyn std::error::Error>>
{
    let signer = signer(44);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, _peer) = complete_raw_initial(&config, expected_key, true)?;
    server.mark_authenticated();

    server.begin_rekey()?;
    assert!(matches!(
        server.write_rekey_ignorable(b"x"),
        Err(ServerTransportError::Transport(TransportError::Sequence(
            sequence::SequenceError::StrictViolation
        )))
    ));
    assert!(server.rekey_is_terminal());
    assert!(!server.is_established());
    assert!(matches!(
        server.write_payload(&[94]),
        Err(ServerTransportError::NotEstablished)
    ));
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn test_support_rekey_ignorable_after_server_newkeys_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(49);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, false)?;
    server.mark_authenticated();

    server.begin_rekey()?;
    peer.begin_rekey()?;
    assert_eq!(peer.receive_protected()?.first(), Some(&20));

    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x73; 16];
    peer.send_rekey(&client_kexinit.encode()?, 20)?;
    server.advance_rekey()?;

    let client_kex = MlKemClientKex::from_seeds(&[0x91; 64], &[0x92; 32]);
    peer.send_rekey(&client_kex.init_message()?, 30)?;
    server.advance_rekey()?;
    assert_eq!(peer.receive_protected()?.first(), Some(&31));
    assert_eq!(peer.receive_protected()?, [21]);

    assert!(matches!(
        server.write_rekey_ignorable(b"x"),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(server.rekey_is_terminal());
    assert!(!server.is_established());
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn test_support_rekey_ignorable_terminal_write_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(45);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, _peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, false, Rc::clone(&gate))?;
    server.mark_authenticated();

    server.begin_rekey()?;
    gate.borrow_mut().fail();
    let error = server.write_rekey_ignorable(b"x").unwrap_err();
    assert!(matches!(
        error,
        ServerTransportError::Transport(TransportError::Io(ref error))
            if error.kind() == io::ErrorKind::BrokenPipe
    ));
    assert!(server.rekey_is_terminal());
    assert!(!server.is_established());
    assert!(matches!(
        server.write_payload(&[94]),
        Err(ServerTransportError::NotEstablished)
    ));
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn test_support_rekey_ignorable_would_block_resumes_the_same_packet()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(46);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, false, Rc::clone(&gate))?;
    server.mark_authenticated();

    server.begin_rekey()?;
    peer.begin_rekey()?;
    assert_eq!(peer.receive_protected()?.first(), Some(&20));
    gate.borrow_mut().arm(1);
    assert!(matches!(
        server.write_rekey_ignorable(b"x"),
        Err(ServerTransportError::Transport(TransportError::Io(ref error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    gate.borrow_mut().open();
    server.write_rekey_ignorable(b"x")?;
    assert_eq!(peer.receive_protected()?, [2, 0, 0, 0, 1, b'x']);
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn test_support_rekey_ignorable_pending_other_packet_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(47);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, _peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, false, Rc::clone(&gate))?;
    server.mark_authenticated();

    gate.borrow_mut().arm(1);
    assert!(matches!(
        server.begin_rekey(),
        Err(ServerTransportError::Transport(TransportError::Io(ref error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(matches!(
        server.write_rekey_ignorable(b"x"),
        Err(ServerTransportError::Transport(
            TransportError::OwnedPacketState
        ))
    ));
    assert!(server.rekey_is_terminal());
    assert!(!server.is_established());
    Ok(())
}

#[test]
fn peer_kexinit_is_consumed_before_authentication_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(42);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, false)?;
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x91; 16];
    peer.begin_rekey()?;
    peer.send_rekey(&client_kexinit.encode()?, 20)?;

    assert!(matches!(
        server.read_auth_packet(),
        Err(ServerTransportError::Transport(TransportError::Io(_)))
    ));
    assert!(server.rekey_active());
    assert_eq!(server.inbound_sequence(), 4);

    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    Ok(())
}

#[test]
fn rekey_rejects_unsupported_and_reentrant_transitions_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(43);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let (mut server, peer) = complete_raw_initial(&config, expected_key, false)?;
    server.begin_rekey()?;
    assert!(matches!(
        server.begin_rekey(),
        Err(ServerTransportError::RekeyInProgress)
    ));
    assert!(server.rekey_is_terminal());
    drop(server);
    drop(peer);

    let (mut server, mut peer) = complete_raw_initial(&config, expected_key, false)?;
    let mut non_hybrid = proposal("unsupported-kex", AES128_CTR, HMAC_SHA2_256, false);
    non_hybrid.cookie = [0xb1; 16];
    peer.begin_rekey()?;
    peer.send_rekey(&non_hybrid.encode()?, 20)?;
    assert!(matches!(
        server.read_auth_packet(),
        Err(ServerTransportError::UnsupportedAlgorithm)
    ));
    assert!(server.rekey_is_terminal());
    assert!(server.write_payload(&[50, 0]).is_err());
    Ok(())
}

#[test]
fn blocking_server_config_runs_every_handshake_phase() -> Result<(), Box<dyn std::error::Error>> {
    let config = ServerConfig::new(signer(17));
    let mut client_kexinit = ClientConfig::new().kexinit().clone();
    client_kexinit.kex_algorithms = vec![
        CURVE25519_SHA256.to_owned(),
        KEX_STRICT_C_V00_OPENSSH.to_owned(),
    ];
    client_kexinit.cookie = [17; 16];
    let mechanism = Curve25519::standard();
    let ephemeral = mechanism.generate_ephemeral()?;
    let init = mechanism.encode_init_message(&ephemeral)?;
    let mut input = Vec::new();
    input.extend_from_slice(b"SSH-2.0-neotales_ssh_0.1\r\n");
    let payloads = vec![client_kexinit.encode()?, init, vec![21]];
    for payload in payloads {
        input.extend_from_slice(&build_packet_default(&payload, |padding| {
            padding.fill(0xa5);
        })?);
    }
    let mut stream = BlockingStream {
        input: Cursor::new(input),
        output: Vec::new(),
    };
    let transport = config.connect(&mut stream)?;
    assert!(transport.is_established());
    assert_eq!(transport.inbound_sequence(), 0);
    assert_eq!(transport.outbound_sequence(), 0);
    drop(transport);
    assert!(stream.output.starts_with(b"SSH-2.0-neotales_ssh_0.1\r\n"));
    Ok(())
}

#[test]
fn initial_wrong_guess_discards_exactly_one_packet_after_ignorable()
-> Result<(), Box<dyn std::error::Error>> {
    // RFC 4253 section 7: an IGNORE packet before the optimistic guess is
    // ordinary ignorable traffic, and exactly one non-ignorable packet (the
    // wrong guess) is discarded, not a loop and not several packets.
    let signer = signer(18);
    let config = ServerConfig::new(signer);
    let mut server_proposal = config.kexinit().clone();
    server_proposal.kex_algorithms = vec![KEX_MLKEM768X25519_SHA256.to_owned()];
    let config = config.with_kexinit(server_proposal);

    let mut client_kexinit = proposal(CURVE25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.kex_algorithms = vec![
        CURVE25519_SHA256.to_owned(),
        KEX_MLKEM768X25519_SHA256.to_owned(),
    ];
    client_kexinit.first_kex_packet_follows = true;
    client_kexinit.cookie = [0x5a; 16];

    let client_kex = MlKemClientKex::from_seeds(&[0x21; 64], &[0x22; 32]);
    let mut input = b"SSH-2.0-neotales_ssh_0.1\r\n".to_vec();
    for payload in [
        client_kexinit.encode()?,
        vec![2, 0, 0, 0, 0],
        // The wrong optimistic packet: a method number but not a valid init.
        vec![30, 1, 2, 3],
        client_kex.init_message()?,
        vec![21],
    ] {
        input.extend_from_slice(&build_packet_default(&payload, |padding| {
            padding.fill(0xa5);
        })?);
    }
    let mut stream = BlockingStream {
        input: Cursor::new(input),
        output: Vec::new(),
    };
    let transport = config.connect(&mut stream)?;
    assert!(transport.is_established());
    // KEXINIT, IGNORE, the discarded guess, the real method and NEWKEYS.
    assert_eq!(transport.inbound_sequence(), 5);
    Ok(())
}

/// One fragmented wrong-guess handshake: a wrong optimistic packet is
/// discarded exactly once even though the read of the real KEX init that
/// follows it blocks and resumes several times.
fn wrong_guess_fragmented_case(
    server_proposal: KexInit,
    client_kexinit: &KexInit,
    real_init: Vec<u8>,
    seed: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = ServerConfig::new(signer(seed)).with_kexinit(server_proposal);
    let mut input = b"SSH-2.0-neotales_ssh_0.1\r\n".to_vec();
    for payload in [
        client_kexinit.encode()?,
        vec![2, 0, 0, 0, 0],
        // The wrong optimistic packet: a method number but not a valid init.
        vec![30, 1, 2, 3],
        real_init,
        vec![21],
    ] {
        input.extend_from_slice(&build_packet_default(&payload, |padding| {
            padding.fill(0xa5);
        })?);
    }
    let output = Rc::new(RefCell::new(Vec::new()));
    let block_reads = Rc::new(Cell::new(false));
    let block_writes = Rc::new(Cell::new(true));
    let stream = FragmentingIo {
        input: Cursor::new(input),
        output,
        block_reads: Rc::clone(&block_reads),
        block_writes,
        read_toggle: false,
        write_toggle: false,
    };
    // `start` blocks only on the client identification; reads after it
    // alternate one byte with `WouldBlock`, including between the discarded
    // guess and the real init packet behind it.
    let mut handshake = config.start(stream)?;
    block_reads.set(true);
    for _ in 0..100_000 {
        if handshake.advance()? && handshake.is_complete() {
            break;
        }
    }
    assert!(handshake.is_complete());
    let transport = handshake.into_transport()?;
    assert!(transport.is_established());
    // KEXINIT, IGNORE, the discarded guess, the real method and NEWKEYS:
    // exactly one packet was discarded across every `WouldBlock` retry, and
    // the real method packet was processed rather than discarded.
    assert_eq!(transport.inbound_sequence(), 5);
    Ok(())
}

#[test]
fn wrong_guess_with_fragmented_would_block_reads_discards_exactly_one_packet()
-> Result<(), Box<dyn std::error::Error>> {
    // Non-modern baseline path: curve25519-sha256.
    {
        let mut client_kexinit = proposal(CURVE25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
        client_kexinit.kex_algorithms = vec![
            "ecdh-sha2-nistp256".to_owned(),
            CURVE25519_SHA256.to_owned(),
        ];
        client_kexinit.first_kex_packet_follows = true;
        client_kexinit.cookie = [0x33; 16];
        let mechanism = Curve25519::standard();
        let ephemeral = mechanism.generate_ephemeral()?;
        let real_init = mechanism.encode_init_message(&ephemeral)?;
        wrong_guess_fragmented_case(
            proposal(CURVE25519_SHA256, AES128_CTR, HMAC_SHA2_256, false),
            &client_kexinit,
            real_init,
            21,
        )?;
    }
    // Modern path: ecdh-sha2-nistp384.
    {
        const P384: &str = "ecdh-sha2-nistp384";
        let server_proposal = proposal(P384, AES128_CTR, HMAC_SHA2_256, false);
        let mut client_kexinit = proposal(P384, AES128_CTR, HMAC_SHA2_256, false);
        client_kexinit.kex_algorithms = vec![CURVE25519_SHA256.to_owned(), P384.to_owned()];
        client_kexinit.first_kex_packet_follows = true;
        client_kexinit.cookie = [0x34; 16];
        let context = kex::modern::Context::new(
            "SSH-2.0-neotales_ssh_0.1",
            "SSH-2.0-neotales_ssh_0.1",
            &client_kexinit.encode()?,
            &server_proposal.encode()?,
            P384,
        )?;
        let client = kex::modern::Client::new(context)?;
        let real_init = client.first()?;
        wrong_guess_fragmented_case(server_proposal, &client_kexinit, real_init, 22)?;
    }
    Ok(())
}

#[test]
fn fragmented_would_block_reads_and_writes_preserve_every_byte()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(19);
    let config = ServerConfig::new(signer);
    let client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    let client_kex = MlKemClientKex::from_seeds(&[0x31; 64], &[0x32; 32]);
    let mut input = b"SSH-2.0-neotales_ssh_0.1\r\n".to_vec();
    for payload in [
        client_kexinit.encode()?,
        client_kex.init_message()?,
        vec![21],
    ] {
        input.extend_from_slice(&build_packet_default(&payload, |padding| {
            padding.fill(0x5a);
        })?);
    }
    let output = Rc::new(RefCell::new(Vec::new()));
    let block_reads = Rc::new(Cell::new(false));
    let block_writes = Rc::new(Cell::new(true));
    let stream = FragmentingIo {
        input: Cursor::new(input),
        output: Rc::clone(&output),
        block_reads: Rc::clone(&block_reads),
        block_writes: Rc::clone(&block_writes),
        read_toggle: false,
        write_toggle: false,
    };

    // `start` blocks only on the client identification; its banner and KEXINIT
    // writes are allowed to stop part-way and are resumed by `advance`.
    let mut handshake = config.start(stream)?;
    block_reads.set(true);
    for _ in 0..100_000 {
        if handshake.advance()? && handshake.is_complete() {
            break;
        }
    }
    assert!(handshake.is_complete());
    let transport = handshake.into_transport()?;
    assert!(transport.is_established());

    let output = output.borrow().clone();
    assert!(output.starts_with(b"SSH-2.0-neotales_ssh_0.1\r\n"));
    let mut offset = output
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or("missing identification")?
        + 1;
    let mut types = Vec::new();
    while offset + 6 <= output.len() {
        let length = usize::try_from(u32::from_be_bytes(
            output[offset..offset + 4]
                .try_into()
                .map_err(|_error| "packet length")?,
        ))?;
        types.push(output[offset + 5]);
        offset = offset
            .checked_add(length + 4)
            .ok_or("packet length overflow")?;
    }
    assert_eq!(types, [20, 31, 21]);
    Ok(())
}

#[test]
fn server_identification_is_bounded_and_sent_after_the_client_banner()
-> Result<(), Box<dyn std::error::Error>> {
    let config = ServerConfig::new(signer(18));
    let mut legal_input = b"legal pre-banner\r\n".to_vec();
    legal_input.extend_from_slice(b"SSH-2.0-neotales_ssh_0.1\r\n");
    let mut legal_stream = BlockingStream {
        input: Cursor::new(legal_input),
        output: Vec::new(),
    };
    let handshake = config.start(&mut legal_stream)?;
    assert!(!handshake.is_complete());
    drop(handshake);
    assert!(
        legal_stream
            .output
            .starts_with(b"SSH-2.0-neotales_ssh_0.1\r\n")
    );

    let mut oversized = Vec::new();
    for _ in 0..34 {
        oversized.extend(std::iter::repeat_n(b'x', 250));
        oversized.extend_from_slice(b"\r\n");
    }
    let mut oversized_stream = BlockingStream {
        input: Cursor::new(oversized),
        output: Vec::new(),
    };
    assert!(matches!(
        config.start(&mut oversized_stream),
        Err(HandshakeError::Transport(TransportError::Identification(
            IdentificationError::PreBannerTooLong
        )))
    ));
    Ok(())
}

#[test]
fn default_server_proposal_matches_the_supported_client_lists() {
    let config = ServerConfig::new(signer(13));
    let proposal = config.kexinit();
    assert_eq!(
        proposal.kex_algorithms,
        [
            "mlkem768x25519-sha256",
            "mlkem1024nistp384-sha384",
            "mlkem768nistp256-sha256",
            // `sntrup761x25519-sha512@openssh.com` is never a default even with
            // the `sntrup` feature; a caller selects it in an explicit KEXINIT.
            CURVE25519_SHA256,
            CURVE25519_SHA256_LIBSSH,
            ECDH_SHA2_NISTP256,
            KEX_DIFFIE_HELLMAN_GROUP16_SHA512,
            // Task 0007 adds these only after both handshakes complete them.
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "kex-strict-s-v00@openssh.com",
        ]
        .map(str::to_owned)
    );
    assert_eq!(
        proposal.server_host_key_algorithms,
        [HOST_KEY_SSH_ED25519.to_owned()]
    );
    for names in [
        &proposal.encryption_algorithms_client_to_server,
        &proposal.encryption_algorithms_server_to_client,
    ] {
        assert_eq!(
            names,
            &[
                ENCRYPTION_CHACHA20_POLY1305_OPENSSH,
                AES256_GCM_OPENSSH,
                AES128_GCM_OPENSSH,
                AES256_CTR,
                AES128_CTR,
            ]
            .map(str::to_owned)
        );
        assert!(!names.iter().any(|name| name == "zlib"));
    }
    for names in [
        &proposal.mac_algorithms_client_to_server,
        &proposal.mac_algorithms_server_to_client,
    ] {
        assert_eq!(
            names,
            &[
                HMAC_SHA2_512_ETM_OPENSSH,
                HMAC_SHA2_256_ETM_OPENSSH,
                HMAC_SHA2_512,
                HMAC_SHA2_256,
            ]
            .map(str::to_owned)
        );
    }
    assert_eq!(
        proposal.compression_algorithms_client_to_server,
        [COMPRESSION_NONE.to_owned(),]
    );
    assert_eq!(
        proposal.compression_algorithms_server_to_client,
        [COMPRESSION_NONE.to_owned(),]
    );
}

#[test]
fn one_sided_chacha_offer_fails_closed() {
    let signer = signer(19);
    let expected_key = *signer.public_key();
    let server_proposal = proposal(CURVE25519_SHA256, AES128_CTR, HMAC_SHA2_256, true);
    let config = ServerConfig::new(signer).with_kexinit(server_proposal);
    let client_config = ClientConfig::with_kexinit(proposal(
        CURVE25519_SHA256,
        ENCRYPTION_CHACHA20_POLY1305_OPENSSH,
        HMAC_SHA2_256,
        true,
    ));
    let (mut client_stream, server_stream, client_to_server) = duplex_pair();
    let server_handshake = Rc::new(RefCell::new(None));
    let server_error = Rc::new(RefCell::new(None));
    let driver = {
        let server_stream = server_stream.clone();
        let server_handshake = Rc::clone(&server_handshake);
        let server_error = Rc::clone(&server_error);
        let client_to_server = Rc::clone(&client_to_server);
        let config = &config;
        Rc::new(RefCell::new(move || {
            advance_server(
                config,
                server_stream.clone(),
                &server_handshake,
                &server_error,
                &client_to_server,
            );
        })) as Driver<'_>
    };
    client_stream.set_driver(driver);

    let result = client_config.connect(client_stream, |key| {
        assert_eq!(key, &expected_key);
        Ok::<(), Infallible>(())
    });
    assert!(matches!(result, Err(ClientHandshakeError::Negotiation)));
    assert!(matches!(
        server_error.borrow_mut().take(),
        Some(HandshakeError::Negotiation)
    ));
}

#[test]
fn one_strict_marker_does_not_reset_server_sequences() -> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(14);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let client_config = ClientConfig::with_kexinit(proposal(
        CURVE25519_SHA256,
        AES128_CTR,
        HMAC_SHA2_256,
        false,
    ));
    run_echo(&config, &client_config, &expected_key, false)
}

#[test]
fn directional_server_keys_use_the_opposite_client_and_server_suites()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(15);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let mut client_proposal = proposal(CURVE25519_SHA256, AES128_CTR, HMAC_SHA2_256, true);
    client_proposal.encryption_algorithms_server_to_client = vec![AES256_GCM_OPENSSH.to_owned()];
    client_proposal.mac_algorithms_server_to_client = vec![HMAC_SHA2_512.to_owned()];
    let client_config = ClientConfig::with_kexinit(client_proposal);
    run_echo(&config, &client_config, &expected_key, true)
}

#[test]
fn chacha_and_aes_directional_keys_use_opposite_material() -> Result<(), Box<dyn std::error::Error>>
{
    let signer = signer(16);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let mut client_proposal = proposal(
        CURVE25519_SHA256,
        ENCRYPTION_CHACHA20_POLY1305_OPENSSH,
        HMAC_SHA2_256,
        true,
    );
    client_proposal.encryption_algorithms_server_to_client = vec![AES256_GCM_OPENSSH.to_owned()];
    client_proposal.mac_algorithms_server_to_client = vec![HMAC_SHA2_512.to_owned()];
    let client_config = ClientConfig::with_kexinit(client_proposal);
    run_echo(&config, &client_config, &expected_key, true)
}

#[test]
fn chacha_handshake_allows_disjoint_mac_lists() -> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(17);
    let expected_key = *signer.public_key();
    let server_config = ServerConfig::new(signer);
    let mut server_proposal = server_config.kexinit().clone();
    server_proposal.mac_algorithms_client_to_server = vec![HMAC_SHA2_512.to_owned()];
    server_proposal.mac_algorithms_server_to_client = vec![HMAC_SHA2_512.to_owned()];
    let config = server_config.with_kexinit(server_proposal.clone());

    let mut client_proposal = proposal(
        CURVE25519_SHA256,
        ENCRYPTION_CHACHA20_POLY1305_OPENSSH,
        HMAC_SHA2_256,
        true,
    );
    client_proposal.mac_algorithms_client_to_server = vec![HMAC_SHA2_256.to_owned()];
    client_proposal.mac_algorithms_server_to_client = vec![HMAC_SHA2_256.to_owned()];
    let negotiated = client_proposal
        .negotiate(&server_proposal)
        .expect("ChaCha ignores disjoint MAC lists");
    assert_eq!(negotiated.mac_client_to_server, "");
    assert_eq!(negotiated.mac_server_to_client, "");
    assert_eq!(
        PacketSuite::new(ENCRYPTION_CHACHA20_POLY1305_OPENSSH, None)?.integrity_name(),
        None
    );

    let client_config = ClientConfig::with_kexinit(client_proposal);
    run_echo(&config, &client_config, &expected_key, true)
}

#[test]
fn aes_gcm_handshake_allows_disjoint_mac_lists() -> Result<(), Box<dyn std::error::Error>> {
    for cipher in [AES128_GCM_OPENSSH, AES256_GCM_OPENSSH] {
        let signer = signer(18);
        let expected_key = *signer.public_key();
        let server_config = ServerConfig::new(signer);
        let mut server_proposal = server_config.kexinit().clone();
        server_proposal.mac_algorithms_client_to_server = vec![HMAC_SHA2_512.to_owned()];
        server_proposal.mac_algorithms_server_to_client = vec![HMAC_SHA2_512.to_owned()];
        let config = server_config.with_kexinit(server_proposal.clone());

        let mut client_proposal = proposal(CURVE25519_SHA256, cipher, HMAC_SHA2_256, true);
        client_proposal.encryption_algorithms_server_to_client = vec![cipher.to_owned()];
        client_proposal.mac_algorithms_client_to_server = vec![HMAC_SHA2_256.to_owned()];
        client_proposal.mac_algorithms_server_to_client = vec![HMAC_SHA2_256.to_owned()];
        let negotiated = client_proposal
            .negotiate(&server_proposal)
            .expect("AEAD ignores disjoint MAC lists");
        assert_eq!(negotiated.cipher_client_to_server, cipher);
        assert_eq!(negotiated.cipher_server_to_client, cipher);
        assert_eq!(negotiated.mac_client_to_server, "");
        assert_eq!(negotiated.mac_server_to_client, "");

        let client_config = ClientConfig::with_kexinit(client_proposal);
        run_echo(&config, &client_config, &expected_key, true)?;
    }
    Ok(())
}

#[test]
fn all_supported_kex_and_packet_suites_round_trip_through_the_server()
-> Result<(), Box<dyn std::error::Error>> {
    let kexes = [
        CURVE25519_SHA256,
        CURVE25519_SHA256_LIBSSH,
        ECDH_SHA2_NISTP256,
    ];
    let suites = [
        (ENCRYPTION_CHACHA20_POLY1305_OPENSSH, HMAC_SHA2_256),
        (AES128_CTR, HMAC_SHA2_256),
        (AES256_CTR, HMAC_SHA2_512),
        (AES128_CTR, HMAC_SHA2_256_ETM_OPENSSH),
        (AES256_CTR, HMAC_SHA2_512_ETM_OPENSSH),
        (AES128_GCM_OPENSSH, HMAC_SHA2_256),
        (AES256_GCM_OPENSSH, HMAC_SHA2_512),
    ];
    let mut seed = 20_u8;
    for kex in kexes {
        for (cipher, mac) in suites {
            seed = seed.wrapping_add(1);
            let signer = signer(seed);
            let expected_key = *signer.public_key();
            let config = ServerConfig::new(signer);
            let client_config = ClientConfig::with_kexinit(proposal(kex, cipher, mac, true));
            run_echo(&config, &client_config, &expected_key, true)?;
        }
    }
    Ok(())
}

#[test]
fn the_default_kexinit_constructors_complete_a_server_handshake()
-> Result<(), Box<dyn std::error::Error>> {
    // The server half of the hazard the client half covers in
    // `tests/client_rekey.rs`: `ServerConfig::with_kexinit(KexInit::new())` is
    // the documented construction, and before the algorithm catalogs were
    // corrected it proposed `rsa-sha2-512` first, which this server's own
    // `ProtectionPlan::from_algorithms` then refused with
    // `UnsupportedAlgorithm`. Each constructor is run against a real client over
    // a duplex stream, exchange to exchange.
    let expected_key = *signer(41).public_key();
    let constructors: [KexInitConstructor; 4] = [
        ("KexInit::new", KexInit::new),
        ("KexInit::client_defaults", KexInit::client_defaults),
        ("KexInit::server_defaults", KexInit::server_defaults),
        ("|_| KexInit::default()", |_| KexInit::default()),
    ];
    for (label, construct) in constructors {
        let config = ServerConfig::new(signer(41)).with_kexinit(construct([0x55; 16]));
        let client_config = ClientConfig::new();
        run_echo(
            &config,
            &client_config,
            &expected_key,
            client_config.kexinit().strict_kex_enabled(config.kexinit()),
        )
        .map_err(|error| format!("{label} could not complete a server handshake: {error}"))?;
    }
    Ok(())
}

fn run_echo(
    config: &ServerConfig,
    client_config: &ClientConfig,
    expected_key: &Ed25519PublicKey,
    expected_strict: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    for corrupt_length in [false, true] {
        run_echo_then_corrupt(
            config,
            client_config,
            expected_key,
            expected_strict,
            corrupt_length,
        )?;
    }
    Ok(())
}

fn run_echo_then_corrupt(
    config: &ServerConfig,
    client_config: &ClientConfig,
    expected_key: &Ed25519PublicKey,
    expected_strict: bool,
    corrupt_length: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut client_stream, server_stream, client_to_server) = duplex_pair();
    let server_to_client = Rc::clone(&server_stream.output);
    let server_handshake = Rc::new(RefCell::new(None));
    let server_error = Rc::new(RefCell::new(None));
    let driver = {
        let server_stream = server_stream.clone();
        let server_handshake = Rc::clone(&server_handshake);
        let server_error = Rc::clone(&server_error);
        let client_to_server = Rc::clone(&client_to_server);
        let config = &config;
        Rc::new(RefCell::new(move || {
            advance_server(
                config,
                server_stream.clone(),
                &server_handshake,
                &server_error,
                &client_to_server,
            );
        })) as Driver<'_>
    };
    client_stream.set_driver(driver);
    let mut client = client_config.connect(client_stream, |key| {
        assert_eq!(key, expected_key);
        Ok::<(), Infallible>(())
    })?;
    let mut server = server_handshake
        .borrow_mut()
        .take()
        .ok_or("server handshake did not complete")?
        .into_transport()?;
    assert_eq!(client.strict_kex(), expected_strict);
    assert_eq!(server.strict_kex(), expected_strict);
    assert_eq!(client.session_id(), server.session_id());
    assert_eq!(
        server.inbound_sequence(),
        if expected_strict { 0 } else { 3 }
    );
    assert_eq!(
        server.outbound_sequence(),
        if expected_strict { 0 } else { 3 }
    );
    client.write_payload(CLIENT_PAYLOAD)?;
    assert_eq!(server.read_auth_packet()?, CLIENT_PAYLOAD);
    server.write_payload(SERVER_PAYLOAD)?;
    assert_eq!(client.read_payload()?, SERVER_PAYLOAD);
    if let Some(error) = server_error.borrow_mut().take() {
        return Err(Box::new(error));
    }

    // Both directions have a valid packet followed by a corrupted tag/MAC.
    // This helper runs for every packet suite, including both CTR MAC modes.
    client.write_payload(CLIENT_PAYLOAD)?;
    server.write_payload(SERVER_PAYLOAD)?;
    for queue in [&client_to_server, &server_to_client] {
        let mut queue = queue.borrow_mut();
        let byte = if corrupt_length {
            queue.front_mut()
        } else {
            queue.back_mut()
        };
        *byte.ok_or("missing frame")? ^= if corrupt_length { 0x80 } else { 1 };
    }
    assert!(server.read_auth_packet().is_err());
    assert!(client.read_payload().is_err());
    client_to_server.borrow_mut().extend([1, 2, 3, 4]);
    server_to_client.borrow_mut().extend([1, 2, 3, 4]);
    let inbound_server = client_to_server.borrow().clone();
    let inbound_client = server_to_client.borrow().clone();
    assert!(!server.is_established());
    assert!(!client.is_established());
    assert!(server.read_auth_packet().is_err());
    assert!(client.read_payload().is_err());
    assert!(server.write_payload(SERVER_PAYLOAD).is_err());
    assert!(client.write_payload(CLIENT_PAYLOAD).is_err());
    assert_eq!(*client_to_server.borrow(), inbound_server);
    assert_eq!(*server_to_client.borrow(), inbound_client);
    Ok(())
}

fn raw_derivation_lengths() -> DerivationLengths {
    DerivationLengths {
        a: 16,
        b: 16,
        c: 16,
        d: 16,
        e: 32,
        f: 32,
    }
}

fn raw_protector(
    iv: &[u8],
    encryption_key: &[u8],
    integrity_key: &[u8],
) -> Result<PacketProtector, Box<dyn std::error::Error>> {
    Ok(PacketProtector::new_with_compression(
        PacketSuite::new(AES128_CTR, Some(HMAC_SHA2_256))?,
        PacketKeyMaterial::hmac(iv, encryption_key, integrity_key),
        CompressionAlgorithm::None,
    )?)
}

struct RawPeer<S> {
    stream: S,
    sequence: SequenceState,
    session_id: Vec<u8>,
    client_version: String,
    server_version: String,
    read_protector: Option<PacketProtector>,
    write_protector: Option<PacketProtector>,
}

impl<S> RawPeer<S>
where
    S: Read + Write,
{
    fn send_plain(
        &mut self,
        payload: &[u8],
        message_type: u8,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.sequence.classify_outbound(message_type)?;
        let padding = transport::random_unprotected_padding(payload.len())?;
        let packet = build_packet_default(payload, |target| {
            target.copy_from_slice(&padding);
        })?;
        self.stream.write_all(&packet)?;
        self.sequence.observe_outbound(message_type)?;
        self.sequence.commit_outbound()?;
        Ok(())
    }

    fn receive_plain(&mut self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let payload = transport::read_unprotected_packet(&mut self.stream)?;
        let message_type = payload.first().copied().unwrap_or_default();
        self.sequence.observe_inbound(message_type)?;
        self.sequence.commit_inbound()?;
        Ok(payload)
    }

    fn begin_rekey(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.sequence.begin_rekey()?;
        Ok(())
    }

    fn send_rekey(
        &mut self,
        payload: &[u8],
        message_type: u8,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.sequence.classify_rekey_outbound(message_type)?;
        let protector = self
            .write_protector
            .as_mut()
            .ok_or("raw peer has no write protector")?;
        let sequence = self.sequence.outbound_sequence();
        let padding = transport::random_padding(payload.len(), protector.suite())?;
        let packet = protector.seal(sequence, payload, &padding)?;
        self.stream.write_all(&packet)?;
        self.sequence.observe_rekey_outbound(message_type)?;
        self.sequence.commit_outbound()?;
        Ok(())
    }

    fn receive_protected(&mut self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let protector = self
            .read_protector
            .as_mut()
            .ok_or("raw peer has no read protector")?;
        let sequence = self.sequence.inbound_sequence();
        let payload = transport::read_eam_payload(&mut self.stream, protector, sequence)?;
        let message_type = payload.first().copied().unwrap_or_default();
        if self.sequence.rekey_active() {
            self.sequence.observe_rekey_inbound(message_type)?;
        }
        self.sequence.commit_inbound()?;
        Ok(payload)
    }

    fn complete_rekey(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.sequence.complete_rekey_exchange()?;
        Ok(())
    }

    fn install_rekey_protectors(
        &mut self,
        derived: &DerivedKeys,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.read_protector = Some(raw_protector(
            &derived.iv_server_to_client,
            &derived.encryption_key_server_to_client,
            &derived.integrity_key_server_to_client,
        )?);
        self.write_protector = Some(raw_protector(
            &derived.iv_client_to_server,
            &derived.encryption_key_client_to_server,
            &derived.integrity_key_client_to_server,
        )?);
        Ok(())
    }

    fn send_application(&mut self, payload: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        let protector = self
            .write_protector
            .as_mut()
            .ok_or("raw peer has no write protector")?;
        let sequence = self.sequence.outbound_sequence();
        let padding = transport::random_padding(payload.len(), protector.suite())?;
        let packet = protector.seal(sequence, payload, &padding)?;
        self.stream.write_all(&packet)?;
        self.sequence.commit_outbound()?;
        Ok(())
    }
}

fn complete_raw_initial(
    config: &ServerConfig,
    expected_key: Ed25519PublicKey,
    strict: bool,
) -> Result<(ServerTransport<Stream<'_>>, RawPeer<Stream<'_>>), Box<dyn std::error::Error>> {
    complete_raw_initial_with_gate(config, expected_key, strict, None)
}

fn complete_raw_initial_with_gate(
    config: &ServerConfig,
    expected_key: Ed25519PublicKey,
    strict: bool,
    read_gate: Option<Rc<RefCell<ReadGate>>>,
) -> Result<(ServerTransport<Stream<'_>>, RawPeer<Stream<'_>>), Box<dyn std::error::Error>> {
    complete_raw_initial_with_gates(config, expected_key, strict, read_gate, None)
}

fn complete_raw_initial_with_write_gate(
    config: &ServerConfig,
    expected_key: Ed25519PublicKey,
    strict: bool,
    write_gate: Rc<RefCell<WriteGate>>,
) -> Result<(ServerTransport<Stream<'_>>, RawPeer<Stream<'_>>), Box<dyn std::error::Error>> {
    complete_raw_initial_with_gates(config, expected_key, strict, None, Some(write_gate))
}

fn complete_raw_initial_with_gates<'a>(
    config: &'a ServerConfig,
    expected_key: Ed25519PublicKey,
    strict: bool,
    read_gate: Option<Rc<RefCell<ReadGate>>>,
    write_gate: Option<Rc<RefCell<WriteGate>>>,
) -> Result<(ServerTransport<Stream<'a>>, RawPeer<Stream<'a>>), Box<dyn std::error::Error>> {
    let (mut client_stream, mut server_stream, client_to_server) = duplex_pair();
    server_stream.read_gate = read_gate;
    server_stream.write_gate = write_gate;
    let server_stream_for_handshake = server_stream.clone();
    let server_handshake = Rc::new(RefCell::new(None));
    let server_error = Rc::new(RefCell::new(None));
    let driver = {
        let server_stream = server_stream_for_handshake.clone();
        let server_handshake = Rc::clone(&server_handshake);
        let server_error = Rc::clone(&server_error);
        let client_to_server = Rc::clone(&client_to_server);
        let config_for_callback = config;
        Rc::new(RefCell::new(move || {
            advance_server(
                config_for_callback,
                server_stream.clone(),
                &server_handshake,
                &server_error,
                &client_to_server,
            );
        })) as Driver<'a>
    };
    client_stream.set_driver(driver);
    client_stream.write_all(b"SSH-2.0-neotales_ssh_0.1\r\n")?;
    let server_version = transport::read_peer_identification(&mut client_stream)?;
    let client_version = "SSH-2.0-neotales_ssh_0.1".to_owned();
    let mut peer = RawPeer {
        stream: client_stream,
        sequence: SequenceState::new(),
        session_id: Vec::new(),
        client_version: client_version.clone(),
        server_version: server_version.clone(),
        read_protector: None,
        write_protector: None,
    };
    let client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, strict);
    let client_kexinit_payload = client_kexinit.encode()?;
    // The strict decision must be installed before the peer's KEXINIT is
    // recorded, matching the production handshake ordering.
    peer.sequence.set_strict_kex(strict)?;
    peer.send_plain(&client_kexinit_payload, 20)?;
    let server_kexinit_payload = peer.receive_plain()?;
    let server_kexinit = KexInit::decode(&server_kexinit_payload)?;
    assert!(
        server_kexinit
            .kex_algorithms
            .contains(&KEX_MLKEM768X25519_SHA256.to_owned())
    );
    let context = KexContext::new(
        &client_version,
        &server_version,
        client_kexinit_payload.as_slice(),
        server_kexinit_payload.as_slice(),
        KEX_MLKEM768X25519_SHA256,
    )?;
    let client_kex = MlKemClientKex::from_seeds(&[0x31; 64], &[0x32; 32]);
    peer.send_plain(&client_kex.init_message()?, 30)?;
    let reply = peer.receive_plain()?;
    let completion = client_kex.complete(&context, &reply)?;
    verify_host_key_signature(
        &expected_key,
        &completion.signature_blob,
        &completion.exchange_hash,
    )?;
    let derived = derive_keys(
        &completion.shared_secret,
        &completion.exchange_hash,
        &completion.session_id,
        raw_derivation_lengths(),
    )?;
    peer.session_id = completion.session_id.to_vec();
    peer.send_plain(&[21], 21)?;
    let server_newkeys = peer.receive_plain()?;
    assert_eq!(server_newkeys, [21]);
    peer.sequence.complete_initial_kex()?;
    peer.read_protector = Some(raw_protector(
        &derived.iv_server_to_client,
        &derived.encryption_key_server_to_client,
        &derived.integrity_key_server_to_client,
    )?);
    peer.write_protector = Some(raw_protector(
        &derived.iv_client_to_server,
        &derived.encryption_key_client_to_server,
        &derived.integrity_key_client_to_server,
    )?);
    let server = server_handshake
        .borrow_mut()
        .take()
        .ok_or("server handshake did not complete")?
        .into_transport()?;
    if let Some(error) = server_error.borrow_mut().take() {
        return Err(Box::new(error));
    }
    Ok((server, peer))
}

#[test]
fn server_partial_protected_read_resumes_without_advancing_sequence()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(44);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(ReadGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_gate(&config, expected_key, true, Some(Rc::clone(&gate)))?;
    peer.send_application(&[50, 1, 2])?;
    peer.send_application(&[50, 3, 4])?;

    gate.borrow_mut().arm(3);
    for (expected_sequence, expected_payload) in [(0_u32, &[50, 1, 2][..]), (1, &[50, 3, 4][..])] {
        loop {
            match server.read_auth_packet() {
                Ok(payload) => {
                    assert_eq!(payload, expected_payload);
                    break;
                }
                Err(ServerTransportError::Transport(TransportError::Io(error)))
                    if error.kind() == io::ErrorKind::WouldBlock =>
                {
                    assert_eq!(server.inbound_sequence(), expected_sequence);
                    gate.borrow_mut().release(3);
                }
                Err(error) => return Err(Box::new(error)),
            }
        }
    }
    assert_eq!(server.inbound_sequence(), 2);
    Ok(())
}

#[test]
fn server_partial_protected_write_resumes_without_advancing_sequence()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(45);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
    let initial_sequence = server.outbound_sequence();

    gate.borrow_mut().arm(3);
    assert!(matches!(
        server.write_payload(SERVER_PAYLOAD),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert_eq!(server.outbound_sequence(), initial_sequence);

    gate.borrow_mut().open();
    server.write_payload(SERVER_PAYLOAD)?;
    assert_eq!(server.outbound_sequence(), initial_sequence + 1);
    assert_eq!(peer.receive_protected()?, SERVER_PAYLOAD);
    Ok(())
}

#[test]
fn server_rekey_resumes_split_kexinit_and_reply() -> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(46);
    let expected_key = *signer.public_key();
    let config = ServerConfig::new(signer);
    let gate = Rc::new(RefCell::new(WriteGate::default()));
    let (mut server, mut peer) =
        complete_raw_initial_with_write_gate(&config, expected_key, true, Rc::clone(&gate))?;
    let initial_sequence = server.outbound_sequence();
    let session_id = server.session_id().to_vec();

    gate.borrow_mut().arm(3);
    assert!(matches!(
        server.begin_rekey(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(server.rekey_active());
    assert_eq!(server.outbound_sequence(), initial_sequence);
    gate.borrow_mut().open();
    server.begin_rekey()?;
    assert_eq!(server.outbound_sequence(), initial_sequence + 1);

    peer.begin_rekey()?;
    let server_kexinit = peer.receive_protected()?;
    assert_eq!(server_kexinit.first(), Some(&20));
    let mut client_kexinit = proposal(KEX_MLKEM768X25519_SHA256, AES128_CTR, HMAC_SHA2_256, false);
    client_kexinit.cookie = [0x72; 16];
    let client_kexinit_payload = client_kexinit.encode()?;
    peer.send_rekey(&client_kexinit_payload, 20)?;
    server.advance_rekey()?;

    let context = KexContext::new(
        &peer.client_version,
        &peer.server_version,
        client_kexinit_payload.as_slice(),
        server_kexinit.as_slice(),
        KEX_MLKEM768X25519_SHA256,
    )?;
    let client_kex = MlKemClientKex::from_seeds(&[0x81; 64], &[0x82; 32]);
    peer.send_rekey(&client_kex.init_message()?, 30)?;

    gate.borrow_mut().arm(3);
    assert!(matches!(
        server.advance_rekey(),
        Err(ServerTransportError::Transport(TransportError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert_eq!(server.outbound_sequence(), initial_sequence + 1);
    gate.borrow_mut().open();
    assert!(server.advance_rekey()?);
    assert_eq!(server.outbound_sequence(), 0);
    assert!(server.rekey_reset_applied(sequence::Direction::Outbound));

    let reply = peer.receive_protected()?;
    let completion = client_kex.complete(&context, &reply)?;
    let server_newkeys = peer.receive_protected()?;
    assert_eq!(server_newkeys, [21]);
    let derived = derive_keys(
        &completion.shared_secret,
        &completion.exchange_hash,
        &session_id,
        raw_derivation_lengths(),
    )?;
    peer.send_rekey(&[21], 21)?;
    peer.complete_rekey()?;
    peer.install_rekey_protectors(&derived)?;
    server.advance_rekey()?;
    assert!(!server.rekey_active());
    Ok(())
}

fn proposal(kex: &str, cipher: &str, mac: &str, strict: bool) -> KexInit {
    let mut kex_names = vec![kex.to_owned()];
    if strict {
        kex_names.push(KEX_STRICT_C_V00_OPENSSH.to_owned());
    }
    KexInit::from_lists(
        [0; 16],
        kex_names,
        vec![HOST_KEY_SSH_ED25519.to_owned()],
        vec![cipher.to_owned()],
        vec![cipher.to_owned()],
        vec![mac.to_owned()],
        vec![mac.to_owned()],
        vec![COMPRESSION_NONE.to_owned()],
        vec![COMPRESSION_NONE.to_owned()],
        Vec::new(),
        Vec::new(),
        false,
        0,
    )
}

#[test]
fn unauthenticated_server_rejects_non_auth_packets_without_advancing_sequence()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = signer(12);
    let config = ServerConfig::new(signer);
    let (mut client_stream, server_stream, client_to_server) = duplex_pair();
    let server_handshake = Rc::new(RefCell::new(None));
    let server_error = Rc::new(RefCell::new(None));
    let driver = {
        let server_stream = server_stream.clone();
        let server_handshake = Rc::clone(&server_handshake);
        let server_error = Rc::clone(&server_error);
        let client_to_server = Rc::clone(&client_to_server);
        let config = &config;
        Rc::new(RefCell::new(move || {
            advance_server(
                config,
                server_stream.clone(),
                &server_handshake,
                &server_error,
                &client_to_server,
            );
        })) as Driver<'_>
    };
    client_stream.set_driver(driver);
    let mut client = ClientConfig::new().connect(client_stream, |_key| Ok::<(), Infallible>(()))?;
    let mut server = server_handshake
        .borrow_mut()
        .take()
        .ok_or("server handshake did not complete")?
        .into_transport()?;
    client.write_payload(&[80, b'n', b'o'])?;
    assert!(matches!(
        server.read_auth_packet(),
        Err(ServerTransportError::UnauthenticatedMessage)
    ));
    assert_eq!(server.inbound_sequence(), 0);
    assert!(!server.is_established());
    assert!(server.rekey_is_terminal());
    Ok(())
}

fn advance_server<'a, S>(
    config: &'a ServerConfig,
    server_stream: S,
    handshake: &Rc<RefCell<Option<ServerHandshake<'a, S>>>>,
    error: &Rc<RefCell<Option<HandshakeError>>>,
    client_to_server: &Rc<RefCell<VecDeque<u8>>>,
) where
    S: Read + Write,
{
    let mut handshake = handshake.borrow_mut();
    if handshake.is_none() {
        if !has_client_identification(client_to_server) {
            return;
        }
        match config.start(server_stream) {
            Ok(started) => *handshake = Some(started),
            Err(start_error) => {
                *error.borrow_mut() = Some(start_error);
                return;
            }
        }
    }
    let Some(started) = handshake.as_mut() else {
        return;
    };
    if let Err(advance_error) = started.advance() {
        *error.borrow_mut() = Some(advance_error);
    }
}

fn has_client_identification(bytes: &Rc<RefCell<VecDeque<u8>>>) -> bool {
    let bytes: Vec<u8> = bytes.borrow().iter().copied().collect();
    let mut line_start = 0_usize;
    while let Some(relative_end) = bytes[line_start..]
        .windows(2)
        .position(|window| window == b"\r\n")
    {
        let end = line_start + relative_end;
        if bytes
            .get(line_start..end)
            .is_some_and(|line| line.starts_with(b"SSH-"))
        {
            return true;
        }
        line_start = end + 2;
    }
    false
}

fn duplex_pair<'a>() -> (Stream<'a>, Stream<'a>, Rc<RefCell<VecDeque<u8>>>) {
    let client_to_server = Rc::new(RefCell::new(VecDeque::new()));
    let server_to_client = Rc::new(RefCell::new(VecDeque::new()));
    let client = Stream {
        input: Rc::clone(&server_to_client),
        output: Rc::clone(&client_to_server),
        driver: None,
        read_gate: None,
        write_gate: None,
    };
    let server = Stream {
        input: Rc::clone(&client_to_server),
        output: server_to_client,
        driver: None,
        read_gate: None,
        write_gate: None,
    };
    (client, server, client_to_server)
}

type Driver<'a> = Rc<RefCell<dyn FnMut() + 'a>>;

#[derive(Default)]
struct ReadGate {
    active: bool,
    remaining: usize,
}

impl ReadGate {
    fn arm(&mut self, length: usize) {
        self.active = true;
        self.remaining = length;
    }

    fn release(&mut self, length: usize) {
        self.remaining = length;
    }

    fn limit(&self, requested: usize) -> usize {
        if self.active {
            requested.min(self.remaining)
        } else {
            requested
        }
    }

    fn consume(&mut self, count: usize) {
        self.remaining = self.remaining.saturating_sub(count);
    }
}

#[derive(Default)]
struct WriteGate {
    active: bool,
    remaining: usize,
    terminal: bool,
}

impl WriteGate {
    fn arm(&mut self, length: usize) {
        self.active = true;
        self.remaining = length;
    }

    fn open(&mut self) {
        self.active = false;
        self.remaining = 0;
    }

    /// Arms a terminal write failure. Only the `test-support` refusal tests
    /// need it, so it does not exist in a build without that feature.
    #[cfg(feature = "test-support")]
    fn fail(&mut self) {
        self.terminal = true;
    }

    fn limit(&self, requested: usize) -> usize {
        if self.active {
            requested.min(self.remaining)
        } else {
            requested
        }
    }

    fn consume(&mut self, count: usize) {
        self.remaining = self.remaining.saturating_sub(count);
    }
}

#[derive(Clone)]
struct Stream<'a> {
    input: Rc<RefCell<VecDeque<u8>>>,
    output: Rc<RefCell<VecDeque<u8>>>,
    driver: Option<Driver<'a>>,
    read_gate: Option<Rc<RefCell<ReadGate>>>,
    write_gate: Option<Rc<RefCell<WriteGate>>>,
}

impl<'a> Stream<'a> {
    fn set_driver(&mut self, driver: Driver<'a>) {
        self.driver = Some(driver);
    }

    fn drive(&mut self) {
        let Some(driver) = self.driver.clone() else {
            return;
        };
        driver.borrow_mut()();
    }
}

impl Read for Stream<'_> {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        if target.is_empty() {
            return Ok(0);
        }
        if self.input.borrow().is_empty() {
            self.drive();
        }
        let limit = self
            .read_gate
            .as_ref()
            .map_or(target.len(), |gate| gate.borrow().limit(target.len()));
        if limit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "in-memory server stream is waiting for the next chunk",
            ));
        }
        let mut input = self.input.borrow_mut();
        if input.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "in-memory client stream is waiting for the server",
            ));
        }
        let count = target.len().min(input.len()).min(limit);
        for byte in &mut target[..count] {
            *byte = input.pop_front().ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "in-memory queue truncated")
            })?;
        }
        if let Some(gate) = &self.read_gate {
            gate.borrow_mut().consume(count);
        }
        Ok(count)
    }
}

impl Write for Stream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .write_gate
            .as_ref()
            .is_some_and(|gate| gate.borrow().terminal)
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "test terminal write failure",
            ));
        }
        let allowed = self
            .write_gate
            .as_ref()
            .map_or(bytes.len(), |gate| gate.borrow().limit(bytes.len()));
        if allowed == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "in-memory server write is waiting for the next chunk",
            ));
        }
        let count = allowed.min(bytes.len());
        self.output
            .borrow_mut()
            .extend(bytes[..count].iter().copied());
        if let Some(gate) = &self.write_gate {
            gate.borrow_mut().consume(count);
        }
        if count == bytes.len() {
            self.drive();
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A stream that delivers one byte per call and can alternate `WouldBlock`
/// before either a read or a write.
struct FragmentingIo {
    input: Cursor<Vec<u8>>,
    output: Rc<RefCell<Vec<u8>>>,
    block_reads: Rc<Cell<bool>>,
    block_writes: Rc<Cell<bool>>,
    read_toggle: bool,
    write_toggle: bool,
}

impl Read for FragmentingIo {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        if target.is_empty() {
            return Ok(0);
        }
        if self.block_reads.get() {
            self.read_toggle = !self.read_toggle;
            if self.read_toggle {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "fragmented read would block",
                ));
            }
        }
        let count = target.len().min(1);
        self.input.read(&mut target[..count])
    }
}

impl Write for FragmentingIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.block_writes.get() {
            self.write_toggle = !self.write_toggle;
            if self.write_toggle {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "fragmented write would block",
                ));
            }
        }
        let count = bytes.len().min(1);
        self.output.borrow_mut().extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct BlockingStream {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for BlockingStream {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        self.input.read(target)
    }
}

impl Write for BlockingStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn signer(seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&mut [seed; 32])
}
