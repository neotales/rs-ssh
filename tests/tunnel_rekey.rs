//! A TCP tunnel keeps forwarding byte-for-byte while the peer initiates a
//! rekey mid-transfer.
//!
//! The client side is the documented tunnel caller shape: it keeps polling
//! `dispatch_step` plus `TcpTunnel::poll_tcp` on a nonblocking SSH stream.
//! The server echoes the first chunk, then initiates a rekey. The
//! originator's second chunk is written only once the client transport has
//! consumed the peer `KEXINIT`, which is exactly the window in which a
//! step that returned mid-rekey would make `poll_tcp` read socket bytes it
//! cannot yet send.
use neotales_ssh::channel::{ChannelConnection, ChannelDispatch, ChannelEvent};
use neotales_ssh::hostkey::Ed25519Signer;
use neotales_ssh::tunnel::LocalListener;
use neotales_ssh::{ClientConfig, ServerConfig};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// Echoes every channel byte back, initiating one rekey after the first
/// chunk has been echoed.
fn serve_echo_then_rekey(
    listener: &TcpListener,
    before: &[u8],
    total: usize,
) -> Result<(), String> {
    let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut server = ServerConfig::new(Ed25519Signer::from_seed(&mut [8; 32]))
        .accept(stream)
        .map_err(|e| e.to_string())?;
    let policy = neotales_ssh::ServerAuthPolicy::new(4)
        .and_then(|policy| {
            policy.with_authorized_key(
                &Ed25519Signer::from_seed(&mut [49; 32])
                    .public_key_blob()
                    .expect("synthetic public key"),
            )
        })
        .map_err(|e| e.to_string())?;
    neotales_ssh::authenticate_server(&mut server, &policy).map_err(|e| e.to_string())?;
    let mut connection = ChannelConnection::new(server);
    let mut received: Vec<u8> = Vec::new();
    let mut rekeyed = false;
    while received.len() < total {
        match connection.dispatch_step().map_err(|e| e.to_string())? {
            ChannelDispatch::Event(ChannelEvent::OpenRequest(request)) => {
                let remote = connection
                    .allocate_channel_id()
                    .map_err(|e| e.to_string())?;
                connection
                    .confirm_open_with_limits(request.sender_channel(), remote, 65_536, 32_768)
                    .map_err(|e| e.to_string())?;
            }
            ChannelDispatch::Event(ChannelEvent::Data { channel, data }) => {
                received.extend_from_slice(&data);
                connection
                    .write_data(channel, &data)
                    .map_err(|e| e.to_string())?;
                if !rekeyed && received.starts_with(before) {
                    rekeyed = true;
                    // Staged form, not the blocking convenience: the
                    // client's WINDOW_ADJUST for the echoed chunk is an
                    // RFC 4253 §7.1 in-flight packet the exchange may
                    // retain, and the convenience form stops there. Drain
                    // a retained packet through `dispatch_step`, which
                    // routes it normally, then keep advancing.
                    connection
                        .transport_mut()
                        .begin_rekey()
                        .map_err(|e| e.to_string())?;
                    let mut deferred_echo: Vec<(u32, Vec<u8>)> = Vec::new();
                    while connection.transport().rekey_active() {
                        match connection.transport_mut().advance_rekey() {
                            Ok(_) => {}
                            Err(_) => {
                                if let ChannelDispatch::Event(ChannelEvent::Data {
                                    channel,
                                    data,
                                }) = connection.dispatch_step().map_err(|e| e.to_string())?
                                {
                                    received.extend_from_slice(&data);
                                    deferred_echo.push((channel, data));
                                }
                            }
                        }
                    }
                    for (channel, data) in deferred_echo {
                        connection
                            .write_data(channel, &data)
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[test]
fn tcp_tunnel_continues_across_peer_initiated_rekey() -> Result<(), Box<dyn std::error::Error>> {
    let before: &[u8] = b"before-rekey-";
    let during: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    let mut expected = before.to_vec();
    expected.extend_from_slice(&during);

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let server_before = before.to_vec();
    let server_total = expected.len();
    let server =
        std::thread::spawn(move || serve_echo_then_rekey(&listener, &server_before, server_total));

    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let wakeup = stream.try_clone()?;
    let mut client = ClientConfig::new().connect(stream, |_| Ok::<(), ()>(()))?;
    neotales_ssh::authenticate_client(
        &mut client,
        "user",
        &[neotales_ssh::ClientAuthMethod::public_key(
            neotales_ssh::auth::PublicKeySigner::ed25519(Ed25519Signer::from_seed(&mut [49; 32])),
        )],
        4,
    )?;
    // The tunnel caller multiplexes SSH with the TCP sockets, so the SSH
    // stream is nonblocking from here on and `dispatch_step` reports
    // `WouldBlock` instead of waiting.
    wakeup.set_nonblocking(true)?;

    let mut connection = ChannelConnection::new(client);
    let mut forward = LocalListener::bind("127.0.0.1", 0, b"destination", 80)?;
    let forward_address = forward.local_addr()?;
    let mut origin = TcpStream::connect(forward_address)?;
    origin.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut copy = loop {
        assert!(Instant::now() < deadline, "tunnel accept stalled");
        if let Some(copy) = forward.poll_accept(&mut connection)? {
            break copy;
        }
        std::thread::sleep(Duration::from_millis(1));
    };

    origin.write_all(before)?;
    let mut received: Vec<u8> = Vec::new();
    let mut echoed_before = false;
    let mut inbound_at_before_echo: u32 = 0;
    let mut sent_during = false;
    while received != expected {
        assert!(Instant::now() < deadline, "tunnel stalled across rekey");
        match connection.dispatch_step() {
            Ok(ChannelDispatch::Event(event)) => {
                let _handled = copy.handle_event(&mut connection, &event)?;
            }
            Err(error) if error.is_would_block() => {}
            Err(error) => return Err(format!("dispatch_step failed: {error:?}").into()),
            Ok(_) => {}
        }
        if echoed_before
            && !sent_during
            && connection.transport().inbound_sequence() > inbound_at_before_echo
        {
            // The client transport has consumed the peer KEXINIT. Bytes
            // written to the origin now enter the exact window Astra B-01
            // flagged: they must survive until the exchange completes.
            let mut written = 0;
            while written < during.len() {
                assert!(Instant::now() < deadline, "origin write stalled");
                match origin.write(&during[written..]) {
                    Ok(count) => written += count,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            sent_during = true;
        }
        copy.poll_tcp(&mut connection)
            .map_err(|e| format!("poll_tcp failed: {e:?}"))?;
        let mut buffer = [0u8; 8192];
        match origin.read(&mut buffer) {
            Ok(count) => received.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
        if !echoed_before && received == before {
            echoed_before = true;
            inbound_at_before_echo = connection.transport().inbound_sequence();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(received, expected);
    drop(copy);
    drop(forward);
    drop(origin);
    drop(connection);
    let server_result = server.join().map_err(|_| "server panicked")?;
    server_result.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    Ok(())
}
