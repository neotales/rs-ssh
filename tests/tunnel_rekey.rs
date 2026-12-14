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
//!
//! The second test drives the same caller shape through a client-initiated
//! rekey, where `rekey_active()` stays observable between steps: `poll_tcp`
//! must defer SSH writes (and a cancellation must defer its `CLOSE`)
//! without error while the exchange is open, and forwarding must resume
//! byte-for-byte once it completes.
use neotales_ssh::channel::{ChannelConnection, ChannelDispatch, ChannelEvent};
use neotales_ssh::hostkey::Ed25519Signer;
use neotales_ssh::tunnel::{LocalListener, TcpTunnel};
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

/// Echoes channel bytes until the peer sends `CLOSE`, reporting every byte
/// received and whether that CLOSE arrived.
fn serve_echo_until_close(listener: &TcpListener) -> Result<(Vec<u8>, bool), String> {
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
    let mut closed = false;
    while !closed {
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
            }
            ChannelDispatch::Event(ChannelEvent::Close { .. }) => closed = true,
            _ => {}
        }
    }
    Ok((received, closed))
}

type ClientConnection = ChannelConnection<neotales_ssh::ClientTransport<TcpStream>>;

/// Starts a client-initiated rekey. The KEXINIT write is the one blocking
/// write: it is tiny, and doing it on a blocking socket keeps the staged
/// exchange deterministic (no partial KEXINIT) while every following step
/// runs on the nonblocking caller shape.
fn begin_client_rekey(
    connection: &mut ClientConnection,
    wakeup: &TcpStream,
) -> Result<(), Box<dyn std::error::Error>> {
    wakeup.set_nonblocking(false)?;
    let result = connection.transport_mut().begin_rekey();
    wakeup.set_nonblocking(true)?;
    result.map_err(|error| format!("begin_rekey failed: {error:?}"))?;
    Ok(())
}

/// Drives an active client rekey to completion through `dispatch_step`,
/// routing events to the tunnel and polling it (deferred) between steps.
fn drive_client_rekey(
    connection: &mut ClientConnection,
    copy: &mut TcpTunnel,
    deadline: Instant,
) -> Result<(), Box<dyn std::error::Error>> {
    while connection.transport().rekey_active() {
        assert!(Instant::now() < deadline, "client rekey stalled");
        match connection.dispatch_step() {
            Ok(ChannelDispatch::Event(event)) => {
                copy.handle_event(connection, &event)?;
            }
            Ok(_) => {}
            Err(error) if error.is_would_block() => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => {
                return Err(format!("dispatch_step failed during rekey: {error:?}").into());
            }
        }
        copy.poll_tcp(connection)?;
    }
    Ok(())
}

fn write_origin(
    origin: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut written = 0;
    while written < bytes.len() {
        assert!(Instant::now() < deadline, "origin write stalled");
        match origin.write(&bytes[written..]) {
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Reads whatever the origin already has, without blocking.
fn read_origin(
    origin: &mut TcpStream,
    received: &mut Vec<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut buffer = [0u8; 8192];
    match origin.read(&mut buffer) {
        Ok(count) => received.extend_from_slice(&buffer[..count]),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// A client-initiated rekey stays observable between steps, so the tunnel
/// caller can prove the deferral directly: bytes arriving mid-rekey are
/// not consumed, a cancellation CLOSE is not attempted, and both resume
/// byte-for-byte once the exchange completes.
#[test]
fn tcp_tunnel_defers_polling_and_cancellation_close_during_client_rekey()
-> Result<(), Box<dyn std::error::Error>> {
    let before: &[u8] = b"before-rekey-";
    let during: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    let mut expected = before.to_vec();
    expected.extend_from_slice(&during);

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || serve_echo_until_close(&listener));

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

    // Establish byte-for-byte forwarding before any rekey.
    write_origin(&mut origin, before, deadline)?;
    let mut received: Vec<u8> = Vec::new();
    while received != before {
        assert!(Instant::now() < deadline, "tunnel stalled before rekey");
        match connection.dispatch_step() {
            Ok(ChannelDispatch::Event(event)) => {
                copy.handle_event(&mut connection, &event)?;
            }
            Err(error) if error.is_would_block() => {}
            Err(error) => return Err(format!("dispatch_step failed: {error:?}").into()),
            Ok(_) => {}
        }
        copy.poll_tcp(&mut connection)?;
        read_origin(&mut origin, &mut received)?;
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(received, before);

    // Mid-rekey window, held open by not driving a step yet: origin bytes
    // must stay in the TCP socket and polling must not error or consume
    // them, because the transport refuses channel writes until the
    // exchange completes.
    begin_client_rekey(&mut connection, &wakeup)?;
    assert!(connection.transport().rekey_active());
    write_origin(&mut origin, &during, deadline)?;
    for _ in 0..3 {
        assert!(connection.transport().rekey_active());
        copy.poll_tcp(&mut connection)
            .map_err(|e| format!("poll_tcp during rekey failed: {e:?}"))?;
        read_origin(&mut origin, &mut received)?;
        assert_eq!(
            received, before,
            "no echoed byte may overtake the still-open rekey"
        );
    }
    drive_client_rekey(&mut connection, &mut copy, deadline)?;
    assert!(!connection.transport().rekey_active());

    // Forwarding resumes exactly where it paused, byte-for-byte.
    while received != expected {
        assert!(Instant::now() < deadline, "tunnel stalled across rekey");
        match connection.dispatch_step() {
            Ok(ChannelDispatch::Event(event)) => {
                copy.handle_event(&mut connection, &event)?;
            }
            Err(error) if error.is_would_block() => {}
            Err(error) => return Err(format!("dispatch_step failed: {error:?}").into()),
            Ok(_) => {}
        }
        copy.poll_tcp(&mut connection)?;
        read_origin(&mut origin, &mut received)?;
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(received, expected);

    // A second rekey, this time cancelled inside the window: the CLOSE
    // must be deferred (not attempted, not an error) while the exchange
    // is active, then flushed by polling once it completes.
    begin_client_rekey(&mut connection, &wakeup)?;
    assert!(connection.transport().rekey_active());
    copy.cancel(&mut connection)
        .map_err(|e| format!("cancel during rekey failed: {e:?}"))?;
    assert!(copy.is_finished());
    assert!(connection.transport().rekey_active());
    copy.poll_tcp(&mut connection)
        .map_err(|e| format!("poll_tcp after cancel during rekey failed: {e:?}"))?;
    drive_client_rekey(&mut connection, &mut copy, deadline)?;
    assert!(!connection.transport().rekey_active());
    copy.poll_tcp(&mut connection)?;

    let (server_received, closed) = server.join().map_err(|_| "server panicked")??;
    assert!(
        closed,
        "the deferred CLOSE reached the peer after the rekey"
    );
    assert_eq!(server_received, expected);
    Ok(())
}
