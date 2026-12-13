// `missing_docs` is a workspace lint aimed at the published API. An integration
// test binary has no public API to document, so the lint firing here is noise
// rather than a finding, and leaving it in makes the real count on the library
// unreadable. Scoped to this file: an undocumented public item in the crate is
// still reported.
#![allow(missing_docs, unreachable_pub)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::error::Error as StdError;
use std::rc::Rc;

use neotales_ssh::channel::{
    ChannelConnection, ChannelEvent, ChannelId, ChannelTransport, ChannelTransportError,
    SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
};
use neotales_ssh::{Error, Reader, Writer};
use tcpip_forward::{
    CANCEL_TCPIP_FORWARD_REQUEST, ClientTcpipForward, FORWARDED_TCPIP_CHANNEL_TYPE,
    ForwardedTcpipTuple, MAX_PENDING_TCPIP_FORWARD_REQUESTS, MAX_TCPIP_FORWARD_BINDINGS,
    ServerTcpipForward, TCPIP_FORWARD_REQUEST, TcpipForwardError, TcpipForwardGlobalRequest,
    TcpipForwardRequestKind, TcpipForwardResponse,
};

#[allow(dead_code)]
#[path = "../src/tcpip_forward.rs"]
mod tcpip_forward;

#[derive(Clone, Debug)]
struct MemoryTransport {
    incoming: Rc<RefCell<VecDeque<Vec<u8>>>>,
    outgoing: Rc<RefCell<VecDeque<Vec<u8>>>>,
}

impl MemoryTransport {
    fn pair() -> (Self, Self) {
        let client_to_server = Rc::new(RefCell::new(VecDeque::new()));
        let server_to_client = Rc::new(RefCell::new(VecDeque::new()));
        (
            Self {
                incoming: Rc::clone(&server_to_client),
                outgoing: Rc::clone(&client_to_server),
            },
            Self {
                incoming: Rc::clone(&client_to_server),
                outgoing: Rc::clone(&server_to_client),
            },
        )
    }

    fn outgoing_len(&self) -> usize {
        self.outgoing.borrow().len()
    }

    /// Queues one payload for the peer to read, bypassing the request encoder.
    fn send_to_peer(&self, payload: &[u8]) {
        self.outgoing.borrow_mut().push_back(payload.to_vec());
    }
}

impl ChannelTransport for MemoryTransport {
    fn write_channel_payload(&mut self, payload: &[u8]) -> Result<(), ChannelTransportError> {
        self.outgoing.borrow_mut().push_back(payload.to_vec());
        Ok(())
    }

    fn read_channel_payload(&mut self) -> Result<Vec<u8>, ChannelTransportError> {
        self.incoming
            .borrow_mut()
            .pop_front()
            .ok_or(ChannelTransportError::closed())
    }
}

#[test]
fn default_deny_writes_failure_without_creating_a_channel() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::new(server_transport);

    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;
    let result = server.dispatch_global_request()?;

    assert!(!result.accepted());
    assert_eq!(result.kind(), TcpipForwardRequestKind::TcpipForward);
    assert_eq!(server.connection().channel_count(), 0);
    assert_eq!(server.connection().pending_open_count(), 0);
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Failure
    );
    Ok(())
}

#[test]
fn dispatch_routes_global_forward_requests_and_replies_once() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::with_allow_callback(server_transport, |address, port| {
        address == b"127.0.0.1" && port == 8080
    });

    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;
    assert!(matches!(
        server.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::GlobalRequest {
            request_name,
            want_reply: false,
            ..
        } if request_name == TCPIP_FORWARD_REQUEST.as_bytes()
    ));
    assert!(server.has_binding(b"127.0.0.1", 8080));
    assert!(matches!(
        client.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::GlobalRequestSucceeded { data } if data.is_empty()
    ));
    assert_eq!(server.connection().transport().outgoing_len(), 0);

    client.request_cancel_tcpip_forward(b"127.0.0.1", 8080, false)?;
    assert!(matches!(
        server.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::GlobalRequest {
            request_name,
            want_reply: false,
            ..
        } if request_name == CANCEL_TCPIP_FORWARD_REQUEST.as_bytes()
    ));
    assert!(!server.has_binding(b"127.0.0.1", 8080));
    assert_eq!(server.connection().transport().outgoing_len(), 0);
    Ok(())
}

#[test]
fn policy_matches_exact_bind_bytes_and_does_not_widen_wildcards() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::with_allow_callback(server_transport, |address, port| {
        address == b"127.0.0.1" && port == 8080
    });

    for (address, expected) in [
        (b"127.0.0.1".as_slice(), true),
        (b"0.0.0.0".as_slice(), false),
        (b"".as_slice(), false),
    ] {
        client.request_tcpip_forward(address, 8080, true)?;
        let result = server.dispatch_global_request()?;
        assert_eq!(result.accepted(), expected);
        assert_eq!(
            client.read_global_response()?,
            if expected {
                TcpipForwardResponse::Success
            } else {
                TcpipForwardResponse::Failure
            }
        );
    }

    assert_eq!(server.binding_count(), 1);
    assert!(server.has_binding(b"127.0.0.1", 8080));
    assert!(!server.has_binding(b"0.0.0.0", 8080));
    assert!(!server.has_binding(b"", 8080));
    Ok(())
}

#[test]
fn allowed_forward_opens_forwarded_channel_moves_data_and_cancels_exactly()
-> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::with_allow_callback(server_transport, |address, port| {
        address == b"127.0.0.1" && port == 8080
    });

    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;
    let request = server.dispatch_global_request()?;
    assert!(request.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Success
    );

    let tuple = ForwardedTcpipTuple::new(b"127.0.0.1", 8080, b"192.0.2.10", 43210)?;
    let server_channel = server.open_forwarded(&tuple)?;
    let client_event = client.dispatch_one()?;
    let client_channel = match client_event {
        tcpip_forward::TcpipForwardEvent::Opened {
            channel,
            tuple: Some(received),
        } => {
            assert_eq!(received, tuple);
            channel
        }
        other => return Err(format!("unexpected client event: {other:?}").into()),
    };
    assert!(matches!(
        server.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::Opened {
            channel,
            tuple: Some(ref received),
        } if channel == server_channel && received == &tuple
    ));

    assert_eq!(client.send_data(client_channel, b"one payload")?, 11);
    assert!(matches!(
        server.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::Data { data, .. } if data == b"one payload"
    ));

    client.request_cancel_tcpip_forward(b"127.0.0.1", 8080, true)?;
    let cancelled = server.dispatch_global_request()?;
    assert!(cancelled.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Success
    );
    assert_eq!(server.binding_count(), 0);

    let before = server.connection().channel_count();
    assert!(matches!(
        server.open_forwarded(&tuple),
        Err(TcpipForwardError::NoBinding)
    ));
    assert_eq!(server.connection().channel_count(), before);
    Ok(())
}

#[test]
fn want_reply_false_changes_binding_without_writing_a_response() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server =
        ServerTcpipForward::with_allow_callback(server_transport, |_address, _port| true);

    client.request_tcpip_forward(b"127.0.0.1", 9000, false)?;
    let result = server.dispatch_global_request()?;
    assert!(result.accepted());
    assert_eq!(server.connection().transport().outgoing_len(), 0);
    assert!(server.has_binding(b"127.0.0.1", 9000));

    client.request_cancel_tcpip_forward(b"127.0.0.1", 9000, false)?;
    let cancelled = server.dispatch_global_request()?;
    assert!(cancelled.accepted());
    assert!(!server.has_binding(b"127.0.0.1", 9000));
    assert_eq!(server.connection().transport().outgoing_len(), 0);
    Ok(())
}

#[test]
fn port_zero_and_callback_panic_are_denials() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server =
        ServerTcpipForward::with_allow_callback(server_transport, |_address, _port| true);

    client.request_tcpip_forward(b"127.0.0.1", 0, true)?;
    let result = server.dispatch_global_request()?;
    assert!(!result.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Failure
    );
    assert_eq!(server.binding_count(), 0);

    server.set_allow_callback(|_address, _port| panic!("policy must fail closed"));
    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;
    let result = server.dispatch_global_request()?;
    assert!(!result.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Failure
    );
    assert_eq!(server.binding_count(), 0);
    Ok(())
}

#[test]
fn allocated_port_is_returned_only_for_an_explicitly_allowed_zero_request()
-> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::new(server_transport);
    server.set_port_allocator(|_| Some(42000));
    client.request_tcpip_forward(b"127.0.0.1", 0, true)?;
    assert!(!server.dispatch_global_request()?.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Failure
    );
    server.set_allow_callback(|_, port| port != 0);
    client.request_tcpip_forward(b"127.0.0.1", 0, true)?;
    assert!(!server.dispatch_global_request()?.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Failure
    );
    server.set_allow_callback(|_, _| true);
    client.request_tcpip_forward(b"127.0.0.1", 0, true)?;
    let event = server.dispatch_global_request()?;
    assert!(event.accepted());
    assert_eq!(event.allocated_port, Some(42000));
    assert!(server.has_binding(b"127.0.0.1", 42000));
    assert_eq!(client.read_global_response()?.allocated_port(), Some(42000));
    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;
    assert_eq!(server.dispatch_global_request()?.allocated_port, None);
    let response = client.read_global_response()?;
    assert_eq!(response, TcpipForwardResponse::Success);
    assert_eq!(response.allocated_port(), None);
    assert_eq!(response.encode()?, [81]);
    assert_eq!(
        TcpipForwardResponse::AllocatedPort(42000).encode()?,
        [81, 0, 0, 164, 16]
    );
    Ok(())
}

#[test]
fn forwarded_open_requires_an_exact_live_binding() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server =
        ServerTcpipForward::with_allow_callback(server_transport, |_address, _port| true);
    let tuple = ForwardedTcpipTuple::new(b"127.0.0.1", 8080, b"192.0.2.1", 1)?;

    client.connection_mut().open_channel(
        9,
        FORWARDED_TCPIP_CHANNEL_TYPE.as_bytes(),
        &tuple.encode()?,
    )?;
    let rejected = server.dispatch_one()?;
    assert!(matches!(
        rejected,
        tcpip_forward::TcpipForwardEvent::OpenRejected {
            reason: 1,
            tuple: Some(received),
            ..
        } if received == tuple
    ));
    assert_eq!(server.connection().channel_count(), 0);
    assert_eq!(server.connection().pending_open_count(), 0);
    assert!(matches!(
        client.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::OpenRejected {
            channel: Some(9),
            ..
        }
    ));
    Ok(())
}

#[test]
fn global_and_forwarded_wire_shapes_are_exact_and_bounded() -> Result<(), Box<dyn StdError>> {
    let request = TcpipForwardGlobalRequest::tcpip_forward(b"127.0.0.1", 8080, true)?;
    let encoded = request.encode()?;
    assert_eq!(encoded.first(), Some(&80));
    let mut reader = Reader::new(&encoded);
    assert_eq!(reader.read_byte()?, 80);
    assert_eq!(reader.read_string()?, TCPIP_FORWARD_REQUEST.as_bytes());
    assert!(reader.read_boolean()?);
    assert_eq!(reader.read_string()?, b"127.0.0.1");
    assert_eq!(reader.read_uint32()?, 8080);
    assert!(reader.is_empty());
    assert_eq!(TcpipForwardGlobalRequest::decode(&encoded)?, request);

    let mut trailing_request = Writer::new();
    trailing_request.write_byte(80);
    trailing_request.write_string(TCPIP_FORWARD_REQUEST)?;
    trailing_request.write_boolean(true);
    trailing_request.write_string("127.0.0.1")?;
    trailing_request.write_uint32(8080);
    trailing_request.write_byte(0);
    assert!(matches!(
        TcpipForwardGlobalRequest::decode(trailing_request.as_bytes()),
        Err(TcpipForwardError::TrailingBytes)
    ));

    let cancel = TcpipForwardGlobalRequest::cancel_tcpip_forward(b"", 8080, false)?;
    let cancel_bytes = cancel.encode()?;
    let mut cancel_reader = Reader::new(&cancel_bytes);
    assert_eq!(cancel_reader.read_byte()?, 80);
    assert_eq!(
        cancel_reader.read_string()?,
        CANCEL_TCPIP_FORWARD_REQUEST.as_bytes()
    );
    assert!(!cancel_reader.read_boolean()?);
    assert_eq!(cancel_reader.read_string()?, b"");
    assert_eq!(cancel_reader.read_uint32()?, 8080);
    assert!(cancel_reader.is_empty());

    let tuple = ForwardedTcpipTuple::new(b"::1", 443, b"127.0.0.1", 0)?;
    let tuple_bytes = tuple.encode()?;
    assert_eq!(ForwardedTcpipTuple::decode(&tuple_bytes)?, tuple);
    let mut trailing = tuple_bytes;
    trailing.push(0);
    assert!(matches!(
        ForwardedTcpipTuple::decode(&trailing),
        Err(TcpipForwardError::TrailingBytes)
    ));
    assert!(ForwardedTcpipTuple::new(b"", 443, b"127.0.0.1", 0).is_err());
    assert!(ForwardedTcpipTuple::new(b"::1", 0, b"127.0.0.1", 0).is_err());
    assert!(ForwardedTcpipTuple::new(b"::1", 443, b"127.0.0.1", 65_536).is_err());

    assert_eq!(
        TcpipForwardResponse::decode(&[81])?,
        TcpipForwardResponse::Success
    );
    assert_eq!(
        TcpipForwardResponse::decode(&[82])?,
        TcpipForwardResponse::Failure
    );
    assert!(TcpipForwardResponse::decode(&[81, 0]).is_err());
    Ok(())
}

#[test]
fn channel_helpers_use_the_published_connection_without_reimplementing_windowing() {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let client = ClientTcpipForward::new(client_transport);
    let server = ServerTcpipForward::new(server_transport);
    let _: &ChannelConnection<_> = client.connection();
    let _: &ChannelConnection<_> = server.connection();
    let _ = std::mem::size_of::<ChannelId>();
    assert_eq!(client.connection().channel_count(), 0);
    assert_eq!(server.connection().pending_open_count(), 0);
    let _ = ChannelEvent::Data {
        channel: 0,
        data: Vec::new(),
    };
    let _: Option<Error> = None;
}

#[test]
fn module_has_no_external_forwarding_runtime() {
    let source = include_str!("../src/tcpip_forward.rs");
    assert!(!source.contains("std::net"));
    assert!(!source.contains("std::process"));
    assert!(!source.contains("std::thread"));
    assert!(!source.contains("TcpStream"));
    assert!(!source.contains("unwrap()"));
    assert!(!source.contains("expect("));
}

#[test]
fn unsolicited_forwarded_open_is_rejected_before_any_request() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::new(server_transport);
    let tuple = ForwardedTcpipTuple::new(b"127.0.0.1", 8080, b"192.0.2.1", 40_000)?;

    // The peer opens a forwarded channel the client never asked for.
    server.connection_mut().open_channel(
        7,
        FORWARDED_TCPIP_CHANNEL_TYPE.as_bytes(),
        &tuple.encode()?,
    )?;
    assert!(matches!(
        client.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::OpenRejected {
            channel: None,
            reason: SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
            tuple: Some(ref received),
            ..
        } if received == &tuple
    ));
    assert_eq!(client.connection().channel_count(), 0);
    assert_eq!(client.connection().pending_open_count(), 0);
    assert_eq!(client.authorized_binding_count(), 0);
    assert!(matches!(
        server.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::OpenRejected {
            channel: Some(7),
            ..
        }
    ));
    Ok(())
}

#[test]
fn forwarded_open_is_rejected_after_a_confirmed_cancel() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::with_allow_callback(server_transport, |_, _| true);
    let tuple = ForwardedTcpipTuple::new(b"127.0.0.1", 8080, b"192.0.2.1", 40_000)?;

    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;
    assert!(server.dispatch_global_request()?.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Success
    );
    assert_eq!(client.authorized_binding_count(), 1);
    assert!(client.is_binding_authorized(b"127.0.0.1", 8080));

    client.request_cancel_tcpip_forward(b"127.0.0.1", 8080, true)?;
    assert!(server.dispatch_global_request()?.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Success
    );
    assert_eq!(client.authorized_binding_count(), 0);
    assert!(!client.is_binding_authorized(b"127.0.0.1", 8080));

    // A peer that ignores the cancellation must not get a confirmed channel.
    server.connection_mut().open_channel(
        8,
        FORWARDED_TCPIP_CHANNEL_TYPE.as_bytes(),
        &tuple.encode()?,
    )?;
    assert!(matches!(
        client.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::OpenRejected {
            reason: SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
            ..
        }
    ));
    assert_eq!(client.connection().channel_count(), 0);
    Ok(())
}

#[test]
fn confirmed_port_zero_and_wildcard_bindings_authorize_matching_opens()
-> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::with_allow_callback(server_transport, |_, _| true);
    server.set_port_allocator(|_| Some(42_000));

    client.request_tcpip_forward(b"127.0.0.1", 0, true)?;
    let outcome = server.dispatch_global_request()?;
    assert!(outcome.accepted());
    assert_eq!(outcome.allocated_port, Some(42_000));
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::AllocatedPort(42_000)
    );
    assert_eq!(client.authorized_binding_count(), 1);
    assert!(client.is_binding_authorized(b"127.0.0.1", 42_000));
    assert!(!client.is_binding_authorized(b"127.0.0.1", 0));

    let tuple = ForwardedTcpipTuple::new(b"127.0.0.1", 42_000, b"192.0.2.1", 40_000)?;
    server.open_forwarded(&tuple)?;
    assert!(matches!(
        client.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::Opened { tuple: Some(ref received), .. }
            if received == &tuple
    ));
    assert!(matches!(
        server.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::Opened { .. }
    ));

    // A wildcard bind authorizes the same port on any reported address, but no
    // other port.
    client.request_tcpip_forward(b"0.0.0.0", 8081, true)?;
    assert!(server.dispatch_global_request()?.accepted());
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Success
    );
    assert!(client.is_binding_authorized(b"10.1.2.3", 8081));

    // The peer reports the address the connection arrived on, not the wildcard
    // the client bound.
    let wildcard_tuple = ForwardedTcpipTuple::new(b"10.1.2.3", 8081, b"192.0.2.2", 40_001)?;
    server.connection_mut().open_channel(
        10,
        FORWARDED_TCPIP_CHANNEL_TYPE.as_bytes(),
        &wildcard_tuple.encode()?,
    )?;
    assert!(matches!(
        client.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::Opened { .. }
    ));

    let wrong_port = ForwardedTcpipTuple::new(b"10.1.2.3", 8082, b"192.0.2.2", 40_002)?;
    server.connection_mut().open_channel(
        11,
        FORWARDED_TCPIP_CHANNEL_TYPE.as_bytes(),
        &wrong_port.encode()?,
    )?;
    assert!(matches!(
        client.dispatch_one()?,
        tcpip_forward::TcpipForwardEvent::OpenRejected {
            reason: SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
            ..
        }
    ));
    Ok(())
}

#[test]
fn port_zero_success_without_an_allocated_port_is_rejected() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    client.request_tcpip_forward(b"127.0.0.1", 0, true)?;
    // Success with no allocated-port field cannot answer a port-zero request.
    server_transport.send_to_peer(&[81]);
    assert!(matches!(
        client.read_global_response(),
        Err(TcpipForwardError::InvalidResponse)
    ));
    assert_eq!(client.authorized_binding_count(), 0);
    Ok(())
}

#[test]
fn fixed_port_success_carrying_an_allocated_port_is_rejected() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;
    // A fixed port has nothing to allocate, so a port payload is invalid.
    server_transport.send_to_peer(&[81, 0, 0, 0x9c, 0x40]);
    assert!(matches!(
        client.dispatch_one(),
        Err(TcpipForwardError::InvalidResponse)
    ));
    assert_eq!(client.authorized_binding_count(), 0);

    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    client.request_cancel_tcpip_forward(b"127.0.0.1", 8080, true)?;
    server_transport.send_to_peer(&[81, 0, 0, 0x9c, 0x40]);
    assert!(matches!(
        client.read_global_response(),
        Err(TcpipForwardError::InvalidResponse)
    ));
    Ok(())
}

#[test]
fn opaque_reply_requesting_requests_keep_the_reply_queue_in_order() -> Result<(), Box<dyn StdError>>
{
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    client.request(&TcpipForwardGlobalRequest::unknown(
        b"noop@example.com",
        true,
        b"",
    ))?;
    client.request_tcpip_forward(b"127.0.0.1", 8080, true)?;

    server_transport.send_to_peer(&[82]);
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Failure
    );
    server_transport.send_to_peer(&[81]);
    assert_eq!(
        client.read_global_response()?,
        TcpipForwardResponse::Success
    );
    assert!(client.is_binding_authorized(b"127.0.0.1", 8080));
    Ok(())
}

#[test]
fn pending_reply_queue_is_bounded() -> Result<(), Box<dyn StdError>> {
    let (client_transport, _server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    for port in 1..=u32::try_from(MAX_PENDING_TCPIP_FORWARD_REQUESTS)? {
        client.request_tcpip_forward(b"127.0.0.1", port, true)?;
    }
    assert!(matches!(
        client.request_tcpip_forward(b"127.0.0.1", 65_000, true),
        Err(TcpipForwardError::TooManyPendingRequests)
    ));
    Ok(())
}

#[test]
fn server_binding_cap_rejects_the_65th_distinct_binding() -> Result<(), Box<dyn StdError>> {
    let (client_transport, server_transport) = MemoryTransport::pair();
    let mut client = ClientTcpipForward::new(client_transport);
    let mut server = ServerTcpipForward::with_allow_callback(server_transport, |_, _| true);
    let cap = u32::try_from(MAX_TCPIP_FORWARD_BINDINGS)?;

    for port in 1..=cap {
        client.request_tcpip_forward(b"127.0.0.1", port, false)?;
        assert!(server.dispatch_global_request()?.accepted());
    }
    assert_eq!(server.binding_count(), MAX_TCPIP_FORWARD_BINDINGS);

    client.request_tcpip_forward(b"127.0.0.1", 65_000, false)?;
    assert!(!server.dispatch_global_request()?.accepted());
    assert_eq!(server.binding_count(), MAX_TCPIP_FORWARD_BINDINGS);
    assert!(!server.has_binding(b"127.0.0.1", 65_000));

    // Re-requesting an existing binding does not consume new capacity.
    client.request_tcpip_forward(b"127.0.0.1", 1, false)?;
    assert!(server.dispatch_global_request()?.accepted());
    assert_eq!(server.binding_count(), MAX_TCPIP_FORWARD_BINDINGS);
    Ok(())
}
