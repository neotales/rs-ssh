// `missing_docs` is a workspace lint aimed at the published API. An integration
// test binary has no public API to document, so the lint firing here is noise
// rather than a finding, and leaving it in makes the real count on the library
// unreadable. Scoped to this file: an undocumented public item in the crate is
// still reported.
//
// This is an external-consumer compile test: it imports only through
// `neotales_ssh` (never `#[path]` into `src/`), names the key public types,
// traits, and error variants, and matches the `#[non_exhaustive]` error enums
// with wildcard arms exactly as a downstream crate must.
#![allow(missing_docs)]

use std::io::{self, Cursor};
use std::marker::PhantomData;

use neotales_ssh::{
    Certificate, ChannelTransportError, ClientError, ClientTransport, ExecOptions, ExecOutput,
    GssapiMicMechanism, KexError, KnownHosts, NegotiationError, OpenSshPrivateKey,
    PacketProtectionError, RootedTransferError, SequenceError, ServerTransport, SessionStream,
    SessionTermination, SshClient, SshClientBuilder, SshSession, Zeroizing,
    agent::AgentError,
    auth::{AuthError, AuthMethodKind, ClientAuthMethod, PublicKeySigner, ServerAuthStep},
    cert::VerificationPolicy,
    channel::{
        ChannelError, ChannelEvent, ChannelTransport, OwnedChannelDriver, OwnedChannelError,
        OwnedChannelInbound,
    },
    client::HandshakeError as ClientHandshakeError,
    compression::{CompressionAlgorithm, CompressionError},
    direct_tcpip::{DirectTcpipError, DirectTcpipEvent},
    ecdsa_hostkey::EcdsaHostKeyError,
    error::Error as SshWireError,
    gssapi::GssapiError,
    hostkey::{HostKeyError, HostPublicKey},
    known_hosts::KnownHostsStatus,
    openssh_key::OpenSshKeyError,
    proxy::ProxyError,
    rsa_hostkey::{RsaHostKeyAlgorithm, RsaHostKeyError},
    scp::ScpError,
    server::{HandshakeError as ServerHandshakeError, ServerTransportError},
    server_policy::ServerPolicyError,
    session::{EnvironmentPlanError, SessionControl, SessionError, SessionEvent, SessionRequest},
    sftp::SftpError,
    ssh_config::{ResolvedConfig, ResolvedProxyRoute, SshConfigError},
    tcpip_forward::{TcpipForwardError, TcpipForwardEvent},
    transport::{OwnedInbound, TransportError},
};

fn names<T: ?Sized>() -> PhantomData<T> {
    PhantomData
}

fn describe_transport_error(error: &TransportError) -> &'static str {
    match error {
        TransportError::OwnedPacketState => "owned packet state",
        TransportError::PeerDisconnected => "peer disconnected",
        _ => "other transport error",
    }
}

fn describe_client_handshake_error(error: &ClientHandshakeError) -> &'static str {
    match error {
        ClientHandshakeError::EntropyFailure => "entropy failure",
        ClientHandshakeError::Transport(_) => "transport",
        _ => "other client handshake error",
    }
}

fn describe_server_handshake_error(error: &ServerHandshakeError) -> &'static str {
    match error {
        ServerHandshakeError::InvalidConfiguration => "invalid configuration",
        _ => "other server handshake error",
    }
}

fn describe_auth_error(error: AuthError) -> &'static str {
    match error {
        AuthError::Transport => "transport",
        AuthError::InvalidKey => "invalid key",
        _ => "other auth error",
    }
}

fn describe_channel_error(error: &ChannelError) -> &'static str {
    match error {
        ChannelError::Transport(transport) if transport.is_would_block() => "would block",
        ChannelError::Transport(_) => "transport",
        ChannelError::InvalidMessage => "invalid message",
        _ => "other channel error",
    }
}

fn describe_client_error(error: &ClientError) -> &'static str {
    match error {
        ClientError::Timeout => "timeout",
        ClientError::InvalidInput(_) => "invalid input",
        _ => "other client error",
    }
}

fn describe_kex_error(error: KexError) -> &'static str {
    match error {
        KexError::EntropyFailure => "entropy failure",
        _ => "other kex error",
    }
}

fn describe_packet_protection_error(error: PacketProtectionError) -> &'static str {
    match error {
        PacketProtectionError::UnsupportedSuite => "unsupported suite",
        _ => "other packet protection error",
    }
}

fn describe_gssapi_error(error: GssapiError) -> &'static str {
    match error {
        GssapiError::Terminal => "terminal",
        _ => "other gssapi error",
    }
}

fn describe_agent_error(error: &AgentError) -> &'static str {
    match error {
        AgentError::AgentFailure => "agent failure",
        _ => "other agent error",
    }
}

fn describe_session_termination(termination: &SessionTermination) -> Option<u32> {
    match termination {
        SessionTermination::ExitStatus(status) => Some(*status),
        _ => None,
    }
}

fn describe_session_control(control: &SessionControl) -> &'static str {
    match control {
        SessionControl::Signal(_) => "signal",
        _ => "other session control",
    }
}

fn describe_rsa_algorithm(algorithm: RsaHostKeyAlgorithm) -> &'static str {
    match algorithm {
        RsaHostKeyAlgorithm::Sha256 => "rsa-sha2-256",
        RsaHostKeyAlgorithm::Sha512 => "rsa-sha2-512",
        #[cfg(feature = "legacy-algorithms")]
        RsaHostKeyAlgorithm::LegacySha1 => "ssh-rsa",
        _ => "other rsa algorithm",
    }
}

fn describe_compression(algorithm: CompressionAlgorithm) -> &'static str {
    match algorithm {
        CompressionAlgorithm::None => "none",
        #[cfg(feature = "compression")]
        CompressionAlgorithm::Zlib => "zlib@openssh.com",
        #[cfg(feature = "compression")]
        CompressionAlgorithm::ImmediateZlib => "zlib",
        _ => "other compression",
    }
}

#[cfg(feature = "mldsa")]
fn describe_mldsa_algorithm(algorithm: neotales_ssh::mldsa_hostkey::Algorithm) -> &'static str {
    match algorithm {
        neotales_ssh::mldsa_hostkey::Algorithm::MlDsa44 => "ssh-mldsa-44",
        neotales_ssh::mldsa_hostkey::Algorithm::MlDsa65 => "ssh-mldsa-65",
        neotales_ssh::mldsa_hostkey::Algorithm::MlDsa87 => "ssh-mldsa-87",
        _ => "other mldsa algorithm",
    }
}

#[cfg(feature = "mldsa")]
fn describe_composite_algorithm(
    algorithm: neotales_ssh::composite_hostkey::CompositeAlgorithm,
) -> &'static str {
    match algorithm {
        neotales_ssh::composite_hostkey::CompositeAlgorithm::MlDsa44Ed25519 => {
            "ssh-mldsa44-ed25519"
        }
        neotales_ssh::composite_hostkey::CompositeAlgorithm::MlDsa87P384 => "ssh-mldsa87-p384",
        _ => "other composite algorithm",
    }
}

fn describe_known_hosts_status(status: KnownHostsStatus) -> &'static str {
    match status {
        KnownHostsStatus::Trusted => "trusted",
        KnownHostsStatus::Revoked => "revoked",
        _ => "other known-hosts status",
    }
}

fn describe_open_ssh_private_key(key: &OpenSshPrivateKey) -> &'static str {
    match key {
        OpenSshPrivateKey::Ed25519 { .. } => "ed25519",
        _ => "other private key",
    }
}

struct BlockedTransport;

impl ChannelTransport for BlockedTransport {
    fn write_channel_payload(&mut self, _payload: &[u8]) -> Result<(), ChannelTransportError> {
        Err(ChannelTransportError::would_block())
    }

    fn read_channel_payload(&mut self) -> Result<Vec<u8>, ChannelTransportError> {
        Err(ChannelTransportError::would_block())
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn public_api_surface_is_nameable_from_an_external_crate() {
    // Every key public type is nameable through a public path. The private
    // `cipher` and `kex` modules stay private; their error types reach
    // consumers only through these re-exports.
    let _ = names::<KexError>();
    let _ = names::<PacketProtectionError>();
    let _ = names::<neotales_ssh::transport::PacketProtectionError>();
    let _ = names::<neotales_ssh::client::KexError>();
    let _ = names::<neotales_ssh::server::KexError>();
    let _ = names::<dyn GssapiMicMechanism>();
    let _ = names::<dyn ChannelTransport>();
    let _ = names::<ChannelTransportError>();
    let _ = names::<ClientError>();
    let _ = names::<ExecOptions>();
    let _ = names::<ExecOutput>();
    let _ = names::<SessionTermination>();
    let _ = names::<KnownHosts>();
    let _ = names::<KnownHostsStatus>();
    let _ = names::<SshClient<ClientTransport<Cursor<Vec<u8>>>>>();
    let _ = names::<SshClientBuilder>();
    let _ = names::<SshSession<'static>>();
    let _ = names::<SessionStream<'static, ClientTransport<Cursor<Vec<u8>>>>>();
    let _ = names::<ClientTransport<Cursor<Vec<u8>>>>();
    let _ = names::<ServerTransport<Cursor<Vec<u8>>>>();
    let _ = names::<OwnedChannelDriver<Cursor<Vec<u8>>>>();
    let _ = names::<OpenSshPrivateKey>();
    let _ = names::<Certificate>();
    let _ = names::<VerificationPolicy<'static>>();
    let _ = names::<TransportError>();
    let _ = names::<ServerTransportError>();
    let _ = names::<ClientHandshakeError>();
    let _ = names::<ServerHandshakeError>();
    let _ = names::<AuthError>();
    let _ = names::<AuthMethodKind>();
    let _ = names::<ClientAuthMethod>();
    let _ = names::<PublicKeySigner>();
    let _ = names::<ServerAuthStep>();
    let _ = names::<AgentError>();
    let _ = names::<GssapiError>();
    let _ = names::<ChannelError>();
    let _ = names::<ChannelEvent>();
    let _ = names::<OwnedChannelError>();
    let _ = names::<OwnedChannelInbound>();
    let _ = names::<OwnedInbound>();
    let _ = names::<SessionError>();
    let _ = names::<SessionEvent>();
    let _ = names::<SessionControl>();
    let _ = names::<SessionRequest<'static>>();
    let _ = names::<EnvironmentPlanError>();
    let _ = names::<SftpError>();
    let _ = names::<ScpError>();
    let _ = names::<ProxyError>();
    let _ = names::<ServerPolicyError>();
    let _ = names::<NegotiationError>();
    let _ = names::<SequenceError>();
    let _ = names::<HostKeyError>();
    let _ = names::<HostPublicKey>();
    let _ = names::<RsaHostKeyError>();
    let _ = names::<EcdsaHostKeyError>();
    let _ = names::<OpenSshKeyError>();
    let _ = names::<CompressionError>();
    let _ = names::<CompressionAlgorithm>();
    let _ = names::<RsaHostKeyAlgorithm>();
    let _ = names::<DirectTcpipError>();
    let _ = names::<DirectTcpipEvent>();
    let _ = names::<TcpipForwardError>();
    let _ = names::<TcpipForwardEvent>();
    let _ = names::<SshWireError>();
    let _ = names::<SshConfigError>();
    let _ = names::<ResolvedConfig>();
    let _ = names::<ResolvedProxyRoute>();
    let _ = names::<RootedTransferError>();
    let _ = names::<Zeroizing<String>>();
    #[cfg(feature = "mldsa")]
    {
        let _ = names::<neotales_ssh::composite_hostkey::CompositePublicKey>();
        let _ = names::<neotales_ssh::composite_hostkey::CompositeAlgorithm>();
        let _ = names::<neotales_ssh::mldsa_hostkey::MldsaPublicKey>();
        let _ = names::<neotales_ssh::mldsa_hostkey::Algorithm>();
    }

    // Non-exhaustive matching compiles from outside the crate: a wildcard
    // arm is required and sufficient.
    assert_eq!(
        describe_transport_error(&TransportError::OwnedPacketState),
        "owned packet state"
    );
    assert_eq!(
        describe_client_handshake_error(&ClientHandshakeError::EntropyFailure),
        "entropy failure"
    );
    assert_eq!(
        describe_server_handshake_error(&ServerHandshakeError::InvalidConfiguration),
        "invalid configuration"
    );
    assert_eq!(describe_auth_error(AuthError::Transport), "transport");
    assert_eq!(
        describe_channel_error(&ChannelError::Transport(
            ChannelTransportError::would_block()
        )),
        "would block"
    );
    assert_eq!(describe_client_error(&ClientError::Timeout), "timeout");
    assert_eq!(
        describe_kex_error(KexError::EntropyFailure),
        "entropy failure"
    );
    assert_eq!(
        describe_packet_protection_error(PacketProtectionError::UnsupportedSuite),
        "unsupported suite"
    );
    assert_eq!(describe_gssapi_error(GssapiError::Terminal), "terminal");
    assert_eq!(
        describe_agent_error(&AgentError::AgentFailure),
        "agent failure"
    );
    assert_eq!(
        describe_session_termination(&SessionTermination::ExitStatus(7)),
        Some(7)
    );
    assert_eq!(
        describe_session_control(&SessionControl::Signal(b"TERM".to_vec())),
        "signal"
    );
    assert_eq!(
        describe_known_hosts_status(KnownHostsStatus::Trusted),
        "trusted"
    );

    // The feature-dependent algorithm enums are `#[non_exhaustive]`: each is
    // matched above with a wildcard arm, which is what an external crate
    // must write, and the known variants keep their names in every feature
    // configuration.
    assert_eq!(
        describe_rsa_algorithm(RsaHostKeyAlgorithm::Sha256),
        "rsa-sha2-256"
    );
    assert_eq!(
        describe_rsa_algorithm(RsaHostKeyAlgorithm::Sha512),
        "rsa-sha2-512"
    );
    #[cfg(feature = "legacy-algorithms")]
    assert_eq!(
        describe_rsa_algorithm(RsaHostKeyAlgorithm::LegacySha1),
        "ssh-rsa"
    );
    assert_eq!(describe_compression(CompressionAlgorithm::None), "none");
    #[cfg(feature = "compression")]
    assert_eq!(
        describe_compression(CompressionAlgorithm::Zlib),
        "zlib@openssh.com"
    );
    #[cfg(feature = "compression")]
    assert_eq!(
        describe_compression(CompressionAlgorithm::ImmediateZlib),
        "zlib"
    );
    #[cfg(feature = "mldsa")]
    assert_eq!(
        describe_mldsa_algorithm(neotales_ssh::mldsa_hostkey::Algorithm::MlDsa65),
        "ssh-mldsa-65"
    );
    #[cfg(feature = "mldsa")]
    assert_eq!(
        describe_composite_algorithm(
            neotales_ssh::composite_hostkey::CompositeAlgorithm::MlDsa44Ed25519
        ),
        "ssh-mldsa44-ed25519"
    );

    // The typed channel-transport error distinguishes retryable would-block
    // from a dead transport, and converts from the transport errors.
    assert!(ChannelTransportError::would_block().is_would_block());
    assert!(ChannelTransportError::io(io::ErrorKind::WouldBlock).is_would_block());
    assert_eq!(
        ChannelTransportError::io(io::ErrorKind::WouldBlock),
        ChannelTransportError::WouldBlock
    );
    assert!(!ChannelTransportError::failed().is_would_block());
    assert_eq!(
        ChannelTransportError::closed(),
        ChannelTransportError::Closed
    );
    assert_eq!(
        ChannelTransportError::disconnected(),
        ChannelTransportError::Disconnected
    );
    assert!(
        ChannelTransportError::from(io::Error::from(io::ErrorKind::WouldBlock)).is_would_block()
    );
    assert_eq!(
        ChannelTransportError::from(TransportError::PeerDisconnected),
        ChannelTransportError::Disconnected
    );
    assert!(matches!(
        ChannelTransportError::from(ServerTransportError::Transport(TransportError::Truncated)),
        ChannelTransportError::Transport
    ));
    assert!(ChannelError::Transport(ChannelTransportError::would_block()).is_would_block());
    assert!(!ChannelError::Transport(ChannelTransportError::failed()).is_would_block());

    // A custom transport only needs the typed error: `dyn ChannelTransport`
    // stays object-safe for boxed transports.
    let mut boxed: Box<dyn ChannelTransport> = Box::new(BlockedTransport);
    assert!(
        boxed
            .write_channel_payload(b"payload")
            .unwrap_err()
            .is_would_block()
    );
    assert!(boxed.read_channel_payload().unwrap_err().is_would_block());
    assert!(
        boxed
            .read_channel_payload_step()
            .unwrap_err()
            .is_would_block()
    );

    // The convenience-client value types are constructible from outside.
    let output = ExecOutput {
        stdout: b"out".to_vec(),
        stderr: b"err".to_vec(),
        termination: Some(SessionTermination::ExitStatus(7)),
    };
    assert_eq!(output.exit_status(), Some(7));
    assert_eq!(
        ExecOptions::new()
            .with_max_output_bytes(3)
            .max_output_bytes(),
        3
    );
    let _ = SshClientBuilder::default().host("example.invalid");
}

#[test]
fn open_ssh_private_key_matching_uses_a_wildcard_arm() {
    // Matching on a value is the exhaustiveness proof; there is no key
    // material in this test, so the `_` arm is the only reachable one. The
    // helper is exercised through a type-level match on a reference obtained
    // via a function pointer parameter shape instead of a fabricated key.
    fn key_kind(key: &OpenSshPrivateKey) -> &'static str {
        describe_open_ssh_private_key(key)
    }
    let _ = key_kind as fn(&OpenSshPrivateKey) -> &'static str;
}
