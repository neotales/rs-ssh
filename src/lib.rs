//! SSH-2 protocol implementation for Neotales.
//!
//! This crate combines RFC 4251 wire values and packet framing with key
//! exchange, packet protection, host-key handling, client and server
//! handshakes, user authentication, session channels, and direct-tcpip
//! forwarding metadata. Client and server are modules of this single library
//! and share the same transport boundary. Session channels carry `exec`,
//! `shell`, and `subsystem` requests. [`EnvironmentPlan`] applies `SendEnv`
//! and `SetEnv` to those channels. SCP and SFTP each have a byte codec and a
//! session request that starts it. The agent client enumerates identities and
//! requests signatures. The convenience client reads `SSH_AUTH_SOCK` on Unix;
//! the low-level agent module does not read the process environment.
//!
//! The supported entry points are re-exported at the crate root. The
//! sequence-facing types used by the public rekey and transport-error APIs,
//! [`Direction`] and [`SequenceError`], are re-exported there as well so
//! downstream callers can name them without reaching into private modules. The
//! lower level protocol modules remain available for applications that need to
//! work directly with the SSH codecs and state machines.
//!
//! # Public surface
//!
//! [`KexInit`], [`NegotiatedAlgorithms`], and [`NegotiationError`] are public
//! so callers can construct and narrow proposals for either handshake.
//!
//! # Versioning policy for enums
//!
//! Error and event enums that can grow are `#[non_exhaustive]`, so a new
//! variant is not a breaking change and a caller must include a wildcard arm.
//! Small closed protocol/result enums that the wire format fully defines stay
//! exhaustive (for example [`sftp::SftpReadResult`], [`auth::PasswordDecision`],
//! and [`sequence::Direction`]); matching every arm there is intended.
#![doc = include_str!("../README.md")]

//! # Cargo features
//!
//! The crate has one required surface, five opt-in capabilities, and one
//! test-only feature. Enabling a feature compiles a mechanism in. The one
//! default feature that changes a proposal is `mldsa`: enabled by default, it
//! adds the composite ML-DSA host keys (`ssh-mldsa44-ed25519`,
//! `ssh-mldsa87-p384`) to the default host-key proposals, while pure ML-DSA
//! (`ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87`) remains explicitly
//! opt-in. The opt-in features (`sntrup`, `legacy-algorithms` and
//! `compression`) never alter default proposals; each still requires explicit
//! runtime opt-in via `KexInit` or builder methods before a connection
//! offers that mechanism.
//!
//! | Feature | Default | What it adds |
//! | --- | --- | --- |
//! | `mldsa` | yes | ML-DSA host keys and ML-DSA/composite host-key certificates |
//! | `hashed-known-hosts` | yes | OpenSSH `\|1\|` salted host entries in [`known_hosts`] |
//! | `legacy-algorithms` | no | `ssh-rsa`, SHA-1 KEX/MAC, CBC and `3des-cbc`, after `with_legacy_algorithms` |
//! | `compression` | no | `zlib` and `zlib@openssh.com` packet compression |
//! | `sntrup` | no | `sntrup761x25519-sha512@openssh.com`, selected only by explicit KEXINIT |
//! | `test-support` | no | Test-only hooks; never part of the public surface |
//!
//! `sntrup761x25519-sha512@openssh.com` is never in a default proposal even when
//! `sntrup` is enabled, because Cargo feature unification is not a per-connection
//! decision. Opt in by supplying a [`KexInit`] that names it.

extern crate self as neotales_ssh;

mod transfer_root;
pub use transfer_root::RootedTransferError;

#[allow(dead_code, unused_imports)]
pub(crate) mod msg;

#[allow(dead_code)]
pub mod auth;
pub mod channel;
#[allow(dead_code)]
pub(crate) mod cipher;
#[allow(unused_imports)]
pub mod client;
pub mod direct_tcpip;
pub mod error;
pub mod hostkey;
#[allow(dead_code, unused_imports)]
pub(crate) mod kex;
pub mod packet;
#[allow(dead_code)]
pub(crate) mod sequence;
pub mod server;
pub mod session;
#[allow(dead_code)]
pub mod transport;
pub mod wire;

pub mod agent;
pub mod agent_server;
pub mod cert;
pub mod chacha_cipher;
#[cfg(feature = "mldsa")]
pub mod composite_hostkey;
pub mod compression;
pub mod ecdsa_hostkey;
#[path = "msg/ext_info.rs"]
pub mod ext_info;
pub mod gssapi;
pub mod keepalive;
pub mod known_hosts;
#[cfg(feature = "mldsa")]
pub mod mldsa_hostkey;
#[allow(dead_code)]
pub mod openssh_key;
pub mod private_key;
pub mod proxy;
#[path = "recipes.rs"]
mod recipes_impl;
pub use recipes_impl::{
    ClientError, DEFAULT_MAX_DISCARDED_STDERR_BYTES, DEFAULT_MAX_EXEC_OUTPUT_BYTES,
    DEFAULT_MAX_IDENTITY_FILE_BYTES, DEFAULT_MAX_KNOWN_HOSTS_BYTES, ExecOptions, ExecOutput,
    MAX_EARLY_BUFFER_BYTES, MAX_EARLY_BUFFER_PACKETS, SessionStream, SessionTermination, SshClient,
    SshClientBuilder, SshSession,
};
pub mod rsa_hostkey;
pub mod scp;
pub mod security_key;
pub mod server_policy;
pub mod sftp;
pub mod ssh_config;
pub mod streamlocal;
pub mod tcpip_forward;
pub mod tunnel;
pub mod x11;

pub use agent::AgentClient;
pub use cert::Certificate;
pub use chacha_cipher::ChaChaCipher;
pub use channel::ChannelTransportError;
pub use cipher::PacketProtectionError;
pub use ecdsa_hostkey::EcdsaPublicKey;
pub use ext_info::ExtInfo;
pub use gssapi::{
    GSSAPI_WITH_MIC_METHOD, GssapiError, GssapiExchange, GssapiExchangeAction,
    GssapiExchangeComplete, GssapiExchangeState, GssapiMechanismResult, GssapiMessage,
    GssapiMicMechanism, GssapiRequest, GssapiResponse, GssapiToken, GssapiTokenMechanism,
};
pub use hostkey::HostPublicKey;
pub use keepalive::GlobalRequest;
pub use kex::KexError;
pub use known_hosts::KnownHosts;
pub use msg::kexinit::{KexInit, NegotiatedAlgorithms, NegotiationError};
pub use openssh_key::OpenSshPrivateKey;
pub use proxy::ProxyClient;
pub use rsa_hostkey::RsaHostKey;
pub use scp::ScpClient;
pub use server_policy::ServerPolicy;
pub use sftp::SftpClient;
pub use ssh_config::SshConfig;
pub use tcpip_forward::ServerTcpipForward;

pub use auth::{
    AgentKeySigner, AgentTransport, ClientAuthMethod, ServerAuthPolicy, authenticate_client,
    authenticate_server,
};
pub use client::{
    CLIENT_IDENTIFICATION, ClientConfig, ClientTransport, HandshakeError as ClientHandshakeError,
    connect,
};
pub use direct_tcpip::{ClientDirectTcpip, DirectTcpipPolicy, ServerDirectTcpip};
pub use sequence::{Direction, SequenceError};
pub use server::{DEFAULT_SERVER_IDENTIFICATION, ServerConfig, ServerTransport};
pub use session::{
    ClientSessions, EnvironmentAssignment, EnvironmentPlan, EnvironmentPlanError, ServerSessions,
    SessionPolicy,
};

/// A value that wipes its memory when it is dropped.
///
/// `Zeroizing<T>` is a generic wrapper over `zeroize::Zeroize`: it zeroizes the
/// wrapped value on drop. `Zeroizing<String>` therefore wipes a string, and
/// `Zeroizing<Vec<u8>>` wipes a byte buffer.
///
/// Re-exported because [`ClientAuthMethod::Password`] carries one. That variant
/// is public, so a consumer that wants to construct or match it has to name the
/// type, and a name is only usable if the crate it comes from is a dependency of
/// the consumer. `neotales-ssh` depends on `zeroize` directly for exactly that
/// reason; without this re-export the only route to the type was
/// `zeroize::Zeroizing`, which would have made this crate's public API depend on
/// a path inside a different crate's API.
///
/// It is the same `zeroize` the crypto area resolves, so a value of this type is
/// one type and the zeroization semantics are the same ones the crypto crates
/// document. Like `zeroize`, `neotales-x509` (which supplies the OpenSSH
/// certificate and bcrypt API re-exported under [`cert`] and
/// [`openssh_key`]) is an intentional public dependency: its types appear in
/// this crate's public API and must be nameable by consumers.
pub use zeroize::Zeroizing;

pub use error::Error;
pub use packet::{
    DEFAULT_BLOCK_SIZE, FixedPadding, MAX_PACKET_BODY, MAX_PACKET_CONTENT, MIN_PADDING, Packet,
    PaddingFill, PaddingSource, build_packet, build_packet_default, build_packet_with_source,
    build_packet_with_source_default, decode_packet, decode_packet_default, decode_packet_prefix,
    decode_packet_prefix_default,
};
pub use wire::{
    DEFAULT_STRING_LIMIT, IntoMpint, Reader, StringBytes, Writer, decode_boolean, decode_mpint,
    decode_name_list, decode_string, decode_uint32, decode_uint64, encode_boolean, encode_byte,
    encode_mpint, encode_name_list, encode_string, encode_uint32, encode_uint64,
};

/// Process-wide serialization for tests that bind loopback TCP ports or
/// re-exec the test binary.
///
/// The kernel may hand a just-released ephemeral port to any other binder in
/// the network namespace, and a forked child keeps a copy of the parent's
/// listening sockets until its `exec` closes them. Both windows make a
/// port-release assertion unreliable when another test runs at the same time,
/// so those tests hold this lock for their whole body. It is test-only and
/// changes no production behaviour.
#[cfg(test)]
pub(crate) mod test_serial {
    use std::sync::Mutex;
    use std::sync::MutexGuard;
    use std::sync::OnceLock;
    use std::sync::PoisonError;

    static PORT_AND_SPAWN: OnceLock<Mutex<()>> = OnceLock::new();

    /// Serializes loopback-port tests against each other and against tests
    /// that fork a child process. Poisoning is ignored: a failed test must not
    /// turn every later test into a second failure.
    pub(crate) fn port_and_spawn() -> MutexGuard<'static, ()> {
        PORT_AND_SPAWN
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
