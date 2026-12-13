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
#![doc = include_str!("../README.md")]

extern crate self as neotales_ssh;

mod transfer_root;
pub use transfer_root::RootedTransferError;

#[cfg(not(doctest))]
#[allow(dead_code, unused_imports)]
pub(crate) mod msg;

#[cfg(doctest)]
#[doc(hidden)]
#[allow(dead_code, unused_imports)]
pub(crate) mod msg {
    //! Minimal doctest-only KEXINIT declarations used while documenting the
    //! public transport modules. The real message codec is compiled for normal
    //! library and test builds from `msg/mod.rs`.
    //!
    //! This is a hand-maintained *mirror*, and the rule for it is narrow: it has
    //! to declare every `msg::kexinit` item the rest of the library body
    //! references, and nothing else. A library source file that reaches for a new
    //! constant from `msg::kexinit` therefore fails to build under `cfg(doctest)`
    //! until it is added here, which is a louder failure than the constant going
    //! quietly missing. `cargo test` catches it; `cargo build` does not.

    pub mod kexinit {
        use std::fmt;

        pub const SSH_MSG_KEXINIT: u8 = 20;
        pub const KEX_CURVE25519_SHA256: &str = "curve25519-sha256";
        pub const KEX_CURVE25519_SHA256_LIBCSSH: &str = "curve25519-sha256@libssh.org";
        pub const KEX_ECDH_SHA2_NISTP256: &str = "ecdh-sha2-nistp256";
        pub const KEX_DIFFIE_HELLMAN_GROUP16_SHA512: &str = "diffie-hellman-group16-sha512";
        pub const KEX_MLKEM768X25519_SHA256: &str = "mlkem768x25519-sha256";
        pub const CURVE25519_SHA256: &str = KEX_CURVE25519_SHA256;
        pub const CURVE25519_SHA256_LIBSSH: &str = KEX_CURVE25519_SHA256_LIBCSSH;
        pub const ECDH_SHA2_NISTP256: &str = KEX_ECDH_SHA2_NISTP256;
        pub const HOST_KEY_SSH_ED25519: &str = "ssh-ed25519";
        pub const AES128_CTR: &str = "aes128-ctr";
        pub const AES256_CTR: &str = "aes256-ctr";
        pub const AES128_GCM_OPENSSH: &str = "aes128-gcm@openssh.com";
        pub const AES256_GCM_OPENSSH: &str = "aes256-gcm@openssh.com";
        pub const HMAC_SHA2_256: &str = "hmac-sha2-256";
        pub const HMAC_SHA2_512: &str = "hmac-sha2-512";
        pub const HMAC_SHA2_256_ETM_OPENSSH: &str = "hmac-sha2-256-etm@openssh.com";
        pub const HMAC_SHA2_512_ETM_OPENSSH: &str = "hmac-sha2-512-etm@openssh.com";
        pub const COMPRESSION_NONE: &str = "none";
        pub const COMPRESSION_ZLIB_OPENSSH: &str = "zlib@openssh.com";
        pub const KEX_STRICT_C_V00_OPENSSH: &str = "kex-strict-c-v00@openssh.com";
        pub const KEX_STRICT_S_V00_OPENSSH: &str = "kex-strict-s-v00@openssh.com";
        pub const SUPPORTED_MAC_ALGORITHMS: &[&str] = &[
            HMAC_SHA2_256,
            HMAC_SHA2_512,
            HMAC_SHA2_256_ETM_OPENSSH,
            HMAC_SHA2_512_ETM_OPENSSH,
        ];
        // The accepted-algorithm catalogs. `kex` checks the negotiated name
        // against `SUPPORTED_KEX_ALGORITHMS` rather than against its own list,
        // and both handshakes check the negotiated host key against
        // `SUPPORTED_HOST_KEY_ALGORITHMS`, so the mirror needs both. Keep the
        // contents in step with `msg/kexinit.rs`: the test lane in
        // `tests/kexinit.rs` pins the real lists, and a disagreement between the
        // mirror and the real module would only show up as a doctest that
        // documents a proposal this crate would refuse.
        pub const SUPPORTED_KEX_ALGORITHMS: &[&str] = &[
            "sntrup761x25519-sha512@openssh.com",
            KEX_MLKEM768X25519_SHA256,
            "mlkem1024nistp384-sha384",
            "mlkem768nistp256-sha256",
            CURVE25519_SHA256,
            CURVE25519_SHA256_LIBSSH,
            ECDH_SHA2_NISTP256,
            KEX_DIFFIE_HELLMAN_GROUP16_SHA512,
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
        ];
        pub const SUPPORTED_HOST_KEY_ALGORITHMS: &[&str] = &[
            "ssh-mldsa44-ed25519",
            "ssh-mldsa87-p384",
            "ssh-mldsa44-ed25519-cert",
            "ssh-mldsa87-p384-cert",
            "ssh-mldsa-44",
            "ssh-mldsa-65",
            "ssh-mldsa-87",
            "ssh-ed25519-cert-v01@openssh.com",
            HOST_KEY_SSH_ED25519,
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ];

        pub const DEFAULT_HOST_KEY_ALGORITHMS: &[&str] = &[
            "ssh-mldsa44-ed25519",
            "ssh-mldsa87-p384",
            HOST_KEY_SSH_ED25519,
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ];

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum NegotiationError {
            NoCommonAlgorithm,
        }

        impl fmt::Display for NegotiationError {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("SSH proposals have no common algorithm")
            }
        }

        impl std::error::Error for NegotiationError {}

        #[derive(Clone, Debug, Eq, PartialEq)]
        pub struct NegotiatedAlgorithms {
            pub kex: String,
            pub host_key: String,
            pub cipher_client_to_server: String,
            pub cipher_server_to_client: String,
            pub mac_client_to_server: String,
            pub mac_server_to_client: String,
            pub compression_client_to_server: String,
            pub compression_server_to_client: String,
        }

        impl NegotiatedAlgorithms {
            #[must_use]
            pub fn new(
                kex: impl Into<String>,
                host_key: impl Into<String>,
                cipher_client_to_server: impl Into<String>,
                cipher_server_to_client: impl Into<String>,
                mac_client_to_server: impl Into<String>,
                mac_server_to_client: impl Into<String>,
                compression_client_to_server: impl Into<String>,
                compression_server_to_client: impl Into<String>,
            ) -> Self {
                Self {
                    kex: kex.into(),
                    host_key: host_key.into(),
                    cipher_client_to_server: cipher_client_to_server.into(),
                    cipher_server_to_client: cipher_server_to_client.into(),
                    mac_client_to_server: mac_client_to_server.into(),
                    mac_server_to_client: mac_server_to_client.into(),
                    compression_client_to_server: compression_client_to_server.into(),
                    compression_server_to_client: compression_server_to_client.into(),
                }
            }
        }

        #[derive(Clone, Debug, Eq, PartialEq)]
        pub struct KexInit {
            pub cookie: [u8; 16],
            pub kex_algorithms: Vec<String>,
            pub server_host_key_algorithms: Vec<String>,
            pub encryption_algorithms_client_to_server: Vec<String>,
            pub encryption_algorithms_server_to_client: Vec<String>,
            pub mac_algorithms_client_to_server: Vec<String>,
            pub mac_algorithms_server_to_client: Vec<String>,
            pub compression_algorithms_client_to_server: Vec<String>,
            pub compression_algorithms_server_to_client: Vec<String>,
            pub languages_client_to_server: Vec<String>,
            pub languages_server_to_client: Vec<String>,
            pub first_kex_packet_follows: bool,
            pub reserved: u32,
        }

        impl KexInit {
            #[must_use]
            #[allow(clippy::too_many_arguments)]
            pub fn from_lists(
                cookie: [u8; 16],
                kex_algorithms: Vec<String>,
                server_host_key_algorithms: Vec<String>,
                encryption_algorithms_client_to_server: Vec<String>,
                encryption_algorithms_server_to_client: Vec<String>,
                mac_algorithms_client_to_server: Vec<String>,
                mac_algorithms_server_to_client: Vec<String>,
                compression_algorithms_client_to_server: Vec<String>,
                compression_algorithms_server_to_client: Vec<String>,
                languages_client_to_server: Vec<String>,
                languages_server_to_client: Vec<String>,
                first_kex_packet_follows: bool,
                reserved: u32,
            ) -> Self {
                Self {
                    cookie,
                    kex_algorithms,
                    server_host_key_algorithms,
                    encryption_algorithms_client_to_server,
                    encryption_algorithms_server_to_client,
                    mac_algorithms_client_to_server,
                    mac_algorithms_server_to_client,
                    compression_algorithms_client_to_server,
                    compression_algorithms_server_to_client,
                    languages_client_to_server,
                    languages_server_to_client,
                    first_kex_packet_follows,
                    reserved,
                }
            }

            pub fn encode(&self) -> Result<Vec<u8>, crate::Error> {
                Err(crate::Error::InvalidPacket)
            }

            pub fn decode(_input: &[u8]) -> Result<Self, crate::Error> {
                Err(crate::Error::InvalidPacket)
            }

            pub fn negotiate(
                &self,
                _server: &Self,
            ) -> Result<NegotiatedAlgorithms, NegotiationError> {
                Ok(NegotiatedAlgorithms::new(
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ))
            }

            pub fn strict_kex_enabled(&self, _server: &Self) -> bool {
                false
            }
        }

        pub(crate) fn kex_guess_matches(
            _proposal: &KexInit,
            _negotiated: &NegotiatedAlgorithms,
        ) -> bool {
            false
        }
    }
}

#[allow(dead_code)]
pub mod auth;
#[allow(clippy::missing_errors_doc, clippy::result_unit_err)]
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
pub mod composite_hostkey;
pub mod compression;
pub mod ecdsa_hostkey;
#[path = "msg/ext_info.rs"]
pub mod ext_info;
pub mod gssapi;
pub mod keepalive;
#[allow(clippy::missing_errors_doc, clippy::must_use_candidate)]
pub mod known_hosts;
pub mod mldsa_hostkey;
#[allow(dead_code)]
pub mod openssh_key;
pub mod private_key;
pub mod proxy;
#[path = "recipes.rs"]
mod recipes_impl;
pub use recipes_impl::{ClientError, SessionStream, SshClient, SshClientBuilder, SshSession};

/// Deprecated compatibility exports; use [`SshClient`] for common client operations.
#[deprecated(note = "use SshClient for common client operations")]
pub mod recipes {
    pub use crate::recipes_impl::{
        ClientError, SessionStream, SshClient as Client, copy_down, copy_up, jump, run_command,
        run_script, serve, sftp_session,
    };
}
#[allow(clippy::missing_errors_doc)]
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
pub use ecdsa_hostkey::EcdsaPublicKey;
pub use ext_info::ExtInfo;
pub use gssapi::{
    GSSAPI_WITH_MIC_METHOD, GssapiError, GssapiExchange, GssapiExchangeAction,
    GssapiExchangeComplete, GssapiExchangeState, GssapiMechanismResult, GssapiMessage,
    GssapiRequest, GssapiResponse, GssapiToken, GssapiTokenMechanism,
};
pub use hostkey::HostPublicKey;
pub use keepalive::GlobalRequest;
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
    PaddingFill, PaddingSource, build_packet, build_packet_default,
    build_packet_with_default_block_size, build_packet_with_source,
    build_packet_with_source_default, decode_packet, decode_packet_default, decode_packet_prefix,
    decode_packet_prefix_default, encode_packet, encode_packet_with_source, parse_packet,
    round_trip_packet,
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
