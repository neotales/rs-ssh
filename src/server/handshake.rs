//! Server-side SSH identification, negotiation, and initial key exchange.
//!
//! [`ServerConfig::new`] writes the `SSH-2.0-neotales_ssh_0.1`
//! identification string. [`ServerHandshake::advance`] drives a nonblocking
//! handshake one step at a time. Partial reads and writes stay queued, and
//! `WouldBlock` leaves the handshake resumable instead of failing it.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::Arc;

use neotales_ssh::{Error as WireError, build_packet};

use crate::cipher::{
    PacketKeyMaterial, PacketProtectionError, PacketProtector, PacketSuite, PlaintextBytes,
    PlaintextSlot,
};
use crate::hostkey::{Ed25519PublicKey, Ed25519Signer, HostKeyError, HostSigner};
use crate::kex::dh_group16::{Group16KexCompletion, Group16KexContext, Group16ServerKex};
use crate::kex::mlkem768_x25519::ServerKex as MlKemServerKex;
use crate::kex::{
    Curve25519, DerivationLengths, DerivedKeys, DhGroup16, EcdhP256, EphemeralKey, KexCompletion,
    KexContext, KexError, KexReply, KeyExchange, ServerKex, SharedSecret, derive_keys,
};
use crate::msg::kexinit::{
    AES128_CTR, AES128_GCM_OPENSSH, AES256_CTR, AES256_GCM_OPENSSH, CURVE25519_SHA256,
    CURVE25519_SHA256_LIBSSH, ECDH_SHA2_NISTP256, HOST_KEY_SSH_ED25519,
    KEX_DIFFIE_HELLMAN_GROUP16_SHA512, KEX_MLKEM768X25519_SHA256, KexInit, NegotiationError,
    SSH_MSG_KEXINIT, SUPPORTED_HOST_KEY_ALGORITHMS, SUPPORTED_MAC_ALGORITHMS, kex_guess_matches,
};
use crate::sequence::{
    Direction, PacketDisposition, RekeyPhase, SSH_MSG_KEX_METHOD_FIRST, SSH_MSG_KEX_METHOD_LAST,
    SSH_MSG_NEWKEYS, SequenceError, SequenceState,
};
use crate::transport::{
    ProtectedReadBuffer, ProtectedWriteBuffer, TransportError, random_unprotected_padding,
    read_peer_identification, read_protected_packet_buffered, write_protected_packet_buffered,
};
use neotales_ssh::compression::CompressionAlgorithm;

const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
/// The SSH message number for a service request at the authentication boundary.
pub const SSH_MSG_SERVICE_REQUEST: u8 = 5;
/// The SSH message number for a user-authentication request.
pub const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const AES128_KEY_LENGTH: usize = 16;
const AES256_KEY_LENGTH: usize = 32;
const CHACHA_KEY_LENGTH: usize = 64;
const CHACHA20_POLY1305_OPENSSH_NAME: &str =
    neotales_ssh::chacha_cipher::CHACHA20_POLY1305_OPENSSH_NAME;
const CTR_IV_LENGTH: usize = 16;
const GCM_IV_LENGTH: usize = 12;
const CHACHA_IV_LENGTH: usize = 8;
const SHA256_INTEGRITY_LENGTH: usize = 32;
const SHA512_INTEGRITY_LENGTH: usize = 64;
const PLAIN_PACKET_BLOCK_SIZE: usize = 8;

/// Bounds inbound payloads retained while a peer-initiated rekey is driven
/// to completion inside one `read_payload_step` call. Each keepalive PONG
/// arriving inside that exchange is queued in arrival order; a peer that
/// floods more than this many retained payloads fails the transport closed
/// rather than overwriting an earlier one or growing memory without limit.
const MAX_RETAINED_REKEY_INBOUND: usize = 64;

/// The default server identification written by [`ServerConfig::new`].
pub const DEFAULT_SERVER_IDENTIFICATION: &str = "SSH-2.0-neotales_ssh_0.1";

/// An alias for [`DEFAULT_SERVER_IDENTIFICATION`].
pub const SERVER_IDENTIFICATION: &str = DEFAULT_SERVER_IDENTIFICATION;

/// An alias for [`DEFAULT_SERVER_IDENTIFICATION`] using version terminology.
pub const DEFAULT_SERVER_VERSION: &str = DEFAULT_SERVER_IDENTIFICATION;

/// An alias for [`DEFAULT_SERVER_IDENTIFICATION`] using short server terminology.
pub const SERVER_VERSION: &str = DEFAULT_SERVER_IDENTIFICATION;

/// A safe failure produced by the server initial handshake.
///
/// Error values do not contain peer-controlled payloads, algorithm names,
/// identification strings, host-key material, or derived keys.
#[derive(Debug)]
#[non_exhaustive]
pub enum HandshakeError {
    /// Identification, framing, I/O, packet protection, or sequencing failed.
    Transport(TransportError),
    /// The two proposals had no mutually supported algorithm.
    Negotiation,
    /// A selected name is not implemented by this server.
    UnsupportedAlgorithm,
    /// KEX proposal validation, message decoding, agreement, or derivation failed.
    Kex(KexError),
    /// Host-key blob creation or exchange-hash signing failed.
    HostKey(HostKeyError),
    /// A configured proposal or server version is not usable.
    InvalidConfiguration,
    /// The operating system random-number source failed.
    EntropyFailure,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(formatter, "SSH server transport error: {error}"),
            Self::Negotiation => {
                formatter.write_str("SSH server proposals have no common algorithm")
            }
            Self::UnsupportedAlgorithm => {
                formatter.write_str("SSH server selected an unsupported algorithm")
            }
            Self::Kex(error) => write!(formatter, "SSH server key-exchange error: {error}"),
            Self::HostKey(error) => write!(formatter, "SSH server host-key error: {error}"),
            Self::InvalidConfiguration => {
                formatter.write_str("SSH server configuration is invalid")
            }
            Self::EntropyFailure => {
                formatter.write_str("SSH server random-number generation failed")
            }
        }
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Kex(error) => Some(error),
            Self::HostKey(error) => Some(error),
            Self::Negotiation
            | Self::UnsupportedAlgorithm
            | Self::InvalidConfiguration
            | Self::EntropyFailure => None,
        }
    }
}

impl From<TransportError> for HandshakeError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<KexError> for HandshakeError {
    fn from(error: KexError) -> Self {
        Self::Kex(error)
    }
}

impl From<HostKeyError> for HandshakeError {
    fn from(error: HostKeyError) -> Self {
        Self::HostKey(error)
    }
}

impl From<PacketProtectionError> for HandshakeError {
    fn from(error: PacketProtectionError) -> Self {
        Self::Transport(TransportError::PacketProtection(error))
    }
}

impl From<NegotiationError> for HandshakeError {
    fn from(_error: NegotiationError) -> Self {
        Self::Negotiation
    }
}

impl From<WireError> for HandshakeError {
    fn from(error: WireError) -> Self {
        Self::Transport(TransportError::Wire(error))
    }
}

impl From<SequenceError> for HandshakeError {
    fn from(error: SequenceError) -> Self {
        Self::Transport(error.into())
    }
}

impl From<io::Error> for HandshakeError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error.into())
    }
}

/// A descriptive alias for the server handshake error.
pub type ServerHandshakeError = HandshakeError;

/// A safe failure returned while reading or writing a server transport packet.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerTransportError {
    /// Identification, framing, I/O, protection, or sequencing failed.
    Transport(TransportError),
    /// The transport has not completed NEWKEYS.
    NotEstablished,
    /// A packet was received before authentication began.
    ///
    /// Only service requests, userauth requests and method responses are
    /// accepted by [`ServerTransport::read_auth_packet`]. The authenticator
    /// requires an outstanding exchange before handling method responses.
    UnauthenticatedMessage,
    /// A post-establishment KEX proposal or exchange failed.
    Kex(KexError),
    /// A post-establishment KEX proposal had no common algorithm.
    Negotiation,
    /// A post-establishment KEX selected an algorithm this server does not
    /// implement for rekeying.
    UnsupportedAlgorithm,
    /// A host-key operation failed during rekeying.
    HostKey(HostKeyError),
    /// The transport refused this operation, and
    /// [`ServerTransport::is_established`] tells the two outcomes apart.
    ///
    /// Recoverable, with the transport untouched: an application write while a
    /// rekey is active, `begin_rekey` while the caller's own protected write is
    /// partly sent, `advance_rekey` while a retained inbound payload must be
    /// read first (an active exchange on its own does not refuse that step), or
    /// a read while the caller's own protected write is partly sent (a read
    /// could need a write that cannot be reordered behind it). Finish the
    /// pending write, read, or exchange, then retry.
    ///
    /// Fail-closed, with the transport dead: a reentrant
    /// [`ServerTransport::begin_rekey`] whose pending packet is not a partly
    /// written `KEXINIT` (that case resumes the write and reports what the write
    /// returns), a broken KEX-state invariant, and the `test-support`
    /// `write_rekey_ignorable` refusal after this server's NEWKEYS. Callers that
    /// treat the variant as fatal keep working; callers that continue must
    /// recheck the transport.
    RekeyInProgress,
}

impl fmt::Display for ServerTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(formatter, "SSH server transport error: {error}"),
            Self::NotEstablished => formatter.write_str("SSH server transport is not established"),
            Self::UnauthenticatedMessage => {
                formatter.write_str("SSH server received a packet before user authentication")
            }
            Self::Kex(error) => write!(formatter, "SSH server rekey error: {error}"),
            Self::Negotiation => {
                formatter.write_str("SSH server rekey proposals have no common algorithm")
            }
            Self::UnsupportedAlgorithm => {
                formatter.write_str("SSH server rekey selected an unsupported algorithm")
            }
            Self::HostKey(error) => {
                write!(formatter, "SSH server rekey host-key error: {error}")
            }
            Self::RekeyInProgress => {
                formatter.write_str("SSH server cannot proceed with this operation now")
            }
        }
    }
}

impl std::error::Error for ServerTransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Kex(error) => Some(error),
            Self::HostKey(error) => Some(error),
            Self::NotEstablished
            | Self::UnauthenticatedMessage
            | Self::Negotiation
            | Self::UnsupportedAlgorithm
            | Self::RekeyInProgress => None,
        }
    }
}

impl From<TransportError> for ServerTransportError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<PacketProtectionError> for ServerTransportError {
    fn from(error: PacketProtectionError) -> Self {
        Self::Transport(error.into())
    }
}

impl From<SequenceError> for ServerTransportError {
    fn from(error: SequenceError) -> Self {
        Self::Transport(error.into())
    }
}

impl From<io::Error> for ServerTransportError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error.into())
    }
}

impl From<KexError> for ServerTransportError {
    fn from(error: KexError) -> Self {
        Self::Kex(error)
    }
}

impl From<HostKeyError> for ServerTransportError {
    fn from(error: HostKeyError) -> Self {
        Self::HostKey(error)
    }
}

impl From<NegotiationError> for ServerTransportError {
    fn from(_error: NegotiationError) -> Self {
        Self::Negotiation
    }
}

impl From<HandshakeError> for ServerTransportError {
    fn from(error: HandshakeError) -> Self {
        match error {
            HandshakeError::Transport(error) => Self::Transport(error),
            HandshakeError::Negotiation => Self::Negotiation,
            HandshakeError::UnsupportedAlgorithm => Self::UnsupportedAlgorithm,
            HandshakeError::Kex(error) => Self::Kex(error),
            HandshakeError::HostKey(error) => Self::HostKey(error),
            HandshakeError::InvalidConfiguration => Self::Transport(TransportError::InvalidMessage),
            HandshakeError::EntropyFailure => Self::Transport(TransportError::EntropyFailure),
        }
    }
}

/// A short alias for [`ServerTransportError`].
pub type ServerError = ServerTransportError;

/// Reusable server proposal, identification, and host-signer policy.
///
/// A server always owns an explicit [`Ed25519Signer`]. There is no `Default`
/// implementation and no constructor that can create a server without a
/// signer. The default proposal advertises only algorithms implemented by the
/// baseline server transport and uses a fresh KEXINIT cookie per connection.
#[derive(Debug)]
pub struct ServerConfig {
    legacy_algorithms: bool,
    delayed_compression: bool,
    immediate_compression: bool,
    signer: Arc<Ed25519Signer>,
    additional_signers: Vec<Arc<HostSigner>>,
    server_version: String,
    kexinit: KexInit,
}

impl ServerConfig {
    /// Creates a server configuration using the supplied Ed25519 host signer.
    #[must_use]
    pub fn new(signer: Ed25519Signer) -> Self {
        Self {
            signer: Arc::new(signer),
            legacy_algorithms: false,
            delayed_compression: false,
            immediate_compression: false,
            additional_signers: Vec::new(),
            server_version: DEFAULT_SERVER_IDENTIFICATION.to_owned(),
            kexinit: supported_server_kexinit([0; 16]),
        }
    }

    /// Enables deprecated SHA-1, CBC, 3DES, and group1 algorithms.
    /// Appends them after modern choices. RSA SHA-1 still requires an RSA host key.
    /// Custom proposals containing these names are rejected without this call.
    ///
    /// Only present with the `legacy-algorithms` feature.
    #[cfg(feature = "legacy-algorithms")]
    #[must_use]
    pub fn with_legacy_algorithms(mut self) -> Self {
        self.legacy_algorithms = true;
        crate::msg::kexinit::enable_legacy_algorithms(&mut self.kexinit);
        self
    }

    /// Offers and permits `zlib@openssh.com`, activated only after authentication.
    /// Default configurations offer only `none`. Does not enable immediate `zlib`.
    ///
    /// Only present with the `compression` feature.
    #[cfg(feature = "compression")]
    #[must_use]
    pub fn with_delayed_compression(mut self) -> Self {
        self.delayed_compression = true;
        if !self
            .kexinit
            .compression_algorithms_client_to_server
            .iter()
            .any(|name| name == "zlib@openssh.com")
        {
            self.kexinit
                .compression_algorithms_client_to_server
                .insert(0, "zlib@openssh.com".to_owned());
        }
        self.kexinit.compression_algorithms_server_to_client =
            self.kexinit.compression_algorithms_client_to_server.clone();
        self
    }

    /// Offers and permits RFC 4253 `zlib` from NEWKEYS, including authentication.
    /// Not enabled by default or by `with_delayed_compression`. Streams reset at rekey.
    ///
    /// Only present with the `compression` feature.
    #[cfg(feature = "compression")]
    #[must_use]
    pub fn with_immediate_compression(mut self) -> Self {
        self.immediate_compression = true;
        if !self
            .kexinit
            .compression_algorithms_client_to_server
            .iter()
            .any(|name| name == "zlib")
        {
            self.kexinit
                .compression_algorithms_client_to_server
                .insert(0, "zlib".to_owned());
        }
        self.kexinit.compression_algorithms_server_to_client =
            self.kexinit.compression_algorithms_client_to_server.clone();
        self
    }

    /// Offers an Ed25519 host certificate for this configuration's primary key.
    /// This parses and matches the subject, but clients decide CA/time trust.
    ///
    /// # Errors
    /// Rejects other certificate algorithms/roles or a subject-key mismatch.
    pub fn with_host_certificate(mut self, blob: &[u8]) -> Result<Self, HostKeyError> {
        let certificate = neotales_ssh::cert::parse_certificate(blob)
            .map_err(|_| HostKeyError::InvalidPublicKey)?;
        if certificate.algorithm() != neotales_ssh::cert::SSH_ED25519_CERT_V01
            || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
            || certificate.subject_public_key_blob() != self.signer.public_key_blob()?
        {
            return Err(HostKeyError::InvalidPublicKey);
        }
        self.additional_signers
            .push(Arc::new(HostSigner::Certificate {
                signer: Arc::clone(&self.signer),
                blob: blob.to_vec(),
            }));
        self.kexinit
            .server_host_key_algorithms
            .insert(0, neotales_ssh::cert::SSH_ED25519_CERT_V01.to_owned());
        Ok(self)
    }

    /// Offers a NIST P-256 ECDSA host certificate paired with its subject signer.
    ///
    /// # Errors
    /// Rejects other certificate algorithms/roles or a subject-key mismatch.
    pub fn with_ecdsa_host_certificate(
        mut self,
        blob: &[u8],
        signer: neotales_ssh::ecdsa_hostkey::EcdsaSigner,
    ) -> Result<Self, HostKeyError> {
        let certificate = neotales_ssh::cert::parse_certificate(blob)
            .map_err(|_| HostKeyError::InvalidPublicKey)?;
        if certificate.algorithm() != neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01
            || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
            || certificate.subject_public_key_blob()
                != signer
                    .public_key_blob()
                    .map_err(|_| HostKeyError::InvalidPublicKey)?
        {
            return Err(HostKeyError::InvalidPublicKey);
        }
        self.additional_signers
            .push(Arc::new(HostSigner::EcdsaCertificate {
                signer: Box::new(signer),
                blob: blob.to_vec(),
            }));
        let name = neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01;
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|entry| entry == name)
        {
            self.kexinit
                .server_host_key_algorithms
                .insert(0, name.to_owned());
        }
        Ok(self)
    }

    /// Offers a NIST P-384 ECDSA host certificate paired with its subject signer.
    ///
    /// # Errors
    /// Rejects other certificate algorithms/roles or a subject-key mismatch.
    pub fn with_ecdsa_p384_host_certificate(
        mut self,
        blob: &[u8],
        signer: neotales_ssh::ecdsa_hostkey::EcdsaP384Signer,
    ) -> Result<Self, HostKeyError> {
        let certificate = neotales_ssh::cert::parse_certificate(blob)
            .map_err(|_| HostKeyError::InvalidPublicKey)?;
        if certificate.algorithm() != neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01
            || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
            || certificate.subject_public_key_blob()
                != signer
                    .public_key_blob()
                    .map_err(|_| HostKeyError::InvalidPublicKey)?
        {
            return Err(HostKeyError::InvalidPublicKey);
        }
        self.additional_signers
            .push(Arc::new(HostSigner::EcdsaP384Certificate {
                signer: Box::new(signer),
                blob: blob.to_vec(),
            }));
        let name = neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01;
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|entry| entry == name)
        {
            self.kexinit
                .server_host_key_algorithms
                .insert(0, name.to_owned());
        }
        Ok(self)
    }

    /// Offers a NIST P-521 ECDSA host certificate paired with its subject signer.
    ///
    /// # Errors
    /// Rejects other certificate algorithms/roles or a subject-key mismatch.
    pub fn with_ecdsa_p521_host_certificate(
        mut self,
        blob: &[u8],
        signer: neotales_ssh::ecdsa_hostkey::EcdsaP521Signer,
    ) -> Result<Self, HostKeyError> {
        let certificate = neotales_ssh::cert::parse_certificate(blob)
            .map_err(|_| HostKeyError::InvalidPublicKey)?;
        if certificate.algorithm() != neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01
            || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
            || certificate.subject_public_key_blob()
                != signer
                    .public_key_blob()
                    .map_err(|_| HostKeyError::InvalidPublicKey)?
        {
            return Err(HostKeyError::InvalidPublicKey);
        }
        self.additional_signers
            .push(Arc::new(HostSigner::EcdsaP521Certificate {
                signer: Box::new(signer),
                blob: blob.to_vec(),
            }));
        let name = neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01;
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|entry| entry == name)
        {
            self.kexinit
                .server_host_key_algorithms
                .insert(0, name.to_owned());
        }
        Ok(self)
    }

    /// Offers an RSA host certificate paired with its subject signer.
    ///
    /// The certificate blob algorithm is `ssh-rsa-cert-v01@openssh.com`; both
    /// `rsa-sha2-512-cert-v01@openssh.com` and
    /// `rsa-sha2-256-cert-v01@openssh.com` are offered.
    ///
    /// # Errors
    /// Rejects other certificate algorithms/roles or a subject-key mismatch.
    pub fn with_rsa_host_certificate(
        mut self,
        blob: &[u8],
        signer: neotales_ssh::rsa_hostkey::RsaHostSigner,
    ) -> Result<Self, HostKeyError> {
        let certificate = neotales_ssh::cert::parse_certificate(blob)
            .map_err(|_| HostKeyError::InvalidPublicKey)?;
        if certificate.algorithm() != neotales_ssh::cert::SSH_RSA_CERT_V01
            || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
            || certificate.subject_public_key_blob()
                != signer
                    .public_key_blob()
                    .map_err(|_| HostKeyError::InvalidPublicKey)?
        {
            return Err(HostKeyError::InvalidPublicKey);
        }
        self.additional_signers
            .push(Arc::new(HostSigner::RsaCertificate {
                signer: Box::new(signer),
                blob: blob.to_vec(),
            }));
        for name in [
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
        ] {
            if !self
                .kexinit
                .server_host_key_algorithms
                .iter()
                .any(|entry| entry == name)
            {
                self.kexinit
                    .server_host_key_algorithms
                    .insert(0, name.to_owned());
            }
        }
        Ok(self)
    }

    /// Adds an RSA host key and offers both RSA SHA-2 signature algorithms.
    #[must_use]
    pub fn with_rsa_host_key(mut self, signer: neotales_ssh::rsa_hostkey::RsaHostSigner) -> Self {
        self.additional_signers
            .push(Arc::new(HostSigner::Rsa(Box::new(signer))));
        for algorithm in ["rsa-sha2-512", "rsa-sha2-256"] {
            if !self
                .kexinit
                .server_host_key_algorithms
                .iter()
                .any(|name| name == algorithm)
            {
                self.kexinit
                    .server_host_key_algorithms
                    .push(algorithm.to_owned());
            }
        }
        self
    }

    /// Adds a NIST P-256 ECDSA host key.
    #[must_use]
    pub fn with_ecdsa_host_key(mut self, signer: neotales_ssh::ecdsa_hostkey::EcdsaSigner) -> Self {
        self.additional_signers
            .push(Arc::new(HostSigner::Ecdsa(Box::new(signer))));
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|name| name == "ecdsa-sha2-nistp256")
        {
            self.kexinit
                .server_host_key_algorithms
                .push("ecdsa-sha2-nistp256".to_owned());
        }
        self
    }

    /// Adds a NIST P-384 ECDSA host key and offers its SSH algorithm.
    #[must_use]
    pub fn with_ecdsa_p384_host_key(
        mut self,
        signer: neotales_ssh::ecdsa_hostkey::EcdsaP384Signer,
    ) -> Self {
        self.additional_signers
            .push(Arc::new(HostSigner::EcdsaP384(Box::new(signer))));
        let name = "ecdsa-sha2-nistp384";
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|n| n == name)
        {
            self.kexinit
                .server_host_key_algorithms
                .push(name.to_owned());
        }
        self
    }

    /// Adds a NIST P-521 ECDSA host key and offers its SSH algorithm.
    #[must_use]
    pub fn with_ecdsa_p521_host_key(
        mut self,
        signer: neotales_ssh::ecdsa_hostkey::EcdsaP521Signer,
    ) -> Self {
        self.additional_signers
            .push(Arc::new(HostSigner::EcdsaP521(Box::new(signer))));
        let name = "ecdsa-sha2-nistp521";
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|n| n == name)
        {
            self.kexinit
                .server_host_key_algorithms
                .push(name.to_owned());
        }
        self
    }

    /// Adds an explicit pure ML-DSA host signer and offers only its parameter set.
    /// No ML-DSA name is offered by default or without a matching configured key.
    ///
    /// Only present with the `mldsa` feature.
    #[cfg(feature = "mldsa")]
    #[must_use]
    pub fn with_mldsa_host_key(mut self, signer: neotales_ssh::mldsa_hostkey::MldsaSigner) -> Self {
        let name = signer.public_key().algorithm().name();
        self.additional_signers
            .push(Arc::new(HostSigner::Mldsa(Box::new(signer))));
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|entry| entry == name)
        {
            self.kexinit
                .server_host_key_algorithms
                .push(name.to_owned());
        }
        self
    }

    /// Adds a composite OpenSSH 10.6+ post-quantum host key.
    ///
    /// Only present with the `mldsa` feature.
    #[cfg(feature = "mldsa")]
    #[must_use]
    pub fn with_composite_host_key(
        mut self,
        signer: neotales_ssh::composite_hostkey::CompositeSigner,
    ) -> Self {
        let name = signer.algorithm_name();
        self.additional_signers
            .push(Arc::new(HostSigner::Composite(Box::new(signer))));
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|entry| entry == name)
        {
            self.kexinit
                .server_host_key_algorithms
                .push(name.to_owned());
        }
        self
    }

    /// Adds a composite OpenSSH 10.6+ host certificate paired with its subject signer.
    ///
    /// # Errors
    /// Returns [`HostKeyError::InvalidPublicKey`] if the certificate is not a valid host
    /// certificate for `signer`.
    ///
    /// Only present with the `mldsa` feature.
    #[cfg(feature = "mldsa")]
    pub fn with_composite_host_certificate(
        mut self,
        certificate_blob: Vec<u8>,
        signer: neotales_ssh::composite_hostkey::CompositeSigner,
    ) -> Result<Self, HostKeyError> {
        let certificate = neotales_ssh::cert::parse_certificate(&certificate_blob)
            .map_err(|_| HostKeyError::InvalidPublicKey)?;
        let expected_cert_alg = signer.certificate_algorithm_name();
        if certificate.algorithm() != expected_cert_alg
            || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
            || certificate.subject_public_key_blob()
                != signer
                    .public_key_blob()
                    .map_err(|_| HostKeyError::InvalidPublicKey)?
        {
            return Err(HostKeyError::InvalidPublicKey);
        }
        self.additional_signers
            .push(Arc::new(HostSigner::CompositeCertificate {
                signer: Box::new(signer),
                blob: certificate_blob,
            }));
        if !self
            .kexinit
            .server_host_key_algorithms
            .iter()
            .any(|entry| entry == expected_cert_alg)
        {
            self.kexinit
                .server_host_key_algorithms
                .insert(0, expected_cert_alg.to_owned());
        }
        Ok(self)
    }

    fn select_signer(&self, algorithm: &str) -> Option<Arc<HostSigner>> {
        if algorithm == HOST_KEY_SSH_ED25519 {
            return Some(Arc::new(HostSigner::Ed25519(Arc::clone(&self.signer))));
        }
        self.additional_signers
            .iter()
            .find(|signer| signer.supports(algorithm))
            .cloned()
    }

    /// Replaces the server identification software string.
    ///
    /// The value is validated when a connection starts. It must be a
    /// non-empty ASCII string without CR, LF, or NUL and fit the 255-byte
    /// identification limit including CR LF.
    #[must_use]
    pub fn with_server_version(mut self, version: impl Into<String>) -> Self {
        self.server_version = version.into();
        self
    }

    /// Replaces the server identification using the shorter version-oriented name.
    #[must_use]
    pub fn with_version(self, version: impl Into<String>) -> Self {
        self.with_server_version(version)
    }

    /// Replaces the server KEXINIT proposal while retaining the caller's cookie.
    ///
    /// Host-key names are intersected with configured signers before the
    /// proposal is sent. Other unsupported selected algorithms and invalid
    /// reserved fields are rejected. The server never advertises a guessed
    /// first KEX packet.
    #[must_use]
    pub fn with_kexinit(mut self, kexinit: KexInit) -> Self {
        self.kexinit = kexinit;
        self
    }

    /// Replaces the server proposal using an explicit policy-oriented name.
    #[must_use]
    pub fn with_proposal(self, kexinit: KexInit) -> Self {
        self.with_kexinit(kexinit)
    }

    /// Returns the configured server identification string.
    #[must_use]
    pub fn server_version(&self) -> &str {
        &self.server_version
    }

    /// Returns the configured proposal before per-connection cookie generation.
    #[must_use]
    pub const fn kexinit(&self) -> &KexInit {
        &self.kexinit
    }

    /// Returns the primary Ed25519 public point. Additional negotiated host
    /// keys do not change this compatibility accessor.
    #[must_use]
    pub fn host_key(&self) -> &Ed25519PublicKey {
        self.signer.public_key()
    }

    /// Starts an incremental server handshake over `stream`.
    ///
    /// This method reads the client identification (a blocking operation: the
    /// client version line must be available), then queues the server
    /// identification and KEXINIT. Those writes are owned by the returned
    /// handshake, so a `WouldBlock` while writing them is not an error: the
    /// remaining bytes stay queued and [`ServerHandshake::advance`] flushes
    /// them. Every packet driven by `advance` preserves partial reads and
    /// partial writes across `WouldBlock`.
    ///
    /// [`Self::connect`] is the blocking convenience operation.
    ///
    /// # Errors
    ///
    /// Returns a bounded [`HandshakeError`] for invalid configuration,
    /// identification, framing, or an I/O failure other than a retryable
    /// `WouldBlock` while writing the banner or KEXINIT.
    pub fn start<S>(&self, stream: S) -> Result<ServerHandshake<'_, S>, HandshakeError>
    where
        S: Read + Write,
    {
        ServerHandshake::start(self, stream)
    }

    /// Performs the complete synchronous server handshake over `stream`.
    ///
    /// The client identification is read before this method writes the server
    /// identification. The returned transport has completed packet protection
    /// but is explicitly unauthenticated; callers must use
    /// [`ServerTransport::read_auth_packet`] before installing an
    /// authentication policy.
    ///
    /// # Errors
    ///
    /// Returns a bounded [`HandshakeError`] for identification, I/O, proposal,
    /// KEX, host-key, derivation, protection, or sequence failures. No
    /// unauthenticated transport is returned on failure.
    pub fn connect<S>(&self, stream: S) -> Result<ServerTransport<S>, HandshakeError>
    where
        S: Read + Write,
    {
        let mut handshake = self.start(stream)?;
        loop {
            match handshake.step()? {
                AdvanceResult::Complete => return handshake.into_transport(),
                AdvanceResult::Progress => {}
                AdvanceResult::WouldBlock => {
                    return Err(HandshakeError::Transport(TransportError::Io(
                        io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "SSH server handshake would block",
                        ),
                    )));
                }
            }
        }
    }

    /// Performs the complete synchronous server handshake over `stream`.
    ///
    /// This is an alias for [`Self::connect`] for callers that name the
    /// operation after accepting a connection.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::connect`].
    pub fn accept<S>(&self, stream: S) -> Result<ServerTransport<S>, HandshakeError>
    where
        S: Read + Write,
    {
        self.connect(stream)
    }
}

/// A staged server handshake for synchronous or caller-driven streams.
///
/// [`ServerConfig::connect`] uses this type internally for ordinary blocking
/// streams. A caller driving a nonblocking stream can call [`Self::advance`]
/// whenever input is available. `Ok(false)` means that the current read would
/// block; it is not a protocol failure and the same handshake can be advanced
/// again later.
pub struct ServerHandshake<'a, S> {
    config: &'a ServerConfig,
    stream: S,
    sequence: SequenceState,
    phase: ServerHandshakePhase,
    client_version: String,
    server_kexinit: KexInit,
    server_kexinit_payload: Vec<u8>,
    client_kexinit: Option<KexInit>,
    server_kex: Option<ServerKex<BoxedKeyExchange>>,
    group16_server_kex: Option<Group16ServerKex>,
    group16_completion: Option<Group16KexCompletion>,
    modern: Option<crate::kex::modern::Server>,
    modern_hash: Option<Vec<u8>>,
    mlkem_server_kex: Option<MlKemServerKex>,
    mlkem_completion: Option<crate::kex::mlkem768_x25519::HybridCompletion>,
    negotiated_algorithm: Option<String>,
    client_guess_is_correct: bool,
    protection: Option<ProtectionPlan>,
    read_protector: Option<PacketProtector>,
    write_protector: Option<PacketProtector>,
    completion: Option<KexCompletion>,
    selected_signer: Option<Arc<HostSigner>>,
    host_algorithm: String,
    read_buffer: PlainReadBuffer,
    /// Unprotected bytes queued for the stream, in wire order.
    outbound: Vec<u8>,
    outbound_written: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServerHandshakePhase {
    ClientKexInit,
    ClientKex,
    ClientNewKeys,
    Complete,
}

enum AdvanceResult {
    Progress,
    WouldBlock,
    Complete,
}

/// Owned prefix of an unprotected SSH packet read.
///
/// The buffer outlives one `advance` call so a nonblocking stream can return
/// `WouldBlock` after any prefix of the length field or body. The next call
/// resumes the same packet without losing bytes or re-reading a length.
#[derive(Default)]
struct PlainReadBuffer {
    bytes: Vec<u8>,
    filled: usize,
    expected_length: Option<usize>,
}

impl PlainReadBuffer {
    fn clear(&mut self) {
        self.bytes.clear();
        self.filled = 0;
        self.expected_length = None;
    }

    fn fill_to(&mut self, stream: &mut impl Read, target: usize) -> Result<(), HandshakeError> {
        if target < self.filled || self.filled > self.bytes.len() {
            self.clear();
            return Err(TransportError::InvalidMessage.into());
        }
        if self.bytes.len() < target {
            self.bytes.resize(target, 0);
        }
        while self.filled < target {
            match stream.read(&mut self.bytes[self.filled..target]) {
                Ok(0) => {
                    self.clear();
                    return Err(TransportError::Truncated.into());
                }
                Ok(count) => {
                    self.filled = self
                        .filled
                        .checked_add(count)
                        .ok_or(HandshakeError::Transport(TransportError::InvalidMessage))?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn read_packet(&mut self, stream: &mut impl Read) -> Result<Vec<u8>, HandshakeError> {
        if self.filled < 4 {
            self.fill_to(stream, 4)?;
        }
        if self.expected_length.is_none() {
            let prefix = self
                .bytes
                .get(..4)
                .ok_or(HandshakeError::Transport(TransportError::Truncated))?;
            let length: [u8; 4] = prefix
                .try_into()
                .map_err(|_error| HandshakeError::Transport(TransportError::Truncated))?;
            let packet_length = usize::try_from(u32::from_be_bytes(length))
                .map_err(|_error| HandshakeError::Transport(TransportError::InvalidMessage))?;
            let content_length = packet_length
                .checked_sub(1)
                .ok_or(HandshakeError::Transport(TransportError::InvalidMessage))?;
            if content_length > neotales_ssh::MAX_PACKET_CONTENT {
                self.clear();
                return Err(HandshakeError::Transport(TransportError::Wire(
                    WireError::LimitExceeded,
                )));
            }
            let total_length = packet_length
                .checked_add(4)
                .ok_or(HandshakeError::Transport(TransportError::InvalidMessage))?;
            self.expected_length = Some(total_length);
        }
        let total_length = self
            .expected_length
            .ok_or(HandshakeError::Transport(TransportError::InvalidMessage))?;
        if total_length % PLAIN_PACKET_BLOCK_SIZE != 0 {
            self.clear();
            return Err(TransportError::InvalidMessage.into());
        }
        self.fill_to(stream, total_length)?;
        let packet = neotales_ssh::decode_packet(
            self.bytes
                .get(..total_length)
                .ok_or(HandshakeError::Transport(TransportError::Truncated))?,
            PLAIN_PACKET_BLOCK_SIZE,
        )
        .map_err(HandshakeError::from)?;
        self.clear();
        Ok(packet.payload)
    }
}

impl<S> fmt::Debug for ServerHandshake<'_, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerHandshake")
            .field("phase", &self.phase)
            .field("strict_kex", &self.sequence.strict_kex())
            .field("inbound_sequence", &self.sequence.inbound_sequence())
            .field("outbound_sequence", &self.sequence.outbound_sequence())
            .finish_non_exhaustive()
    }
}

impl<'a, S> ServerHandshake<'a, S>
where
    S: Read + Write,
{
    fn start(config: &'a ServerConfig, mut stream: S) -> Result<Self, HandshakeError> {
        validate_config(config)?;
        // Blocking identification read: `start` requires the client's version
        // line to be available. Every packet-driven step after this point uses
        // the transport-owned read and write buffers below, so `advance`
        // resumes partial progress across `WouldBlock`.
        let client_version = read_peer_identification(&mut stream)?;
        let mut server_kexinit = config.kexinit.clone();
        server_kexinit
            .server_host_key_algorithms
            .retain(|algorithm| config.select_signer(algorithm).is_some());
        getrandom::fill(&mut server_kexinit.cookie)
            .map_err(|_error| HandshakeError::EntropyFailure)?;
        let server_kexinit_payload = server_kexinit.encode()?;
        let mut handshake = Self {
            config,
            stream,
            sequence: SequenceState::new(),
            phase: ServerHandshakePhase::ClientKexInit,
            client_version,
            server_kexinit,
            server_kexinit_payload: server_kexinit_payload.clone(),
            client_kexinit: None,
            server_kex: None,
            group16_server_kex: None,
            group16_completion: None,
            mlkem_server_kex: None,
            mlkem_completion: None,
            negotiated_algorithm: None,
            client_guess_is_correct: false,
            protection: None,
            read_protector: None,
            write_protector: None,
            completion: None,
            modern: None,
            modern_hash: None,
            selected_signer: None,
            host_algorithm: String::new(),
            read_buffer: PlainReadBuffer::default(),
            outbound: Vec::new(),
            outbound_written: 0,
        };
        let mut banner = config.server_version.as_bytes().to_vec();
        banner.extend_from_slice(b"\r\n");
        handshake.outbound.extend_from_slice(&banner);
        handshake.write_plain_packet(&server_kexinit_payload, SSH_MSG_KEXINIT)?;
        match handshake.flush_outbound() {
            Ok(()) => Ok(handshake),
            // The bytes, including the banner, remain queued: `advance` flushes
            // them before it reads or writes anything else.
            Err(HandshakeError::Transport(TransportError::Io(error)))
                if error.kind() == io::ErrorKind::WouldBlock =>
            {
                Ok(handshake)
            }
            Err(error) => Err(error),
        }
    }

    /// Writes any queued unprotected bytes, preserving a partial write.
    fn flush_outbound(&mut self) -> Result<(), HandshakeError> {
        while self.outbound_written < self.outbound.len() {
            let start = self.outbound_written;
            let remaining = self
                .outbound
                .len()
                .checked_sub(start)
                .ok_or(HandshakeError::Transport(TransportError::InvalidMessage))?;
            match self.stream.write(&self.outbound[start..]) {
                Ok(0) => {
                    return Err(TransportError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SSH server handshake write made no progress",
                    ))
                    .into());
                }
                Ok(count) if count > remaining => {
                    return Err(TransportError::InvalidMessage.into());
                }
                Ok(count) => {
                    self.outbound_written = self
                        .outbound_written
                        .checked_add(count)
                        .ok_or(HandshakeError::Transport(TransportError::InvalidMessage))?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        if !self.outbound.is_empty() {
            loop {
                match self.stream.flush() {
                    Ok(()) => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error.into()),
                }
            }
            self.outbound.clear();
            self.outbound_written = 0;
        }
        Ok(())
    }

    /// Advances the handshake by one protocol phase when input is available.
    ///
    /// `Ok(true)` means that the handshake made progress, including successful
    /// completion. `Ok(false)` means that the underlying stream returned
    /// `WouldBlock`; the handshake remains usable and can be advanced again.
    /// The unprotected read buffer, outbound queue, and the packet length
    /// expected by the current read are retained, so a stream may deliver any
    /// prefix of a packet or accept any prefix of a write.
    ///
    /// # Errors
    ///
    /// Returns a bounded [`HandshakeError`] for any protocol, cryptographic,
    /// framing, or nonblocking-I/O failure other than `WouldBlock`.
    pub fn advance(&mut self) -> Result<bool, HandshakeError> {
        match self.step()? {
            AdvanceResult::Complete | AdvanceResult::Progress => Ok(true),
            AdvanceResult::WouldBlock => Ok(false),
        }
    }

    fn step(&mut self) -> Result<AdvanceResult, HandshakeError> {
        if self.phase == ServerHandshakePhase::Complete {
            return Ok(AdvanceResult::Complete);
        }
        // Finish any unprotected write left behind by `start` or the previous
        // phase before reading or queueing more bytes.
        match self.flush_outbound() {
            Ok(()) => {}
            Err(HandshakeError::Transport(TransportError::Io(error)))
                if error.kind() == io::ErrorKind::WouldBlock =>
            {
                return Ok(AdvanceResult::WouldBlock);
            }
            Err(error) => return Err(error),
        }
        let result = match self.phase {
            ServerHandshakePhase::ClientKexInit => self.accept_client_kexinit(),
            ServerHandshakePhase::ClientKex => self.accept_client_kex(),
            ServerHandshakePhase::ClientNewKeys => self.accept_client_newkeys(),
            ServerHandshakePhase::Complete => Ok(()),
        };
        match result {
            Ok(()) => {
                match self.flush_outbound() {
                    Ok(()) => {}
                    Err(HandshakeError::Transport(TransportError::Io(error)))
                        if error.kind() == io::ErrorKind::WouldBlock =>
                    {
                        return Ok(AdvanceResult::WouldBlock);
                    }
                    Err(error) => return Err(error),
                }
                if self.phase == ServerHandshakePhase::Complete {
                    Ok(AdvanceResult::Complete)
                } else {
                    Ok(AdvanceResult::Progress)
                }
            }
            Err(HandshakeError::Transport(TransportError::Io(error)))
                if error.kind() == io::ErrorKind::WouldBlock =>
            {
                Ok(AdvanceResult::WouldBlock)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns whether NEWKEYS has completed in both directions.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.phase, ServerHandshakePhase::Complete)
    }

    /// Returns the client identification received before the server banner.
    #[must_use]
    pub fn client_version(&self) -> &str {
        &self.client_version
    }

    /// Consumes a completed handshake and returns its unauthenticated transport.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidConfiguration`] when called before
    /// [`Self::advance`] reports completion.
    pub fn into_transport(self) -> Result<ServerTransport<S>, HandshakeError> {
        if !self.is_complete() {
            return Err(HandshakeError::InvalidConfiguration);
        }
        if !self.outbound.is_empty() {
            return Err(HandshakeError::InvalidConfiguration);
        }
        let session_id = if let Some(hash) = self.modern_hash.as_ref() {
            hash.clone()
        } else if let Some(completion) = self.group16_completion.as_ref() {
            completion.exchange_hash().to_vec()
        } else if let Some(completion) = self.mlkem_completion.as_ref() {
            completion.session_id.to_vec()
        } else {
            self.completion
                .as_ref()
                .ok_or(HandshakeError::InvalidConfiguration)?
                .session_id()
                .to_vec()
        };
        let read_protector = self
            .read_protector
            .ok_or(HandshakeError::InvalidConfiguration)?;
        let write_protector = self
            .write_protector
            .ok_or(HandshakeError::InvalidConfiguration)?;
        let signer = self
            .selected_signer
            .ok_or(HandshakeError::InvalidConfiguration)?;
        let host_key_blob = signer.public_key_blob()?;
        let host_key = *self.config.signer.public_key();
        let client_version = self.client_version;
        let server_version = self.config.server_version.clone();
        let mut rekey_proposal = self.config.kexinit.clone();
        rekey_proposal.server_host_key_algorithms = vec![self.host_algorithm.clone()];
        let initial_algorithm = self
            .negotiated_algorithm
            .ok_or(HandshakeError::InvalidConfiguration)?;
        let initial_outbound_sequence = self.sequence.outbound_sequence();
        Ok(ServerTransport {
            stream: self.stream,
            sequence: self.sequence,
            session_id,
            client_version,
            server_version,
            signer,
            host_algorithm: self.host_algorithm,
            ext_info: if self.client_kexinit.as_ref().is_some_and(|proposal| {
                proposal
                    .kex_algorithms
                    .iter()
                    .any(|name| name == "ext-info-c")
            }) {
                crate::transport::ExtensionState::Awaiting
            } else {
                crate::transport::ExtensionState::Disabled
            },
            pending_transport_reply: None,
            initial_outbound_sequence,
            host_key,
            host_key_blob,
            initial_algorithm,
            rekey_proposal,
            read_protector: Some(read_protector),
            write_protector: Some(write_protector),
            read_buffer: ProtectedReadBuffer::default(),
            write_buffer: ProtectedWriteBuffer::default(),
            established: true,
            authenticated: false,
            compression_policy: crate::transport::CompressionPolicy {
                delayed: self.config.delayed_compression,
                immediate: self.config.immediate_compression,
            },
            rekey: None,
            retained_inbound_payloads: VecDeque::new(),
            #[cfg(feature = "test-support")]
            protected_packets_read: Some(0),
        })
    }

    fn accept_client_kexinit(&mut self) -> Result<(), HandshakeError> {
        let payload = self.read_handshake_packet()?;
        if payload.first() != Some(&SSH_MSG_KEXINIT) {
            return Err(TransportError::UnexpectedMessage.into());
        }
        let client_kexinit = KexInit::decode(&payload)
            .map_err(|error| HandshakeError::Kex(KexError::Wire(error)))?;
        if client_kexinit.reserved != 0 {
            return Err(HandshakeError::Kex(KexError::InvalidProposal));
        }
        let algorithms = client_kexinit.negotiate(&self.server_kexinit)?;
        let client_guess_is_correct = !client_kexinit.first_kex_packet_follows
            || kex_guess_matches(&client_kexinit, &algorithms);
        let protection = ProtectionPlan::from_algorithms(
            &algorithms,
            self.config.delayed_compression,
            self.config.immediate_compression,
        )?;
        self.negotiated_algorithm = Some(algorithms.kex.clone());
        self.client_guess_is_correct = client_guess_is_correct;
        let strict_kex = client_kexinit.strict_kex_enabled(&self.server_kexinit);
        self.sequence.set_strict_kex(strict_kex)?;
        self.host_algorithm.clone_from(&algorithms.host_key);
        self.selected_signer = self.config.select_signer(&algorithms.host_key);
        let host_key_blob = self
            .selected_signer
            .as_ref()
            .ok_or(HandshakeError::UnsupportedAlgorithm)?
            .public_key_blob()?;
        if crate::kex::modern::supported(&algorithms.kex) {
            let context = crate::kex::modern::Context::new(
                &self.client_version,
                &self.config.server_version,
                &payload,
                &self.server_kexinit_payload,
                &algorithms.kex,
            )?;
            self.modern = Some(crate::kex::modern::Server::new(
                context,
                &host_key_blob,
                client_kexinit.first_kex_packet_follows && !client_guess_is_correct,
            ));
        } else if algorithms.kex == KEX_DIFFIE_HELLMAN_GROUP16_SHA512 {
            let context = Group16KexContext::new(
                &self.client_version,
                &self.config.server_version,
                payload.clone(),
                self.server_kexinit_payload.clone(),
            )?;
            let server_kex = Group16ServerKex::new(DhGroup16::new(), context, &host_key_blob)?;
            self.group16_server_kex = Some(server_kex);
        } else if algorithms.kex == KEX_MLKEM768X25519_SHA256 {
            let context = KexContext::new(
                &self.client_version,
                &self.config.server_version,
                payload.clone(),
                self.server_kexinit_payload.clone(),
                &algorithms.kex,
            )?;
            self.mlkem_server_kex = Some(MlKemServerKex::new(context, &host_key_blob)?);
        } else {
            let context = KexContext::new(
                &self.client_version,
                &self.config.server_version,
                payload.clone(),
                self.server_kexinit_payload.clone(),
                &algorithms.kex,
            )?;
            let mechanism = mechanism_for(&algorithms.kex)?;
            let server_kex = ServerKex::new(mechanism, context, &host_key_blob)?;
            self.server_kex = Some(server_kex);
        }
        self.sequence
            .observe_kexinit(Direction::Inbound, client_kexinit.first_kex_packet_follows)?;
        self.sequence.commit_inbound()?;
        if crate::kex::modern::is_gex(&algorithms.kex) {
            self.sequence.configure_group_exchange()?;
        }
        self.client_kexinit = Some(client_kexinit);
        self.protection = Some(protection);
        self.phase = ServerHandshakePhase::ClientKex;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn accept_client_kex(&mut self) -> Result<(), HandshakeError> {
        if self.modern.is_some() {
            return self.accept_modern_kex();
        }
        let guessed = self
            .client_kexinit
            .as_ref()
            .ok_or(HandshakeError::InvalidConfiguration)?
            .first_kex_packet_follows;
        if guessed && !self.client_guess_is_correct {
            self.discard_optimistic_guess()?;
            // The wrong guess has been consumed. Clear the flag before
            // reading the real KEX init so a `WouldBlock` on that read does
            // not make the next `advance` discard a second packet.
            self.client_guess_is_correct = true;
        }
        let payload = self.read_handshake_packet()?;
        if payload.first() != Some(&SSH_MSG_KEX_ECDH_INIT) {
            return Err(TransportError::UnexpectedMessage.into());
        }
        if self.group16_server_kex.is_some() {
            let (reply, completion) = {
                let server_kex = self
                    .group16_server_kex
                    .as_mut()
                    .ok_or(HandshakeError::InvalidConfiguration)?;
                server_kex.accept_init(&payload)?;
                self.sequence.observe_inbound(SSH_MSG_KEX_ECDH_INIT)?;
                self.sequence.commit_inbound()?;
                let prepared = server_kex.prepare_exchange()?.clone();
                let signature = self
                    .selected_signer
                    .as_ref()
                    .ok_or(HandshakeError::InvalidConfiguration)?
                    .sign(prepared.exchange_hash(), &self.host_algorithm)?;
                let reply = server_kex.reply_message(&signature)?;
                let completion = server_kex
                    .completion()
                    .cloned()
                    .ok_or(HandshakeError::InvalidConfiguration)?;
                (reply, completion)
            };
            self.write_plain_packet(&reply, SSH_MSG_KEX_ECDH_REPLY)?;
            let protection = self
                .protection
                .as_ref()
                .ok_or(HandshakeError::InvalidConfiguration)?;
            let derived = crate::kex::dh_group16::derive_keys_sha512(
                completion.shared_secret(),
                completion.exchange_hash(),
                completion.session_id(),
                protection.lengths,
            )?;
            let read_protector = PacketProtector::new_with_delayed_compression(
                protection.read_suite,
                material_for(
                    protection.read_suite,
                    &derived.iv_client_to_server,
                    &derived.encryption_key_client_to_server,
                    Some(&derived.integrity_key_client_to_server),
                )?,
                protection.read_compression,
            )?;
            let write_protector = PacketProtector::new_with_delayed_compression(
                protection.write_suite,
                material_for(
                    protection.write_suite,
                    &derived.iv_server_to_client,
                    &derived.encryption_key_server_to_client,
                    Some(&derived.integrity_key_server_to_client),
                )?,
                protection.write_compression,
            )?;
            self.write_plain_packet(&[SSH_MSG_NEWKEYS], SSH_MSG_NEWKEYS)?;
            self.read_protector = Some(read_protector);
            self.write_protector = Some(write_protector);
            self.group16_completion = Some(completion);
            self.phase = ServerHandshakePhase::ClientNewKeys;
            return Ok(());
        }
        if self.mlkem_server_kex.is_some() {
            let prepared = {
                let server_kex = self
                    .mlkem_server_kex
                    .as_mut()
                    .ok_or(HandshakeError::InvalidConfiguration)?;
                let prepared = server_kex.accept_init(&payload)?;
                self.sequence.observe_inbound(SSH_MSG_KEX_ECDH_INIT)?;
                self.sequence.commit_inbound()?;
                prepared
            };
            let signature = self
                .selected_signer
                .as_ref()
                .ok_or(HandshakeError::InvalidConfiguration)?
                .sign(prepared.exchange_hash(), &self.host_algorithm)?;
            let reply = prepared.reply_message(&signature)?;
            self.write_plain_packet(&reply, SSH_MSG_KEX_ECDH_REPLY)?;
            let protection = self
                .protection
                .as_ref()
                .ok_or(HandshakeError::InvalidConfiguration)?;
            let derived = derive_keys(
                prepared.shared_secret(),
                prepared.exchange_hash(),
                prepared.session_id(),
                protection.lengths,
            )?;
            let read_protector = PacketProtector::new_with_delayed_compression(
                protection.read_suite,
                material_for(
                    protection.read_suite,
                    &derived.iv_client_to_server,
                    &derived.encryption_key_client_to_server,
                    Some(&derived.integrity_key_client_to_server),
                )?,
                protection.read_compression,
            )?;
            let write_protector = PacketProtector::new_with_delayed_compression(
                protection.write_suite,
                material_for(
                    protection.write_suite,
                    &derived.iv_server_to_client,
                    &derived.encryption_key_server_to_client,
                    Some(&derived.integrity_key_server_to_client),
                )?,
                protection.write_compression,
            )?;
            self.write_plain_packet(&[SSH_MSG_NEWKEYS], SSH_MSG_NEWKEYS)?;
            self.read_protector = Some(read_protector);
            self.write_protector = Some(write_protector);
            self.mlkem_completion = Some(crate::kex::mlkem768_x25519::HybridCompletion {
                exchange_hash: *prepared.exchange_hash(),
                session_id: *prepared.session_id(),
                shared_secret: prepared.shared_secret().clone(),
                host_key_blob: prepared.host_key_blob().to_vec(),
                signature_blob: signature.clone(),
            });
            self.phase = ServerHandshakePhase::ClientNewKeys;
            return Ok(());
        }
        let server_kex = self
            .server_kex
            .as_mut()
            .ok_or(HandshakeError::InvalidConfiguration)?;
        server_kex.accept_init(&payload)?;
        self.sequence.observe_inbound(SSH_MSG_KEX_ECDH_INIT)?;
        self.sequence.commit_inbound()?;

        let completion = server_kex.prepare_exchange()?.clone();
        let signature = self
            .selected_signer
            .as_ref()
            .ok_or(HandshakeError::InvalidConfiguration)?
            .sign(completion.exchange_hash(), &self.host_algorithm)?;
        let reply = server_kex.reply_message(&signature)?;
        self.write_plain_packet(&reply, SSH_MSG_KEX_ECDH_REPLY)?;

        let protection = self
            .protection
            .ok_or(HandshakeError::InvalidConfiguration)?;
        let derived = derive_keys(
            completion.shared_secret(),
            completion.exchange_hash(),
            completion.session_id(),
            protection.lengths,
        )?;
        let read_protector = PacketProtector::new_with_delayed_compression(
            protection.read_suite,
            material_for(
                protection.read_suite,
                &derived.iv_client_to_server,
                &derived.encryption_key_client_to_server,
                Some(&derived.integrity_key_client_to_server),
            )?,
            protection.read_compression,
        )?;
        let write_protector = PacketProtector::new_with_delayed_compression(
            protection.write_suite,
            material_for(
                protection.write_suite,
                &derived.iv_server_to_client,
                &derived.encryption_key_server_to_client,
                Some(&derived.integrity_key_server_to_client),
            )?,
            protection.write_compression,
        )?;
        self.write_plain_packet(&[SSH_MSG_NEWKEYS], SSH_MSG_NEWKEYS)?;
        self.read_protector = Some(read_protector);
        self.write_protector = Some(write_protector);
        self.completion = Some(completion);
        self.phase = ServerHandshakePhase::ClientNewKeys;
        Ok(())
    }

    fn accept_modern_kex(&mut self) -> Result<(), HandshakeError> {
        use crate::kex::modern::{self, ServerStep};
        if self
            .modern
            .as_ref()
            .is_some_and(|state| state.discard_guess)
        {
            self.discard_optimistic_guess()?;
            self.modern
                .as_mut()
                .ok_or(HandshakeError::InvalidConfiguration)?
                .discard_guess = false;
        }
        let payload = self.read_handshake_packet()?;
        let step = self
            .modern
            .as_mut()
            .ok_or(HandshakeError::InvalidConfiguration)?
            .accept(&payload)?;
        self.sequence.observe_inbound(payload[0])?;
        self.sequence.commit_inbound()?;
        match step {
            ServerStep::Group(group) => self.write_plain_packet(&group, 31),
            ServerStep::Ready(prepared) => {
                let signature = self
                    .selected_signer
                    .as_ref()
                    .ok_or(HandshakeError::InvalidConfiguration)?
                    .sign(&prepared.completion.hash, &self.host_algorithm)?;
                let reply = prepared.reply(&signature)?;
                self.write_plain_packet(&reply, reply[0])?;
                let protection = self
                    .protection
                    .ok_or(HandshakeError::InvalidConfiguration)?;
                let algorithm = self
                    .negotiated_algorithm
                    .as_deref()
                    .ok_or(HandshakeError::InvalidConfiguration)?;
                let completion = prepared.completion;
                let derived = modern::derive(
                    algorithm,
                    &completion.shared,
                    &completion.hash,
                    &completion.hash,
                    protection.lengths,
                )?;
                let read = PacketProtector::new_with_delayed_compression(
                    protection.read_suite,
                    material_for(
                        protection.read_suite,
                        &derived.iv_client_to_server,
                        &derived.encryption_key_client_to_server,
                        Some(&derived.integrity_key_client_to_server),
                    )?,
                    protection.read_compression,
                )?;
                let write = PacketProtector::new_with_delayed_compression(
                    protection.write_suite,
                    material_for(
                        protection.write_suite,
                        &derived.iv_server_to_client,
                        &derived.encryption_key_server_to_client,
                        Some(&derived.integrity_key_server_to_client),
                    )?,
                    protection.write_compression,
                )?;
                self.write_plain_packet(&[SSH_MSG_NEWKEYS], SSH_MSG_NEWKEYS)?;
                self.read_protector = Some(read);
                self.write_protector = Some(write);
                self.modern_hash = Some(completion.hash);
                self.phase = ServerHandshakePhase::ClientNewKeys;
                Ok(())
            }
        }
    }

    fn accept_client_newkeys(&mut self) -> Result<(), HandshakeError> {
        let payload = self.read_handshake_packet()?;
        if payload != [SSH_MSG_NEWKEYS] {
            return Err(TransportError::InvalidMessage.into());
        }
        self.sequence.observe_inbound(SSH_MSG_NEWKEYS)?;
        self.sequence.commit_inbound()?;
        self.sequence.complete_initial_kex()?;
        self.phase = ServerHandshakePhase::Complete;
        Ok(())
    }

    fn write_plain_packet(
        &mut self,
        payload: &[u8],
        expected_type: u8,
    ) -> Result<(), HandshakeError> {
        if payload.first() != Some(&expected_type) {
            return Err(TransportError::UnexpectedMessage.into());
        }
        if self.sequence.outbound_sequence() == u32::MAX {
            return Err(SequenceError::CounterExhausted.into());
        }
        self.sequence.classify_outbound(expected_type)?;
        let padding = random_unprotected_padding(payload.len())?;
        let packet = build_packet(payload, PLAIN_PACKET_BLOCK_SIZE, |target| {
            target.copy_from_slice(&padding);
        })?;
        // The complete packet is queued before its sequence number is
        // committed, and `flush_outbound` preserves a partial write. No read
        // happens until the queue drains, so committing here is safe.
        self.sequence.observe_outbound(expected_type)?;
        self.sequence.commit_outbound()?;
        self.outbound.extend_from_slice(&packet);
        Ok(())
    }

    fn read_handshake_packet(&mut self) -> Result<Vec<u8>, HandshakeError> {
        loop {
            if self.sequence.inbound_sequence() == u32::MAX {
                return Err(SequenceError::CounterExhausted.into());
            }
            let payload = self.read_buffer.read_packet(&mut self.stream)?;
            let message_type = payload
                .first()
                .copied()
                .ok_or(TransportError::InvalidMessage)?;
            match self.sequence.classify_inbound(message_type)? {
                PacketDisposition::Ignorable => {
                    self.sequence.observe_inbound(message_type)?;
                    self.sequence.commit_inbound()?;
                }
                PacketDisposition::Disconnect => {
                    return Err(TransportError::PeerDisconnected.into());
                }
                PacketDisposition::Fatal => {
                    return Err(TransportError::UnexpectedMessage.into());
                }
                PacketDisposition::KexInit
                | PacketDisposition::KexMethod
                | PacketDisposition::NewKeys => return Ok(payload),
            }
        }
    }

    /// Discards exactly one non-ignorable packet after a wrong optimistic KEX
    /// guess.
    ///
    /// RFC 4253 section 7.1 requires the guessed packet to be silently
    /// ignored. Ignorable packets before it are ordinary traffic and must not
    /// consume the single discard; this also avoids the old behaviour that
    /// failed on an `SSH_MSG_IGNORE` or discarded several packets.
    fn discard_optimistic_guess(&mut self) -> Result<(), HandshakeError> {
        loop {
            if self.sequence.inbound_sequence() == u32::MAX {
                return Err(SequenceError::CounterExhausted.into());
            }
            let payload = self.read_buffer.read_packet(&mut self.stream)?;
            let message_type = payload
                .first()
                .copied()
                .ok_or(TransportError::InvalidMessage)?;
            match self.sequence.classify_inbound(message_type)? {
                PacketDisposition::Ignorable => {
                    self.sequence.observe_inbound(message_type)?;
                    self.sequence.commit_inbound()?;
                }
                PacketDisposition::Disconnect => {
                    return Err(TransportError::PeerDisconnected.into());
                }
                PacketDisposition::Fatal => {
                    return Err(TransportError::UnexpectedMessage.into());
                }
                PacketDisposition::KexInit
                | PacketDisposition::KexMethod
                | PacketDisposition::NewKeys => {
                    // Consume the sequence number without advancing the KEX
                    // method policy: this packet is the discarded guess, not
                    // the real method.
                    self.sequence.commit_inbound()?;
                    return Ok(());
                }
            }
        }
    }
}

/// A protected server transport that is awaiting the user-authentication state.
///
/// The transport owns the stream and packet sequence state. Construction is
/// possible only after both NEWKEYS messages, so protected packet methods
/// cannot be used with an unestablished connection. The current type never
/// marks itself authenticated; an authentication loop must consume it through the bounded
/// authentication packet boundary. A caller can start the bounded
/// rekey API with [`Self::begin_rekey`], while peer KEXINIT packets are
/// consumed by [`Self::read_auth_packet`] and [`Self::read_payload`] before
/// application dispatch.
/// An integrity or unrecoverable protected-framing failure discards both key
/// contexts and pending packets. Subsequent reads and writes fail without
/// touching the stream. Short reads and `WouldBlock` preserve resumable state.
///
/// # Nonblocking use
///
/// A partly written protected packet owns the stream until the caller finishes
/// it by calling [`Self::write_payload`] again with the same bytes; different
/// bytes fail the transport closed. While it is pending, reads are refused
/// rather than consuming a packet that may need a write of its own. The caller
/// must therefore guarantee that its pending write can progress without this
/// transport reading, or two backed-up directions stall against each other.
/// This is not general full-duplex support and carries no total-liveness
/// promise; see [`Self::read_payload`] and [`Self::begin_rekey`] for the
/// recoverable refusals.
pub struct ServerTransport<S> {
    compression_policy: crate::transport::CompressionPolicy,
    stream: S,
    sequence: SequenceState,
    session_id: Vec<u8>,
    client_version: String,
    server_version: String,
    signer: Arc<HostSigner>,
    host_algorithm: String,
    host_key: Ed25519PublicKey,
    ext_info: crate::transport::ExtensionState,
    initial_outbound_sequence: u32,
    pending_transport_reply: Option<Vec<u8>>,
    host_key_blob: Vec<u8>,
    initial_algorithm: String,
    rekey_proposal: KexInit,
    read_protector: Option<PacketProtector>,
    write_protector: Option<PacketProtector>,
    read_buffer: ProtectedReadBuffer,
    write_buffer: ProtectedWriteBuffer,
    established: bool,
    authenticated: bool,
    rekey: Option<ServerRekeyState>,
    /// Inbound payloads found by [`Self::advance_rekey`] or by
    /// `read_payload_step` while it drives a peer-initiated exchange to
    /// completion that a later read method must return, in exact arrival
    /// order: application data from the RFC 4253 §7.1 in-flight window, or
    /// keepalive `SSH_MSG_PONG`s. Each payload is a [`PlaintextBytes`]
    /// because it can hold an authentication request: the retained copy is
    /// wiped on every drop, and a read method that returns it hands the
    /// caller a separate copy. The queue is bounded by
    /// `MAX_RETAINED_REKEY_INBOUND` and fails closed instead of overwriting
    /// an earlier entry. A packet retained by [`Self::advance_rekey`] is not
    /// committed until a read method returns it, and no further packet is
    /// read while it is held. The exception is a keepalive PONG retained by
    /// `read_payload_step` while it drives a peer-initiated exchange to
    /// completion in the same step: the following exchange packet is read in
    /// that same step, so the PONG's sequence number is committed when it is
    /// read, before any further packet. The `bool` in each entry records
    /// whether that packet's sequence number was already committed when it
    /// was read; only the `read_payload_step` PONG-retention path sets it.
    /// [`Self::take_retained_inbound_payload`] pops from the front and
    /// commits every other retained packet exactly once.
    retained_inbound_payloads: VecDeque<(PlaintextBytes, bool)>,
    /// Every protected packet read after NEWKEYS, including `PING`,
    /// `EXT_INFO`, and rekey traffic. Monotonic across rekey sequence resets,
    /// so a caller can count packets without relying on the wire sequence
    /// number. `None` means the counter overflowed. Compiled only with the
    /// `test-support` feature; it is a read-only diagnostic and never feeds a
    /// protocol or security decision.
    #[cfg(feature = "test-support")]
    protected_packets_read: Option<u64>,
}

/// An explicit name for the server state returned before authentication.
pub type UnauthenticatedServerTransport<S> = ServerTransport<S>;

struct ServerRekeyState {
    modern_server: Option<crate::kex::modern::Server>,
    local_kexinit: KexInit,
    local_kexinit_payload: Vec<u8>,
    peer_kexinit: Option<KexInit>,
    peer_kexinit_payload: Option<Vec<u8>>,
    peer_guessed: bool,
    peer_guess_is_correct: bool,
    protection: Option<ProtectionPlan>,
    derived: Option<DerivedKeys>,
    server_newkeys_sent: bool,
}

impl<S> fmt::Debug for ServerTransport<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerTransport")
            .field("session_id", &self.session_id)
            .field("strict_kex", &self.sequence.strict_kex())
            .field("inbound_sequence", &self.sequence.inbound_sequence())
            .field("outbound_sequence", &self.sequence.outbound_sequence())
            .field("established", &self.established)
            .field("authenticated", &self.authenticated)
            .field("host_key", &self.host_key)
            .finish_non_exhaustive()
    }
}

impl<S> ServerTransport<S>
where
    S: Read + Write,
{
    /// Returns the first exchange hash retained as the connection session ID.
    #[must_use]
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }

    /// Returns the primary Ed25519 key for compatibility, not necessarily the
    /// negotiated key. Use [`Self::host_key_blob`] for the selected key.
    #[must_use]
    pub const fn host_key(&self) -> &Ed25519PublicKey {
        &self.host_key
    }

    /// Returns the exact negotiated host public key blob.
    #[must_use]
    pub fn host_key_blob(&self) -> &[u8] {
        &self.host_key_blob
    }

    /// Returns the selected host-key signature algorithm.
    #[must_use]
    pub fn host_key_algorithm(&self) -> &str {
        &self.host_algorithm
    }

    pub(crate) fn send_signature_algorithms(
        &mut self,
        algorithms: &[&str],
    ) -> Result<(), ServerTransportError> {
        if !matches!(self.ext_info, crate::transport::ExtensionState::Awaiting) {
            return Ok(());
        }
        // Authentication policy is available here, before the first server
        // authentication reply. Never inject EXT_INFO after other replies.
        if self.outbound_sequence() != self.initial_outbound_sequence {
            return Ok(());
        }
        let extension = neotales_ssh::ext_info::Extension::from_server_sig_algs(algorithms)
            .map_err(TransportError::from)?;
        let payload = neotales_ssh::ext_info::ExtInfo::new(vec![extension])
            .and_then(|info| info.encode())
            .map_err(TransportError::from)?;
        self.write_payload(&payload)?;
        self.ext_info = crate::transport::ExtensionState::Complete;
        Ok(())
    }

    /// Sends an OpenSSH transport ping without starting a timer.
    ///
    /// A partial write follows [`Self::write_payload`]'s retry rule: retry with
    /// the same bytes, or the transport fails closed.
    ///
    /// # Errors
    /// Returns a payload bound, transport, or protection error.
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), ServerTransportError> {
        if payload.len() > neotales_ssh::MAX_PACKET_CONTENT - 5 {
            return Err(TransportError::Wire(neotales_ssh::Error::LimitExceeded).into());
        }
        let packet = neotales_ssh::keepalive::TransportPing::Ping(payload.to_vec())
            .encode()
            .map_err(TransportError::from)?;
        self.write_payload(&packet)
    }

    /// Returns whether protected packet exchange is available.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        self.established
    }

    /// Returns whether the connection has completed user authentication.
    ///
    /// Returns `false` until the authentication layer marks this transport
    /// authenticated after `SSH_MSG_USERAUTH_SUCCESS`.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Returns whether the transport is explicitly awaiting authentication.
    #[must_use]
    pub const fn is_unauthenticated(&self) -> bool {
        !self.authenticated
    }

    /// Marks the transport as authenticated after the server has sent
    /// `SSH_MSG_USERAUTH_SUCCESS`.
    pub(crate) fn mark_authenticated(&mut self) {
        if self.established {
            self.authenticated = true;
            for protector in [&mut self.read_protector, &mut self.write_protector]
                .into_iter()
                .flatten()
            {
                protector.activate_compression();
            }
        }
    }

    /// Returns whether OpenSSH strict-KEX was negotiated.
    #[must_use]
    pub const fn strict_kex(&self) -> bool {
        self.sequence.strict_kex()
    }

    /// Returns the next inbound packet sequence number without consuming it.
    ///
    /// This resets at a strict-rekey NEWKEYS, so it is not a monotonic packet
    /// count. The optional `test-support` diagnostic provides such a count.
    #[must_use]
    pub const fn inbound_sequence(&self) -> u32 {
        self.sequence.inbound_sequence()
    }

    /// Returns every protected packet read after NEWKEYS, including `PING`,
    /// `EXT_INFO`, and rekey traffic.
    ///
    /// The count is monotonic across strict-rekey sequence resets, unlike
    /// [`Self::inbound_sequence`]. `Some(count)` is accurate; `None` means the
    /// counter overflowed and must be treated as ambiguous. This is a
    /// public, read-only diagnostic available only with the `test-support`
    /// feature; it does not affect packet handling or security decisions.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn protected_packets_read(&self) -> Option<u64> {
        self.protected_packets_read
    }

    /// Returns the next outbound packet sequence number without consuming it.
    #[must_use]
    pub const fn outbound_sequence(&self) -> u32 {
        self.sequence.outbound_sequence()
    }

    /// Returns whether the one-time initial-KEX boundary has completed.
    #[must_use]
    pub const fn initial_kex_complete(&self) -> bool {
        self.sequence.initial_kex_complete()
    }

    /// Returns whether strict KEX reset both counters at the initial boundary.
    #[must_use]
    pub const fn strict_reset_applied(&self) -> bool {
        self.sequence.strict_reset_applied()
    }

    /// Returns whether the initial-KEX policy has entered a terminal state.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.sequence.is_terminal()
    }

    /// Consumes the transport and returns its underlying byte stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Returns whether a post-establishment rekey is active.
    #[must_use]
    pub const fn rekey_active(&self) -> bool {
        self.rekey.is_some() || self.sequence.rekey_active()
    }

    /// Returns the current post-establishment rekey phase.
    #[must_use]
    pub fn rekey_phase(&self) -> RekeyPhase {
        self.sequence.rekey_phase()
    }

    /// Returns whether the post-establishment rekey policy is terminal.
    #[must_use]
    pub const fn rekey_is_terminal(&self) -> bool {
        self.sequence.rekey_is_terminal()
    }

    /// Returns whether the post-establishment rekey policy is terminal.
    #[must_use]
    pub const fn rekey_terminal(&self) -> bool {
        self.rekey_is_terminal()
    }

    /// Returns whether the most recent post-establishment rekey completed.
    #[must_use]
    pub const fn rekey_complete(&self) -> bool {
        self.sequence.rekey_is_complete()
    }

    /// Returns whether strict KEX reset the requested direction at a rekey
    /// NEWKEYS boundary.
    #[must_use]
    pub const fn rekey_reset_applied(&self, direction: Direction) -> bool {
        self.sequence.rekey_reset_applied(direction)
    }

    /// Returns whether a rekey NEWKEYS sequence commit is pending.
    #[must_use]
    pub const fn rekey_reset_pending(&self, direction: Direction) -> bool {
        self.sequence.rekey_reset_pending(direction)
    }

    /// Starts a server-initiated rekey using the initial exchange's algorithm.
    ///
    /// The server KEXINIT is sent with the currently installed packet keys.
    /// The caller must then drive [`Self::advance_rekey`] or use
    /// [`Self::rekey`] to complete the exchange. Curve25519, NIST P-256/P-384/P-521,
    /// group16-SHA512, group-exchange-SHA256 and ML-KEM768/X25519 are supported.
    ///
    /// A keepalive PONG owed to an earlier ping is written first, with the old
    /// keys: RFC 4253 §7.1 forbids sending it after this KEXINIT, and a packet
    /// that a nonblocking stream stopped part-way through cannot be reordered
    /// ahead of one. If the stream cannot take the rest of it yet, this returns
    /// the I/O error with no rekey state touched, and a retry resumes the same
    /// bytes. A partly written packet that is not the transport's own reply
    /// (an application write waiting for its retry) makes this return
    /// [`ServerTransportError::RekeyInProgress`] for the same reason, also
    /// without touching rekey state.
    ///
    /// A partial write of the KEXINIT itself is not one of those refusals: the
    /// exchange is already active when that write starts, so this returns the
    /// I/O error with the KEXINIT pending and the caller finishes it through
    /// [`Self::advance_rekey`].
    ///
    /// # Errors
    ///
    /// Returns a transport, negotiation, KEX, or sequence error. A reentrant
    /// or otherwise invalid transition terminally fails the rekey policy. The
    /// two refusals above are recoverable.
    pub fn begin_rekey(&mut self) -> Result<(), ServerTransportError> {
        self.begin_rekey_internal()
    }

    /// An explicit alias for [`Self::begin_rekey`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::begin_rekey`].
    pub fn start_rekey(&mut self) -> Result<(), ServerTransportError> {
        self.begin_rekey()
    }

    /// Advances an active rekey by one protected inbound packet.
    ///
    /// `Ok(true)` means that a KEXINIT, method message, or NEWKEYS packet was
    /// consumed, that the packet after a wrong `first_kex_packet_follows` guess
    /// was discarded, or that one inbound payload (application data or a
    /// keepalive PONG) was retained for the next [`Self::read_payload`] or
    /// [`Self::read_auth_packet`] call.
    /// `Ok(false)` means that no rekey is active. A peer-initiated
    /// rekey is normally consumed by [`Self::read_auth_packet`] or
    /// [`Self::read_payload`] instead. Protected-packet bytes are retained by
    /// the transport, so a staged caller may retry after `WouldBlock` at any
    /// packet boundary or in the middle of a packet, and the retry resumes the
    /// same packet. The rekey writes are the transport's own, so unlike
    /// [`Self::write_payload`] there is no payload for the caller to repeat.
    ///
    /// RFC 4253 §7.1 lets application data that the peer sent before its own
    /// rekey `KEXINIT` arrive while the exchange is open. At most one such
    /// payload is retained — in-flight application data, or a keepalive PONG,
    /// which is returned to the caller rather than consumed; while it is held,
    /// this method returns [`ServerTransportError::RekeyInProgress`] without
    /// reading or changing anything, and the caller must return it with a read
    /// method first. The bound stops a peer that withholds its `KEXINIT` from
    /// growing transport memory without limit. That result is recoverable: the
    /// rekey stays active and the retained packet stays readable.
    ///
    /// The staged progress pattern for a retained packet is: read it with
    /// [`Self::read_payload`] or [`Self::read_auth_packet`]; keep in caller
    /// state whatever answer it needs; continue this method until the exchange
    /// completes; then write the answer with [`Self::write_payload`]. Answering
    /// earlier is not available, because RFC 4253 §7.1 forbids sending a non-KEX
    /// message while this server's `KEXINIT` is outstanding, and the transport
    /// retains nothing outbound. `RekeyInProgress` in the meantime is not a
    /// retry signal: the exchange is active, so call this method only after the
    /// read that drains the retained packet.
    ///
    /// # Errors
    ///
    /// Returns a typed transport, KEX, host-key, or sequence error. Malformed
    /// packets and invalid transitions terminally fail closed, apart from the
    /// recoverable `RekeyInProgress` case above.
    pub fn advance_rekey(&mut self) -> Result<bool, ServerTransportError> {
        if !self.established {
            return Err(ServerTransportError::NotEstablished);
        }
        if self.rekey.is_none() {
            return Ok(false);
        }
        if !self.retained_inbound_payloads.is_empty() {
            return Err(ServerTransportError::RekeyInProgress);
        }
        let result = self.advance_rekey_inner();
        match result {
            Ok(progress) => Ok(progress),
            Err(error) if is_would_block_error(&error) => Err(error),
            Err(error) => Err(self.fail_rekey_closed(error)),
        }
    }

    fn advance_rekey_inner(&mut self) -> Result<bool, ServerTransportError> {
        if self.resume_pending_rekey_write()? {
            return Ok(true);
        }
        if self
            .rekey
            .as_ref()
            .is_some_and(|state| state.derived.is_some() && !state.server_newkeys_sent)
        {
            self.send_server_newkeys()?;
            return Ok(true);
        }
        let payload = self.read_protected_packet_uncommitted()?;
        let Some(message_type) = payload.first().copied() else {
            return Err(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ));
        };
        // RFC 4253 §7.1 requires the packet after a wrong
        // `first_kex_packet_follows` guess to be ignored, whatever it contains,
        // so it is consumed before any type-based retention or dispatch.
        if self.discard_wrong_guess_packet(message_type)? {
            return Ok(true);
        }
        // A PONG is validated before it is retained: the read that returns it
        // does not decode it again, and a malformed one must fail here rather
        // than reach the caller.
        if message_type == neotales_ssh::keepalive::SSH_MSG_PONG
            && let Err(error) = neotales_ssh::keepalive::TransportPing::decode(&payload)
        {
            return Err(ServerTransportError::Transport(TransportError::Wire(error)));
        }
        if self.in_flight_application_allowed(message_type)
            || message_type == neotales_ssh::keepalive::SSH_MSG_PONG
        {
            // Read, but not committed and not reordered: the next read method
            // validates, commits and returns it. The retained buffer wipes
            // itself if it is dropped unread.
            self.retain_inbound_payload(payload, false)?;
            return Ok(true);
        }
        self.process_rekey_payload(&payload)?;
        Ok(true)
    }

    /// Starts and synchronously completes a server-initiated rekey.
    ///
    /// This convenience method is intended for a blocking stream. A staged
    /// caller should use [`Self::begin_rekey`] and [`Self::advance_rekey`];
    /// partial protected packets are retained across `WouldBlock`.
    ///
    /// It cannot deliver application data to a caller, so it retains at most one
    /// in-flight application packet (RFC 4253 §7.1) and then stops with
    /// [`ServerTransportError::RekeyInProgress`], leaving the rekey active and
    /// that packet readable. Read it with [`Self::read_payload`] or
    /// [`Self::read_auth_packet`] and finish with [`Self::advance_rekey`]. A
    /// blocking stream whose peer sends application data across a rekey must
    /// use the staged API.
    ///
    /// Do not retry this method after that error: the exchange is still active,
    /// and [`Self::begin_rekey`] fails closed on an active exchange. There is no
    /// way to resume the convenience form, which is why the staged API exists.
    ///
    /// A keepalive PONG owed to an earlier ping is written before the KEXINIT,
    /// and a protected packet the caller left partly written makes the start
    /// refuse; neither leaves an exchange behind, so a retry after that work
    /// completes starts from the same place.
    ///
    /// A `WouldBlock` from the KEXINIT write itself is different: the exchange
    /// is already active when that write starts, and the server KEXINIT is
    /// partly written. This form cannot be retried, because [`Self::begin_rekey`]
    /// fails closed on an active exchange; finish the KEXINIT with
    /// [`Self::advance_rekey`] and continue from there.
    ///
    /// # Errors
    ///
    /// Returns the first transport, KEX, host-key, or sequence failure. The
    /// transport is not returned in a partially switched state. Returns
    /// [`ServerTransportError::RekeyInProgress`] as described above when
    /// application data arrived before the peer's `KEXINIT`.
    pub fn rekey(&mut self) -> Result<(), ServerTransportError> {
        self.begin_rekey()?;
        while self.rekey.is_some() {
            self.advance_rekey()?;
        }
        Ok(())
    }

    /// An explicit alias for [`Self::rekey`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::rekey`].
    pub fn perform_rekey(&mut self) -> Result<(), ServerTransportError> {
        self.rekey()
    }

    /// Reads one protected authentication-boundary packet.
    ///
    /// The only application message numbers returned before authentication are
    /// service request (5), userauth request (50), or method response (61/63/66). A
    /// peer KEXINIT and the complete rekey exchange are consumed internally
    /// before either authentication or channel dispatch can observe a packet.
    ///
    /// Application packets the peer sent before its rekey `KEXINIT` are the
    /// exception. RFC 4253 §7.1 requires them to be processed, so they are
    /// returned here in arrival order during a rekey this server started, and
    /// the same authentication boundary below still applies to them. A keepalive
    /// `SSH_MSG_PONG` is transport traffic rather than an application packet, so
    /// it is also returned here, before or after authentication, exactly as it
    /// is outside a rekey.
    ///
    /// # Errors
    ///
    /// Returns [`ServerTransportError::NotEstablished`] before NEWKEYS,
    /// transport/protection errors for invalid input, rekey errors for a
    /// peer-initiated exchange,
    /// [`ServerTransportError::RekeyInProgress`] while a protected packet the
    /// caller started is still partly written (nothing is read until it is
    /// finished, for the reason [`Self::read_payload`] gives), and
    /// [`ServerTransportError::UnauthenticatedMessage`]
    /// for a valid protected application packet whose type is not an
    /// authentication request.
    pub fn read_auth_packet(&mut self) -> Result<Vec<u8>, ServerTransportError> {
        self.read_dispatch_payload(false)
    }

    /// Reads one packet through the authentication or post-authentication
    /// boundary.
    ///
    /// Rekey packets take precedence over application packets. Once a peer
    /// KEXINIT is accepted, this method consumes the KEX method and both
    /// NEWKEYS boundaries before returning an application packet.
    ///
    /// The one exception is required by RFC 4253 §7.1: after this server sends
    /// a rekey `KEXINIT`, application data that the peer sent before its own
    /// `KEXINIT` is returned here in arrival order, and only then is the peer
    /// proposal processed. The window is bounded by the peer's `KEXINIT`: after
    /// that, an application packet is a protocol violation and fails the
    /// rekey. The outbound rule is unchanged, so [`Self::write_payload`] still
    /// refuses application data until the exchange completes.
    ///
    /// Transport-level traffic is consumed rather than returned while a rekey is
    /// active, with one exception. `SSH_MSG_IGNORE`, `SSH_MSG_DEBUG` and
    /// `SSH_MSG_UNIMPLEMENTED` are discarded at any point in the exchange (RFC
    /// 4253 §7.1 permits them from the sender, and the strict-KEX rule is
    /// initial-exchange only), and a keepalive ping is accepted without a reply
    /// because a PONG would be a non-KEX message while this server's own
    /// `KEXINIT` is outstanding (OpenSSH PROTOCOL §1.8). A received keepalive
    /// PONG is returned to the caller exactly as it is outside a rekey, because
    /// this transport surfaces replies rather than consuming them. A PONG owed
    /// for an earlier ping is written before a rekey can start: [`Self::begin_rekey`]
    /// finishes it with the old keys, or returns the I/O error without touching
    /// rekey state so the caller can retry, because RFC 4253 §7.1 forbids sending
    /// it after this server's `KEXINIT`.
    ///
    /// While a protected packet the caller started is still partly written,
    /// nothing is read: an inbound packet can itself need a write (a peer
    /// `KEXINIT`, a ping reply, a KEX reply), and that write cannot be reordered
    /// behind the pending one. This returns
    /// [`ServerTransportError::RekeyInProgress`] with the transport unchanged;
    /// finish the packet with [`Self::write_payload`] and read again. That step
    /// needs the same payload bytes, as [`Self::write_payload`] documents, so
    /// the caller keeps the bytes it was writing.
    ///
    /// This is a restriction on nonblocking use, not general full-duplex
    /// support. The caller must guarantee that its pending write can make
    /// progress without this transport reading — in practice that the peer keeps
    /// reading — or two fully backed-up directions stall until one side does.
    /// The transport makes no total-liveness promise for that case: it never
    /// discards or reorders the pending packet, and it runs no scheduler that
    /// could interleave the two directions.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::read_auth_packet`] before
    /// authentication, a transport/protection/sequence error afterwards, and
    /// [`ServerTransportError::RekeyInProgress`] while a protected packet the
    /// caller started is still partly written. That refusal consumes nothing;
    /// finish the write with [`Self::write_payload`] and read again.
    pub fn read_payload(&mut self) -> Result<Vec<u8>, ServerTransportError> {
        self.read_dispatch_payload(self.authenticated)
    }

    /// Reads at most one packet through the dispatch boundary, for a caller
    /// that multiplexes this transport with other I/O sources.
    ///
    /// A retained inbound payload is delivered without touching the stream,
    /// or exactly one packet is read from it. A packet the transport handles
    /// itself — a discarded wrong-guess packet, a `SSH_MSG_PING` outside a
    /// rekey (answered with its PONG before returning), or a
    /// transport-generic packet or ping dropped inside a rekey — is
    /// consumed and reported as `Ok(None)` instead of looping into a second
    /// read. Any other packet, including a keepalive PONG, which this
    /// transport surfaces to its caller, is returned as
    /// `Ok(Some(payload))`.
    ///
    /// A step that reads an inbound `SSH_MSG_KEXINIT` completes the whole
    /// peer-initiated exchange (both KEXINITs, the method reply, and both
    /// NEWKEYS boundaries) before returning `Ok(None)`, so the caller is
    /// never handed back mid-rekey with `write_payload` unavailable. Only
    /// the exchange's own packets are consumed: reading stops at the
    /// exchange boundary and the application packet behind it is left for
    /// the next call; a keepalive PONG arriving inside the exchange is
    /// retained and surfaced by the next call. If a nonblocking stream
    /// would block part-way through the exchange, the error propagates
    /// instead and the exchange stays active for the next call. While a
    /// rekey is already active on entry, one call consumes at most one
    /// rekey packet; call again to continue the exchange.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::read_payload`].
    pub fn read_payload_step(&mut self) -> Result<Option<Vec<u8>>, ServerTransportError> {
        self.read_dispatch_inner(self.authenticated, true)
    }

    /// Writes one nonempty protected packet for the server-side protocol.
    ///
    /// Application packets are refused while a rekey is active, as RFC 4253
    /// §7.1 requires of a party that has sent a rekey `KEXINIT`. KEXINIT, KEX
    /// method, and NEWKEYS packets are written only by the rekey state machine
    /// while the old keys are still installed. Consuming the peer's in-flight
    /// application data does not lift this restriction.
    ///
    /// A nonblocking stream can accept only part of a packet. That leaves the
    /// exact packet pending, and the next call must pass **the same payload
    /// bytes**: the retry finishes the packet already on the wire instead of
    /// sealing a new one. Different bytes, or a different length, are a caller
    /// error rather than a second packet: the write buffer is poisoned and the
    /// transport fails closed, because a half-sent packet cannot be discarded
    /// without corrupting the stream. [`Self::send_ping`] forwards the same rule,
    /// and a partial write also stops reads until it is finished, which
    /// [`Self::read_payload`] describes.
    ///
    /// # Errors
    ///
    /// Returns [`ServerTransportError::NotEstablished`] before NEWKEYS,
    /// [`ServerTransportError::RekeyInProgress`] during rekey,
    /// [`ServerTransportError::Transport`] for framing, protection, I/O, or
    /// sequence failures, and rejects an empty payload as an invalid message.
    /// A retry whose bytes differ from the pending packet fails closed with
    /// [`TransportError::InvalidMessage`].
    pub fn write_payload(&mut self, payload: &[u8]) -> Result<(), ServerTransportError> {
        if !self.established {
            return Err(ServerTransportError::NotEstablished);
        }
        if self.rekey.is_some() {
            return Err(ServerTransportError::RekeyInProgress);
        }
        let sequence = match self.write_protected_packet(payload) {
            Ok(sequence) => sequence,
            Err(error) if is_would_block_error(&error) => return Err(error),
            Err(error) => return Err(self.fail_protected_write(error)),
        };
        let committed = match self.sequence.commit_outbound() {
            Ok(committed) => committed,
            Err(error) => return Err(self.fail_protected_write(error.into())),
        };
        if committed != sequence {
            return Err(self.fail_protected_write(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            )));
        }
        if let Err(error) = self.write_buffer.acknowledge(sequence) {
            return Err(self.fail_protected_write(error.into()));
        }
        Ok(())
    }

    /// Writes and then reads one protected payload in stream order.
    ///
    /// This is a blocking exchange: it calls [`Self::write_payload`] and then
    /// [`Self::read_payload`], and the read does not return until one complete
    /// protected payload arrives. **It is not safe to retry as a unit.** If the
    /// write succeeds and the read fails (including `WouldBlock` on a
    /// nonblocking stream), retrying `exchange_payload` would send the payload
    /// a second time while the reply to the first send is still outstanding.
    /// A nonblocking caller must drive [`Self::write_payload`] and
    /// [`Self::read_payload`] separately.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::write_payload`] or [`Self::read_payload`].
    /// A write failure leaves nothing sent; a read failure leaves the payload
    /// sent exactly once.
    pub fn exchange_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>, ServerTransportError> {
        self.write_payload(payload)?;
        self.read_payload()
    }

    fn write_protected_packet(&mut self, payload: &[u8]) -> Result<u32, ServerTransportError> {
        if !self.established {
            return Err(ServerTransportError::NotEstablished);
        }
        if payload.is_empty() {
            return Err(TransportError::InvalidMessage.into());
        }
        if self.sequence.is_terminal() {
            return Err(SequenceError::Terminal.into());
        }
        let sequence = self.sequence.outbound_sequence();
        let protector = self
            .write_protector
            .as_mut()
            .ok_or(ServerTransportError::NotEstablished)?;
        write_protected_packet_buffered(
            &mut self.stream,
            &mut self.write_buffer,
            protector,
            sequence,
            payload,
            None,
        )
        .map_err(ServerTransportError::from)
    }

    fn write_protected_rekey_packet(
        &mut self,
        payload: &[u8],
        message_type: u8,
    ) -> Result<u32, ServerTransportError> {
        if !self.established {
            return Err(ServerTransportError::NotEstablished);
        }
        if payload.is_empty() {
            return Err(TransportError::InvalidMessage.into());
        }
        let sequence = self.sequence.outbound_sequence();
        let protector = self
            .write_protector
            .as_mut()
            .ok_or(ServerTransportError::NotEstablished)?;
        write_protected_packet_buffered(
            &mut self.stream,
            &mut self.write_buffer,
            protector,
            sequence,
            payload,
            Some(message_type),
        )
        .map_err(ServerTransportError::from)
    }

    /// Writes one protected authentication-boundary packet.
    ///
    /// A partial write follows [`Self::write_payload`]'s contract: the retry
    /// must carry the same payload bytes to finish the packet already on the
    /// wire, and different bytes fail the transport closed.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::write_payload`].
    pub fn write_auth_packet(&mut self, payload: &[u8]) -> Result<(), ServerTransportError> {
        self.write_payload(payload)
    }

    /// Opt-in `test-support` API: writes a protocol-valid `SSH_MSG_IGNORE`
    /// during an authenticated, active, non-strict rekey.
    ///
    /// This method exists so a controlled peer fixture can make the client's
    /// bounded rekey step read a real protected ignored packet without
    /// exposing packet protection or sequence state. It is available only when
    /// the crate is built with the `test-support` feature. That feature is
    /// opt-in. Feature unification is resolver- and dependency-kind-dependent,
    /// and a dev-dependency or test-only build is not a boundary; do not enable
    /// it in a production build unless this capability is intended and reviewed.
    ///
    /// If no rekey is active, the hook returns `NotEstablished`,
    /// `UnauthenticatedMessage`, or `RekeyInProgress` without changing the
    /// connection; those idle errors are safe because there is no rekey to
    /// close. Once a rekey is active, an unauthenticated caller, strict-KEX,
    /// post-NEWKEYS, ordering error, or terminal write failure invokes the
    /// transport's existing fail-close path and leaves protected I/O unusable.
    /// A `WouldBlock` leaves the exact packet pending; retry with the same
    /// `data`.
    ///
    /// The `data` bytes are the IGNORE payload and are not logged or retained
    /// beyond the protected packet. Do not pass secrets.
    ///
    /// # Errors
    ///
    /// Returns a state, ordering, transport, sequence, or protection error.
    /// Idle/no-active errors may leave the connection usable. Once a rekey is
    /// active, every non-`WouldBlock` failure fails it closed.
    #[cfg(feature = "test-support")]
    pub fn write_rekey_ignorable(&mut self, data: &[u8]) -> Result<(), ServerTransportError> {
        const SSH_MSG_IGNORE: u8 = 2;
        if !self.established {
            return Err(ServerTransportError::NotEstablished);
        }
        if self.rekey.is_none() {
            if !self.authenticated {
                return Err(ServerTransportError::UnauthenticatedMessage);
            }
            return Err(ServerTransportError::RekeyInProgress);
        }
        if !self.authenticated {
            return Err(self.fail_rekey_closed(ServerTransportError::UnauthenticatedMessage));
        }
        if self.sequence.strict_kex() {
            return Err(self.fail_rekey_closed(ServerTransportError::Transport(
                TransportError::Sequence(SequenceError::StrictViolation),
            )));
        }
        if self
            .rekey
            .as_ref()
            .is_some_and(|state| state.server_newkeys_sent)
        {
            return Err(self.fail_rekey_closed(ServerTransportError::RekeyInProgress));
        }
        let mut writer = neotales_ssh::Writer::new();
        writer.write_byte(SSH_MSG_IGNORE);
        if let Err(error) = writer.write_string(data) {
            return Err(self
                .fail_rekey_closed(ServerTransportError::Transport(TransportError::Wire(error))));
        }
        let payload = writer.into_bytes();
        if self.write_buffer.is_pending() {
            let resumes_same_packet = self.write_buffer.pending_message_type()
                == Some(SSH_MSG_IGNORE)
                && self.write_buffer.pending_payload().as_deref() == Some(payload.as_slice());
            if !resumes_same_packet {
                return Err(self.fail_rekey_closed(ServerTransportError::Transport(
                    TransportError::OwnedPacketState,
                )));
            }
        }
        let result = (|| -> Result<(), ServerTransportError> {
            self.sequence.classify_rekey_outbound(SSH_MSG_IGNORE)?;
            let sequence = self.write_protected_rekey_packet(&payload, SSH_MSG_IGNORE)?;
            let disposition = self.sequence.observe_rekey_outbound(SSH_MSG_IGNORE)?;
            if disposition != PacketDisposition::Ignorable {
                return Err(ServerTransportError::Transport(
                    TransportError::UnexpectedMessage,
                ));
            }
            let committed = self.sequence.commit_outbound()?;
            if committed != sequence {
                return Err(ServerTransportError::Transport(
                    TransportError::InvalidMessage,
                ));
            }
            self.write_buffer.acknowledge(sequence)?;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(()),
            Err(error) if is_would_block_error(&error) => Err(error),
            Err(error) => Err(self.fail_rekey_closed(error)),
        }
    }

    /// Writes a transport reply that a keepalive ping queued, before a rekey can
    /// start.
    ///
    /// RFC 4253 §7.1 forbids sending a non-KEX message after this server's
    /// `KEXINIT`, so the reply goes first, with the old keys. A protected packet
    /// that a nonblocking stream stopped part-way through stays exactly where it
    /// is and the reply stays queued, so a retry resumes the same bytes rather
    /// than restarting or reordering them. Any other failure has already closed
    /// the transport through [`Self::write_payload`].
    ///
    /// The caller must guarantee that no rekey is active; [`Self::write_payload`]
    /// would otherwise refuse the write.
    fn flush_pending_transport_reply(&mut self) -> Result<(), ServerTransportError> {
        let Some(reply) = self.pending_transport_reply.take() else {
            return Ok(());
        };
        match self.write_payload(&reply) {
            Ok(()) => Ok(()),
            Err(error) => {
                if self.established {
                    self.pending_transport_reply = Some(reply);
                }
                Err(error)
            }
        }
    }

    fn begin_rekey_internal(&mut self) -> Result<(), ServerTransportError> {
        if !self.established {
            return Err(ServerTransportError::NotEstablished);
        }
        if self.rekey.is_some() {
            if self.write_buffer.pending_message_type() == Some(SSH_MSG_KEXINIT) {
                let Some(payload) = self.write_buffer.pending_payload() else {
                    return Err(self.fail_rekey_closed(ServerTransportError::Transport(
                        TransportError::InvalidMessage,
                    )));
                };
                return match self.write_rekey_packet(&payload, SSH_MSG_KEXINIT) {
                    Ok(()) => Ok(()),
                    Err(error) if is_would_block_error(&error) => Err(error),
                    Err(error) => Err(self.fail_rekey_closed(error)),
                };
            }
            return Err(self.fail_rekey_closed(ServerTransportError::RekeyInProgress));
        }
        // RFC 4253 §7.1 forbids a non-KEX message after this KEXINIT, and a
        // protected packet that is already partly written cannot be reordered
        // ahead of it, so nothing may be sent over a pending packet. A queued
        // PONG is a packet this method can finish itself, with the old keys; any
        // other partial packet belongs to the caller's own write retry. Both
        // refusals happen before any rekey state is touched, so a retry keeps
        // the same pending bytes and makes progress.
        self.flush_pending_transport_reply()?;
        if self.write_buffer.is_pending() {
            return Err(ServerTransportError::RekeyInProgress);
        }
        if let Err(error) = self.ensure_rekey_supported() {
            return Err(self.fail_rekey_closed(error));
        }
        let state = match self.new_rekey_state() {
            Ok(state) => state,
            Err(error) => return Err(self.fail_rekey_closed(error)),
        };
        if let Err(error) = self.sequence.begin_rekey() {
            return Err(error.into());
        }
        self.rekey = Some(state);
        let Some(state) = self.rekey.as_ref() else {
            return Err(self.fail_rekey_closed(ServerTransportError::RekeyInProgress));
        };
        let payload = state.local_kexinit_payload.clone();
        match self.write_rekey_packet(&payload, SSH_MSG_KEXINIT) {
            Ok(()) => Ok(()),
            Err(error) if is_would_block_error(&error) => Err(error),
            Err(error) => Err(self.fail_rekey_closed(error)),
        }
    }

    fn ensure_rekey_supported(&self) -> Result<(), ServerTransportError> {
        if !crate::kex::rekey::supported(&self.initial_algorithm) {
            return Err(ServerTransportError::UnsupportedAlgorithm);
        }
        if !matches!(self.session_id.len(), 20 | 32 | 48 | 64) {
            return Err(ServerTransportError::Kex(KexError::InvalidSessionId));
        }
        if self.rekey_proposal.reserved != 0 || self.rekey_proposal.first_kex_packet_follows {
            return Err(ServerTransportError::Kex(KexError::InvalidProposal));
        }
        if !self
            .rekey_proposal
            .kex_algorithms
            .iter()
            .any(|name| name == &self.initial_algorithm)
        {
            return Err(ServerTransportError::UnsupportedAlgorithm);
        }
        let current_host_key_blob = self.signer.public_key_blob()?;
        if current_host_key_blob != self.host_key_blob {
            return Err(ServerTransportError::Kex(KexError::HostKeyMismatch));
        }
        Ok(())
    }

    fn new_rekey_state(&self) -> Result<ServerRekeyState, ServerTransportError> {
        let mut local_kexinit = self.rekey_proposal.clone();
        local_kexinit.kex_algorithms = vec![self.initial_algorithm.clone()];
        local_kexinit.first_kex_packet_follows = false;
        local_kexinit.reserved = 0;
        getrandom::fill(&mut local_kexinit.cookie)
            .map_err(|_error| ServerTransportError::Transport(TransportError::EntropyFailure))?;
        let local_kexinit_payload = local_kexinit
            .encode()
            .map_err(|error| ServerTransportError::Kex(KexError::Wire(error)))?;
        Ok(ServerRekeyState {
            modern_server: None,
            local_kexinit,
            local_kexinit_payload,
            peer_kexinit: None,
            peer_kexinit_payload: None,
            peer_guessed: false,
            peer_guess_is_correct: true,
            protection: None,
            derived: None,
            server_newkeys_sent: false,
        })
    }

    fn read_dispatch_payload(
        &mut self,
        allow_application: bool,
    ) -> Result<Vec<u8>, ServerTransportError> {
        match self.read_dispatch_inner(allow_application, false)? {
            Some(payload) => Ok(payload),
            // The looping form never returns `None`; this only keeps the
            // shared core total.
            None => Err(TransportError::InvalidMessage.into()),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn read_dispatch_inner(
        &mut self,
        allow_application: bool,
        single_packet: bool,
    ) -> Result<Option<Vec<u8>>, ServerTransportError> {
        if !self.established {
            return Err(ServerTransportError::NotEstablished);
        }
        // Set when this single-packet call reads a KEXINIT: the exchange it
        // opened is then driven to completion inside the call (see the
        // KEXINIT branch) instead of returning after its first packet.
        let mut complete_rekey_in_step = false;
        loop {
            if complete_rekey_in_step && self.rekey.is_none() {
                return Ok(None);
            }
            if !complete_rekey_in_step
                && let Some(result) = self.take_retained_inbound_payload(allow_application)
            {
                return result.map(Some);
            }
            // A queued transport PONG is flushed by the first read after the ping
            // that queued it. An active rekey cannot coexist with one:
            // `begin_rekey` either writes the reply with the old keys first or
            // refuses without touching rekey state (RFC 4253 §7.1 forbids the
            // send after this server's KEXINIT, and a partly written packet
            // cannot be reordered). The condition is therefore an invariant
            // guard, not the ordering mechanism.
            if self.rekey.is_none()
                && let Some(reply) = self.pending_transport_reply.take()
                && let Err(error) = self.write_payload(&reply)
            {
                if self.established {
                    self.pending_transport_reply = Some(reply);
                }
                return Err(error);
            }
            if self.rekey.is_some() {
                match self.resume_pending_rekey_write() {
                    Ok(true) => {
                        if single_packet && !complete_rekey_in_step {
                            return Ok(None);
                        }
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) if is_would_block_error(&error) => return Err(error),
                    Err(error) => return Err(self.fail_rekey_closed(error)),
                }
            }
            // A protected packet the caller owns is still partly written. Any
            // inbound packet can need a write of its own — a peer KEXINIT starts
            // an exchange with a local KEXINIT, a ping queues a PONG, a KEX
            // method and NEWKEYS answer themselves — and that write cannot be
            // reordered behind the pending one, so nothing is read until the
            // caller finishes its packet. The reply and rekey writes above are
            // the transport's own and have already been resumed or reported.
            if self.write_buffer.is_pending() {
                return Err(ServerTransportError::RekeyInProgress);
            }
            let payload = match self.read_protected_packet_uncommitted() {
                Ok(payload) => payload,
                Err(error) if is_would_block_error(&error) => return Err(error),
                Err(error) if self.rekey.is_some() => {
                    return Err(self.fail_rekey_closed(error));
                }
                Err(error) => return Err(error),
            };
            let Some(message_type) = payload.first().copied() else {
                let error = ServerTransportError::Transport(TransportError::InvalidMessage);
                return Err(if self.rekey.is_some() {
                    self.fail_rekey_closed(error)
                } else {
                    error
                });
            };
            // RFC 4253 §7.1: the packet after a wrong `first_kex_packet_follows`
            // guess is ignored whatever it contains. Consuming it here, before
            // any type-based branch, keeps generic, extension and method
            // messages from bypassing that obligation.
            if self.discard_wrong_guess_packet(message_type)? {
                if single_packet && !complete_rekey_in_step {
                    return Ok(None);
                }
                continue;
            }
            if self.rekey.is_none() && message_type == neotales_ssh::keepalive::SSH_MSG_PING {
                let ping = match neotales_ssh::keepalive::TransportPing::decode(&payload) {
                    Ok(ping) => ping,
                    Err(error) => {
                        return Err(self.fail_protected_write(TransportError::Wire(error).into()));
                    }
                };
                let neotales_ssh::keepalive::TransportPing::Ping(data) = ping else {
                    return Err(self.fail_protected_write(TransportError::InvalidMessage.into()));
                };
                self.sequence.commit_inbound()?;
                if self.authenticated {
                    self.pending_transport_reply = Some(
                        neotales_ssh::keepalive::TransportPing::Pong(data)
                            .encode()
                            .map_err(TransportError::from)?,
                    );
                }
                if single_packet {
                    // Answer the ping now and stop: looping would consume a
                    // second packet in the same step. A write failure leaves
                    // the reply queued for the next call.
                    self.flush_pending_transport_reply()?;
                    return Ok(None);
                }
                continue;
            }
            // A PONG is transport-level traffic with no protocol state effect.
            // The public read contract returns it to the caller rather than
            // answering it, so that is true outside a rekey, inside the §7.1
            // in-flight window, and while an exchange is open, which is also
            // how OpenSSH's implicit handler treats it at any point of a KEX.
            if message_type == neotales_ssh::keepalive::SSH_MSG_PONG {
                if complete_rekey_in_step {
                    // Completing the exchange inside this step outranks
                    // surfacing the PONG now: validate it, retain it for the
                    // next call, and keep driving the exchange. The loop head
                    // stops at the NEWKEYS boundary before the retained
                    // packet is delivered. Its sequence number is committed
                    // now, at the moment it is read: the next packet of the
                    // exchange is read in this same step with the following
                    // sequence number, so deferring the commit to delivery
                    // would desynchronise every later packet. Delivery of
                    // the retained PONG therefore does not commit it again
                    // (see `take_retained_inbound_payload`).
                    if let Err(error) = neotales_ssh::keepalive::TransportPing::decode(&payload) {
                        let error = ServerTransportError::Transport(TransportError::Wire(error));
                        return Err(self.fail_rekey_closed(error));
                    }
                    // Fail closed before committing when the bounded FIFO is
                    // already full, instead of overwriting an earlier PONG.
                    if self.retained_inbound_payloads.len() >= MAX_RETAINED_REKEY_INBOUND {
                        let error = ServerTransportError::Transport(TransportError::Wire(
                            WireError::LimitExceeded,
                        ));
                        return Err(self.fail_rekey_closed(error));
                    }
                    self.sequence.commit_inbound()?;
                    if let Err(error) = self.retain_inbound_payload(payload, true) {
                        return Err(self.fail_rekey_closed(error));
                    }
                    continue;
                }
                return self.accept_pong(payload).map(Some);
            }
            if message_type == SSH_MSG_KEXINIT {
                match self.accept_rekey_kexinit(&payload) {
                    Ok(()) => {}
                    Err(error) if is_would_block_error(&error) => return Err(error),
                    Err(error) => return Err(self.fail_rekey_closed(error)),
                }
                if single_packet {
                    // Drive the exchange this KEXINIT opened to completion
                    // before reporting the step: returning `Ok(None)` with
                    // it still open would hand the caller back while
                    // `write_payload` refuses application data, so a
                    // multiplexing caller polling another I/O source (a TCP
                    // tunnel) between steps could read bytes it then cannot
                    // send. The loop keeps consuming only this exchange's
                    // packets and stops at its boundary; a `WouldBlock`
                    // part-way propagates as an error instead.
                    complete_rekey_in_step = true;
                }
                continue;
            }
            if self.rekey.is_some() && !self.in_flight_application_allowed(message_type) {
                match self.process_rekey_payload(&payload) {
                    Ok(()) => {}
                    Err(error) if is_would_block_error(&error) => return Err(error),
                    Err(error) => return Err(self.fail_rekey_closed(error)),
                }
                if single_packet && !complete_rekey_in_step {
                    return Ok(None);
                }
                continue;
            }
            if (SSH_MSG_KEX_METHOD_FIRST..=SSH_MSG_KEX_METHOD_LAST).contains(&message_type)
                || message_type == SSH_MSG_NEWKEYS
            {
                return Err(self.fail_rekey_closed(TransportError::UnexpectedMessage.into()));
            }
            if !allow_application && !is_authentication_message(message_type) {
                self.established = false;
                let _ = self.sequence.fail_rekey();
                return Err(ServerTransportError::UnauthenticatedMessage);
            }
            self.sequence.commit_inbound()?;
            return Ok(Some(payload));
        }
    }

    /// Retains one inbound payload at the back of the bounded FIFO.
    ///
    /// `sequence_already_committed` records whether the payload's sequence
    /// number was committed when it was read (only the `read_payload_step`
    /// PONG path). A full queue fails closed with
    /// [`WireError::LimitExceeded`] instead of overwriting an earlier entry;
    /// the caller fails the transport closed.
    fn retain_inbound_payload(
        &mut self,
        payload: Vec<u8>,
        sequence_already_committed: bool,
    ) -> Result<(), ServerTransportError> {
        if self.retained_inbound_payloads.len() >= MAX_RETAINED_REKEY_INBOUND {
            return Err(ServerTransportError::Transport(TransportError::Wire(
                WireError::LimitExceeded,
            )));
        }
        self.retained_inbound_payloads.push_back((
            PlaintextBytes::new(PlaintextSlot::RetainedInbound, payload),
            sequence_already_committed,
        ));
        Ok(())
    }

    /// Takes the oldest inbound payload retained, if any.
    ///
    /// Entries are popped from the front, preserving exact arrival order. A
    /// packet retained by `advance_rekey` was read but not committed, so
    /// this is the single place that commits it. The exception is a keepalive
    /// PONG retained by `read_payload_step` while completing a peer-initiated
    /// exchange in the same step: its sequence number was committed when it
    /// was read, before the next exchange packet, so it is delivered here
    /// without committing it a second time. Returning it before any other
    /// read keeps the peer's arrival order, and `None` means nothing is
    /// retained. Every path here drops the retained [`PlaintextBytes`], which
    /// wipes it; the caller gets a copy so the transport never hands its own
    /// buffer on.
    ///
    /// A retained application packet is subject to the authentication boundary
    /// exactly as the dispatch tail applies it. A retained `SSH_MSG_PONG` is
    /// not: it is transport-level traffic that the public read contract returns
    /// to the caller in every state.
    fn take_retained_inbound_payload(
        &mut self,
        allow_application: bool,
    ) -> Option<Result<Vec<u8>, ServerTransportError>> {
        let (payload, already_committed) = self.retained_inbound_payloads.pop_front()?;
        let message_type = payload.as_slice().first().copied().unwrap_or_default();
        if message_type != neotales_ssh::keepalive::SSH_MSG_PONG
            && !allow_application
            && !is_authentication_message(message_type)
        {
            self.established = false;
            let _ = self.sequence.fail_rekey();
            return Some(Err(ServerTransportError::UnauthenticatedMessage));
        }
        if !already_committed && let Err(error) = self.sequence.commit_inbound() {
            return Some(Err(error.into()));
        }
        Some(Ok(payload.as_slice().to_vec()))
    }

    /// Validates a protected `SSH_MSG_PONG` and commits its sequence number.
    ///
    /// The PONG is returned to the caller: this transport surfaces keepalive
    /// replies rather than consuming them, and a PONG has no effect on the KEX
    /// state machine. Framing is validated like the non-rekey path validates
    /// it, and a malformed PONG fails the transport closed through whichever
    /// path is active.
    fn accept_pong(&mut self, payload: Vec<u8>) -> Result<Vec<u8>, ServerTransportError> {
        if let Err(error) = neotales_ssh::keepalive::TransportPing::decode(&payload) {
            let error = ServerTransportError::Transport(TransportError::Wire(error));
            return Err(if self.rekey.is_some() {
                self.fail_rekey_closed(error)
            } else {
                self.fail_protected_write(error)
            });
        }
        self.sequence.commit_inbound()?;
        Ok(payload)
    }

    /// Consumes the peer's optimistic first KEX packet when its
    /// `first_kex_packet_follows` guess was wrong.
    ///
    /// RFC 4253 §7.1 requires the packet after such a `KEXINIT` to be "silently
    /// ignored", without regard to what the peer put in it. This runs before any
    /// type-based dispatch so generic, keepalive and method messages cannot take
    /// themselves out of that obligation, and it commits the sequence number
    /// exactly once. An unrecognised message number is consumed the same way:
    /// the requirement is about the packet, not about understanding it.
    ///
    /// `SSH_MSG_DISCONNECT` is a deliberate exception to that literal
    /// requirement, and it is the only one. A disconnect ends the connection
    /// whatever the key exchange is doing, and dropping it would leave a
    /// half-dead transport until the peer's socket closes. OpenSSH orders it the
    /// same way: its dispatch table does the skipping (dispatch.c,
    /// `dispatch_skip_packets`) and a disconnect is handled before the table is
    /// consulted (packet.c, `ssh_packet_read_poll_seqnr`).
    ///
    /// Returns whether a packet was consumed.
    fn discard_wrong_guess_packet(
        &mut self,
        message_type: u8,
    ) -> Result<bool, ServerTransportError> {
        if message_type == crate::sequence::SSH_MSG_DISCONNECT {
            return Ok(false);
        }
        let Some(state) = self.rekey.as_ref() else {
            return Ok(false);
        };
        if !state.peer_guessed || state.peer_guess_is_correct {
            return Ok(false);
        }
        self.sequence.commit_inbound()?;
        self.rekey
            .as_mut()
            .ok_or(ServerTransportError::RekeyInProgress)?
            .peer_guessed = false;
        Ok(true)
    }

    /// Reports whether the RFC 4253 §7.1 in-flight window is open: a rekey is
    /// active and the peer's `KEXINIT` is not recorded yet. A rekey the peer
    /// starts records that proposal first, so the window is effectively open
    /// only until the peer answers a rekey this side started.
    fn in_flight_window_open(&self) -> bool {
        self.rekey
            .as_ref()
            .is_some_and(|state| state.peer_kexinit.is_none())
    }

    /// Reports whether an inbound packet may be delivered as application data
    /// while the RFC 4253 §7.1 in-flight window is open.
    ///
    /// RFC 4253 §7.1 requires each party, after sending a `KEXINIT` for a key
    /// re-exchange, to "process an arbitrary number of messages that may be
    /// in-flight before receiving a `SSH_MSG_KEXINIT` message from the other
    /// party". The stream is ordered, so every message the peer sent before its
    /// own `KEXINIT` arrives before that `KEXINIT`, and the window closes the
    /// moment the peer proposal is recorded. The provision is specific to
    /// re-exchange: an initial exchange has no established application data,
    /// and its stricter policy is unchanged.
    ///
    /// The rekey state machine keeps ownership of `SSH_MSG_DISCONNECT`,
    /// `SSH_MSG_IGNORE`, `SSH_MSG_DEBUG`, `SSH_MSG_UNIMPLEMENTED`,
    /// `SSH_MSG_KEXINIT`, `SSH_MSG_NEWKEYS`, the 30-49 method range and the
    /// OpenSSH 192/193 keepalive messages, so this predicate returns false for
    /// all of them and the rekey dispatch decides. Everything else is an
    /// application packet: it is returned to the caller through the ordinary
    /// dispatch tail, which still applies the authentication boundary and
    /// commits its sequence number exactly once.
    ///
    /// This predicate governs delivery only. Whether a transport-level message
    /// is accepted is decided by [`Self::process_rekey_payload`] (generic
    /// messages at any point of the exchange, a ping never answered) and
    /// [`Self::accept_pong`] (returned to the caller).
    fn in_flight_application_allowed(&self, message_type: u8) -> bool {
        // The peer's proposal closes the window: after it, the sender rule of
        // RFC 4253 §7.1 applies again and application data is a violation.
        if !self.in_flight_window_open() {
            return false;
        }
        !matches!(
            message_type,
            1..=4 | SSH_MSG_KEXINIT
                | SSH_MSG_NEWKEYS
                | SSH_MSG_KEX_METHOD_FIRST..=SSH_MSG_KEX_METHOD_LAST
                | neotales_ssh::keepalive::SSH_MSG_PING
                | neotales_ssh::keepalive::SSH_MSG_PONG
        )
    }

    fn process_rekey_payload(&mut self, payload: &[u8]) -> Result<(), ServerTransportError> {
        let message_type = payload
            .first()
            .copied()
            .ok_or(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ))?;
        match message_type {
            SSH_MSG_KEXINIT => self.accept_rekey_kexinit(payload),
            30..=49 => self.accept_rekey_method(payload),
            SSH_MSG_NEWKEYS => self.accept_rekey_newkeys(payload),
            2..=4 => {
                // RFC 4253 §7.1 allows transport-generic messages (1-19) from a
                // party that has sent a KEXINIT, and the strict-KEX draft only
                // requires non-KEX rejection during the *initial* exchange
                // (draft-miller-sshm-strict-kex-01 §3.2), so these are accepted
                // in a strict rekey too. OpenSSH draws the same line: its
                // implicit transport handler is skipped only while the exchange
                // is `KEX_INITIAL` (packet.c, `ssh_packet_read_poll_seqnr`).
                // They carry nothing this transport acts on, so they are
                // discarded after the sequence commit, as OpenSSH discards them.
                self.sequence.commit_inbound()?;
                Ok(())
            }
            neotales_ssh::keepalive::SSH_MSG_PING => {
                // OpenSSH PROTOCOL §1.8 sends replies "in order" but states
                // "No reply is sent to a ping that is received ... while
                // rekeying is in progress". Replying here would send a non-KEX
                // message while RFC 4253 §7.1 forbids it, so the ping is
                // accepted and dropped with no reply. The framing is validated
                // exactly as the non-rekey path validates it. A PONG is never
                // routed here: it is returned to the caller by `accept_pong`.
                if let Err(error) = neotales_ssh::keepalive::TransportPing::decode(payload) {
                    return Err(ServerTransportError::Transport(TransportError::Wire(error)));
                }
                self.sequence.commit_inbound()?;
                Ok(())
            }
            1 => {
                self.rekey = None;
                self.write_buffer.abort();
                self.established = false;
                let _ = self.sequence.fail_rekey();
                Err(ServerTransportError::Transport(
                    TransportError::PeerDisconnected,
                ))
            }
            _ => Err(ServerTransportError::Transport(
                TransportError::UnexpectedMessage,
            )),
        }
    }

    fn accept_rekey_kexinit(&mut self, payload: &[u8]) -> Result<(), ServerTransportError> {
        let peer_kexinit = KexInit::decode(payload)
            .map_err(|error| ServerTransportError::Kex(KexError::Wire(error)))?;
        if peer_kexinit.reserved != 0 {
            return Err(ServerTransportError::Kex(KexError::InvalidProposal));
        }
        if !peer_kexinit
            .kex_algorithms
            .iter()
            .any(|name| crate::kex::rekey::supported(name))
        {
            return Err(ServerTransportError::UnsupportedAlgorithm);
        }
        let peer_guessed = peer_kexinit.first_kex_packet_follows;
        let mut send_local_kexinit = false;
        if self.rekey.is_none() {
            self.ensure_rekey_supported()?;
            let state = self.new_rekey_state()?;
            self.sequence.begin_rekey()?;
            self.rekey = Some(state);
            send_local_kexinit = true;
        }
        let (algorithms, local_payload, peer_guess_is_correct) = {
            let state = self
                .rekey
                .as_ref()
                .ok_or(ServerTransportError::RekeyInProgress)?;
            if state.peer_kexinit.is_some() {
                return Err(ServerTransportError::Transport(
                    TransportError::UnexpectedMessage,
                ));
            }
            let algorithms = peer_kexinit.negotiate(&state.local_kexinit)?;
            if !crate::kex::rekey::supported(&algorithms.kex) {
                return Err(ServerTransportError::UnsupportedAlgorithm);
            }
            let peer_guess_is_correct =
                !peer_guessed || kex_guess_matches(&peer_kexinit, &algorithms);
            (
                algorithms,
                state.local_kexinit_payload.clone(),
                peer_guess_is_correct,
            )
        };
        let protection = ProtectionPlan::from_algorithms(
            &algorithms,
            self.compression_policy.delayed,
            self.compression_policy.immediate,
        )?;
        self.sequence
            .observe_rekey_kexinit(Direction::Inbound, peer_guessed)?;
        self.sequence.commit_inbound()?;
        if crate::kex::modern::is_gex(&algorithms.kex) {
            self.sequence.configure_rekey_group_exchange()?;
        }
        let state = self
            .rekey
            .as_mut()
            .ok_or(ServerTransportError::RekeyInProgress)?;
        state.peer_kexinit = Some(peer_kexinit);
        state.peer_kexinit_payload = Some(payload.to_vec());
        state.peer_guessed = peer_guessed;
        state.peer_guess_is_correct = peer_guess_is_correct;
        state.protection = Some(protection);
        if send_local_kexinit {
            self.write_rekey_packet(&local_payload, SSH_MSG_KEXINIT)?;
        }
        Ok(())
    }

    fn accept_rekey_method(&mut self, payload: &[u8]) -> Result<(), ServerTransportError> {
        if payload.is_empty() || !(30..=49).contains(&payload[0]) {
            return Err(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ));
        }
        let (client_kexinit, server_kexinit, protection) = {
            let state = self
                .rekey
                .as_ref()
                .ok_or(ServerTransportError::RekeyInProgress)?;
            let client_kexinit = state
                .peer_kexinit_payload
                .as_ref()
                .ok_or(ServerTransportError::RekeyInProgress)?
                .clone();
            let server_kexinit = state.local_kexinit_payload.clone();
            let protection = state
                .protection
                .ok_or(ServerTransportError::RekeyInProgress)?;
            (client_kexinit, server_kexinit, protection)
        };
        let state = self
            .rekey
            .as_mut()
            .ok_or(ServerTransportError::RekeyInProgress)?;
        if state.derived.is_some() {
            return Err(TransportError::UnexpectedMessage.into());
        }
        let algorithm = state.local_kexinit.kex_algorithms[0].clone();
        let step = crate::kex::rekey::server_step(
            &crate::kex::rekey::Transcript {
                client_version: &self.client_version,
                server_version: &self.server_version,
                client_init: &client_kexinit,
                server_init: &server_kexinit,
                algorithm: &algorithm,
            },
            &mut state.modern_server,
            &self.host_key_blob,
            payload,
            &self.session_id,
            protection.lengths,
            |hash| {
                self.signer
                    .sign(hash, &self.host_algorithm)
                    .map_err(ServerTransportError::from)
            },
        )?;
        self.sequence.observe_rekey(payload[0])?;
        self.sequence.commit_inbound()?;
        let (reply, derived) = match step {
            crate::kex::rekey::ServerStep::Group(group) => {
                self.write_rekey_packet(&group, 31)?;
                return Ok(());
            }
            crate::kex::rekey::ServerStep::Ready { reply, derived } => (reply, derived),
        };
        {
            let state = self
                .rekey
                .as_mut()
                .ok_or(ServerTransportError::RekeyInProgress)?;
            if state.derived.is_some() {
                return Err(ServerTransportError::Transport(
                    TransportError::UnexpectedMessage,
                ));
            }
            state.peer_guessed = false;
            state.derived = Some(derived);
            state.server_newkeys_sent = false;
        }
        self.write_rekey_packet(&reply, reply[0])?;
        self.send_server_newkeys()
    }

    fn send_server_newkeys(&mut self) -> Result<(), ServerTransportError> {
        let (write_material, protection) = {
            let state = self
                .rekey
                .as_ref()
                .ok_or(ServerTransportError::RekeyInProgress)?;
            if state.server_newkeys_sent {
                return Ok(());
            }
            let protection = state
                .protection
                .ok_or(ServerTransportError::RekeyInProgress)?;
            let derived = state
                .derived
                .as_ref()
                .ok_or(ServerTransportError::RekeyInProgress)?;
            // The material is built here, inside the borrow of the rekey state,
            // so the one copy of these bytes is the `PacketKeyMaterial` the
            // protector takes. It used to be a `DerivedKeys` clone that was then
            // copied again by `material_for` and dropped unwiped.
            let write_material = material_for(
                protection.write_suite,
                &derived.iv_server_to_client,
                &derived.encryption_key_server_to_client,
                Some(&derived.integrity_key_server_to_client),
            )?;
            (write_material, protection)
        };
        self.write_rekey_packet(&[SSH_MSG_NEWKEYS], SSH_MSG_NEWKEYS)?;
        if self.write_buffer.is_pending() {
            return Err(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ));
        }
        self.install_rekey_write_protector(write_material, protection)?;
        self.rekey
            .as_mut()
            .ok_or(ServerTransportError::RekeyInProgress)?
            .server_newkeys_sent = true;
        Ok(())
    }

    fn resume_pending_rekey_write(&mut self) -> Result<bool, ServerTransportError> {
        if !self.write_buffer.is_pending() {
            return Ok(false);
        }
        let Some(message_type) = self.write_buffer.pending_message_type() else {
            return Err(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ));
        };
        // The payload is fetched inside the arm that needs it rather than
        // before the match. Only a rekey message can be resumed here, so
        // copying the entry out on the way to rejecting it would hand a
        // `Vec<u8>` of whatever was pending — an authentication request whose
        // write blocked part-way, say — to a path that drops it un-wiped.
        match message_type {
            SSH_MSG_KEXINIT => {
                let payload =
                    self.write_buffer
                        .pending_payload()
                        .ok_or(ServerTransportError::Transport(
                            TransportError::InvalidMessage,
                        ))?;
                self.write_rekey_packet(&payload, SSH_MSG_KEXINIT)?;
            }
            30..=49 => {
                let payload =
                    self.write_buffer
                        .pending_payload()
                        .ok_or(ServerTransportError::Transport(
                            TransportError::InvalidMessage,
                        ))?;
                self.write_rekey_packet(&payload, message_type)?;
                if self
                    .rekey
                    .as_ref()
                    .is_some_and(|state| state.derived.is_some())
                {
                    self.send_server_newkeys()?;
                }
            }
            SSH_MSG_NEWKEYS => {
                self.send_server_newkeys()?;
            }
            _ => {
                return Err(ServerTransportError::Transport(
                    TransportError::InvalidMessage,
                ));
            }
        }
        Ok(true)
    }

    fn accept_rekey_newkeys(&mut self, payload: &[u8]) -> Result<(), ServerTransportError> {
        if payload != [SSH_MSG_NEWKEYS] {
            return Err(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ));
        }
        if self.write_buffer.is_pending() {
            return Err(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ));
        }
        {
            let state = self
                .rekey
                .as_ref()
                .ok_or(ServerTransportError::RekeyInProgress)?;
            if !state.server_newkeys_sent || state.derived.is_none() {
                return Err(ServerTransportError::Transport(
                    TransportError::UnexpectedMessage,
                ));
            }
        }
        self.sequence.observe_rekey(SSH_MSG_NEWKEYS)?;
        self.sequence.commit_inbound()?;
        self.sequence.complete_rekey_exchange()?;
        let state = self
            .rekey
            .take()
            .ok_or(ServerTransportError::RekeyInProgress)?;
        let derived = state.derived.ok_or(ServerTransportError::RekeyInProgress)?;
        let protection = state
            .protection
            .ok_or(ServerTransportError::RekeyInProgress)?;
        // `state` was taken out of the transport, so this is the only copy of
        // the rekeyed keys and it is wiped as this function returns. The read
        // protector gets its own directional material.
        let read_material = material_for(
            protection.read_suite,
            &derived.iv_client_to_server,
            &derived.encryption_key_client_to_server,
            Some(&derived.integrity_key_client_to_server),
        )?;
        drop(derived);
        if let Err(error) = self.install_rekey_read_protector(read_material, protection) {
            return Err(self.fail_rekey_closed(error));
        }
        Ok(())
    }

    fn install_rekey_write_protector(
        &mut self,
        write_material: PacketKeyMaterial,
        protection: ProtectionPlan,
    ) -> Result<(), ServerTransportError> {
        let write_protector = self
            .write_protector
            .as_mut()
            .ok_or(ServerTransportError::NotEstablished)?;
        write_protector.rekey_with_compression(
            protection.write_suite,
            write_material,
            protection.write_compression,
        )?;
        Ok(())
    }

    fn install_rekey_read_protector(
        &mut self,
        read_material: PacketKeyMaterial,
        protection: ProtectionPlan,
    ) -> Result<(), ServerTransportError> {
        let read_protector = self
            .read_protector
            .as_mut()
            .ok_or(ServerTransportError::NotEstablished)?;
        read_protector.rekey_with_compression(
            protection.read_suite,
            read_material,
            protection.read_compression,
        )?;
        Ok(())
    }

    fn write_rekey_packet(
        &mut self,
        payload: &[u8],
        expected_type: u8,
    ) -> Result<(), ServerTransportError> {
        if payload.first() != Some(&expected_type) {
            return Err(ServerTransportError::Transport(
                TransportError::UnexpectedMessage,
            ));
        }
        self.sequence.classify_rekey_outbound(expected_type)?;
        let sequence = self.write_protected_rekey_packet(payload, expected_type)?;
        self.sequence.observe_rekey_outbound(expected_type)?;
        let committed = self.sequence.commit_outbound()?;
        if committed != sequence {
            return Err(ServerTransportError::Transport(
                TransportError::InvalidMessage,
            ));
        }
        self.write_buffer.acknowledge(sequence)?;
        Ok(())
    }

    fn read_protected_packet_uncommitted(&mut self) -> Result<Vec<u8>, ServerTransportError> {
        if self.sequence.is_terminal() {
            return Err(SequenceError::Terminal.into());
        }
        let protector = self
            .read_protector
            .as_mut()
            .ok_or(ServerTransportError::NotEstablished)?;
        let sequence = self.sequence.inbound_sequence();
        if sequence == u32::MAX {
            return Err(SequenceError::CounterExhausted.into());
        }
        match read_protected_packet_buffered(
            &mut self.stream,
            &mut self.read_buffer,
            protector,
            sequence,
        ) {
            Ok(payload) => {
                #[cfg(feature = "test-support")]
                {
                    self.protected_packets_read =
                        next_protected_packet_count(self.protected_packets_read);
                }
                Ok(payload)
            }
            Err(error) if matches!(error, TransportError::Io(_) | TransportError::Truncated) => {
                Err(error.into())
            }
            Err(error) => Err(self.fail_protected_write(error.into())),
        }
    }

    fn fail_protected_write(&mut self, error: ServerTransportError) -> ServerTransportError {
        self.pending_transport_reply = None;
        self.write_buffer.abort();
        self.read_buffer.clear();
        self.read_protector = None;
        self.write_protector = None;
        self.rekey = None;
        self.retained_inbound_payloads.clear();
        self.established = false;
        error
    }

    fn fail_rekey_closed(&mut self, error: ServerTransportError) -> ServerTransportError {
        self.rekey = None;
        self.write_buffer.abort();
        self.retained_inbound_payloads.clear();
        self.established = false;
        let _ = self.sequence.fail_rekey();
        error
    }
}

struct BoxedKeyExchange(Box<dyn KeyExchange>);

impl KeyExchange for BoxedKeyExchange {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn generate_ephemeral(&self) -> Result<EphemeralKey, KexError> {
        self.0.generate_ephemeral()
    }

    fn public_key(&self, ephemeral: &EphemeralKey) -> Result<Vec<u8>, KexError> {
        self.0.public_key(ephemeral)
    }

    fn encode_init_message(&self, ephemeral: &EphemeralKey) -> Result<Vec<u8>, KexError> {
        self.0.encode_init_message(ephemeral)
    }

    fn decode_init_message(&self, input: &[u8]) -> Result<Vec<u8>, KexError> {
        self.0.decode_init_message(input)
    }

    fn encode_reply_message(
        &self,
        server_public_key: &[u8],
        host_key_blob: &[u8],
        signature_blob: &[u8],
    ) -> Result<Vec<u8>, KexError> {
        self.0
            .encode_reply_message(server_public_key, host_key_blob, signature_blob)
    }

    fn decode_reply_message(&self, input: &[u8]) -> Result<KexReply, KexError> {
        self.0.decode_reply_message(input)
    }

    fn agree(
        &self,
        ephemeral: EphemeralKey,
        peer_public_key: &[u8],
    ) -> Result<SharedSecret, KexError> {
        self.0.agree(ephemeral, peer_public_key)
    }
}

#[derive(Clone, Copy)]
struct ProtectionPlan {
    read_suite: PacketSuite,
    write_suite: PacketSuite,
    read_compression: CompressionAlgorithm,
    write_compression: CompressionAlgorithm,
    lengths: DerivationLengths,
}

impl ProtectionPlan {
    fn from_algorithms(
        algorithms: &crate::msg::kexinit::NegotiatedAlgorithms,
        delayed_compression: bool,
        immediate_compression: bool,
    ) -> Result<Self, HandshakeError> {
        if !SUPPORTED_HOST_KEY_ALGORITHMS.contains(&algorithms.host_key.as_str())
            && algorithms.host_key != "ssh-rsa"
        {
            return Err(HandshakeError::UnsupportedAlgorithm);
        }
        if [
            &algorithms.compression_client_to_server,
            &algorithms.compression_server_to_client,
        ]
        .iter()
        .any(|name| match name.as_str() {
            "none" => false,
            "zlib@openssh.com" => !delayed_compression,
            "zlib" => !immediate_compression,
            _ => true,
        }) {
            return Err(HandshakeError::UnsupportedAlgorithm);
        }
        let read_compression =
            CompressionAlgorithm::from_name(&algorithms.compression_client_to_server)
                .ok_or(HandshakeError::UnsupportedAlgorithm)?;
        let write_compression =
            CompressionAlgorithm::from_name(&algorithms.compression_server_to_client)
                .ok_or(HandshakeError::UnsupportedAlgorithm)?;
        if (!crate::msg::kexinit::is_aead_cipher(&algorithms.cipher_client_to_server)
            && !SUPPORTED_MAC_ALGORITHMS.contains(&algorithms.mac_client_to_server.as_str())
            && !crate::msg::kexinit::LEGACY_MACS
                .contains(&algorithms.mac_client_to_server.as_str()))
            || (!crate::msg::kexinit::is_aead_cipher(&algorithms.cipher_server_to_client)
                && !SUPPORTED_MAC_ALGORITHMS.contains(&algorithms.mac_server_to_client.as_str())
                && !crate::msg::kexinit::LEGACY_MACS
                    .contains(&algorithms.mac_server_to_client.as_str()))
        {
            return Err(HandshakeError::UnsupportedAlgorithm);
        }
        let read_suite = suite_for(
            &algorithms.cipher_client_to_server,
            &algorithms.mac_client_to_server,
        )?;
        let write_suite = suite_for(
            &algorithms.cipher_server_to_client,
            &algorithms.mac_server_to_client,
        )?;
        let lengths = DerivationLengths {
            a: iv_length(read_suite),
            b: iv_length(write_suite),
            c: encryption_key_length(read_suite)?,
            d: encryption_key_length(write_suite)?,
            e: integrity_key_length(read_suite),
            f: integrity_key_length(write_suite),
        };
        Ok(Self {
            read_suite,
            write_suite,
            read_compression,
            write_compression,
            lengths,
        })
    }
}

fn is_authentication_message(message: u8) -> bool {
    matches!(
        message,
        SSH_MSG_SERVICE_REQUEST
            | SSH_MSG_USERAUTH_REQUEST
            | neotales_ssh::auth::SSH_MSG_USERAUTH_INFO_RESPONSE
            | neotales_ssh::gssapi::SSH_MSG_USERAUTH_GSSAPI_EXCHANGE_COMPLETE
            | neotales_ssh::gssapi::SSH_MSG_USERAUTH_GSSAPI_MIC
    )
}

fn supported_server_kexinit(cookie: [u8; 16]) -> KexInit {
    let mut proposal = KexInit::server_defaults(cookie);
    // A default server holds only its primary Ed25519 signer; the other
    // algorithm names are added by the matching `with_*_host_key` calls.
    proposal.server_host_key_algorithms = vec![HOST_KEY_SSH_ED25519.to_owned()];
    proposal
}

fn mechanism_for(name: &str) -> Result<BoxedKeyExchange, HandshakeError> {
    match name {
        CURVE25519_SHA256 => Ok(BoxedKeyExchange(Box::new(Curve25519::standard()))),
        CURVE25519_SHA256_LIBSSH => Ok(BoxedKeyExchange(Box::new(Curve25519::libssh()))),
        ECDH_SHA2_NISTP256 => Ok(BoxedKeyExchange(Box::new(EcdhP256::new()))),
        KEX_DIFFIE_HELLMAN_GROUP16_SHA512 => Ok(BoxedKeyExchange(Box::new(DhGroup16::new()))),
        _ => Err(HandshakeError::UnsupportedAlgorithm),
    }
}

fn suite_for(cipher: &str, mac: &str) -> Result<PacketSuite, HandshakeError> {
    if crate::msg::kexinit::is_aead_cipher(cipher) {
        return Ok(PacketSuite::new(cipher, None)?);
    }
    // Initial proposals were policy-gated; rekeys retain that exact local template.
    Ok(PacketSuite::new_with_legacy(cipher, Some(mac), true)?)
}

fn iv_length(suite: PacketSuite) -> usize {
    match suite.encryption_name() {
        // OpenSSH derives no IV for ChaCha; the protector receives two zero
        // words through the existing key-material API instead.
        CHACHA20_POLY1305_OPENSSH_NAME => 0,
        "3des-cbc" => 8,
        _ if suite.integrity_name().is_none() => GCM_IV_LENGTH,
        _ => CTR_IV_LENGTH,
    }
}

fn encryption_key_length(suite: PacketSuite) -> Result<usize, HandshakeError> {
    match suite.encryption_name() {
        AES128_CTR | AES128_GCM_OPENSSH | "aes128-cbc" => Ok(AES128_KEY_LENGTH),
        AES256_CTR | AES256_GCM_OPENSSH | "aes256-cbc" => Ok(AES256_KEY_LENGTH),
        "3des-cbc" => Ok(24),
        CHACHA20_POLY1305_OPENSSH_NAME => Ok(CHACHA_KEY_LENGTH),
        _ => Err(HandshakeError::UnsupportedAlgorithm),
    }
}

fn integrity_key_length(suite: PacketSuite) -> usize {
    match suite.integrity_name() {
        None => 0,
        Some("hmac-sha1" | "hmac-sha1-etm@openssh.com") => 20,
        Some(name) if name.contains("sha2-512") => SHA512_INTEGRITY_LENGTH,
        Some(_) => SHA256_INTEGRITY_LENGTH,
    }
}

fn material_for(
    suite: PacketSuite,
    iv: &[u8],
    encryption_key: &[u8],
    integrity_key: Option<&[u8]>,
) -> Result<PacketKeyMaterial, HandshakeError> {
    if suite.encryption_name() == CHACHA20_POLY1305_OPENSSH_NAME {
        return Ok(PacketKeyMaterial::new(
            &[0; CHACHA_IV_LENGTH],
            encryption_key,
            None,
        ));
    }
    if suite.integrity_name().is_none() {
        return Ok(PacketKeyMaterial::gcm(iv, encryption_key));
    }
    let integrity_key = integrity_key
        .filter(|key| !key.is_empty())
        .ok_or(HandshakeError::UnsupportedAlgorithm)?;
    Ok(PacketKeyMaterial::hmac(iv, encryption_key, integrity_key))
}

fn is_would_block_error(error: &ServerTransportError) -> bool {
    matches!(
        error,
        ServerTransportError::Transport(TransportError::Io(error))
            if error.kind() == io::ErrorKind::WouldBlock
    )
}

fn validate_config(config: &ServerConfig) -> Result<(), HandshakeError> {
    if !config.legacy_algorithms && crate::msg::kexinit::has_legacy_algorithms(&config.kexinit) {
        return Err(HandshakeError::UnsupportedAlgorithm);
    }
    let version_length = config.server_version.len().saturating_add(2);
    if !config.server_version.starts_with("SSH-2.0-")
        || config.server_version.is_empty()
        || version_length > crate::transport::MAX_IDENTIFICATION_LINE
        || !config.server_version.is_ascii()
        || config
            .server_version
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        return Err(HandshakeError::InvalidConfiguration);
    }
    if config.kexinit.reserved != 0 || config.kexinit.first_kex_packet_follows {
        return Err(HandshakeError::Kex(KexError::InvalidProposal));
    }
    Ok(())
}

/// Advances the `test-support` protected-packet counter.
///
/// Returns `None` once the counter would overflow, so a fixture can fail
/// closed instead of silently reusing a saturated count. The field and
/// accessor are `test-support`-gated; this helper is also compiled for the
/// crate's own unit test of the boundary.
#[cfg(any(test, feature = "test-support"))]
fn next_protected_packet_count(current: Option<u64>) -> Option<u64> {
    current.and_then(|count| count.checked_add(1))
}

#[cfg(test)]
mod test_support_tests {
    use super::next_protected_packet_count;

    #[test]
    fn protected_packet_count_overflow_is_observable() {
        assert_eq!(next_protected_packet_count(Some(0)), Some(1));
        assert_eq!(
            next_protected_packet_count(Some(u64::MAX - 1)),
            Some(u64::MAX)
        );
        assert_eq!(next_protected_packet_count(Some(u64::MAX)), None);
        assert_eq!(next_protected_packet_count(None), None);
    }
}
