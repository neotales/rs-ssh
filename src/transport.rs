//! Synchronous SSH packet transport state for the client role.
//!
//! This module is the sole owner of the byte stream after construction. It
//! writes identification lines and packets, dispatches inbound handshake
//! packets, and installs packet protection after `SSH_MSG_NEWKEYS`. The client
//! handshake in the sibling module supplies protocol decisions while this
//! module enforces framing, authentication, and sequence-number boundaries.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::Arc;

use neotales_ssh::{Error, MAX_PACKET_CONTENT, build_packet, decode_packet};

pub use crate::cipher::PacketProtectionError;
use crate::cipher::{
    AlignmentError, PacketAlignment, PacketProtector, PacketSuite, PlaintextBytes, PlaintextSlot,
};
use crate::hostkey::{HostPublicKey, VerifiedHostKey, VerifiedServerHostKey};
use crate::kex::rekey::Client as RekeyClient;
use crate::kex::{DerivationLengths, DerivedKeys};
use crate::msg::kexinit::KexInit;
pub use crate::sequence::RekeyPhase;
use crate::sequence::{Direction, SequenceError, SequenceState};
use neotales_ssh::compression::CompressionAlgorithm;

#[cfg(test)]
#[path = "transport_owned_tests.rs"]
pub(crate) mod owned_tests;

/// Independent opt-ins retained across transport rekeys.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CompressionPolicy {
    pub(crate) delayed: bool,
    pub(crate) immediate: bool,
}

/// The maximum RFC 4253 identification line length, including CR LF.
pub const MAX_IDENTIFICATION_LINE: usize = 255;

/// The maximum number of bytes accepted in lines preceding the peer version.
pub const MAX_PRE_BANNER_BYTES: usize = 8_192;

const PLAIN_PACKET_BLOCK_SIZE: usize = PacketAlignment::UNPROTECTED.block_size();
const GCM_IV_LENGTH: usize = 12;
const GCM_TAG_LENGTH: usize = 16;
const CHACHA_TAG_LENGTH: usize = 16;
const SHA256_KEY_LENGTH: usize = 32;
const SHA512_KEY_LENGTH: usize = 64;
const VERSION_PREFIX: &[u8] = b"SSH-2.0-";
const SSH_LINE_PREFIX: &[u8] = b"SSH-";
/// RFC 4253 section 5.1: clients must accept `SSH-1.99-` as protocol 2.0.
const COMPATIBLE_VERSION_PREFIX: &[u8] = b"SSH-1.99-";

/// A bounded failure while exchanging an SSH identification line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentificationError {
    /// A line would exceed 255 bytes when CR LF is included.
    LineTooLong,
    /// Lines before the version exceed the 8192-byte pre-banner limit.
    PreBannerTooLong,
    /// The stream ended before an SSH version line arrived.
    MissingVersion,
    /// A line began with `SSH-` but was not a compatible SSH version.
    InvalidVersion,
}

impl fmt::Display for IdentificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LineTooLong => "SSH identification line exceeds 255 bytes",
            Self::PreBannerTooLong => "SSH identification pre-banner exceeds 8192 bytes",
            Self::MissingVersion => "SSH peer did not send an identification version",
            Self::InvalidVersion => "SSH peer identification is not SSH-2.0 or SSH-1.99",
        })
    }
}

impl std::error::Error for IdentificationError {}

/// A safe transport, framing, protection, or sequence failure.
///
/// Values do not contain stream bytes, version strings, packet payloads,
/// negotiated algorithm names, or cryptographic material.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// The underlying byte stream reported an I/O failure.
    Io(io::Error),
    /// An SSH primitive or unencrypted packet was malformed.
    Wire(Error),
    /// Identification exchange exceeded a configured bound or was invalid.
    Identification(IdentificationError),
    /// Packet protection rejected protected input or key material.
    PacketProtection(PacketProtectionError),
    /// Initial-KEX ordering or sequence state rejected an operation.
    Sequence(SequenceError),
    /// The stream ended within a required framed value.
    Truncated,
    /// A packet did not begin with the message number required by its state.
    UnexpectedMessage,
    /// A packet was empty, had trailing bytes, or otherwise had an invalid shape.
    InvalidMessage,
    /// A caller requested protected I/O before NEWKEYS completed.
    NotEstablished,
    /// Application or ordinary payload I/O was attempted during a rekey.
    RekeyInProgress,
    /// An owned outbound packet is active, or its identifier is invalid.
    ///
    /// Ordinary `write_payload`/`read_payload` calls are refused with this
    /// error while an owned packet (or a deferred PONG owed by
    /// `read_while_owned`) is pending. Callers can test for that state without
    /// attempting I/O through `ClientTransport::has_owned_packet`.
    OwnedPacketState,
    /// The peer sent `SSH_MSG_DISCONNECT` during the initial handshake.
    PeerDisconnected,
    /// The operating system random-number source failed.
    EntropyFailure,
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "SSH transport I/O error: {error}"),
            Self::Wire(error) => write!(formatter, "SSH transport wire error: {error}"),
            Self::Identification(error) => {
                write!(formatter, "SSH identification error: {error}")
            }
            Self::PacketProtection(error) => {
                write!(formatter, "SSH packet-protection error: {error}")
            }
            Self::Sequence(error) => write!(formatter, "SSH sequence error: {error}"),
            Self::Truncated => formatter.write_str("SSH transport input is truncated"),
            Self::UnexpectedMessage => {
                formatter.write_str("SSH transport received an unexpected message")
            }
            Self::InvalidMessage => formatter.write_str("SSH transport message is invalid"),
            Self::NotEstablished => {
                formatter.write_str("SSH transport is not established for protected I/O")
            }
            Self::RekeyInProgress => {
                formatter.write_str("SSH transport cannot exchange application data during rekey")
            }
            Self::OwnedPacketState => formatter.write_str("SSH owned packet state is invalid"),
            Self::PeerDisconnected => formatter.write_str("SSH peer disconnected during handshake"),
            Self::EntropyFailure => {
                formatter.write_str("SSH transport random-number generation failed")
            }
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Wire(error) => Some(error),
            Self::Identification(error) => Some(error),
            Self::PacketProtection(error) => Some(error),
            Self::Sequence(error) => Some(error),
            Self::Truncated
            | Self::UnexpectedMessage
            | Self::InvalidMessage
            | Self::NotEstablished
            | Self::RekeyInProgress
            | Self::OwnedPacketState
            | Self::PeerDisconnected
            | Self::EntropyFailure => None,
        }
    }
}

/// Identifies one owned outbound packet on the transport that created it.
///
/// The identity remains distinct from every other live or retained identifier,
/// even across transports. It does not reveal packet contents.
#[derive(Clone, Debug)]
pub struct OwnedPacketId(Arc<()>);

/// One bounded inbound step while an owned outbound packet is pending.
#[derive(Debug)]
#[non_exhaustive]
pub enum OwnedInbound {
    /// An ordinary authenticated payload, with its inbound sequence committed.
    Payload(Vec<u8>),
    /// A transport ping was consumed and its pong is waiting behind the owner.
    PongDeferred,
    /// A peer `SSH_MSG_KEXINIT` was authenticated and retained.
    ///
    /// The packet's inbound sequence number is committed exactly once. No
    /// channel payload was produced and no rekey packet is written while the
    /// owned packet is active. Finish the owned packet, then advance the
    /// retained rekey with [`ClientTransport::advance_retained_peer_rekey`].
    PeerKexInitRetained,
}

impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Error> for TransportError {
    fn from(error: Error) -> Self {
        Self::Wire(error)
    }
}

impl From<IdentificationError> for TransportError {
    fn from(error: IdentificationError) -> Self {
        Self::Identification(error)
    }
}

impl From<PacketProtectionError> for TransportError {
    fn from(error: PacketProtectionError) -> Self {
        Self::PacketProtection(error)
    }
}

impl From<AlignmentError> for TransportError {
    fn from(error: AlignmentError) -> Self {
        Self::from(PacketProtectionError::from(error))
    }
}

impl From<SequenceError> for TransportError {
    fn from(error: SequenceError) -> Self {
        Self::Sequence(error)
    }
}

/// The negotiated packet algorithms and compression for one client rekey.
///
/// This crate-private state lives in the transport so a staged rekey can be
/// resumed without exposing packet protectors or key material to callers.
#[derive(Clone, Copy)]
pub(crate) struct RekeyProtection {
    pub(crate) write_suite: PacketSuite,
    pub(crate) read_suite: PacketSuite,
    pub(crate) write_compression: CompressionAlgorithm,
    pub(crate) read_compression: CompressionAlgorithm,
    pub(crate) lengths: DerivationLengths,
}

/// Client-side state retained between staged rekey steps.
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ClientRekeyState {
    pub(crate) local_kexinit: KexInit,
    pub(crate) local_kexinit_payload: Vec<u8>,
    pub(crate) peer_kexinit: Option<KexInit>,
    pub(crate) peer_kexinit_payload: Option<Vec<u8>>,
    pub(crate) peer_guessed: bool,
    pub(crate) peer_guess_is_correct: bool,
    pub(crate) protection: Option<RekeyProtection>,
    pub(crate) client_kex: Option<RekeyClient>,
    pub(crate) method_payload: Option<Vec<u8>>,
    pub(crate) group_received: bool,
    pub(crate) derived: Option<DerivedKeys>,
    pub(crate) client_method_sent: bool,
    pub(crate) write_newkeys_sent: bool,
}

/// Bytes retained while a protected packet is being read from a stream.
///
/// The buffer is deliberately owned by a transport rather than by one read
/// operation. A nonblocking stream can return `WouldBlock` after any prefix of
/// a packet; retaining both the bytes and the context used to parse them makes
/// the next call resume the same packet without advancing its sequence number.
#[derive(Default)]
pub(crate) struct ProtectedReadBuffer {
    bytes: Vec<u8>,
    filled: usize,
    expected_length: Option<usize>,
    suite: Option<PacketSuite>,
    sequence: Option<u32>,
    poisoned: bool,
    /// A CBC encrypt-and-MAC packet whose decrypted length was invalid is
    /// being drained to a fixed target length (CVE-2008-5161 mitigation).
    ///
    /// The flag lives in the buffer, like `expected_length`, so a
    /// `WouldBlock` mid-drain resumes the same drain on retry and a short end
    /// of stream fails exactly as it does for a valid length. Once the fixed
    /// target is filled the buffer is poisoned and the read fails with the
    /// same authentication error a bad MAC produces.
    draining_invalid_cbc_eam: bool,
}

/// A sealed protected packet retained while its stream write is incomplete.
///
/// The bytes and the context used to produce them are owned by the transport,
/// rather than by one call to `Write::write`. A caller may therefore retry a
/// protected operation after `WouldBlock` without sealing a second packet or
/// consuming another sequence number. The entry remains present after the last
/// byte is written until the caller acknowledges the sequence commit.
#[derive(Default)]
pub(crate) struct ProtectedWriteBuffer {
    pending: Option<PendingProtectedWrite>,
    poisoned: bool,
}

struct PendingProtectedWrite {
    bytes: Vec<u8>,
    written: usize,
    /// The plaintext this packet was sealed from, kept so a retry after
    /// `WouldBlock` can be recognised as the same packet.
    ///
    /// A [`PlaintextBytes`] because the entry outlives the call that filled it:
    /// a write that blocks part-way leaves the packet here, plaintext, until a
    /// later retry or an abort, so a password written through this transport
    /// sits in this buffer for as long as the peer declines to read it.
    payload: PlaintextBytes,
    sequence: u32,
    suite: PacketSuite,
    compression: CompressionAlgorithm,
    message_type: Option<u8>,
    /// Every packet byte has been accepted by the stream.
    flushed: bool,
    /// The stream has been flushed after the final packet byte.
    synced: bool,
}

impl ProtectedWriteBuffer {
    pub(crate) fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn pending_message_type(&self) -> Option<u8> {
        self.pending
            .as_ref()
            .and_then(|pending| pending.message_type)
    }

    pub(crate) fn pending_payload(&self) -> Option<Vec<u8>> {
        self.pending
            .as_ref()
            .map(|pending| pending.payload.as_slice().to_vec())
    }

    fn prepare(
        &mut self,
        protector: &mut PacketProtector,
        sequence: u32,
        payload: &[u8],
        message_type: Option<u8>,
    ) -> Result<(), TransportError> {
        if self.poisoned {
            return Err(TransportError::InvalidMessage);
        }
        if let Some(pending) = self.pending.as_ref() {
            let matches = pending.sequence == sequence
                && pending.suite == protector.suite()
                && pending.compression == protector.compression()
                && pending.payload.as_slice() == payload
                && pending.message_type == message_type;
            if !matches {
                self.poisoned = true;
                return Err(TransportError::InvalidMessage);
            }
            return Ok(());
        }
        if message_type.is_some_and(|message_type| payload.first() != Some(&message_type)) {
            return Err(TransportError::InvalidMessage);
        }
        if payload.is_empty() {
            return Err(TransportError::InvalidMessage);
        }
        let padding = random_padding(payload.len(), protector.suite())?;
        let bytes = protector.seal(sequence, payload, &padding)?;
        self.pending = Some(PendingProtectedWrite {
            bytes,
            written: 0,
            payload: PlaintextBytes::new(PlaintextSlot::PendingPayload, payload.to_vec()),
            sequence,
            suite: protector.suite(),
            compression: protector.compression(),
            message_type,
            flushed: false,
            synced: false,
        });
        Ok(())
    }

    fn flush(&mut self, stream: &mut impl Write) -> Result<(), TransportError> {
        if self.poisoned {
            return Err(TransportError::InvalidMessage);
        }
        let Some(pending) = self.pending.as_mut() else {
            self.poisoned = true;
            return Err(TransportError::InvalidMessage);
        };
        if pending.bytes.is_empty() || pending.written > pending.bytes.len() {
            self.poisoned = true;
            return Err(TransportError::InvalidMessage);
        }
        while !pending.flushed {
            let start = pending.written;
            let Some(remaining) = pending.bytes.len().checked_sub(start) else {
                self.poisoned = true;
                return Err(TransportError::InvalidMessage);
            };
            if remaining == 0 {
                pending.flushed = true;
                break;
            }
            match stream.write(&pending.bytes[start..]) {
                Ok(0) => {
                    self.poisoned = true;
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SSH protected packet write made no progress",
                    )
                    .into());
                }
                Ok(count) if count > remaining => {
                    self.poisoned = true;
                    return Err(TransportError::InvalidMessage);
                }
                Ok(count) => {
                    let Some(written) = pending.written.checked_add(count) else {
                        self.poisoned = true;
                        return Err(TransportError::InvalidMessage);
                    };
                    pending.written = written;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Err(error.into());
                }
                Err(error) => {
                    self.poisoned = true;
                    return Err(error.into());
                }
            }
        }
        // Flush at the packet boundary so a buffered stream (for example
        // `BufWriter`) publishes the complete packet before the caller moves
        // on. A `WouldBlock` here is retryable: only the flush is repeated, the
        // packet bytes are not written again.
        while !pending.synced {
            match stream.flush() {
                Ok(()) => pending.synced = true,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Err(error.into());
                }
                Err(error) => {
                    self.poisoned = true;
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn acknowledge(&mut self, sequence: u32) -> Result<(), TransportError> {
        let valid = !self.poisoned
            && self.pending.as_ref().is_some_and(|pending| {
                pending.sequence == sequence && pending.flushed && pending.synced
            });
        if !valid {
            self.poisoned = true;
            return Err(TransportError::InvalidMessage);
        }
        self.pending = None;
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn abort(&mut self) {
        self.pending = None;
        self.poisoned = true;
    }
}

/// Queues or resumes one protected packet and returns its sequence number.
///
/// The returned sequence number is not committed by this helper. The caller
/// must observe and commit it after this function reports that the complete
/// packet is flushed, then acknowledge the buffer.
pub(crate) fn write_protected_packet_buffered(
    stream: &mut impl Write,
    buffer: &mut ProtectedWriteBuffer,
    protector: &mut PacketProtector,
    sequence: u32,
    payload: &[u8],
    message_type: Option<u8>,
) -> Result<u32, TransportError> {
    if sequence == u32::MAX {
        return Err(SequenceError::CounterExhausted.into());
    }
    buffer.prepare(protector, sequence, payload, message_type)?;
    buffer.flush(stream)?;
    Ok(sequence)
}

impl ProtectedReadBuffer {
    fn prepare_context(
        &mut self,
        protector: &PacketProtector,
        sequence: u32,
    ) -> Result<(), TransportError> {
        if self.poisoned {
            return Err(TransportError::InvalidMessage);
        }
        let suite = protector.suite();
        match (self.suite, self.sequence) {
            (None, None) => {
                if self.filled != 0 {
                    return Err(TransportError::InvalidMessage);
                }
                self.suite = Some(suite);
                self.sequence = Some(sequence);
                Ok(())
            }
            (Some(current_suite), Some(current_sequence))
                if current_suite == suite && current_sequence == sequence =>
            {
                Ok(())
            }
            _ => Err(TransportError::InvalidMessage),
        }
    }

    fn resize_for(&mut self, target: usize) -> Result<(), TransportError> {
        if target < self.filled || self.filled > self.bytes.len() {
            return Err(TransportError::InvalidMessage);
        }
        if self.bytes.len() < target {
            self.bytes.resize(target, 0);
        }
        Ok(())
    }

    fn fill_to(&mut self, stream: &mut impl Read, target: usize) -> Result<(), TransportError> {
        self.resize_for(target)?;
        while self.filled < target {
            match stream.read(&mut self.bytes[self.filled..target]) {
                Ok(0) => return Err(TransportError::Truncated),
                Ok(count) => {
                    self.filled = self
                        .filled
                        .checked_add(count)
                        .ok_or(TransportError::InvalidMessage)?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.filled = 0;
        self.expected_length = None;
        self.suite = None;
        self.sequence = None;
        self.draining_invalid_cbc_eam = false;
    }

    /// Clears the buffered packet and makes every later read fail.
    ///
    /// Used by the invalid-length oracle mitigation, whose failure is terminal
    /// for the key context.
    fn poison(&mut self) {
        self.clear();
        self.poisoned = true;
    }

    fn take_payload(&mut self, payload: Vec<u8>) -> Vec<u8> {
        self.clear();
        payload
    }

    fn open_packet(
        &mut self,
        protector: &mut PacketProtector,
        sequence: u32,
    ) -> Result<Vec<u8>, TransportError> {
        let packet = self
            .bytes
            .get(..self.filled)
            .ok_or(TransportError::Truncated)?;
        match protector.open(sequence, packet) {
            Ok(payload) => Ok(self.take_payload(payload)),
            Err(error) => {
                self.clear();
                Err(error.into())
            }
        }
    }

    fn set_expected(&mut self, expected_length: usize) -> Result<(), TransportError> {
        if let Some(previous) = self.expected_length {
            if previous != expected_length {
                self.clear();
                return Err(TransportError::InvalidMessage);
            }
        } else {
            self.expected_length = Some(expected_length);
        }
        Ok(())
    }

    fn set_expected_from(
        &mut self,
        expected: Result<usize, TransportError>,
    ) -> Result<(), TransportError> {
        match expected {
            Ok(expected_length) => self.set_expected(expected_length),
            Err(error) => {
                self.clear();
                Err(error)
            }
        }
    }
}

/// Reads and authenticates one protected packet using transport-owned state.
///
/// The stream may return `WouldBlock` after any prefix. In that case the
/// current buffer, suite, and sequence remain in place and the caller can
/// retry the same operation. No sequence state is touched by this function.
pub(crate) fn read_protected_packet_buffered(
    stream: &mut impl Read,
    buffer: &mut ProtectedReadBuffer,
    protector: &mut PacketProtector,
    sequence: u32,
) -> Result<Vec<u8>, TransportError> {
    buffer.prepare_context(protector, sequence)?;
    let suite = protector.suite();
    if suite.is_chacha() {
        read_chacha_packet_buffered(stream, buffer, protector, sequence)
    } else if PacketAlignment::for_suite(suite).aligns_packet_length() {
        read_framed_packet_buffered(stream, buffer, protector, sequence)
    } else {
        read_eam_packet_buffered(stream, buffer, protector, sequence)
    }
}

fn read_framed_packet_buffered(
    stream: &mut impl Read,
    buffer: &mut ProtectedReadBuffer,
    protector: &mut PacketProtector,
    sequence: u32,
) -> Result<Vec<u8>, TransportError> {
    if buffer.filled < 4 {
        buffer.fill_to(stream, 4)?;
    }
    if buffer.expected_length.is_none() {
        let expected = buffer
            .bytes
            .get(..4)
            .ok_or(TransportError::Truncated)
            .and_then(|prefix| protected_packet_wire_length(protector.suite(), prefix));
        buffer.set_expected_from(expected)?;
    }
    let expected_length = buffer
        .expected_length
        .ok_or(TransportError::InvalidMessage)?;
    buffer.fill_to(stream, expected_length)?;
    buffer.open_packet(protector, sequence)
}

fn read_chacha_packet_buffered(
    stream: &mut impl Read,
    buffer: &mut ProtectedReadBuffer,
    protector: &mut PacketProtector,
    sequence: u32,
) -> Result<Vec<u8>, TransportError> {
    if buffer.filled < 4 {
        buffer.fill_to(stream, 4)?;
    }
    if buffer.expected_length.is_none() {
        let expected = (|| {
            let encrypted_length = buffer.bytes.get(..4).ok_or(TransportError::Truncated)?;
            let packet_length =
                usize::try_from(protector.decrypt_length(sequence, encrypted_length)?)
                    .map_err(|_error| PacketProtectionError::LimitExceeded)?;
            let (_clear_length, total_length) = validate_chacha_packet_length(
                PacketAlignment::for_suite(protector.suite()),
                packet_length,
            )?;
            Ok(total_length)
        })();
        buffer.set_expected_from(expected)?;
    }
    let expected_length = buffer
        .expected_length
        .ok_or(TransportError::InvalidMessage)?;
    buffer.fill_to(stream, expected_length)?;
    buffer.open_packet(protector, sequence)
}

fn read_eam_packet_buffered(
    stream: &mut impl Read,
    buffer: &mut ProtectedReadBuffer,
    protector: &mut PacketProtector,
    sequence: u32,
) -> Result<Vec<u8>, TransportError> {
    let probe_size = protector.suite().length_probe_size();
    if buffer.filled < probe_size {
        buffer.fill_to(stream, probe_size)?;
    }
    if buffer.expected_length.is_none() {
        let expected = (|| {
            let encrypted_length = buffer
                .bytes
                .get(..probe_size)
                .ok_or(TransportError::Truncated)?;
            let packet_length =
                usize::try_from(protector.decrypt_length(sequence, encrypted_length)?)
                    .map_err(|_error| PacketProtectionError::LimitExceeded)?;
            validate_eam_packet_length(protector.suite(), packet_length)
        })();
        // CVE-2008-5161: a CBC encrypt-and-MAC packet whose decrypted length
        // is invalid must not fail faster than a bad MAC, and must not fail
        // differently under `WouldBlock` or a short end of stream either.
        // Record the drain in the buffer and fall through to the exact same
        // `fill_to` a valid length takes: `WouldBlock` and `Truncated` then
        // mean the same thing for both, mid-drain state is resumable, and
        // only a fully drained buffer reaches the uniform failure below.
        #[allow(unused_variables)]
        let invalid_cbc_eam = expected.is_err() && {
            #[cfg(feature = "legacy-algorithms")]
            {
                protector.is_cbc_eam()
            }
            #[cfg(not(feature = "legacy-algorithms"))]
            {
                false
            }
        };
        if invalid_cbc_eam {
            buffer.draining_invalid_cbc_eam = true;
            buffer.set_expected(cbc_eam_drain_bytes(protector.suite()))?;
        } else {
            buffer.set_expected_from(expected)?;
        }
    }
    let expected_length = buffer
        .expected_length
        .ok_or(TransportError::InvalidMessage)?;
    buffer.fill_to(stream, expected_length)?;
    if buffer.draining_invalid_cbc_eam {
        #[cfg(feature = "legacy-algorithms")]
        protector.absorb_invalid_cbc_eam(sequence, &buffer.bytes[..expected_length]);
        buffer.poison();
        return Err(PacketProtectionError::AuthenticationFailed.into());
    }
    buffer.open_packet(protector, sequence)
}

/// The fixed amount drained for an invalid-length CBC encrypt-and-MAC packet.
///
/// This implements the OpenSSH mitigation for CVE-2008-5161. The amount is
/// the largest wire length a valid packet of this suite can have,
/// [`MAX_PACKET_CONTENT`] plus the length and padding fields plus the tag,
/// and never depends on the attacker-supplied decrypted length.
fn cbc_eam_drain_bytes(suite: PacketSuite) -> usize {
    MAX_PACKET_CONTENT + 5 + tag_length(suite)
}

fn protected_packet_wire_length(
    suite: PacketSuite,
    prefix: &[u8],
) -> Result<usize, TransportError> {
    let alignment = PacketAlignment::for_suite(suite);
    let packet_length = packet_length(prefix)?;
    let total_length = packet_length.checked_add(4).ok_or(Error::LimitExceeded)?;
    alignment.validate_packet_length(packet_length)?;
    if total_length < alignment.block_size() {
        return Err(PacketProtectionError::Truncated.into());
    }
    total_length
        .checked_add(tag_length(suite))
        .ok_or(Error::LimitExceeded.into())
}

fn validate_eam_packet_length(
    suite: PacketSuite,
    packet_length: usize,
) -> Result<usize, TransportError> {
    let alignment = PacketAlignment::for_suite(suite);
    let content_length = packet_length
        .checked_sub(1)
        .ok_or(PacketProtectionError::InvalidPacket)?;
    if content_length > MAX_PACKET_CONTENT {
        return Err(PacketProtectionError::LimitExceeded.into());
    }
    let total_length = packet_length
        .checked_add(4)
        .ok_or(PacketProtectionError::LimitExceeded)?;
    if total_length < alignment.block_size() {
        return Err(PacketProtectionError::Truncated.into());
    }
    alignment.validate_packet_length(packet_length)?;
    total_length
        .checked_add(tag_length(suite))
        .ok_or(PacketProtectionError::LimitExceeded.into())
}

pub(crate) enum ExtensionState {
    /// The client did not advertise `ext-info-c`, so `SSH_MSG_EXT_INFO` is
    /// rejected.
    Disabled,
    /// RFC 8308 section 2.4 still permits a server `SSH_MSG_EXT_INFO`: the
    /// first opportunity after NEWKEYS or the second immediately before
    /// `SSH_MSG_USERAUTH_SUCCESS`.
    Awaiting,
    /// Both opportunities are exhausted or authentication has completed, so a
    /// further `SSH_MSG_EXT_INFO` is unsolicited and rejected.
    Complete,
}

/// RFC 8308 section 2.4 permits at most two server `SSH_MSG_EXT_INFO`
/// messages: one after the first NEWKEYS and one before `USERAUTH_SUCCESS`.
pub(crate) const MAX_EXT_INFO_OPPORTUNITIES: u8 = 2;

/// Bounds inbound application packets retained while a client-initiated rekey
/// awaits the server's KEXINIT (RFC 4253 section 7.1).
pub(crate) const REKEY_IN_FLIGHT_LIMIT: usize = 8;

const OBLIGATION_CAPACITY: usize = 8;
/// Opaque identity of one FIFO entry, independent of any sealed packet.
#[derive(Clone, Debug)]
pub(crate) struct ObligationId(Arc<()>);

impl PartialEq for ObligationId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for ObligationId {}

enum Obligation {
    Pong(Vec<u8>),
    Control {
        payload: Option<Vec<u8>>,
        packet: Option<OwnedPacketId>,
    },
}
struct ObligationEntry {
    id: ObligationId,
    obligation: Obligation,
}
#[derive(Debug)]
struct Full;
#[derive(Default)]
struct ObligationQueue {
    entries: VecDeque<ObligationEntry>,
}
impl ObligationQueue {
    fn push(&mut self, obligation: Obligation) -> Result<ObligationId, Full> {
        if self.len() >= OBLIGATION_CAPACITY {
            return Err(Full);
        }
        let id = ObligationId(Arc::new(()));
        self.entries.push_back(ObligationEntry {
            id: id.clone(),
            obligation,
        });
        Ok(id)
    }
    fn front(&self) -> Option<&ObligationEntry> {
        self.entries.front()
    }
    fn pop_after_successful_write(&mut self) {
        self.entries.pop_front();
    }
    fn len(&self) -> usize {
        self.entries.len()
    }
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// A synchronous client transport with authenticated packet exchange.
///
/// Values of this type are created only after identification, key exchange,
/// mandatory host-key trust, NEWKEYS, and the initial-KEX sequence boundary
/// have all succeeded. Every read and write requires mutable access, so one
/// caller owns packet dispatch and stream mutation at a time.
/// An integrity or unrecoverable protected-framing failure discards both key
/// contexts and pending packets. Subsequent reads and writes fail without
/// touching the stream. Short reads and `WouldBlock` preserve resumable state.
#[allow(clippy::struct_excessive_bools)] // Authentication, key epoch, and inbound reservation are independent.
pub struct ClientTransport<S> {
    pub(crate) stream: S,
    pub(crate) sequence: SequenceState,
    pub(crate) session_id: Vec<u8>,
    pub(crate) verified_host_key: Option<VerifiedHostKey>,
    pub(crate) verified_server_host_key: Option<VerifiedServerHostKey>,
    server_sig_algs: Option<Vec<String>>,
    pub(crate) ext_info: ExtensionState,
    /// Number of RFC 8308 `SSH_MSG_EXT_INFO` messages accepted so far.
    ext_info_received: u8,
    pending_transport_reply: Option<Vec<u8>>,
    owned_obligations: ObligationQueue,
    /// Capacity reserved for the one read context, including across `WouldBlock`.
    owned_read_reserved: bool,
    /// Identity of the active partially written deferred PONG.
    pong_write_id: Option<OwnedPacketId>,
    pub(crate) deferred_owned_pong: bool,
    pub(crate) owned_packet: Option<OwnedPacketId>,
    pub(crate) write_protector: Option<PacketProtector>,
    pub(crate) read_protector: Option<PacketProtector>,
    pub(crate) read_buffer: ProtectedReadBuffer,
    pub(crate) write_buffer: ProtectedWriteBuffer,
    pub(crate) established: bool,
    pub(crate) authenticated: bool,
    pub(crate) compression_policy: CompressionPolicy,
    pub(crate) client_version: String,
    pub(crate) peer_version: String,
    pub(crate) initial_algorithm: Option<String>,
    pub(crate) rekey_proposal: Option<KexInit>,
    pub(crate) rekey: Option<ClientRekeyState>,
    /// An authenticated peer KEXINIT that arrived while an owned protected
    /// packet was active. Its inbound sequence number is already committed, so
    /// the deferred rekey must observe it without committing again.
    pub(crate) retained_peer_kexinit: Option<Vec<u8>>,
    /// Application packets that arrived before the peer's KEXINIT during a
    /// client-initiated rekey (RFC 4253 section 7.1), in arrival order.
    ///
    /// Their sequence numbers are committed when retained. They are returned by
    /// the next ordinary read after the exchange finishes. The queue is
    /// bounded so a peer that withholds its KEXINIT cannot grow transport
    /// memory without limit.
    pub(crate) rekey_in_flight: VecDeque<PlaintextBytes>,
}

impl<S> fmt::Debug for ClientTransport<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientTransport")
            .field("session_id", &self.session_id)
            .field("strict_kex", &self.sequence.strict_kex())
            .field("inbound_sequence", &self.sequence.inbound_sequence())
            .field("outbound_sequence", &self.sequence.outbound_sequence())
            .field("established", &self.established)
            .field(
                "host_key_verified",
                &self.verified_server_host_key.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl<S> ClientTransport<S>
where
    S: Read + Write,
{
    /// Writes the local identification and reads the bounded peer version.
    pub(crate) fn start(
        mut stream: S,
        local_version: &str,
    ) -> Result<(Self, String), TransportError> {
        write_identification(&mut stream, local_version)?;
        stream.flush()?;
        let peer_version = read_peer_identification(&mut stream)?;
        Ok((
            Self {
                stream,
                sequence: SequenceState::new(),
                session_id: Vec::new(),
                verified_host_key: None,
                verified_server_host_key: None,
                server_sig_algs: None,
                ext_info: ExtensionState::Disabled,
                ext_info_received: 0,
                pending_transport_reply: None,
                owned_obligations: ObligationQueue::default(),
                owned_read_reserved: false,
                pong_write_id: None,
                deferred_owned_pong: false,
                owned_packet: None,
                write_protector: None,
                read_protector: None,
                read_buffer: ProtectedReadBuffer::default(),
                write_buffer: ProtectedWriteBuffer::default(),
                established: false,
                authenticated: false,
                compression_policy: CompressionPolicy::default(),
                client_version: local_version.to_owned(),
                peer_version: peer_version.clone(),
                initial_algorithm: None,
                rekey_proposal: None,
                rekey: None,
                retained_peer_kexinit: None,
                rekey_in_flight: VecDeque::new(),
            },
            peer_version,
        ))
    }

    /// Returns the first exchange hash retained as the connection session ID.
    #[must_use]
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }

    /// Returns the cryptographically verified and application-trusted host key.
    #[must_use]
    pub fn verified_host_key(&self) -> Option<&VerifiedHostKey> {
        self.verified_host_key.as_ref()
    }

    /// Returns the trusted negotiated host key, including RSA and ECDSA keys.
    #[must_use]
    pub fn host_public_key(&self) -> Option<&HostPublicKey> {
        self.verified_server_host_key
            .as_ref()
            .map(|verified| &verified.key)
    }

    /// Returns the server's RFC 8308 signature list, or `None` when absent.
    #[must_use]
    pub fn server_signature_algorithms(&self) -> Option<&[String]> {
        self.server_sig_algs.as_deref()
    }

    /// Returns whether protected payload exchange is available.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        self.established
    }

    /// Returns whether an owned packet write is currently active.
    ///
    /// While this is true, [`Self::write_payload`] and [`Self::read_payload`]
    /// refuse with [`TransportError::OwnedPacketState`]. The flag also covers a
    /// deferred PONG owed by [`Self::read_while_owned`], so it is the single
    /// predicate a caller needs before attempting ordinary protected I/O.
    #[must_use]
    pub const fn has_owned_packet(&self) -> bool {
        self.owned_packet.is_some() || self.deferred_owned_pong
    }

    /// Marks the transport authenticated and closes the RFC 8308 extension
    /// window, activating any negotiated delayed compression.
    ///
    /// The second server `SSH_MSG_EXT_INFO` opportunity is immediately before
    /// `SSH_MSG_USERAUTH_SUCCESS`; after that message no further server
    /// extensions are permitted.
    pub(crate) fn mark_authenticated(&mut self) {
        if self.established {
            self.authenticated = true;
            self.ext_info = ExtensionState::Complete;
            for protector in [&mut self.read_protector, &mut self.write_protector]
                .into_iter()
                .flatten()
            {
                protector.activate_compression();
            }
        }
    }

    /// Retains one in-flight application packet read before a peer KEXINIT.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::LimitExceeded`] when the bounded queue is full.
    pub(crate) fn retain_rekey_in_flight(
        &mut self,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        if self.rekey_in_flight.len() >= REKEY_IN_FLIGHT_LIMIT {
            return Err(TransportError::Wire(Error::LimitExceeded));
        }
        self.rekey_in_flight
            .push_back(PlaintextBytes::new(PlaintextSlot::RetainedInbound, payload));
        Ok(())
    }

    /// Returns the next retained in-flight application payload, if any.
    ///
    /// The retained copy is wiped when dropped; the caller receives an owned
    /// copy so arrival order is preserved without exposing the buffer.
    pub(crate) fn take_rekey_in_flight(&mut self) -> Option<Vec<u8>> {
        let payload = self.rekey_in_flight.pop_front()?;
        Some(payload.as_slice().to_vec())
    }

    pub(crate) fn has_rekey_in_flight(&self) -> bool {
        !self.rekey_in_flight.is_empty()
    }

    /// Returns whether OpenSSH strict-KEX was negotiated.
    #[must_use]
    pub const fn strict_kex(&self) -> bool {
        self.sequence.strict_kex()
    }

    /// Returns the next inbound packet sequence number without consuming it.
    #[must_use]
    pub const fn inbound_sequence(&self) -> u32 {
        self.sequence.inbound_sequence()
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

    /// Returns whether a post-establishment rekey is currently active.
    ///
    /// A retained peer KEXINIT counts as active: the transport is waiting for
    /// the safe boundary at which it can answer it, and application payloads
    /// are refused in the meantime.
    #[must_use]
    pub fn rekey_active(&self) -> bool {
        self.rekey.is_some() || self.sequence.rekey_active() || self.retained_peer_kexinit.is_some()
    }

    /// Returns the current post-establishment rekey phase.
    #[must_use]
    pub fn rekey_phase(&self) -> RekeyPhase {
        self.sequence.rekey_phase()
    }

    /// Returns whether the current post-establishment rekey has completed.
    #[must_use]
    pub const fn rekey_complete(&self) -> bool {
        self.sequence.rekey_is_complete()
    }

    /// Returns whether the most recent post-establishment rekey completed.
    #[must_use]
    pub const fn rekey_is_complete(&self) -> bool {
        self.rekey_complete()
    }

    /// Returns whether the post-establishment rekey policy is terminal.
    #[must_use]
    pub const fn rekey_terminal(&self) -> bool {
        self.sequence.rekey_is_terminal()
    }

    /// Returns whether the post-establishment rekey policy is terminal.
    #[must_use]
    pub const fn rekey_is_terminal(&self) -> bool {
        self.rekey_terminal()
    }

    pub(crate) fn can_start_owned_channel_driver(&self) -> bool {
        self.established
            && self.authenticated
            && self.owned_packet.is_none()
            && self.pending_transport_reply.is_none()
            && self.owned_obligations.is_empty()
            && !self.write_buffer.is_pending()
            && !self.rekey_active()
    }

    pub(crate) fn has_partial_protected_read(&self) -> bool {
        self.read_buffer.filled != 0
    }

    /// Seals one ordinary payload and gives its owner an opaque identifier.
    ///
    /// No bytes are written until [`Self::drive_owned_packet`]. While this
    /// packet is active, ordinary reads, writes and rekeys are refused.
    /// [`Self::read_while_owned`] provides a limited authenticated inbound
    /// path. Rekey message numbers are not ordinary payloads. The caller must retain an
    /// identifier and drive it to completion, or discard the transport; losing
    /// every identifier leaves the transport permanently busy.
    ///
    /// A nonblocking caller must wait for writable readiness after
    /// `WouldBlock`, rather than immediately retrying in a busy loop. This
    /// example takes ownership of the transport so any error, including a
    /// failure while waiting, discards it:
    ///
    /// ```no_run
    /// use std::io::{self, Read, Write};
    /// use neotales_ssh::{ClientTransport, transport::TransportError};
    ///
    /// fn send_owned<S: Read + Write>(
    ///     mut transport: ClientTransport<S>,
    ///     payload: &[u8],
    ///     mut wait_writable: impl FnMut() -> io::Result<()>,
    /// ) -> Result<ClientTransport<S>, Box<dyn std::error::Error>> {
    ///     let id = transport.start_owned_packet(payload)?;
    ///     loop {
    ///         match transport.drive_owned_packet(&id) {
    ///             Ok(()) => return Ok(transport),
    ///             Err(TransportError::Io(error))
    ///                 if error.kind() == io::ErrorKind::WouldBlock =>
    ///             {
    ///                 wait_writable()?;
    ///             }
    ///             // Any other error ends this attempt. Dropping transport
    ///             // prevents further use of an incomplete packet.
    ///             Err(error) => return Err(error.into()),
    ///         }
    ///     }
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Refuses an unestablished or busy transport, an active rekey, or an
    /// invalid payload. A protection failure terminally disables protected I/O.
    pub fn start_owned_packet(&mut self, payload: &[u8]) -> Result<OwnedPacketId, TransportError> {
        if !self.owned_obligations.is_empty() {
            return Err(TransportError::OwnedPacketState);
        }
        if self.rekey_active() {
            return Err(TransportError::RekeyInProgress);
        }
        self.seal_owned_packet(payload)
    }

    /// Reserve metadata storage without choosing the caller's reply policy.
    pub(crate) fn reserve_owned_control(&mut self) -> Result<ObligationId, TransportError> {
        if !self.established {
            return Err(TransportError::NotEstablished);
        }
        if self.owned_obligations.len() + usize::from(self.owned_read_reserved)
            >= OBLIGATION_CAPACITY
        {
            return Err(TransportError::OwnedPacketState);
        }
        self.owned_obligations
            .push(Obligation::Control {
                payload: None,
                packet: None,
            })
            .map_err(|_| TransportError::OwnedPacketState)
    }

    pub(crate) fn last_owned_obligation_id(&self) -> Option<ObligationId> {
        self.owned_obligations
            .entries
            .back()
            .map(|entry| entry.id.clone())
    }

    /// A retained proposal is not an active exchange yet. Older replies drain
    /// under old keys, but cannot bypass any active ciphertext or FIFO front.
    pub(crate) fn start_owned_control_packet(
        &mut self,
        id: &ObligationId,
        payload: &[u8],
    ) -> Result<OwnedPacketId, TransportError> {
        if !self.owned_obligations.front().is_some_and(|entry| {
            entry.id == *id
                && matches!(
                    entry.obligation,
                    Obligation::Control {
                        payload: None,
                        packet: None
                    }
                )
        }) || self.rekey.is_some()
            || self.sequence.rekey_active()
        {
            return Err(TransportError::OwnedPacketState);
        }
        let packet = self.seal_owned_packet(payload)?;
        let entry = self
            .owned_obligations
            .entries
            .front_mut()
            .expect("validated front");
        entry.obligation = Obligation::Control {
            payload: Some(payload.to_vec()),
            packet: Some(packet.clone()),
        };
        Ok(packet)
    }

    /// Successful packet driving already committed and acknowledged the write.
    /// Only its matching front reservation can now be removed.
    pub(crate) fn complete_owned_control(
        &mut self,
        id: &ObligationId,
    ) -> Result<(), TransportError> {
        if !self.established
            || self.owned_packet.is_some()
            || self.write_buffer.is_pending()
            || !self.owned_obligations.front().is_some_and(|entry| {
                entry.id == *id
                    && matches!(
                        entry.obligation,
                        Obligation::Control {
                            payload: Some(_),
                            packet: Some(_)
                        }
                    )
            })
        {
            return Err(TransportError::OwnedPacketState);
        }
        self.owned_obligations.pop_after_successful_write();
        Ok(())
    }

    fn seal_owned_packet(&mut self, payload: &[u8]) -> Result<OwnedPacketId, TransportError> {
        if !self.established {
            return Err(TransportError::NotEstablished);
        }
        if self.owned_packet.is_some()
            || self.write_buffer.is_pending()
            || self.pending_transport_reply.is_some()
        {
            return Err(TransportError::OwnedPacketState);
        }
        if payload.is_empty() || matches!(payload[0], 20 | 21 | 30..=49) {
            return Err(TransportError::InvalidMessage);
        }
        let sequence = self.sequence.outbound_sequence();
        if sequence == u32::MAX {
            return Err(SequenceError::CounterExhausted.into());
        }
        let protector = self
            .write_protector
            .as_mut()
            .ok_or(TransportError::NotEstablished)?;
        if let Err(error) = self
            .write_buffer
            .prepare(protector, sequence, payload, None)
        {
            return Err(self.fail_protected_write(error));
        }
        let id = OwnedPacketId(Arc::new(()));
        self.owned_packet = Some(id.clone());
        Ok(id)
    }

    /// Continues the exact ciphertext associated with `id`.
    ///
    /// `WouldBlock` leaves the packet active. Completion commits its sequence
    /// exactly once and invalidates the identifier. A different or stale
    /// identifier has no effect. Other write failures disable protected I/O.
    ///
    /// # Errors
    ///
    /// Returns a state error for an invalid identifier or an I/O, protection,
    /// or sequence error when the packet cannot be completed.
    pub fn drive_owned_packet(&mut self, id: &OwnedPacketId) -> Result<(), TransportError> {
        if !self
            .owned_packet
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(&active.0, &id.0))
        {
            return Err(TransportError::OwnedPacketState);
        }
        match self.write_buffer.flush(&mut self.stream) {
            Ok(()) => {}
            Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(TransportError::Io(error));
            }
            Err(error) => return Err(self.fail_protected_write(error)),
        }
        let sequence = self.sequence.outbound_sequence();
        let committed = match self.sequence.commit_outbound() {
            Ok(committed) => committed,
            Err(error) => return Err(self.fail_protected_write(error.into())),
        };
        if committed != sequence {
            return Err(self.fail_protected_write(TransportError::InvalidMessage));
        }
        if let Err(error) = self.write_buffer.acknowledge(sequence) {
            return Err(self.fail_protected_write(error));
        }
        self.owned_packet = None;
        Ok(())
    }

    /// Reads at most one packet while the identified outbound packet is owned.
    ///
    /// Only authenticated transports may use this method. An inbound ping
    /// retains a pong behind the owned packet; further inbound packets may be
    /// consumed while the bounded obligation queue has room. A peer `SSH_MSG_KEXINIT` is
    /// authenticated and retained as [`OwnedInbound::PeerKexInitRetained`]:
    /// its sequence number is committed once, the owned packet can still be
    /// driven to completion, and the rekey itself waits for
    /// [`Self::advance_retained_peer_rekey`] at a safe boundary. Extension
    /// messages and rekey messages other than KEXINIT still terminally disable
    /// protected I/O.
    ///
    /// # Errors
    ///
    /// Returns a state error for an invalid owner or full obligation FIFO, an I/O
    /// error on incomplete input, or a terminal protocol/protection error.
    pub fn read_while_owned(&mut self, id: &OwnedPacketId) -> Result<OwnedInbound, TransportError> {
        if !self.owns_packet(id)
            || self.pending_transport_reply.is_some()
            || !self.can_admit_owned_read()
        {
            return Err(TransportError::OwnedPacketState);
        }
        self.read_owned_step()
    }

    pub(crate) fn owns_packet(&self, id: &OwnedPacketId) -> bool {
        self.owned_packet
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(&active.0, &id.0))
    }

    /// Reads one authenticated packet for the channel driver without an
    /// outbound owner. The channel driver retains any resulting obligation.
    pub(crate) fn read_idle_owned(&mut self) -> Result<OwnedInbound, TransportError> {
        if !self.established
            || !self.authenticated
            || self.owned_packet.is_some()
            || self.write_buffer.is_pending()
            || self.pending_transport_reply.is_some()
            || !self.can_admit_owned_read()
        {
            return Err(TransportError::OwnedPacketState);
        }
        self.read_owned_step()
    }

    /// Starts or advances the rekey for a retained peer KEXINIT by one bounded
    /// step.
    ///
    /// The retained KEXINIT was authenticated and its inbound sequence number
    /// was committed when it arrived. The first call sends the local KEXINIT
    /// under the old keys and observes the retained proposal without
    /// committing its sequence a second time. Later calls advance one rekey
    /// packet or one pending rekey write at a time, so a nonblocking caller can
    /// apply its own step budget. The original session identifier remains the
    /// NEWKEYS derivation input.
    ///
    /// The caller must have finished every owned packet and queued reply; an
    /// active one returns [`TransportError::OwnedPacketState`]. Unsupported
    /// proposals, malformed or out-of-order rekey packets, and protection
    /// failures fail closed and disable protected I/O. A `WouldBlock` keeps the
    /// retained proposal and the active rekey state for a retry.
    ///
    /// Returns `Ok(true)` when a rekey was started or advanced and `Ok(false)`
    /// when neither a retained KEXINIT nor an active rekey exists.
    ///
    /// # Errors
    ///
    /// Returns a state, I/O, negotiation, KEX, host-key, sequence, or
    /// protection error. A non-`WouldBlock` failure is terminal.
    pub fn advance_retained_peer_rekey(&mut self) -> Result<bool, TransportError> {
        if self.owned_packet.is_some() || !self.owned_obligations.is_empty() {
            return Err(TransportError::OwnedPacketState);
        }
        if !self.established {
            return Err(TransportError::NotEstablished);
        }
        if self.retained_peer_kexinit.is_some() {
            if self
                .rekey
                .as_ref()
                .is_some_and(|state| state.peer_kexinit.is_some())
            {
                self.retained_peer_kexinit = None;
                return Err(self.fail_protected_write(TransportError::UnexpectedMessage));
            }
            if let Err(error) = self.begin_retained_peer_rekey() {
                let error: TransportError = error.into();
                if matches!(&error, TransportError::Io(io) if io.kind() == io::ErrorKind::WouldBlock)
                {
                    return Err(error);
                }
                // The peer has already sent KEXINIT and expects the exchange.
                // No nonretryable start failure may leave protected I/O usable.
                return Err(self.fail_protected_write(error));
            }
            let Some(payload) = self.retained_peer_kexinit.take() else {
                return Err(self.fail_protected_write(TransportError::InvalidMessage));
            };
            if let Err(error) = self.accept_retained_peer_kexinit(&payload) {
                return Err(self.fail_protected_write(error));
            }
            return Ok(true);
        }
        if self.rekey.is_some() {
            self.advance_retained_rekey()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) fn deferred_pong_read_id(&self) -> Option<OwnedPacketId> {
        self.pong_write_id.clone()
    }

    pub(crate) fn owns_deferred_pong(&self, id: &OwnedPacketId) -> bool {
        self.pong_write_id
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(&active.0, &id.0))
    }

    pub(crate) fn read_while_deferred_pong(
        &mut self,
        id: &OwnedPacketId,
    ) -> Result<OwnedInbound, TransportError> {
        if self.owned_packet.is_some()
            || !self.deferred_owned_pong
            || self.owned_obligations.is_empty()
            || !self.can_admit_owned_read()
            || !self.owns_deferred_pong(id)
        {
            return Err(TransportError::OwnedPacketState);
        }
        self.read_owned_step()
    }

    pub(crate) fn can_admit_owned_read(&self) -> bool {
        self.owned_read_reserved || self.owned_obligations.len() < OBLIGATION_CAPACITY
    }

    fn read_owned_step(&mut self) -> Result<OwnedInbound, TransportError> {
        if !self.authenticated {
            return Err(TransportError::InvalidMessage);
        }
        if self.rekey_active() {
            return Err(TransportError::OwnedPacketState);
        }
        // Retained in-flight packets were already opened, authenticated, and
        // sequence-committed when they arrived before the peer's KEXINIT, so
        // they are delivered in arrival order before any fresh stream read,
        // exactly as `read_payload` delivers them.
        if let Some(payload) = self.take_rekey_in_flight() {
            return Ok(OwnedInbound::Payload(payload));
        }
        // Continuation uses the original reservation, not a second slot.
        self.owned_read_reserved = true;
        let (payload, _sequence) = match self.read_protected_packet() {
            Ok(packet) => packet,
            Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                if self.read_buffer.filled == 0 {
                    self.owned_read_reserved = false;
                }
                return Err(TransportError::Io(error));
            }
            Err(error) => return Err(self.fail_protected_write(error)),
        };
        self.owned_read_reserved = false;
        let Some(message) = payload.first().copied() else {
            return Err(self.fail_protected_write(TransportError::InvalidMessage));
        };
        if message == crate::msg::kexinit::SSH_MSG_KEXINIT {
            match KexInit::decode(&payload) {
                Ok(kexinit) if kexinit.reserved == 0 => {}
                _ => return Err(self.fail_protected_write(TransportError::UnexpectedMessage)),
            }
            if let Err(error) = self.sequence.commit_inbound() {
                return Err(self.fail_protected_write(error.into()));
            }
            self.ext_info = ExtensionState::Complete;
            self.retained_peer_kexinit = Some(payload);
            return Ok(OwnedInbound::PeerKexInitRetained);
        }
        if matches!(message, 21 | 30..=49) || message == neotales_ssh::ext_info::SSH_MSG_EXT_INFO {
            return Err(self.fail_protected_write(TransportError::UnexpectedMessage));
        }
        let pong = if message == neotales_ssh::keepalive::SSH_MSG_PING {
            match neotales_ssh::keepalive::TransportPing::decode(&payload) {
                Ok(neotales_ssh::keepalive::TransportPing::Ping(data)) => {
                    match neotales_ssh::keepalive::TransportPing::Pong(data).encode() {
                        Ok(pong) => Some(pong),
                        Err(error) => return Err(self.fail_protected_write(error.into())),
                    }
                }
                _ => return Err(self.fail_protected_write(TransportError::InvalidMessage)),
            }
        } else {
            None
        };
        if let Err(error) = self.sequence.commit_inbound() {
            return Err(self.fail_protected_write(error.into()));
        }
        self.ext_info = ExtensionState::Complete;
        if let Some(pong) = pong {
            if self.owned_obligations.push(Obligation::Pong(pong)).is_err() {
                return Err(self.fail_protected_write(TransportError::OwnedPacketState));
            }
            self.deferred_owned_pong = true;
            Ok(OwnedInbound::PongDeferred)
        } else {
            Ok(OwnedInbound::Payload(payload))
        }
    }

    /// Writes a pong deferred by [`Self::read_while_owned`].
    ///
    /// The owned packet must finish first. If a peer KEXINIT was retained while
    /// this exact PONG was partially written, the PONG may still finish before
    /// the rekey starts; no new payload is accepted. Retry this same operation
    /// after `WouldBlock`; a fatal write disables protected I/O.
    ///
    /// # Errors
    ///
    /// Returns a state error if no deferred pong is ready or the owner is still
    /// active, or a transport error if the pong cannot be written.
    pub fn drive_deferred_pong(&mut self) -> Result<(), TransportError> {
        if self.owned_packet.is_some() || !self.established {
            return Err(TransportError::OwnedPacketState);
        }
        if self.rekey.is_some() || self.sequence.rekey_active() {
            return Err(TransportError::RekeyInProgress);
        }
        let Some(ObligationEntry {
            obligation: Obligation::Pong(reply),
            ..
        }) = self.owned_obligations.front()
        else {
            return Err(TransportError::OwnedPacketState);
        };
        let sequence = self.sequence.outbound_sequence();
        let protector = self
            .write_protector
            .as_mut()
            .ok_or(TransportError::NotEstablished)?;
        let result = write_protected_packet_buffered(
            &mut self.stream,
            &mut self.write_buffer,
            protector,
            sequence,
            reply,
            None,
        );
        match result {
            Ok(_) => {}
            Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                self.pong_write_id
                    .get_or_insert_with(|| OwnedPacketId(Arc::new(())));
                return Err(TransportError::Io(error));
            }
            Err(error) => return Err(self.fail_protected_write(error)),
        }
        match self.sequence.commit_outbound() {
            Ok(committed) if committed == sequence => {}
            Ok(_) => return Err(self.fail_protected_write(TransportError::InvalidMessage)),
            Err(error) => return Err(self.fail_protected_write(error.into())),
        }
        if let Err(error) = self.write_buffer.acknowledge(sequence) {
            return Err(self.fail_protected_write(error));
        }
        self.owned_obligations.pop_after_successful_write();
        self.pong_write_id = None;
        self.deferred_owned_pong = self
            .owned_obligations
            .entries
            .iter()
            .any(|entry| matches!(entry.obligation, Obligation::Pong(_)));
        Ok(())
    }

    /// Writes one protected payload and commits its outbound sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotEstablished`] before NEWKEYS, protection or
    /// framing errors for an invalid payload, and an I/O error if the complete
    /// packet cannot be written. Returns [`TransportError::OwnedPacketState`]
    /// while an owned packet or its deferred pong is active; drive the owned
    /// packet and then [`Self::drive_deferred_pong`], or discard the transport.
    /// The sequence number is committed only after the whole protected packet
    /// is written.
    pub fn write_payload(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if self.owned_packet.is_some() || self.deferred_owned_pong {
            return Err(TransportError::OwnedPacketState);
        }
        self.write_payload_inner(payload)
    }

    fn write_payload_inner(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        self.write_payload_inner_with_retained(payload, true)
    }

    /// Completes one exact already-owned PONG before a retained rekey starts.
    ///
    /// `reject_retained` is false only for [`Self::drive_deferred_pong`], which
    /// already holds the exact PONG. An active rekey still refuses the write.
    fn write_payload_inner_with_retained(
        &mut self,
        payload: &[u8],
        reject_retained: bool,
    ) -> Result<(), TransportError> {
        if self.rekey.is_some()
            || self.sequence.rekey_active()
            || (reject_retained && self.retained_peer_kexinit.is_some())
        {
            return Err(TransportError::RekeyInProgress);
        }
        let sequence = match self.write_protected_packet(payload) {
            Ok(sequence) => sequence,
            Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(TransportError::Io(error));
            }
            Err(error) => return Err(self.fail_protected_write(error)),
        };
        let committed = match self.sequence.commit_outbound() {
            Ok(committed) => committed,
            Err(error) => return Err(self.fail_protected_write(error.into())),
        };
        if committed != sequence {
            return Err(self.fail_protected_write(TransportError::InvalidMessage));
        }
        if let Err(error) = self.write_buffer.acknowledge(sequence) {
            return Err(self.fail_protected_write(error));
        }
        Ok(())
    }

    /// Opens and returns one protected payload.
    ///
    /// Authentication and padding validation complete before a sequence number
    /// is committed or plaintext is returned.
    ///
    /// A peer KEXINIT has two distinct nonblocking paths:
    ///
    /// * When this call consumes the KEXINIT itself, it starts the peer rekey
    ///   immediately. A `WouldBlock` may occur while writing the local KEXINIT,
    ///   KEX method, or NEWKEYS, or while reading a later rekey packet; this
    ///   call returns that I/O error with the rekey active. A retry of
    ///   `read_payload` returns [`TransportError::RekeyInProgress`]; finish
    ///   with [`ClientTransport::advance_rekey`] one bounded step at a time,
    ///   then retry `read_payload` for the next application payload.
    /// * When an owned read retained the KEXINIT, this call did not consume it.
    ///   The retained advance reports [`TransportError::OwnedPacketState`]
    ///   while an owned packet or deferred PONG is still active. Finish the
    ///   owned packet first; then, only if [`Self::read_while_owned`] actually
    ///   deferred a PONG, call [`Self::drive_deferred_pong`]. Calling that
    ///   method when no PONG is owed also returns `OwnedPacketState`. After
    ///   both conditions are clear, use
    ///   [`ClientTransport::advance_retained_peer_rekey`]. Do not call
    ///   [`ClientTransport::advance_rekey`], which refuses a retained
    ///   proposal.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotEstablished`] before NEWKEYS and a typed
    /// framing, protection, I/O, sequence, or rekey error for an invalid
    /// packet. Returns [`TransportError::OwnedPacketState`] while an owned
    /// packet is active; drive it with its identifier or discard the transport.
    /// Returns [`TransportError::RekeyInProgress`] while a rekey is active,
    /// including a retained peer proposal.
    ///
    /// After the owner completes, every PONG deferred by [`Self::read_while_owned`]
    /// is written in FIFO order before the next read, only when no rekey is active;
    /// `WouldBlock` preserves the active front and all successors for retry
    /// without consuming another packet. A retained peer KEXINIT makes this
    /// method return `RekeyInProgress` before that write. In that case, if a
    /// PONG is owed, drive it first; otherwise skip `drive_deferred_pong` and
    /// advance the retained proposal.
    pub fn read_payload(&mut self) -> Result<Vec<u8>, TransportError> {
        match self.read_payload_inner(false)? {
            Some(payload) => Ok(payload),
            // The looping form never returns `None`; this only keeps the
            // shared core total.
            None => Err(TransportError::InvalidMessage),
        }
    }

    /// Reads at most one SSH packet, for a caller that multiplexes this
    /// transport with other I/O sources.
    ///
    /// One retained in-flight packet is popped without touching the stream,
    /// or exactly one packet is read from it. A packet the transport handles
    /// itself — a `SSH_MSG_PING` (answered with its PONG before returning)
    /// or an `SSH_MSG_EXT_INFO` in its window — is consumed and reported as
    /// `Ok(None)` instead of looping into a second read. Any other
    /// authenticated payload is returned as `Ok(Some(payload))` with its
    /// sequence number committed exactly once.
    ///
    /// A step that reads an inbound `SSH_MSG_KEXINIT` completes the whole
    /// peer-initiated exchange (this side's KEXINIT and method reply, then
    /// both NEWKEYS boundaries) before returning `Ok(None)`, so the caller
    /// is never handed back mid-rekey with `write_payload` unavailable.
    /// Only the exchange's own packets are consumed: reading stops at the
    /// exchange boundary and the application packet behind it is left for
    /// the next call. If a nonblocking stream would block part-way through
    /// the exchange, the error propagates instead and the exchange stays
    /// active for the next call.
    ///
    /// While a rekey is already active on entry (one this side began, or
    /// one whose completion blocked), one call advances that rekey by one
    /// bounded step and returns `Ok(None)`; call again to continue it.
    /// Retained in-flight packets are delivered, in arrival order, only
    /// once no rekey is active.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::read_payload`], except that an
    /// active rekey is advanced one step rather than refused while a step
    /// can be taken.
    pub fn read_payload_step(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        self.read_payload_inner(true)
    }

    fn read_payload_inner(
        &mut self,
        single_packet: bool,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        if self.owned_packet.is_some() {
            return Err(TransportError::OwnedPacketState);
        }
        if self.rekey_active() {
            if !single_packet {
                return Err(TransportError::RekeyInProgress);
            }
            // One bounded rekey step: writing any PONG deferred behind the
            // owned packet that retained the peer proposal comes first, then
            // exactly one rekey packet (or the retained-proposal start) is
            // consumed. No application packet is read in this call.
            while self.deferred_owned_pong {
                self.drive_deferred_pong()?;
            }
            let progressed = if self.retained_peer_kexinit.is_some() {
                self.advance_retained_peer_rekey()?
            } else {
                self.advance_rekey().map_err(TransportError::from)?
            };
            if progressed {
                return Ok(None);
            }
            return Err(TransportError::RekeyInProgress);
        }
        // The owned path can retain several replies. Never start a legacy
        // read between them: a later PING could otherwise be consumed while
        // its write is still forbidden by an older deferred PONG.
        while self.deferred_owned_pong {
            self.drive_deferred_pong()?;
        }
        if let Some(payload) = self.take_rekey_in_flight() {
            return Ok(Some(payload));
        }
        loop {
            if let Some(reply) = self.pending_transport_reply.take()
                && let Err(error) = self.write_payload(&reply)
            {
                if self.established {
                    self.pending_transport_reply = Some(reply);
                }
                return Err(error);
            }
            if let Some(payload) = self.take_rekey_in_flight() {
                return Ok(Some(payload));
            }
            let (payload, sequence) = self.read_protected_packet()?;
            if payload.first() == Some(&neotales_ssh::keepalive::SSH_MSG_PING) {
                let ping = match neotales_ssh::keepalive::TransportPing::decode(&payload) {
                    Ok(ping) => ping,
                    Err(error) => return Err(self.fail_protected_write(error.into())),
                };
                let neotales_ssh::keepalive::TransportPing::Ping(data) = ping else {
                    return Err(self.fail_protected_write(TransportError::InvalidMessage));
                };
                self.sequence.commit_inbound()?;
                if self.authenticated {
                    self.pending_transport_reply =
                        Some(neotales_ssh::keepalive::TransportPing::Pong(data).encode()?);
                }
                if single_packet {
                    // Answer the ping now and stop: looping would consume a
                    // second packet in the same step. On a write failure the
                    // reply stays queued for the next call, which flushes it
                    // before reading.
                    if let Some(reply) = self.pending_transport_reply.take()
                        && let Err(error) = self.write_payload(&reply)
                    {
                        if self.established {
                            self.pending_transport_reply = Some(reply);
                        }
                        return Err(error);
                    }
                    return Ok(None);
                }
                continue;
            }
            if payload.first() == Some(&neotales_ssh::ext_info::SSH_MSG_EXT_INFO) {
                if let Err(error) = self.accept_ext_info(&payload) {
                    return Err(self.fail_protected_write(error));
                }
                self.sequence.commit_inbound()?;
                if single_packet {
                    return Ok(None);
                }
                continue;
            }
            if payload.first() == Some(&crate::msg::kexinit::SSH_MSG_KEXINIT) {
                // A rekey closes the RFC 8308 extension window: a server's
                // extensions are tied to the first NEWKEYS and to the
                // authentication boundary that is now behind us.
                self.ext_info = ExtensionState::Complete;
                self.dispatch_peer_rekey(&payload, sequence)?;
                // Complete the peer-initiated exchange before reporting this
                // step. Returning `Ok(None)` with the exchange still open
                // would hand the caller back while `write_payload` refuses
                // application data, so a multiplexing caller polling another
                // I/O source (a TCP tunnel) between steps could read bytes
                // it then cannot send. Driving to completion here consumes
                // only this exchange's own packets — never the application
                // packet behind it — so the ping/ignorable single-packet
                // guarantee above is unchanged. A `WouldBlock` part-way
                // propagates as an error with the exchange still active;
                // only a completed exchange reports `Ok(None)`.
                while self.rekey.is_some() {
                    self.advance_rekey()?;
                }
                if single_packet {
                    return Ok(None);
                }
                continue;
            }
            self.sequence.commit_inbound()?;
            return Ok(Some(payload));
        }
    }

    /// Parses an RFC 8308 `SSH_MSG_EXT_INFO` from an allowed opportunity.
    ///
    /// The second message replaces the first, as the RFC requires. The window
    /// is closed by authentication, by a rekey, or by accepting the two
    /// permitted messages.
    fn accept_ext_info(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if self.authenticated
            || !matches!(self.ext_info, ExtensionState::Awaiting)
            || self.ext_info_received >= MAX_EXT_INFO_OPPORTUNITIES
        {
            return Err(TransportError::UnexpectedMessage);
        }
        let info = neotales_ssh::ext_info::ExtInfo::decode(payload)?;
        self.server_sig_algs = info.server_sig_algs().map(<[String]>::to_vec);
        self.ext_info_received = self.ext_info_received.saturating_add(1);
        if self.ext_info_received >= MAX_EXT_INFO_OPPORTUNITIES {
            self.ext_info = ExtensionState::Complete;
        }
        Ok(())
    }

    /// Writes one protected packet without committing its sequence number.
    ///
    /// This is used by the post-establishment rekey state machine so it can
    /// record the rekey observation at the exact packet boundary before the
    /// normal sequence commit. The current protector is intentionally retained
    /// until the caller changes it with [`PacketProtector::rekey`].
    pub(crate) fn write_protected_packet(&mut self, payload: &[u8]) -> Result<u32, TransportError> {
        self.write_protected_packet_inner(payload, None)
    }

    pub(crate) fn write_protected_rekey_packet(
        &mut self,
        payload: &[u8],
        message_type: u8,
    ) -> Result<u32, TransportError> {
        self.write_protected_packet_inner(payload, Some(message_type))
    }

    fn write_protected_packet_inner(
        &mut self,
        payload: &[u8],
        message_type: Option<u8>,
    ) -> Result<u32, TransportError> {
        if !self.established {
            return Err(TransportError::NotEstablished);
        }
        if payload.is_empty() {
            return Err(TransportError::InvalidMessage);
        }
        let sequence = self.sequence.outbound_sequence();
        let protector = self
            .write_protector
            .as_mut()
            .ok_or(TransportError::NotEstablished)?;
        write_protected_packet_buffered(
            &mut self.stream,
            &mut self.write_buffer,
            protector,
            sequence,
            payload,
            message_type,
        )
    }

    /// Reads and authenticates one protected packet without committing its
    /// sequence number.
    ///
    /// The returned sequence number is the one used to authenticate the packet;
    /// the caller must observe and commit it exactly once after accepting the
    /// protocol message.
    pub(crate) fn read_protected_packet(&mut self) -> Result<(Vec<u8>, u32), TransportError> {
        if !self.established {
            return Err(TransportError::NotEstablished);
        }
        let protector = self
            .read_protector
            .as_mut()
            .ok_or(TransportError::NotEstablished)?;
        let sequence = self.sequence.inbound_sequence();
        if sequence == u32::MAX {
            return Err(SequenceError::CounterExhausted.into());
        }
        let result = read_protected_packet_buffered(
            &mut self.stream,
            &mut self.read_buffer,
            protector,
            sequence,
        );
        let payload = match result {
            Ok(payload) => payload,
            Err(error) if matches!(error, TransportError::Io(_) | TransportError::Truncated) => {
                return Err(error);
            }
            Err(error) => return Err(self.fail_protected_write(error)),
        };
        Ok((payload, sequence))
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
    /// [`Self::read_payload`] separately, or use the owned-packet API
    /// ([`Self::start_owned_packet`], [`Self::drive_owned_packet`], and
    /// [`Self::read_while_owned`]) so the send and the receive keep independent
    /// progress.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::write_payload`] or [`Self::read_payload`].
    /// A write failure leaves nothing sent; a read failure leaves the payload
    /// sent exactly once.
    pub fn exchange_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.write_payload(payload)?;
        self.read_payload()
    }

    /// Sends an OpenSSH transport ping. No timer or automatic disconnect is started.
    ///
    /// # Errors
    /// Returns a payload bound, transport, or protection error.
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.len() > MAX_PACKET_CONTENT - 5 {
            return Err(Error::LimitExceeded.into());
        }
        self.write_payload(
            &neotales_ssh::keepalive::TransportPing::Ping(payload.to_vec()).encode()?,
        )
    }

    /// Consumes the transport and returns its underlying byte stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }

    pub(crate) fn configure_strict_kex(&mut self, strict: bool) -> Result<(), TransportError> {
        self.sequence.set_strict_kex(strict)?;
        Ok(())
    }

    pub(crate) fn configure_rekey_proposal(&mut self, proposal: KexInit) {
        self.rekey_proposal = Some(proposal);
    }

    pub(crate) fn configure_initial_algorithm(&mut self, algorithm: String) {
        self.initial_algorithm = Some(algorithm);
    }

    pub(crate) fn write_handshake_packet(
        &mut self,
        payload: &[u8],
        expected_type: u8,
    ) -> Result<(), TransportError> {
        if self.established || payload.first() != Some(&expected_type) {
            return Err(TransportError::UnexpectedMessage);
        }
        self.sequence.classify_outbound(expected_type)?;
        ensure_can_commit(&self.sequence, Direction::Outbound)?;
        let padding = random_unprotected_padding(payload.len())?;
        let packet = build_packet(payload, PLAIN_PACKET_BLOCK_SIZE, |target| {
            target.copy_from_slice(&padding);
        })?;
        self.stream.write_all(&packet)?;
        self.stream.flush()?;
        self.sequence.observe_outbound(expected_type)?;
        self.sequence.commit_outbound()?;
        Ok(())
    }

    pub(crate) fn receive_handshake_packet(
        &mut self,
    ) -> Result<PendingHandshakePacket, TransportError> {
        loop {
            let payload = read_unprotected_packet(&mut self.stream)?;
            let message_type = payload
                .first()
                .copied()
                .ok_or(TransportError::InvalidMessage)?;
            match self.sequence.classify_inbound(message_type)? {
                crate::sequence::PacketDisposition::Ignorable => {
                    ensure_can_commit(&self.sequence, Direction::Inbound)?;
                    self.sequence.observe_inbound(message_type)?;
                    self.sequence.commit_inbound()?;
                }
                crate::sequence::PacketDisposition::Disconnect => {
                    return Err(TransportError::PeerDisconnected);
                }
                _ => {
                    return Ok(PendingHandshakePacket {
                        payload,
                        message_type,
                    });
                }
            }
        }
    }

    pub(crate) fn accept_handshake_packet(
        &mut self,
        packet: &PendingHandshakePacket,
        expected_type: u8,
        guessed_kexinit: Option<bool>,
    ) -> Result<(), TransportError> {
        if self.established || packet.message_type != expected_type {
            return Err(TransportError::UnexpectedMessage);
        }
        ensure_can_commit(&self.sequence, Direction::Inbound)?;
        match guessed_kexinit {
            Some(guessed) => {
                self.sequence.observe_kexinit(Direction::Inbound, guessed)?;
            }
            None => {
                self.sequence.observe_inbound(expected_type)?;
            }
        }
        self.sequence.commit_inbound()?;
        Ok(())
    }

    pub(crate) fn discard_guessed_handshake_packet(
        &mut self,
        _packet: &PendingHandshakePacket,
    ) -> Result<(), TransportError> {
        if self.established {
            return Err(TransportError::UnexpectedMessage);
        }
        ensure_can_commit(&self.sequence, Direction::Inbound)?;
        self.sequence.commit_inbound()?;
        Ok(())
    }

    pub(crate) fn finish_handshake(
        &mut self,
        session_id: Vec<u8>,
        verified_host_key: VerifiedServerHostKey,
        write_protector: PacketProtector,
        read_protector: PacketProtector,
    ) -> Result<(), TransportError> {
        self.sequence.complete_initial_kex()?;
        self.session_id = session_id;
        self.verified_host_key = verified_host_key.legacy;
        self.verified_server_host_key = Some(verified_host_key);
        self.write_protector = Some(write_protector);
        self.read_protector = Some(read_protector);
        self.established = true;
        Ok(())
    }

    fn fail_protected_write(&mut self, error: TransportError) -> TransportError {
        self.owned_packet = None;
        self.deferred_owned_pong = false;
        self.pending_transport_reply = None;
        self.owned_obligations.clear();
        self.owned_read_reserved = false;
        self.pong_write_id = None;
        self.write_buffer.abort();
        self.read_buffer.clear();
        self.read_protector = None;
        self.write_protector = None;
        self.rekey = None;
        self.retained_peer_kexinit = None;
        self.rekey_in_flight.clear();
        self.established = false;
        error
    }
}

pub(crate) struct PendingHandshakePacket {
    pub(crate) payload: Vec<u8>,
    message_type: u8,
}

fn ensure_can_commit(state: &SequenceState, direction: Direction) -> Result<(), TransportError> {
    if state.sequence(direction) == u32::MAX {
        return Err(SequenceError::CounterExhausted.into());
    }
    Ok(())
}

pub(crate) fn write_identification(
    stream: &mut impl Write,
    version: &str,
) -> Result<(), TransportError> {
    let length = version
        .len()
        .checked_add(2)
        .ok_or(TransportError::Identification(
            IdentificationError::LineTooLong,
        ))?;
    if version.is_empty()
        || length > MAX_IDENTIFICATION_LINE
        || !version.is_ascii()
        || version
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        return Err(TransportError::Identification(
            IdentificationError::InvalidVersion,
        ));
    }
    stream.write_all(version.as_bytes())?;
    stream.write_all(b"\r\n")?;
    Ok(())
}

/// Validates one identification line with its terminator already stripped.
fn accepted_version(version: &[u8]) -> Result<String, TransportError> {
    let version = std::str::from_utf8(version)
        .map_err(|_error| TransportError::Identification(IdentificationError::InvalidVersion))?;
    if !version.is_ascii() || version.bytes().any(|byte| byte == 0) {
        return Err(TransportError::Identification(
            IdentificationError::InvalidVersion,
        ));
    }
    Ok(version.to_owned())
}

pub(crate) fn read_peer_identification(stream: &mut impl Read) -> Result<String, TransportError> {
    let mut line = Vec::new();
    let mut pre_banner_bytes = 0_usize;

    loop {
        let byte = match read_byte(stream) {
            Ok(byte) => byte,
            Err(TransportError::Truncated) if line.is_empty() => {
                return Err(TransportError::Identification(
                    IdentificationError::MissingVersion,
                ));
            }
            Err(error) => return Err(error),
        };
        let is_version_candidate = line.first() == VERSION_PREFIX.first();
        if !line.is_empty() && !is_version_candidate {
            let projected = pre_banner_bytes
                .checked_add(line.len())
                .and_then(|length| length.checked_add(1))
                .ok_or(TransportError::Identification(
                    IdentificationError::PreBannerTooLong,
                ))?;
            if projected > MAX_PRE_BANNER_BYTES {
                return Err(TransportError::Identification(
                    IdentificationError::PreBannerTooLong,
                ));
            }
        }

        // RFC 4253 section 5.1 compatibility: an `SSH-1.99-` line may end
        // with a bare LF. A strict `SSH-2.0-` line still requires CRLF.
        let compatible_lf = byte == b'\n' && line.starts_with(COMPATIBLE_VERSION_PREFIX);
        if line.len() >= MAX_IDENTIFICATION_LINE - 2 && byte != b'\r' && !compatible_lf {
            return Err(TransportError::Identification(
                IdentificationError::LineTooLong,
            ));
        }
        line.push(byte);
        if line.first() != VERSION_PREFIX.first() {
            let projected =
                pre_banner_bytes
                    .checked_add(line.len())
                    .ok_or(TransportError::Identification(
                        IdentificationError::PreBannerTooLong,
                    ))?;
            if projected > MAX_PRE_BANNER_BYTES {
                return Err(TransportError::Identification(
                    IdentificationError::PreBannerTooLong,
                ));
            }
        }

        if byte == b'\n' && line.starts_with(COMPATIBLE_VERSION_PREFIX) {
            let version =
                line.get(..line.len().saturating_sub(1))
                    .ok_or(TransportError::Identification(
                        IdentificationError::InvalidVersion,
                    ))?;
            return accepted_version(version);
        }
        if byte != b'\r' {
            if line.len() >= MAX_IDENTIFICATION_LINE {
                return Err(TransportError::Identification(
                    IdentificationError::LineTooLong,
                ));
            }
            continue;
        }

        let terminator = read_byte(stream)?;
        if terminator != b'\n' {
            return Err(TransportError::Identification(
                IdentificationError::LineTooLong,
            ));
        }
        line.push(terminator);

        if line.starts_with(VERSION_PREFIX) || line.starts_with(COMPATIBLE_VERSION_PREFIX) {
            let version =
                line.get(..line.len().saturating_sub(2))
                    .ok_or(TransportError::Identification(
                        IdentificationError::InvalidVersion,
                    ))?;
            return accepted_version(version);
        }
        if line.starts_with(SSH_LINE_PREFIX) {
            return Err(TransportError::Identification(
                IdentificationError::InvalidVersion,
            ));
        }

        pre_banner_bytes =
            pre_banner_bytes
                .checked_add(line.len())
                .ok_or(TransportError::Identification(
                    IdentificationError::PreBannerTooLong,
                ))?;
        if pre_banner_bytes > MAX_PRE_BANNER_BYTES {
            return Err(TransportError::Identification(
                IdentificationError::PreBannerTooLong,
            ));
        }
        line.clear();
    }
}

fn read_byte(stream: &mut impl Read) -> Result<u8, TransportError> {
    let mut byte = [0_u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Err(TransportError::Truncated),
            Ok(_) => return Ok(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
}

pub(crate) fn read_unprotected_packet(stream: &mut impl Read) -> Result<Vec<u8>, TransportError> {
    let mut encoded = vec![0_u8; 4];
    read_exact(stream, &mut encoded, 4)?;
    let packet_length = packet_length(&encoded)?;
    let total_length = packet_length.checked_add(4).ok_or(Error::LimitExceeded)?;
    encoded.resize(total_length, 0);
    read_exact(stream, &mut encoded[4..], total_length.saturating_sub(4))?;
    let packet = decode_packet(&encoded, PLAIN_PACKET_BLOCK_SIZE)?;
    Ok(packet.payload)
}

pub(crate) fn read_protected_packet(
    stream: &mut impl Read,
    suite: PacketSuite,
) -> Result<Vec<u8>, TransportError> {
    // AEAD/ETM lengths are clear, independent of the cipher block size.
    // Reading an AES-sized prefix rejects a valid minimum-sized 3DES packet.
    let mut packet = vec![0; 4];
    read_exact(stream, &mut packet, 4)?;
    let total_length = protected_packet_wire_length(suite, &packet)?;
    packet.resize(total_length, 0);
    read_exact(stream, &mut packet[4..], total_length - 4)?;
    Ok(packet)
}

pub(crate) fn validate_chacha_packet_length(
    alignment: PacketAlignment,
    packet_length: usize,
) -> Result<(usize, usize), PacketProtectionError> {
    if packet_length < 5 {
        return Err(PacketProtectionError::InvalidPacket);
    }
    let maximum_packet_length = MAX_PACKET_CONTENT
        .checked_add(1)
        .ok_or(PacketProtectionError::LimitExceeded)?;
    if packet_length > maximum_packet_length {
        return Err(PacketProtectionError::LimitExceeded);
    }
    alignment.validate_packet_length(packet_length)?;
    let clear_length = packet_length
        .checked_add(4)
        .ok_or(PacketProtectionError::LimitExceeded)?;
    let total_length = clear_length
        .checked_add(CHACHA_TAG_LENGTH)
        .ok_or(PacketProtectionError::LimitExceeded)?;
    Ok((clear_length, total_length))
}

pub(crate) fn read_chacha_payload(
    stream: &mut impl Read,
    protector: &mut PacketProtector,
    sequence_number: u32,
) -> Result<Vec<u8>, TransportError> {
    let mut encrypted_length = [0_u8; 4];
    read_exact(stream, &mut encrypted_length, 4)?;
    let packet_length =
        usize::try_from(protector.decrypt_length(sequence_number, &encrypted_length)?)
            .map_err(|_error| PacketProtectionError::LimitExceeded)?;
    let (_clear_length, total_length) = validate_chacha_packet_length(
        PacketAlignment::for_suite(protector.suite()),
        packet_length,
    )?;
    let mut packet = Vec::with_capacity(total_length);
    packet.extend_from_slice(&encrypted_length);
    packet.resize(total_length, 0);
    read_exact(
        stream,
        packet
            .get_mut(4..)
            .ok_or(PacketProtectionError::InvalidPacket)?,
        total_length - 4,
    )?;
    Ok(protector.open(sequence_number, &packet)?)
}

pub(crate) fn read_eam_payload(
    stream: &mut impl Read,
    protector: &mut PacketProtector,
    sequence_number: u32,
) -> Result<Vec<u8>, TransportError> {
    let prefix = protector.suite().length_probe_size();
    let mut packet = vec![0; prefix];
    read_exact(stream, &mut packet, prefix)?;
    let length = usize::try_from(protector.decrypt_length(sequence_number, &packet)?)
        .map_err(|_| PacketProtectionError::LimitExceeded)?;
    let total = validate_eam_packet_length(protector.suite(), length)?;
    packet.resize(total, 0);
    read_exact(stream, &mut packet[prefix..], total - prefix)?;
    Ok(protector.open(sequence_number, &packet)?)
}

fn packet_length(prefix: &[u8]) -> Result<usize, TransportError> {
    let length_bytes: [u8; 4] = prefix
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(TransportError::Truncated)?;
    let packet_length =
        usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_error| Error::LimitExceeded)?;
    let content_length = packet_length.checked_sub(1).ok_or(Error::InvalidPacket)?;
    if content_length > MAX_PACKET_CONTENT {
        return Err(Error::LimitExceeded.into());
    }
    Ok(packet_length)
}

fn read_exact(
    stream: &mut impl Read,
    target: &mut [u8],
    expected_length: usize,
) -> Result<(), TransportError> {
    if target.len() != expected_length {
        return Err(TransportError::InvalidMessage);
    }
    let mut read = 0_usize;
    while read < target.len() {
        match stream.read(&mut target[read..]) {
            Ok(0) => return Err(TransportError::Truncated),
            Ok(count) => {
                read = read
                    .checked_add(count)
                    .ok_or(TransportError::InvalidMessage)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn tag_length(suite: PacketSuite) -> usize {
    match suite.integrity_name() {
        Some("hmac-sha1" | "hmac-sha1-etm@openssh.com") => 20,
        None => GCM_TAG_LENGTH,
        Some(name) if name.contains("sha2-512") => SHA512_KEY_LENGTH,
        Some(_) => SHA256_KEY_LENGTH,
    }
}

pub(crate) fn random_unprotected_padding(payload_length: usize) -> Result<Vec<u8>, TransportError> {
    random_padding_of(PacketAlignment::UNPROTECTED, payload_length)
}

pub(crate) fn random_padding(
    payload_length: usize,
    suite: PacketSuite,
) -> Result<Vec<u8>, TransportError> {
    random_padding_of(PacketAlignment::for_suite(suite), payload_length)
}

fn random_padding_of(
    alignment: PacketAlignment,
    payload_length: usize,
) -> Result<Vec<u8>, TransportError> {
    let length = alignment.padding_length(payload_length)?;
    let mut padding = vec![0_u8; length];
    getrandom::fill(&mut padding).map_err(|_error| TransportError::EntropyFailure)?;
    Ok(padding)
}
