//! Bounded SSH transport compression primitives.
//!
//! Compression is applied to the SSH packet payload before packet framing and
//! removed after authenticated packet opening. The implementation uses the
//! pure-Rust `miniz_oxide` backend selected by this crate's `flate2` feature.
//!
//! The `flate2` dependency, the zlib stream types and the zlib name variants
//! below are compiled only with the `compression` feature. Without it,
//! [`CompressionAlgorithm`] still exists and still spells [`COMPRESSION_NONE`],
//! so the packet-protection API keeps one shape, [`CompressionAlgorithm::from_name`]
//! recognises the zlib names and reports them as not compiled in, and no default
//! proposal mentions compression in either configuration.

use std::fmt;
#[cfg(feature = "compression")]
use std::io::Write;

#[cfg(feature = "compression")]
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
#[cfg(feature = "compression")]
use zeroize::Zeroizing;

use neotales_ssh::MAX_PACKET_CONTENT;

use crate::cipher::{AlignmentError, PacketAlignment};

/// The SSH compression name that performs no compression.
pub const COMPRESSION_NONE: &str = "none";
/// The RFC 4253 immediate zlib compression name.
pub const COMPRESSION_ZLIB: &str = "zlib";
/// The OpenSSH zlib compression name.
pub const COMPRESSION_ZLIB_OPENSSH: &str = "zlib@openssh.com";

/// Maximum compressed or decompressed payload accepted by this module.
pub const MAX_COMPRESSED_PAYLOAD: usize = MAX_PACKET_CONTENT;

/// A bounded compression error with no payload bytes attached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CompressionError {
    /// The input or output exceeded the SSH payload limit.
    LimitExceeded,
    /// The compressed stream was malformed or had trailing data.
    InvalidStream,
    /// The local compressor failed.
    CompressionFailed,
}

impl fmt::Display for CompressionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LimitExceeded => "SSH compressed payload exceeds the configured limit",
            Self::InvalidStream => "SSH compressed payload is malformed",
            Self::CompressionFailed => "SSH compression operation failed",
        })
    }
}

impl std::error::Error for CompressionError {}

/// The internal packet compression mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CompressionAlgorithm {
    /// No compression.
    None,
    /// OpenSSH zlib compression. Only present with the `compression` feature.
    #[cfg(feature = "compression")]
    Zlib,
    /// RFC 4253 zlib compression, active from NEWKEYS, including authentication.
    /// Only present with the `compression` feature.
    #[cfg(feature = "compression")]
    ImmediateZlib,
}

impl CompressionAlgorithm {
    /// Parses a negotiated compression name.
    ///
    /// Without the `compression` feature the two zlib names are recognised but
    /// return `None`, so a caller learns that compression is not compiled in
    /// rather than getting a mode it cannot run.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            COMPRESSION_NONE => Some(Self::None),
            #[cfg(feature = "compression")]
            COMPRESSION_ZLIB_OPENSSH => Some(Self::Zlib),
            #[cfg(feature = "compression")]
            COMPRESSION_ZLIB => Some(Self::ImmediateZlib),
            _ => None,
        }
    }

    /// Returns the negotiated compression name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => COMPRESSION_NONE,
            #[cfg(feature = "compression")]
            Self::Zlib => COMPRESSION_ZLIB_OPENSSH,
            #[cfg(feature = "compression")]
            Self::ImmediateZlib => COMPRESSION_ZLIB,
        }
    }
}

/// One outbound SSH zlib context, retained until NEWKEYS.
///
/// Only present with the `compression` feature.
#[cfg(feature = "compression")]
pub struct CompressionStream(ZlibEncoder<Vec<u8>>);

#[cfg(feature = "compression")]
impl fmt::Debug for CompressionStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompressionStream")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "compression")]
impl Default for CompressionStream {
    fn default() -> Self {
        Self(ZlibEncoder::new(Vec::new(), Compression::default()))
    }
}

#[cfg(feature = "compression")]
impl CompressionStream {
    /// Compresses a packet with a sync flush, never finishing the stream.
    ///
    /// # Errors
    /// Rejects oversized payloads or encoder failures. Discard the context on error.
    pub fn compress(&mut self, payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
        if payload.len() > MAX_COMPRESSED_PAYLOAD {
            return Err(CompressionError::LimitExceeded);
        }
        self.0
            .write_all(payload)
            .map_err(|_| CompressionError::CompressionFailed)?;
        self.0
            .flush()
            .map_err(|_| CompressionError::CompressionFailed)?;
        let output = Zeroizing::new(std::mem::take(self.0.get_mut()));
        if output.len() > MAX_COMPRESSED_PAYLOAD {
            return Err(CompressionError::LimitExceeded);
        }
        let mut output = output;
        Ok(std::mem::take(&mut *output))
    }
}

/// One inbound SSH zlib context, retained until NEWKEYS.
///
/// Only present with the `compression` feature.
#[cfg(feature = "compression")]
pub struct DecompressionStream(Decompress);

#[cfg(feature = "compression")]
impl fmt::Debug for DecompressionStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecompressionStream")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "compression")]
impl Default for DecompressionStream {
    fn default() -> Self {
        Self(Decompress::new(true))
    }
}

#[cfg(feature = "compression")]
impl DecompressionStream {
    /// Inflates one packet without requiring a stream-end marker.
    ///
    /// # Errors
    /// Rejects invalid streams and bounds each packet's output. Discard on error.
    pub fn decompress(&mut self, payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
        if payload.is_empty() {
            return Err(CompressionError::InvalidStream);
        }
        if payload.len() > MAX_COMPRESSED_PAYLOAD {
            return Err(CompressionError::LimitExceeded);
        }
        let mut output = Zeroizing::new(Vec::new());
        let mut chunk = Zeroizing::new([0; 8192]);
        let mut offset = 0;
        loop {
            let before_in = self.0.total_in();
            let before_out = self.0.total_out();
            let status = self
                .0
                .decompress(&payload[offset..], chunk.as_mut(), FlushDecompress::Sync)
                .map_err(|_| CompressionError::InvalidStream)?;
            let consumed = usize::try_from(self.0.total_in() - before_in)
                .map_err(|_| CompressionError::InvalidStream)?;
            let produced = usize::try_from(self.0.total_out() - before_out)
                .map_err(|_| CompressionError::InvalidStream)?;
            offset += consumed;
            if output.len() + produced > MAX_COMPRESSED_PAYLOAD {
                return Err(CompressionError::LimitExceeded);
            }
            output.extend_from_slice(&chunk[..produced]);
            if status == Status::StreamEnd {
                return Err(CompressionError::InvalidStream);
            }
            if offset == payload.len() && produced < chunk.len() {
                return Ok(std::mem::take(&mut *output));
            }
            if consumed == 0 && produced == 0 {
                return Err(CompressionError::InvalidStream);
            }
        }
    }
}

/// Compresses a standalone, finished zlib stream (not an SSH packet stream).
///
/// # Errors
///
/// Returns [`CompressionError`] for an oversized payload or a local encoder
/// failure.
#[cfg(feature = "compression")]
pub fn compress_payload(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    if payload.len() > MAX_COMPRESSED_PAYLOAD {
        return Err(CompressionError::LimitExceeded);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(payload)
        .map_err(|_error| CompressionError::CompressionFailed)?;
    let compressed = encoder
        .finish()
        .map_err(|_error| CompressionError::CompressionFailed)?;
    if compressed.len() > MAX_COMPRESSED_PAYLOAD {
        return Err(CompressionError::LimitExceeded);
    }
    Ok(compressed)
}

/// Decompresses a standalone, finished zlib stream (not an SSH packet stream).
///
/// # Errors
///
/// Returns [`CompressionError`] for an oversized, malformed, truncated, or
/// trailing-data stream.
#[cfg(feature = "compression")]
pub fn decompress_payload(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    if payload.is_empty() || payload.len() > MAX_COMPRESSED_PAYLOAD {
        return Err(if payload.is_empty() {
            CompressionError::InvalidStream
        } else {
            CompressionError::LimitExceeded
        });
    }

    let mut output = Vec::new();
    output
        .try_reserve(payload.len().min(8 * 1_024))
        .map_err(|_error| CompressionError::LimitExceeded)?;
    let mut decompressor = Decompress::new(true);
    let mut chunk = [0_u8; 8 * 1_024];
    let mut offset = 0_usize;

    loop {
        let before_in = decompressor.total_in();
        let before_out = decompressor.total_out();
        // Inflate incrementally. `Finish` with a fixed output buffer would ask
        // for the end of the stream while the buffer is still smaller than the
        // payload, so a large but well-formed payload could fail; `None` lets
        // the loop grow `output` until the stream reports `StreamEnd`.
        let status = decompressor
            .decompress(&payload[offset..], &mut chunk, FlushDecompress::None)
            .map_err(|_error| CompressionError::InvalidStream)?;
        let consumed = usize::try_from(decompressor.total_in() - before_in)
            .map_err(|_error| CompressionError::InvalidStream)?;
        let produced = usize::try_from(decompressor.total_out() - before_out)
            .map_err(|_error| CompressionError::InvalidStream)?;
        offset = offset
            .checked_add(consumed)
            .filter(|offset| *offset <= payload.len())
            .ok_or(CompressionError::InvalidStream)?;
        if output.len().saturating_add(produced) > MAX_COMPRESSED_PAYLOAD {
            return Err(CompressionError::LimitExceeded);
        }
        output.extend_from_slice(&chunk[..produced]);
        if status == Status::StreamEnd {
            // The finished stream must consume every input byte; trailing data
            // is a malformed payload rather than a second stream.
            if offset != payload.len() {
                return Err(CompressionError::InvalidStream);
            }
            return Ok(output);
        }
        if consumed == 0 && produced == 0 {
            // No progress and no end marker: a truncated or malformed stream.
            return Err(CompressionError::InvalidStream);
        }
    }
}

/// Creates alignment padding for a compressed payload from a byte pattern.
///
/// `block_size` and `header_length` are the two halves of the protected
/// packet's framing contract, and the arithmetic that turns them into a padding
/// length lives in one place so this function and the packet layer cannot
/// disagree. `header_length` is `1` when the four-byte `packet_length` field is
/// authenticated but not encrypted — the AEAD and encrypt-then-MAC cases — and
/// `5` when it is encrypted along with the payload.
///
/// # Errors
///
/// Returns [`CompressionError`] for an empty pattern, an unsupported block size
/// or header length, or an unrepresentable padding length.
pub fn padding_for_payload(
    payload_length: usize,
    pattern: &[u8],
    block_size: usize,
    header_length: usize,
) -> Result<Vec<u8>, CompressionError> {
    if !matches!(block_size, 8 | 16) || !matches!(header_length, 1 | 5) {
        return Err(CompressionError::CompressionFailed);
    }
    let alignment = PacketAlignment::new(block_size, header_length == 1);
    alignment
        .padding_pattern(payload_length, pattern)
        .map_err(|error| match error {
            AlignmentError::EmptyPattern => CompressionError::CompressionFailed,
            AlignmentError::LengthOverflow | AlignmentError::InvalidAlignment => {
                CompressionError::LimitExceeded
            }
        })
}
