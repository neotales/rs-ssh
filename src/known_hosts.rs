//! OpenSSH `known_hosts` parsing, matching, and line writing.
//!
//! The matcher is intentionally small and fail-closed.  It understands the
//! OpenSSH host-token conventions used by this crate, wildcard host patterns,
//! salted `|1|` host entries, and the two markers that affect host-key
//! decisions.  Certificate validation is outside this module: a
//! certificate-authority result means that the offered blob exactly matched a
//! stored CA entry, not that a certificate was verified.
//!
//! # Decision table
//!
//! [`KnownHosts::check`] (and the free function [`check`]) classifies an offered
//! host, port, and key blob. The first applicable row below wins.
//!
//! | Rank | Condition | [`KnownHostsStatus`] |
//! | ---: | --- | --- |
//! | 1 | A `@revoked` entry matches the host and the offered blob exactly | `Revoked` |
//! | 2 | A plain entry matches the host and the offered blob exactly | `Trusted` |
//! | 3 | A `@cert-authority` entry matches the host and the offered blob exactly | `CertificateAuthority` |
//! | 4 | A plain entry matches the host, whatever the blob | `Changed` |
//! | 5 | Nothing above applies | `NotFound` |
//!
//! `Revoked` outranks every other row, so a revoked key is never accepted.
//! `CertificateAuthority` is not trust for a raw host key: it only reports that
//! the offered blob equals a stored CA entry. Never treat it as `Trusted`.
//!
//! A key matches an entry only when the whole blob is byte-identical *and* the
//! algorithm named inside the blob equals the algorithm written on the line.
//!
//! ## Host patterns
//!
//! - A line's host field is a comma-separated list. The line matches when at
//!   least one positive pattern matches and no negated (`!pattern`) pattern
//!   matches. Negation therefore excludes that one line only; it never
//!   suppresses another line's positive match.
//! - Plain patterns match ASCII case-insensitively, mirroring OpenSSH's
//!   `match_hostname`. `*` matches any run of characters (including none) and
//!   `?` matches exactly one character.
//! - A `|1|salt|digest` hashed entry matches when the HMAC-SHA1 of the exact
//!   host token bytes under `salt` equals `digest`. Hashed entries compare the
//!   bytes as supplied, without case folding, so a caller must hash the same
//!   spelling that will later be checked.
//! - Hosts use the bare name on port 22 and `[host]:port` otherwise; see
//!   [`format_host_token`] and [`try_host_token`].
//! - With the `hashed-known-hosts` feature disabled, parsing a document that
//!   contains a `|1|` token fails with
//!   [`KnownHostsError::UnsupportedHashedHost`], and so does appending one. A
//!   lookup never reports "not found" for an entry it could not evaluate.
//!
//! # Input limits
//!
//! [`KnownHosts::parse`] and [`KnownHosts::from_path`] enforce the documented
//! defaults in [`KnownHostsLimits`] — [`DEFAULT_MAX_KNOWN_HOSTS_BYTES`],
//! [`DEFAULT_MAX_KNOWN_HOSTS_ENTRIES`], and [`DEFAULT_MAX_PATTERNS_PER_LINE`] —
//! and fail closed with [`KnownHostsError::LimitExceeded`].
//! [`KnownHosts::parse_with_limits`] and [`KnownHosts::from_path_with_limits`]
//! accept an explicit override. [`KnownHosts::from_path`] reads at most one
//! byte past the configured byte limit, so an oversized file is refused without
//! being loaded whole.

#![allow(clippy::doc_markdown, dead_code)]
// The crate root still carries a temporary module-level `allow` for these
// pedantic lints. This module satisfies them, so it opts back in here.
#![warn(clippy::missing_errors_doc, clippy::must_use_candidate)]

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::str::FromStr;

#[cfg(feature = "hashed-known-hosts")]
use hmac::{Hmac, KeyInit, Mac};
use sha2::Digest;

/// The prefix used by OpenSSH's version-one hashed host entries.
pub const HASHED_HOST_PREFIX: &str = "|1|";

/// The number of bytes in an OpenSSH version-one host-hash salt.
pub const HASHED_HOST_SALT_LENGTH: usize = 20;

/// The prefix used by OpenSSH SHA-256 public-key fingerprints.
pub const SHA256_FINGERPRINT_PREFIX: &str = "SHA256:";

/// The marker for an explicitly revoked key.
pub const REVOKED_MARKER: &str = "@revoked";

/// The marker for a trusted certificate-authority key.
pub const CERTIFICATE_AUTHORITY_MARKER: &str = "@cert-authority";

/// The default maximum known-hosts document size, in bytes (4 MiB).
///
/// [`KnownHosts::parse`] and [`KnownHosts::from_path`] reject a larger document
/// with [`KnownHostsError::LimitExceeded`]; pass [`KnownHostsLimits`] through
/// [`KnownHosts::parse_with_limits`] or [`KnownHosts::from_path_with_limits`] to
/// override it.
pub const DEFAULT_MAX_KNOWN_HOSTS_BYTES: usize = 4 * 1024 * 1024;

/// The default maximum number of entries in one known-hosts document.
///
/// Comment and blank lines do not count. Exceeding it is
/// [`KnownHostsError::LimitExceeded`].
pub const DEFAULT_MAX_KNOWN_HOSTS_ENTRIES: usize = 32_768;

/// The default maximum number of comma-separated host patterns on one line.
///
/// Exceeding it is [`KnownHostsError::LimitExceeded`].
pub const DEFAULT_MAX_PATTERNS_PER_LINE: usize = 256;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
#[cfg(feature = "hashed-known-hosts")]
const HMAC_SHA1_OUTPUT_LENGTH: usize = 20;

/// A parsing, formatting, or writing error produced by this module.
///
/// Error values intentionally do not contain line contents, key bytes, or
/// other attacker-controlled payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KnownHostsError {
    /// A non-comment line did not contain the required fields.
    MalformedLine,
    /// A line used a marker other than `@revoked` or `@cert-authority`.
    UnsupportedMarker,
    /// A standard-base64 token was malformed or non-canonical.
    InvalidBase64,
    /// A `|1|` host token was malformed or had an invalid salt or MAC.
    InvalidHashedHost,
    /// A `|1|` host token was read, but this build has no `hashed-known-hosts`
    /// feature, so HMAC-SHA1 host matching is not compiled in.
    ///
    /// This is deliberately an error rather than a silent "not found": a caller
    /// that thinks it checked a hashed entry must not be told the host is
    /// absent when the answer is that the check never ran.
    UnsupportedHashedHost,
    /// A host pattern or host list was empty or malformed.
    InvalidHostPattern,
    /// A host argument was empty or contained a delimiter or whitespace.
    InvalidHost,
    /// A port was outside the valid TCP port range.
    InvalidPort,
    /// A key blob did not begin with a usable SSH string algorithm field.
    InvalidKeyBlob,
    /// A caller-supplied host-hash salt was not exactly 20 bytes.
    InvalidHashSaltLength,
    /// The operating system did not provide random bytes.
    EntropyFailure,
    /// A known-hosts document exceeded a configured [`KnownHostsLimits`] bound:
    /// its byte length, its entry count, or its patterns on one line.
    LimitExceeded,
    /// A file read through [`KnownHosts::from_path`] was not valid UTF-8.
    InvalidUtf8,
    /// An output file operation failed.
    Io(std::io::ErrorKind),
}

impl fmt::Display for KnownHostsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedLine => formatter.write_str("known_hosts line is malformed"),
            Self::UnsupportedMarker => formatter.write_str("known_hosts marker is unsupported"),
            Self::InvalidBase64 => formatter.write_str("known_hosts contains invalid base64"),
            Self::InvalidHashedHost => formatter.write_str("known_hosts hashed host is invalid"),
            Self::UnsupportedHashedHost => {
                formatter.write_str("known_hosts hashed host support is not compiled in")
            }
            Self::InvalidHostPattern => formatter.write_str("known_hosts host pattern is invalid"),
            Self::InvalidHost => formatter.write_str("known_hosts host is invalid"),
            Self::InvalidPort => formatter.write_str("known_hosts port is invalid"),
            Self::InvalidKeyBlob => formatter.write_str("SSH public-key blob is invalid"),
            Self::InvalidHashSaltLength => {
                formatter.write_str("known_hosts hash salt must be 20 bytes")
            }
            Self::EntropyFailure => formatter.write_str("known_hosts entropy source failed"),
            Self::LimitExceeded => {
                formatter.write_str("known_hosts input exceeds a configured limit")
            }
            Self::InvalidUtf8 => formatter.write_str("known_hosts file is not valid UTF-8"),
            Self::Io(_) => formatter.write_str("known_hosts output operation failed"),
        }
    }
}

impl std::error::Error for KnownHostsError {}

/// The result of looking up an offered key in a known-hosts file.
///
/// `CertificateAuthority` is deliberately distinct from `Trusted`: this
/// module does not verify certificates and never turns a CA match into trust
/// for a raw host key. See the module-level decision table for precedence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KnownHostsStatus {
    /// An explicitly matching key is revoked.
    Revoked,
    /// A plain entry exactly matches the offered host key.
    Trusted,
    /// A plain entry matches the host but not the offered key.
    Changed,
    /// A certificate-authority entry exactly matches the offered blob.
    CertificateAuthority,
    /// No applicable entry matched the offered host and key.
    NotFound,
}

impl KnownHostsStatus {
    /// A compatibility name for [`KnownHostsStatus::NotFound`].
    #[allow(non_upper_case_globals)]
    pub const Unknown: Self = Self::NotFound;

    /// A compatibility name for [`KnownHostsStatus::CertificateAuthority`].
    #[allow(non_upper_case_globals)]
    pub const CertAuthority: Self = Self::CertificateAuthority;

    /// Returns whether this status represents an acceptable plain host key.
    #[must_use]
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

/// The optional marker written at the beginning of a known-hosts line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KnownHostsMarker {
    /// Write an ordinary, unmarked host-key entry.
    None,
    /// Write an `@revoked` entry.
    Revoked,
    /// Write an `@cert-authority` entry.
    CertificateAuthority,
}

impl KnownHostsMarker {
    /// A compatibility name for [`KnownHostsMarker::None`].
    #[allow(non_upper_case_globals)]
    pub const Plain: Self = Self::None;

    /// A compatibility name for [`KnownHostsMarker::CertificateAuthority`].
    #[allow(non_upper_case_globals)]
    pub const CertAuthority: Self = Self::CertificateAuthority;

    /// Returns the wire spelling of the marker, if it has one.
    #[must_use]
    pub const fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Revoked => Some(REVOKED_MARKER),
            Self::CertificateAuthority => Some(CERTIFICATE_AUTHORITY_MARKER),
        }
    }
}

/// One explicit line to write through [`append`] or [`format_append_entry`].
///
/// `host_patterns` contains individual patterns; the writer joins them with
/// commas.  When `hash_hosts` is true, every pattern must be a concrete host
/// token and is replaced with a freshly salted OpenSSH `|1|` token.
///
/// `Debug` prints the marker, the hashing flag, the pattern count, and the key
/// length.  It never prints the patterns or the key bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct AppendEntry {
    /// The individual host names or patterns to write.
    pub host_patterns: Vec<String>,
    /// The complete SSH public-key blob to encode on the line.
    pub key_blob: Vec<u8>,
    /// The optional OpenSSH marker.
    pub marker: KnownHostsMarker,
    /// Whether concrete host patterns should be emitted as `|1|` hashes.
    pub hash_hosts: bool,
}

impl fmt::Debug for AppendEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppendEntry")
            .field("marker", &self.marker)
            .field("hash_hosts", &self.hash_hosts)
            .field("host_patterns", &self.host_patterns.len())
            .field("key_blob_len", &self.key_blob.len())
            .finish()
    }
}

impl AppendEntry {
    /// Creates an append description from individual host patterns.
    ///
    /// # Errors
    ///
    /// Returns [`KnownHostsError::InvalidHostPattern`] when no patterns are
    /// supplied.  Pattern syntax and hashing constraints are checked when the
    /// entry is formatted.
    pub fn new<I, S>(
        host_patterns: I,
        key_blob: &[u8],
        marker: KnownHostsMarker,
        hash_hosts: bool,
    ) -> Result<Self, KnownHostsError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let host_patterns = host_patterns
            .into_iter()
            .map(|pattern| pattern.as_ref().to_owned())
            .collect::<Vec<_>>();
        if host_patterns.is_empty() {
            return Err(KnownHostsError::InvalidHostPattern);
        }
        Ok(Self {
            host_patterns,
            key_blob: key_blob.to_vec(),
            marker,
            hash_hosts,
        })
    }

    /// Creates an unmarked entry for one concrete host token.
    ///
    /// # Errors
    ///
    /// Returns an error when `host` is empty.
    pub fn plain(host: &str, key_blob: &[u8]) -> Result<Self, KnownHostsError> {
        validate_host(host)?;
        Self::new([host], key_blob, KnownHostsMarker::None, false)
    }

    /// Creates an unmarked entry that will be emitted with a random host hash.
    ///
    /// # Errors
    ///
    /// Returns an error when `host` is empty, and
    /// [`KnownHostsError::UnsupportedHashedHost`] when this build has no
    /// `hashed-known-hosts` feature, because no hash could be written.
    pub fn hashed(host: &str, key_blob: &[u8]) -> Result<Self, KnownHostsError> {
        validate_host(host)?;
        #[cfg(not(feature = "hashed-known-hosts"))]
        {
            let _ = key_blob;
            Err(KnownHostsError::UnsupportedHashedHost)
        }
        #[cfg(feature = "hashed-known-hosts")]
        Self::new([host], key_blob, KnownHostsMarker::None, true)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum HostPattern {
    Plain {
        negated: bool,
        pattern: String,
    },
    #[cfg(feature = "hashed-known-hosts")]
    Hashed {
        negated: bool,
        salt: [u8; HASHED_HOST_SALT_LENGTH],
        digest: [u8; HMAC_SHA1_OUTPUT_LENGTH],
    },
}

impl HostPattern {
    fn parse(token: &str) -> Result<Self, KnownHostsError> {
        if token.is_empty() {
            return Err(KnownHostsError::InvalidHostPattern);
        }

        let (negated, body) = match token.strip_prefix('!') {
            Some(body) => {
                if body.is_empty() {
                    return Err(KnownHostsError::InvalidHostPattern);
                }
                (true, body)
            }
            None => (false, token),
        };
        if body.starts_with('@') {
            return Err(KnownHostsError::UnsupportedMarker);
        }

        if body.starts_with(HASHED_HOST_PREFIX) {
            #[cfg(feature = "hashed-known-hosts")]
            {
                let encoded = body
                    .strip_prefix(HASHED_HOST_PREFIX)
                    .ok_or(KnownHostsError::InvalidHashedHost)?;
                return parse_hashed_pattern(negated, encoded);
            }
            #[cfg(not(feature = "hashed-known-hosts"))]
            {
                let _ = negated;
                return Err(KnownHostsError::UnsupportedHashedHost);
            }
        }

        Ok(Self::Plain {
            negated,
            pattern: body.to_owned(),
        })
    }

    fn matches(&self, host_token: &str) -> bool {
        match self {
            Self::Plain { pattern, .. } => wildcard_match(pattern, host_token),
            #[cfg(feature = "hashed-known-hosts")]
            Self::Hashed { salt, digest, .. } => {
                let Ok(actual) = hmac_sha1(salt, host_token.as_bytes()) else {
                    return false;
                };
                constant_time_equal(&actual, digest)
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Entry {
    marker: Option<KnownHostsMarker>,
    hosts: Vec<HostPattern>,
    algorithm: String,
    key_blob: Vec<u8>,
}

impl Entry {
    fn matches_host(&self, host_token: &str) -> bool {
        let mut has_positive_match = false;
        let mut has_negative_match = false;
        for pattern in &self.hosts {
            let matches = pattern.matches(host_token);
            if matches {
                if pattern_is_negated(pattern) {
                    has_negative_match = true;
                } else {
                    has_positive_match = true;
                }
            }
        }
        has_positive_match && !has_negative_match
    }

    fn matches_key(&self, offered_key: &[u8], offered_algorithm: Option<&[u8]>) -> bool {
        if self.key_blob != offered_key {
            return false;
        }
        let line_algorithm = first_ssh_string(&self.key_blob);
        line_algorithm.is_some_and(|value| value == self.algorithm.as_bytes())
            && offered_algorithm.is_some_and(|value| value == self.algorithm.as_bytes())
    }
}

fn pattern_is_negated(pattern: &HostPattern) -> bool {
    match pattern {
        HostPattern::Plain { negated, .. } => *negated,
        #[cfg(feature = "hashed-known-hosts")]
        HostPattern::Hashed { negated, .. } => *negated,
    }
}

/// The input bounds enforced while parsing a known-hosts document.
///
/// [`KnownHosts::parse`] and [`KnownHosts::from_path`] use [`Default`], which is
/// [`DEFAULT_MAX_KNOWN_HOSTS_BYTES`], [`DEFAULT_MAX_KNOWN_HOSTS_ENTRIES`], and
/// [`DEFAULT_MAX_PATTERNS_PER_LINE`]. Pass an explicit set through
/// [`KnownHosts::parse_with_limits`] or [`KnownHosts::from_path_with_limits`] to
/// accept larger or tighter inputs. A bound is a fail-closed ceiling: exceeding
/// it is [`KnownHostsError::LimitExceeded`], never a truncation.
///
/// There is no "unlimited" value. A caller that wants a different ceiling must
/// choose a finite number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KnownHostsLimits {
    /// The maximum accepted document size in bytes.
    pub bytes: usize,
    /// The maximum accepted number of non-comment entries.
    pub entries: usize,
    /// The maximum accepted number of comma-separated host patterns on one line.
    pub patterns_per_line: usize,
}

impl KnownHostsLimits {
    /// Creates an explicit limit set.
    #[must_use]
    pub const fn new(bytes: usize, entries: usize, patterns_per_line: usize) -> Self {
        Self {
            bytes,
            entries,
            patterns_per_line,
        }
    }
}

impl Default for KnownHostsLimits {
    fn default() -> Self {
        Self {
            bytes: DEFAULT_MAX_KNOWN_HOSTS_BYTES,
            entries: DEFAULT_MAX_KNOWN_HOSTS_ENTRIES,
            patterns_per_line: DEFAULT_MAX_PATTERNS_PER_LINE,
        }
    }
}

/// A parsed, immutable OpenSSH known-hosts file.
///
/// `Debug` prints the entry count only. It never prints host patterns or key
/// bytes, so logging a parsed file cannot leak the trust store.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct KnownHosts {
    entries: Vec<Entry>,
}

impl fmt::Debug for KnownHosts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KnownHosts")
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl KnownHosts {
    /// Parses a complete known-hosts document with the default
    /// [`KnownHostsLimits`].
    ///
    /// Empty lines and lines whose first non-whitespace character is `#` are
    /// ignored.  Any malformed non-comment line, including an unknown marker,
    /// rejects the complete document.
    ///
    /// A `|1|` hashed host token requires the `hashed-known-hosts` feature.
    /// Without it the whole document is rejected with
    /// [`KnownHostsError::UnsupportedHashedHost`], so a lookup can never mistake
    /// an unreadable entry for an absent one.
    ///
    /// # Errors
    ///
    /// Returns [`KnownHostsError`] for malformed fields, invalid base64, an
    /// invalid hashed host token, an unknown marker, a hashed host token in a
    /// build without the `hashed-known-hosts` feature, or a document that
    /// exceeds the default [`KnownHostsLimits`].
    pub fn parse(text: &str) -> Result<Self, KnownHostsError> {
        Self::parse_with_limits(text, KnownHostsLimits::default())
    }

    /// Parses a complete known-hosts document with explicit input bounds.
    ///
    /// The byte bound is checked before any line is inspected. Entry and
    /// patterns-per-line bounds are checked while the document is walked, so an
    /// over-limit document is refused without building the whole entry list.
    ///
    /// # Errors
    ///
    /// Returns everything [`Self::parse`] returns, with
    /// [`KnownHostsError::LimitExceeded`] when any supplied bound is exceeded.
    pub fn parse_with_limits(
        text: &str,
        limits: KnownHostsLimits,
    ) -> Result<Self, KnownHostsError> {
        if text.len() > limits.bytes {
            return Err(KnownHostsError::LimitExceeded);
        }
        let mut entries = Vec::new();
        for raw_line in text.split('\n') {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let fields = line.split_whitespace().collect::<Vec<_>>();
            let Some(first_field) = fields.first().copied() else {
                return Err(KnownHostsError::MalformedLine);
            };

            let (marker, host_index) = if first_field.starts_with('@') {
                let marker = match first_field {
                    REVOKED_MARKER => KnownHostsMarker::Revoked,
                    CERTIFICATE_AUTHORITY_MARKER => KnownHostsMarker::CertificateAuthority,
                    _ => return Err(KnownHostsError::UnsupportedMarker),
                };
                (Some(marker), 1)
            } else {
                (None, 0)
            };

            if fields.len() < host_index + 3 {
                return Err(KnownHostsError::MalformedLine);
            }
            for (index, field) in fields.iter().enumerate() {
                if field.starts_with('#') {
                    break;
                }
                if field.starts_with('@') && !(index == 0 && marker.is_some()) {
                    return Err(KnownHostsError::UnsupportedMarker);
                }
            }

            let host_field = fields
                .get(host_index)
                .copied()
                .ok_or(KnownHostsError::MalformedLine)?;
            let algorithm = fields
                .get(host_index + 1)
                .copied()
                .ok_or(KnownHostsError::MalformedLine)?;
            let encoded_key = fields
                .get(host_index + 2)
                .copied()
                .ok_or(KnownHostsError::MalformedLine)?;
            if algorithm.is_empty() || !algorithm.bytes().all(|byte| byte.is_ascii_graphic()) {
                return Err(KnownHostsError::InvalidKeyBlob);
            }
            let hosts = parse_host_list(host_field, limits.patterns_per_line)?;
            let key_blob = decode_base64(encoded_key)?;
            if key_blob.is_empty() {
                return Err(KnownHostsError::InvalidKeyBlob);
            }
            if entries.len() == limits.entries {
                return Err(KnownHostsError::LimitExceeded);
            }
            entries.push(Entry {
                marker,
                hosts,
                algorithm: algorithm.to_owned(),
                key_blob,
            });
        }
        Ok(Self { entries })
    }

    /// Reads and parses a known-hosts file with the default [`KnownHostsLimits`].
    ///
    /// The file is read through a bound of one byte past the configured byte
    /// limit, so a larger file is rejected with
    /// [`KnownHostsError::LimitExceeded`] without first being loaded whole.
    ///
    /// # Errors
    ///
    /// Returns [`KnownHostsError::Io`] when the file cannot be opened or read,
    /// [`KnownHostsError::InvalidUtf8`] when it is not UTF-8, and the errors of
    /// [`Self::parse_with_limits`].
    pub fn from_path<P: AsRef<Path>>(path: P) -> Result<Self, KnownHostsError> {
        Self::from_path_with_limits(path, KnownHostsLimits::default())
    }

    /// Reads and parses a known-hosts file with explicit input bounds.
    ///
    /// # Errors
    ///
    /// Returns [`KnownHostsError::Io`] when the file cannot be opened or read,
    /// [`KnownHostsError::InvalidUtf8`] when it is not UTF-8, and the errors of
    /// [`Self::parse_with_limits`], including
    /// [`KnownHostsError::LimitExceeded`].
    pub fn from_path_with_limits<P: AsRef<Path>>(
        path: P,
        limits: KnownHostsLimits,
    ) -> Result<Self, KnownHostsError> {
        let file =
            fs::File::open(path.as_ref()).map_err(|error| KnownHostsError::Io(error.kind()))?;
        let byte_bound = u64::try_from(limits.bytes).unwrap_or(u64::MAX);
        let mut bytes = Vec::new();
        file.take(byte_bound.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| KnownHostsError::Io(error.kind()))?;
        if bytes.len() > limits.bytes {
            return Err(KnownHostsError::LimitExceeded);
        }
        let text = String::from_utf8(bytes).map_err(|_error| KnownHostsError::InvalidUtf8)?;
        Self::parse_with_limits(&text, limits)
    }

    /// Checks an offered key against this file.
    ///
    /// The result follows the module-level decision table: `@revoked` first,
    /// then a plain `Trusted` match, then a `@cert-authority` match, then
    /// `Changed` for a plain host match with any other key, then `NotFound`.
    ///
    /// Invalid host arguments are treated as not found.  Use
    /// [`Self::try_check`] when malformed input must be distinguished from a
    /// normal negative lookup, and [`Self::check_certificate_authority`] when
    /// only CA entries should be consulted.
    #[must_use]
    pub fn check(&self, host: &str, port: u16, key_blob: &[u8]) -> KnownHostsStatus {
        let Ok(host_token) = try_host_token(host, port) else {
            return KnownHostsStatus::NotFound;
        };
        self.check_host_token(&host_token, key_blob)
    }

    /// Checks an already formed OpenSSH host token.
    ///
    /// The result follows the module-level decision table. A caller that needs
    /// the CA-only answer should use [`Self::check_certificate_authority`],
    /// which is not shadowed by a plain entry for the same host.
    #[must_use]
    pub fn check_host_token(&self, host_token: &str, key_blob: &[u8]) -> KnownHostsStatus {
        let offered_algorithm = first_ssh_string(key_blob);
        let mut revoked = false;
        let mut trusted = false;
        let mut plain_host_match = false;
        let mut certificate_authority = false;

        for entry in &self.entries {
            if !entry.matches_host(host_token) {
                continue;
            }
            plain_host_match |= entry.marker.is_none();
            let key_matches = entry.matches_key(key_blob, offered_algorithm);
            match entry.marker {
                Some(KnownHostsMarker::Revoked) if key_matches => revoked = true,
                None if key_matches => trusted = true,
                Some(KnownHostsMarker::CertificateAuthority) if key_matches => {
                    certificate_authority = true;
                }
                _ => {}
            }
        }

        if revoked {
            KnownHostsStatus::Revoked
        } else if trusted {
            KnownHostsStatus::Trusted
        } else if certificate_authority {
            KnownHostsStatus::CertificateAuthority
        } else if plain_host_match {
            KnownHostsStatus::Changed
        } else {
            KnownHostsStatus::NotFound
        }
    }

    /// Checks a certificate-authority blob against this file's CA markers.
    ///
    /// This is the lookup for host-certificate verification. It consults only
    /// `@revoked` and `@cert-authority` entries; plain entries are ignored
    /// entirely, so a plain line for the same host cannot mask a CA marker or
    /// turn one into `Changed`. The checks run in this order:
    ///
    /// 1. If a `@revoked` entry for the host matches `ca_key_blob` exactly, the
    ///    result is [`KnownHostsStatus::Revoked`]. Revocation always wins.
    /// 2. Otherwise, if a `@cert-authority` entry for the host matches
    ///    `ca_key_blob` exactly, the result is
    ///    [`KnownHostsStatus::CertificateAuthority`].
    /// 3. Otherwise the result is [`KnownHostsStatus::NotFound`].
    ///
    /// Host matching follows the module-level pattern rules. An invalid host or
    /// port argument is treated as not found. A returned
    /// `CertificateAuthority` says the blob is a stored CA; it never says a
    /// certificate was verified.
    #[must_use]
    pub fn check_certificate_authority(
        &self,
        host: &str,
        port: u16,
        ca_key_blob: &[u8],
    ) -> KnownHostsStatus {
        let Ok(host_token) = try_host_token(host, port) else {
            return KnownHostsStatus::NotFound;
        };
        self.check_host_token_certificate_authority(&host_token, ca_key_blob)
    }

    /// Returns whether any `@cert-authority` entry matches `(host, port)`.
    ///
    /// This uses the same host-token formation and host-pattern matching as
    /// [`Self::check_certificate_authority`], but it does not consult any key
    /// blob: a matching CA line for any stored key counts. It is read-only and
    /// says nothing about whether a particular certificate would verify. An
    /// invalid host or port argument returns `false`.
    ///
    /// Callers use this to decide whether certificate negotiation is wanted
    /// for a target at all: a pin-only host with no matching
    /// `@cert-authority` entry must not be offered certificate algorithms,
    /// or a server offering both a raw key and its certificate could
    /// negotiate the certificate and fail against the raw pin.
    #[must_use]
    pub fn has_certificate_authority(&self, host: &str, port: u16) -> bool {
        let Ok(host_token) = try_host_token(host, port) else {
            return false;
        };
        self.entries.iter().any(|entry| {
            entry.marker == Some(KnownHostsMarker::CertificateAuthority)
                && entry.matches_host(&host_token)
        })
    }

    /// Checks an already formed host token against CA markers only.
    ///
    /// This is the internal form of [`Self::check_certificate_authority`].
    fn check_host_token_certificate_authority(
        &self,
        host_token: &str,
        ca_key_blob: &[u8],
    ) -> KnownHostsStatus {
        let offered_algorithm = first_ssh_string(ca_key_blob);
        let mut revoked = false;
        let mut certificate_authority = false;

        for entry in &self.entries {
            if !entry.matches_host(host_token) || !entry.matches_key(ca_key_blob, offered_algorithm)
            {
                continue;
            }
            match entry.marker {
                Some(KnownHostsMarker::Revoked) => revoked = true,
                Some(KnownHostsMarker::CertificateAuthority) => certificate_authority = true,
                Some(KnownHostsMarker::None) | None => {}
            }
        }

        if revoked {
            KnownHostsStatus::Revoked
        } else if certificate_authority {
            KnownHostsStatus::CertificateAuthority
        } else {
            KnownHostsStatus::NotFound
        }
    }

    /// Checks an offered key and reports malformed host or key arguments.
    ///
    /// # Errors
    ///
    /// Returns [`KnownHostsError::InvalidHost`], [`KnownHostsError::InvalidPort`],
    /// or [`KnownHostsError::InvalidKeyBlob`] for malformed arguments.
    pub fn try_check(
        &self,
        host: &str,
        port: u16,
        key_blob: &[u8],
    ) -> Result<KnownHostsStatus, KnownHostsError> {
        let _host_token = try_host_token(host, port)?;
        if first_ssh_string(key_blob).is_none() {
            return Err(KnownHostsError::InvalidKeyBlob);
        }
        Ok(self.check(host, port, key_blob))
    }

    /// Returns the number of parsed entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the file contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl FromStr for KnownHosts {
    type Err = KnownHostsError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Parses a complete known-hosts document.
///
/// This is the free-function form of [`KnownHosts::parse`] and uses the default
/// [`KnownHostsLimits`].
///
/// # Errors
///
/// Returns any error documented on [`KnownHosts::parse`], including
/// [`KnownHostsError::LimitExceeded`].
pub fn parse(text: &str) -> Result<KnownHosts, KnownHostsError> {
    KnownHosts::parse(text)
}

/// Checks an offered key using a parsed known-hosts document.
///
/// This is the free-function form of [`KnownHosts::check`].
#[must_use]
pub fn check(known_hosts: &KnownHosts, host: &str, port: u16, key_blob: &[u8]) -> KnownHostsStatus {
    known_hosts.check(host, port, key_blob)
}

/// Verifies an offered key using a parsed known-hosts document.
///
/// This is a compatibility spelling of [`check`].
#[must_use]
pub fn verify(
    known_hosts: &KnownHosts,
    host: &str,
    port: u16,
    key_blob: &[u8],
) -> KnownHostsStatus {
    known_hosts.check(host, port, key_blob)
}

/// Forms the OpenSSH host token used for a connection.
///
/// Port 22 uses the hostname directly.  Every other port uses the
/// `[hostname]:port` form.  The returned value preserves the caller's case;
/// plain host patterns match ASCII case-insensitively, while `|1|` hashed
/// entries are compared on the exact bytes.
#[must_use]
pub fn format_host_token(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Validates and forms the OpenSSH host token used for a connection.
///
/// # Errors
///
/// Returns [`KnownHostsError::InvalidHost`] for an empty host or a host with
/// whitespace, a comma, or a marker prefix, and [`KnownHostsError::InvalidPort`]
/// for port zero.
pub fn try_host_token(host: &str, port: u16) -> Result<String, KnownHostsError> {
    validate_host(host)?;
    if port == 0 {
        return Err(KnownHostsError::InvalidPort);
    }
    Ok(format_host_token(host, port))
}

/// Hashes one already formed host token with a caller-supplied salt.
///
/// The salt must contain exactly 20 bytes.  The returned token uses padded
/// standard base64 for both the salt and HMAC-SHA1 result.
///
/// # Errors
///
/// Returns [`KnownHostsError::InvalidHashSaltLength`] when `salt` is not
/// exactly 20 bytes.
#[cfg(feature = "hashed-known-hosts")]
pub fn hash_host_token_with_salt(host_token: &str, salt: &[u8]) -> Result<String, KnownHostsError> {
    if salt.len() != HASHED_HOST_SALT_LENGTH {
        return Err(KnownHostsError::InvalidHashSaltLength);
    }
    let digest = hmac_sha1(salt, host_token.as_bytes())?;
    Ok(format!(
        "{HASHED_HOST_PREFIX}{}|{}",
        encode_base64(salt),
        encode_base64(&digest)
    ))
}

/// Hashes one already formed host token with a caller-supplied salt.
///
/// # Errors
///
/// Returns [`KnownHostsError::UnsupportedHashedHost`]: this build has no
/// `hashed-known-hosts` feature, so no HMAC-SHA1 is available to hash with.
#[cfg(not(feature = "hashed-known-hosts"))]
pub fn hash_host_token_with_salt(
    _host_token: &str,
    _salt: &[u8],
) -> Result<String, KnownHostsError> {
    Err(KnownHostsError::UnsupportedHashedHost)
}

/// Hashes one already formed host token with a fresh 20-byte salt.
///
/// # Errors
///
/// Returns [`KnownHostsError::EntropyFailure`] if operating-system entropy is
/// unavailable, or [`KnownHostsError::InvalidHashSaltLength`] if the internal
/// salt size invariant is violated.
#[cfg(feature = "hashed-known-hosts")]
pub fn hash_host_token(host_token: &str) -> Result<String, KnownHostsError> {
    let mut salt = [0_u8; HASHED_HOST_SALT_LENGTH];
    getrandom::fill(&mut salt).map_err(|_error| KnownHostsError::EntropyFailure)?;
    hash_host_token_with_salt(host_token, &salt)
}

/// Hashes one already formed host token with a fresh 20-byte salt.
///
/// # Errors
///
/// Returns [`KnownHostsError::UnsupportedHashedHost`]: this build has no
/// `hashed-known-hosts` feature.
#[cfg(not(feature = "hashed-known-hosts"))]
pub fn hash_host_token(_host_token: &str) -> Result<String, KnownHostsError> {
    Err(KnownHostsError::UnsupportedHashedHost)
}

/// Hashes a host and port using a fresh OpenSSH salt.
///
/// # Errors
///
/// Returns any error from [`try_host_token`] or [`hash_host_token`].
#[cfg(feature = "hashed-known-hosts")]
pub fn hash_hostname(host: &str, port: u16) -> Result<String, KnownHostsError> {
    let token = try_host_token(host, port)?;
    hash_host_token(&token)
}

/// Hashes a host and port using a fresh OpenSSH salt.
///
/// # Errors
///
/// Returns [`KnownHostsError::UnsupportedHashedHost`]: this build has no
/// `hashed-known-hosts` feature. It is an error rather than a plain string
/// because a caller that expected a `|1|` token must not be handed one it cannot
/// later match.
#[cfg(not(feature = "hashed-known-hosts"))]
pub fn hash_hostname(host: &str, port: u16) -> Result<String, KnownHostsError> {
    let _ = try_host_token(host, port)?;
    Err(KnownHostsError::UnsupportedHashedHost)
}

/// Hashes a host and port with a caller-supplied OpenSSH salt.
///
/// # Errors
///
/// Returns any error from [`try_host_token`] or
/// [`hash_host_token_with_salt`].
#[cfg(feature = "hashed-known-hosts")]
pub fn hash_hostname_with_salt(
    host: &str,
    port: u16,
    salt: &[u8],
) -> Result<String, KnownHostsError> {
    let token = try_host_token(host, port)?;
    hash_host_token_with_salt(&token, salt)
}

/// Hashes a host and port with a caller-supplied OpenSSH salt.
///
/// # Errors
///
/// Returns any error from [`try_host_token`], and
/// [`KnownHostsError::UnsupportedHashedHost`] in a build without the
/// `hashed-known-hosts` feature.
#[cfg(not(feature = "hashed-known-hosts"))]
pub fn hash_hostname_with_salt(
    host: &str,
    port: u16,
    salt: &[u8],
) -> Result<String, KnownHostsError> {
    let token = try_host_token(host, port)?;
    hash_host_token_with_salt(&token, salt)
}

/// Returns the OpenSSH SHA-256 fingerprint of a raw public-key blob.
///
/// The SHA-256 digest is encoded as unpadded standard base64 and prefixed
/// with `SHA256:`.  No padding character is emitted.
#[must_use]
pub fn fingerprint_sha256(key_blob: &[u8]) -> String {
    let digest = sha2::Sha256::digest(key_blob);
    let encoded = encode_base64(digest.as_slice());
    let unpadded = encoded.trim_end_matches('=');
    format!("{SHA256_FINGERPRINT_PREFIX}{unpadded}")
}

/// Encodes bytes as padded standard base64.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let first = match chunk.first() {
            Some(value) => *value,
            None => continue,
        };
        let second = match chunk.get(1) {
            Some(value) => *value,
            None => 0,
        };
        let third = match chunk.get(2) {
            Some(value) => *value,
            None => 0,
        };
        push_base64_character(&mut output, (first >> 2) & 0x3f);
        push_base64_character(&mut output, ((first & 0x03) << 4) | (second >> 4));
        if chunk.len() > 1 {
            push_base64_character(&mut output, ((second & 0x0f) << 2) | (third >> 6));
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            push_base64_character(&mut output, third & 0x3f);
        } else {
            output.push('=');
        }
    }
    output
}

/// Encodes bytes as unpadded standard base64.
#[must_use]
pub fn encode_base64_unpadded(bytes: &[u8]) -> String {
    encode_base64(bytes).trim_end_matches('=').to_owned()
}

/// Decodes padded standard base64.
///
/// The decoder rejects whitespace, URL-safe characters, misplaced padding,
/// invalid lengths, and non-zero discarded pad bits.
///
/// # Errors
///
/// Returns [`KnownHostsError::InvalidBase64`] for every malformed input.
pub fn decode_base64(text: &str) -> Result<Vec<u8>, KnownHostsError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(KnownHostsError::InvalidBase64);
    }

    let mut padding = 0_usize;
    while padding < bytes.len() && bytes.get(bytes.len() - 1 - padding) == Some(&b'=') {
        padding += 1;
    }
    if padding > 2 {
        return Err(KnownHostsError::InvalidBase64);
    }
    let data_len = bytes
        .len()
        .checked_sub(padding)
        .ok_or(KnownHostsError::InvalidBase64)?;
    if data_len % 4 == 1 {
        return Err(KnownHostsError::InvalidBase64);
    }
    if padding > 0
        && bytes
            .get(..data_len)
            .is_some_and(|part| part.contains(&b'='))
    {
        return Err(KnownHostsError::InvalidBase64);
    }

    let mut output = Vec::with_capacity(data_len / 4 * 3);
    let mut offset = 0_usize;
    while offset < bytes.len() {
        let first = base64_value(*bytes.get(offset).ok_or(KnownHostsError::InvalidBase64)?)?;
        let second = base64_value(
            *bytes
                .get(offset + 1)
                .ok_or(KnownHostsError::InvalidBase64)?,
        )?;
        let third_byte = bytes
            .get(offset + 2)
            .copied()
            .ok_or(KnownHostsError::InvalidBase64)?;
        let fourth_byte = bytes
            .get(offset + 3)
            .copied()
            .ok_or(KnownHostsError::InvalidBase64)?;
        let last_quartet = offset + 4 == bytes.len();
        let third_is_padding = third_byte == b'=';
        let fourth_is_padding = fourth_byte == b'=';

        if third_is_padding {
            if !last_quartet || !fourth_is_padding || padding != 2 {
                return Err(KnownHostsError::InvalidBase64);
            }
            if second & 0x0f != 0 {
                return Err(KnownHostsError::InvalidBase64);
            }
            output.push((first << 2) | (second >> 4));
        } else {
            let third = base64_value(third_byte)?;
            if fourth_is_padding {
                if !last_quartet || padding != 1 {
                    return Err(KnownHostsError::InvalidBase64);
                }
                if third & 0x03 != 0 {
                    return Err(KnownHostsError::InvalidBase64);
                }
                output.push((first << 2) | (second >> 4));
                output.push(((second & 0x0f) << 4) | (third >> 2));
            } else {
                let fourth = base64_value(fourth_byte)?;
                output.push((first << 2) | (second >> 4));
                output.push(((second & 0x0f) << 4) | (third >> 2));
                output.push(((third & 0x03) << 6) | fourth);
            }
        }
        offset += 4;
    }
    Ok(output)
}

/// Formats one newline-terminated known-hosts line.
///
/// # Errors
///
/// Returns [`KnownHostsError`] for an invalid host pattern, invalid key blob,
/// or entropy failure when `hash_hosts` is enabled.
pub fn format_append_entry(entry: &AppendEntry) -> Result<String, KnownHostsError> {
    format_append_entry_inner(entry, None)
}

/// Formats one newline-terminated known-hosts line with a fixed hash salt.
///
/// This is primarily useful for deterministic persistence and tests.  The
/// salt is used for every pattern when `entry.hash_hosts` is true.
///
/// # Errors
///
/// Returns [`KnownHostsError`] for an invalid host pattern, invalid key blob,
/// or a salt whose length is not 20 bytes.
pub fn format_append_entry_with_salt(
    entry: &AppendEntry,
    salt: &[u8],
) -> Result<String, KnownHostsError> {
    if entry.hash_hosts && salt.len() != HASHED_HOST_SALT_LENGTH {
        return Err(KnownHostsError::InvalidHashSaltLength);
    }
    format_append_entry_inner(entry, Some(salt))
}

/// Writes one newline-terminated known-hosts line to `writer`.
///
/// # Errors
///
/// Returns any formatting error or an [`KnownHostsError::Io`] error from the
/// writer.
pub fn append<W: Write>(writer: &mut W, entry: &AppendEntry) -> Result<(), KnownHostsError> {
    let line = format_append_entry(entry)?;
    write_line(writer, &line)
}

/// Writes one entry with a caller-supplied hash salt.
///
/// # Errors
///
/// Returns any formatting error, an invalid salt length, or an
/// [`KnownHostsError::Io`] error from the writer.
pub fn append_with_salt<W: Write>(
    writer: &mut W,
    entry: &AppendEntry,
    salt: &[u8],
) -> Result<(), KnownHostsError> {
    let line = format_append_entry_with_salt(entry, salt)?;
    write_line(writer, &line)
}

fn write_line<W: Write>(writer: &mut W, line: &str) -> Result<(), KnownHostsError> {
    writer
        .write_all(line.as_bytes())
        .map_err(|error| KnownHostsError::Io(error.kind()))
}

/// Writes one entry to a file, creating its parent directory when needed.
///
/// # Errors
///
/// Returns any formatting error, an entropy error while hashing, or an
/// [`KnownHostsError::Io`] error while opening or writing the file.
pub fn append_to_path<P: AsRef<Path>>(path: P, entry: &AppendEntry) -> Result<(), KnownHostsError> {
    let path = path.as_ref();
    let line = format_append_entry(entry)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|error| KnownHostsError::Io(error.kind()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| KnownHostsError::Io(error.kind()))?;
    write_line(&mut file, &line)
}

/// Writes an unmarked entry for one validated host token.
///
/// # Errors
///
/// Returns any error from [`try_host_token`] or [`append`].
pub fn append_plain<W: Write>(
    writer: &mut W,
    host: &str,
    port: u16,
    key_blob: &[u8],
) -> Result<(), KnownHostsError> {
    let token = try_host_token(host, port)?;
    let entry = AppendEntry {
        host_patterns: vec![token],
        key_blob: key_blob.to_vec(),
        marker: KnownHostsMarker::None,
        hash_hosts: false,
    };
    append(writer, &entry)
}

/// Writes an unmarked entry using a fresh salted host hash.
///
/// # Errors
///
/// Returns any error from [`try_host_token`], [`hash_host_token`], or
/// [`append`].
pub fn append_hashed<W: Write>(
    writer: &mut W,
    host: &str,
    port: u16,
    key_blob: &[u8],
) -> Result<(), KnownHostsError> {
    let token = try_host_token(host, port)?;
    let entry = AppendEntry {
        host_patterns: vec![token],
        key_blob: key_blob.to_vec(),
        marker: KnownHostsMarker::None,
        hash_hosts: true,
    };
    append(writer, &entry)
}

/// Writes an unmarked entry using a caller-supplied host-hash salt.
///
/// # Errors
///
/// Returns any error from [`try_host_token`], [`append_with_salt`], or an
/// invalid salt length.
pub fn append_hashed_with_salt<W: Write>(
    writer: &mut W,
    host: &str,
    port: u16,
    key_blob: &[u8],
    salt: &[u8],
) -> Result<(), KnownHostsError> {
    let token = try_host_token(host, port)?;
    let entry = AppendEntry {
        host_patterns: vec![token],
        key_blob: key_blob.to_vec(),
        marker: KnownHostsMarker::None,
        hash_hosts: true,
    };
    append_with_salt(writer, &entry, salt)
}

/// Writes an `@revoked` entry for one validated host token.
///
/// # Errors
///
/// Returns any error from [`try_host_token`] or [`append`].
pub fn append_revoked<W: Write>(
    writer: &mut W,
    host: &str,
    port: u16,
    key_blob: &[u8],
) -> Result<(), KnownHostsError> {
    let token = try_host_token(host, port)?;
    let entry = AppendEntry {
        host_patterns: vec![token],
        key_blob: key_blob.to_vec(),
        marker: KnownHostsMarker::Revoked,
        hash_hosts: false,
    };
    append(writer, &entry)
}

/// Writes an `@cert-authority` entry for one validated host token.
///
/// # Errors
///
/// Returns any error from [`try_host_token`] or [`append`].
pub fn append_certificate_authority<W: Write>(
    writer: &mut W,
    host: &str,
    port: u16,
    key_blob: &[u8],
) -> Result<(), KnownHostsError> {
    let token = try_host_token(host, port)?;
    let entry = AppendEntry {
        host_patterns: vec![token],
        key_blob: key_blob.to_vec(),
        marker: KnownHostsMarker::CertificateAuthority,
        hash_hosts: false,
    };
    append(writer, &entry)
}

fn format_append_entry_inner(
    entry: &AppendEntry,
    fixed_salt: Option<&[u8]>,
) -> Result<String, KnownHostsError> {
    if entry.host_patterns.is_empty() {
        return Err(KnownHostsError::InvalidHostPattern);
    }
    let algorithm = read_key_algorithm(&entry.key_blob)?;
    let mut line = String::new();
    if let Some(marker) = entry.marker.as_str() {
        line.push_str(marker);
        line.push(' ');
    }

    for (index, pattern) in entry.host_patterns.iter().enumerate() {
        if index != 0 {
            line.push(',');
        }
        if entry.hash_hosts {
            validate_hashable_pattern(pattern)?;
            let hashed = if let Some(salt) = fixed_salt {
                hash_host_token_with_salt(pattern, salt)?
            } else {
                hash_host_token(pattern)?
            };
            line.push_str(&hashed);
        } else {
            validate_append_pattern(pattern)?;
            line.push_str(pattern);
        }
    }
    line.push(' ');
    line.push_str(&algorithm);
    line.push(' ');
    line.push_str(&encode_base64(&entry.key_blob));
    line.push('\n');
    Ok(line)
}

fn validate_host(host: &str) -> Result<(), KnownHostsError> {
    if host.is_empty()
        || host.starts_with('@')
        || host.contains(',')
        || host.contains('#')
        || host.chars().any(char::is_whitespace)
    {
        return Err(KnownHostsError::InvalidHost);
    }
    Ok(())
}

fn validate_append_pattern(pattern: &str) -> Result<(), KnownHostsError> {
    if pattern.is_empty()
        || pattern.starts_with('@')
        || pattern.contains(',')
        || pattern.contains('#')
        || pattern.chars().any(char::is_whitespace)
    {
        return Err(KnownHostsError::InvalidHostPattern);
    }
    let (negated, body) = match pattern.strip_prefix('!') {
        Some(body) => (true, body),
        None => (false, pattern),
    };
    if body.is_empty() {
        return Err(KnownHostsError::InvalidHostPattern);
    }
    if body.starts_with(HASHED_HOST_PREFIX) {
        #[cfg(feature = "hashed-known-hosts")]
        {
            let encoded = body
                .strip_prefix(HASHED_HOST_PREFIX)
                .ok_or(KnownHostsError::InvalidHashedHost)?;
            parse_hashed_pattern(negated, encoded)?;
        }
        #[cfg(not(feature = "hashed-known-hosts"))]
        {
            let _ = negated;
            return Err(KnownHostsError::UnsupportedHashedHost);
        }
    }
    Ok(())
}

fn validate_hashable_pattern(pattern: &str) -> Result<(), KnownHostsError> {
    validate_append_pattern(pattern)?;
    let body = match pattern.strip_prefix('!') {
        Some(value) => value,
        None => pattern,
    };
    if pattern.starts_with('!')
        || body.is_empty()
        || body.starts_with(HASHED_HOST_PREFIX)
        || body.contains('*')
        || body.contains('?')
    {
        return Err(KnownHostsError::InvalidHostPattern);
    }
    Ok(())
}

fn parse_host_list(field: &str, max_patterns: usize) -> Result<Vec<HostPattern>, KnownHostsError> {
    if field.is_empty() {
        return Err(KnownHostsError::InvalidHostPattern);
    }
    let mut patterns = Vec::new();
    for token in field.split(',') {
        if patterns.len() == max_patterns {
            return Err(KnownHostsError::LimitExceeded);
        }
        patterns.push(HostPattern::parse(token)?);
    }
    Ok(patterns)
}

#[cfg(feature = "hashed-known-hosts")]
fn parse_hashed_pattern(negated: bool, encoded: &str) -> Result<HostPattern, KnownHostsError> {
    let mut pieces = encoded.split('|');
    let salt_text = pieces.next().ok_or(KnownHostsError::InvalidHashedHost)?;
    let digest_text = pieces.next().ok_or(KnownHostsError::InvalidHashedHost)?;
    if pieces.next().is_some() || salt_text.is_empty() || digest_text.is_empty() {
        return Err(KnownHostsError::InvalidHashedHost);
    }

    let salt_bytes =
        decode_padded_base64(salt_text).map_err(|_error| KnownHostsError::InvalidHashedHost)?;
    let digest_bytes =
        decode_padded_base64(digest_text).map_err(|_error| KnownHostsError::InvalidHashedHost)?;
    if salt_bytes.len() != HASHED_HOST_SALT_LENGTH || digest_bytes.len() != HMAC_SHA1_OUTPUT_LENGTH
    {
        return Err(KnownHostsError::InvalidHashedHost);
    }
    let salt = salt_bytes
        .try_into()
        .map_err(|_error| KnownHostsError::InvalidHashedHost)?;
    let digest = digest_bytes
        .try_into()
        .map_err(|_error| KnownHostsError::InvalidHashedHost)?;
    Ok(HostPattern::Hashed {
        negated,
        salt,
        digest,
    })
}

#[cfg(feature = "hashed-known-hosts")]
fn decode_padded_base64(text: &str) -> Result<Vec<u8>, KnownHostsError> {
    if !text.ends_with('=') {
        return Err(KnownHostsError::InvalidBase64);
    }
    decode_base64(text)
}

fn read_key_algorithm(key_blob: &[u8]) -> Result<String, KnownHostsError> {
    let algorithm = first_ssh_string(key_blob).ok_or(KnownHostsError::InvalidKeyBlob)?;
    let algorithm =
        std::str::from_utf8(algorithm).map_err(|_error| KnownHostsError::InvalidKeyBlob)?;
    if algorithm.is_empty()
        || algorithm.starts_with('@')
        || !algorithm.bytes().all(|byte| byte.is_ascii_graphic())
        || algorithm
            .bytes()
            .any(|byte| matches!(byte, b'#' | b',' | b'|'))
    {
        return Err(KnownHostsError::InvalidKeyBlob);
    }
    Ok(algorithm.to_owned())
}

fn first_ssh_string(input: &[u8]) -> Option<&[u8]> {
    let length_bytes = input.get(..4)?;
    let length = u32::from_be_bytes(length_bytes.try_into().ok()?);
    let length = usize::try_from(length).ok()?;
    let end = 4_usize.checked_add(length)?;
    input.get(4..end)
}

#[cfg(feature = "hashed-known-hosts")]
fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; HMAC_SHA1_OUTPUT_LENGTH], KnownHostsError> {
    type HmacSha1 = Hmac<sha1::Sha1>;
    let mut mac = <HmacSha1 as KeyInit>::new_from_slice(key)
        .map_err(|_error| KnownHostsError::InvalidHashSaltLength)?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut output = [0_u8; HMAC_SHA1_OUTPUT_LENGTH];
    output.copy_from_slice(bytes.as_slice());
    Ok(output)
}

#[cfg(feature = "hashed-known-hosts")]
fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

fn push_base64_character(output: &mut String, index: u8) {
    if let Some(character) = BASE64_ALPHABET.get(index as usize) {
        output.push(char::from(*character));
    }
}

fn base64_value(byte: u8) -> Result<u8, KnownHostsError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(KnownHostsError::InvalidBase64),
    }
}

/// Matches one host pattern against one host token, ASCII case-insensitively.
///
/// `*` matches any run of characters, including an empty one; `?` matches
/// exactly one character.
fn wildcard_match(pattern: &str, value: &str) -> bool {
    let pattern = pattern.chars().collect::<Vec<_>>();
    let value = value.chars().collect::<Vec<_>>();
    let mut pattern_index = 0_usize;
    let mut value_index = 0_usize;
    let mut star_index = None;
    let mut star_value_index = 0_usize;

    while value_index < value.len() {
        match pattern.get(pattern_index).copied() {
            Some('*') => {
                star_index = Some(pattern_index);
                star_value_index = value_index;
                pattern_index += 1;
            }
            Some('?') => {
                pattern_index += 1;
                value_index += 1;
            }
            Some(expected)
                if value
                    .get(value_index)
                    .copied()
                    .is_some_and(|actual| expected.eq_ignore_ascii_case(&actual)) =>
            {
                pattern_index += 1;
                value_index += 1;
            }
            _ => {
                let Some(star) = star_index else {
                    return false;
                };
                star_value_index += 1;
                value_index = star_value_index;
                pattern_index = star + 1;
            }
        }
    }
    while pattern.get(pattern_index) == Some(&'*') {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}
