//! Parser for the binary `openssh-key-v1` private-key container.
//!
//! This module handles the unencrypted container and the `bcrypt` plus
//! `aes256-ctr` encrypted container. It accepts one Ed25519, RSA, or NIST
//! P-256, P-384, or P-521 ECDSA key. With the `mldsa` feature it also accepts
//! the composite OpenSSH 10.6+ keys `ssh-mldsa44-ed25519` and
//! `ssh-mldsa87-p384`. The
//! returned private components are held in zeroizing containers so that a
//! caller can pass them to the existing signers without making another
//! unprotected copy.
//! RSA public and private component magnitudes are limited to 1024 bytes
//! (8192 bits) each, before integer conversion and validation arithmetic, and
//! the RSA modulus must be at least 2048 bits. RSA private keys pass full
//! validation, including the private exponent `d` and the CRT coefficient
//! `iqmp`. Encrypted containers run through the `neotales-x509` bcrypt KDF,
//! and a header whose bcrypt work exceeds that budget fails with a
//! work-limit error instead of reading as a wrong passphrase.

#![allow(clippy::module_name_repetitions)]

use std::fmt;

use crypto_bigint::ConcatenatingMul as _;

#[cfg(feature = "mldsa")]
use neotales_ssh::composite_hostkey::{CompositeAlgorithm, CompositePublicKey, CompositeSigner};
use neotales_ssh::ecdsa_hostkey::{
    ECDSA_P384_SECRET_SCALAR_LENGTH, ECDSA_P521_SECRET_SCALAR_LENGTH, ECDSA_SECRET_SCALAR_LENGTH,
    EcdsaP384PublicKey, EcdsaP384Signer, EcdsaP521PublicKey, EcdsaP521Signer, EcdsaSigner,
};
use neotales_ssh::{Error as WireError, Reader, Writer};
use neotales_x509::openssh_bcrypt::{self, OpenSshBcryptError};
use {
    ed25519_dalek::SigningKey,
    zeroize::{Zeroize, Zeroizing},
};

use aes::cipher::{KeyIvInit, StreamCipher};

const OPENSSH_MAGIC: &[u8; 15] = b"openssh-key-v1\0";
const CIPHER_NONE: &[u8] = b"none";
const CIPHER_AES256_CTR: &[u8] = b"aes256-ctr";
const KDF_NONE: &[u8] = b"none";
const KDF_BCRYPT: &[u8] = b"bcrypt";
const SSH_ED25519: &[u8] = b"ssh-ed25519";
const SSH_RSA: &[u8] = b"ssh-rsa";
const SSH_ECDSA_SHA2_NISTP256: &[u8] = b"ecdsa-sha2-nistp256";
const SSH_ECDSA_SHA2_NISTP384: &[u8] = b"ecdsa-sha2-nistp384";
const SSH_ECDSA_SHA2_NISTP521: &[u8] = b"ecdsa-sha2-nistp521";
#[cfg(feature = "mldsa")]
const SSH_MLDSA44_ED25519: &[u8] = b"ssh-mldsa44-ed25519";
#[cfg(feature = "mldsa")]
const SSH_MLDSA87_P384: &[u8] = b"ssh-mldsa87-p384";
#[cfg(feature = "mldsa")]
const COMPOSITE_SEED_LENGTH: usize = 32;
#[cfg(feature = "mldsa")]
const P384_SCALAR_LENGTH: usize = 48;
const ECDSA_CURVE_NISTP256: &[u8] = b"nistp256";
const ECDSA_CURVE_NISTP384: &[u8] = b"nistp384";
const ECDSA_CURVE_NISTP521: &[u8] = b"nistp521";
const ED25519_SEED_LENGTH: usize = 32;
const ED25519_PRIVATE_LENGTH: usize = 64;
const NONE_BLOCK_SIZE: usize = 8;
const AES_BLOCK_SIZE: usize = 16;
const DERIVED_KEY_LENGTH: usize = 48;
// Each RSA component is limited before any BigUint conversion or arithmetic.
// One additional wire byte may be needed for a positive mpint's sign.
const MAX_RSA_COMPONENT_BYTES: usize = 1024;
// SEC-C2: the RSA modulus must be at least 2048 bits and at most 8192 bits,
// matching the public-key boundary in `rsa_hostkey`.
const MIN_RSA_MODULUS_BITS: usize = 2048;
const MAX_RSA_MODULUS_BITS: usize = 8192;

/// A safe error produced while parsing an OpenSSH private-key file.
///
/// Error values contain no input bytes, passphrase, check integer, private
/// scalar, comment, or decrypted data.  Both formatting implementations use
/// only fixed diagnostic text.
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum OpenSshKeyError {
    /// The file did not begin with the exact OpenSSH v1 magic.
    InvalidMagic,
    /// An SSH wire field was truncated or malformed.
    Malformed,
    /// The private-key cipher is not supported.
    UnsupportedCipher,
    /// The private-key KDF is not supported.
    UnsupportedKdf,
    /// The KDF options were not valid for the selected KDF.
    InvalidKdfOptions,
    /// The file did not contain exactly one key.
    InvalidKeyCount,
    /// The private section did not have the required cipher block length.
    InvalidCipherBlockSize,
    /// The two OpenSSH check integers did not match.
    WrongPassphrase,
    /// The header asked for more bcrypt work than the KDF budget allows.
    ///
    /// This is a work-budget refusal for the untrusted import path, not a
    /// passphrase failure. The default budget is 4,096 rounds and 8,192 total
    /// bcrypt blocks.
    KdfWorkLimitExceeded,
    /// The private or public key algorithm is not supported.
    UnsupportedKeyType,
    /// An SSH public-key blob was malformed.
    InvalidPublicKey,
    /// The private-key fields were malformed.
    InvalidPrivateKey,
    /// The private scalar and public key did not identify the same key.
    PublicKeyMismatch,
    /// The OpenSSH private-key padding was malformed.
    InvalidPadding,
    /// Bytes remained after a defined OpenSSH field.
    TrailingData,
}

impl OpenSshKeyError {
    /// Compatibility spelling for [`OpenSshKeyError::Malformed`].
    #[allow(non_upper_case_globals)]
    pub const InvalidFormat: Self = Self::Malformed;

    /// Compatibility spelling for [`OpenSshKeyError::WrongPassphrase`].
    #[allow(non_upper_case_globals)]
    pub const InvalidPassphrase: Self = Self::WrongPassphrase;

    /// Compatibility spelling for [`OpenSshKeyError::PublicKeyMismatch`].
    #[allow(non_upper_case_globals)]
    pub const KeyMismatch: Self = Self::PublicKeyMismatch;

    /// Compatibility spelling for [`OpenSshKeyError::UnsupportedKeyType`].
    #[allow(non_upper_case_globals)]
    pub const UnsupportedAlgorithm: Self = Self::UnsupportedKeyType;

    const fn message(self) -> &'static str {
        match self {
            Self::InvalidMagic => "OpenSSH private-key magic is invalid",
            Self::Malformed => "OpenSSH private-key data is malformed",
            Self::UnsupportedCipher => "OpenSSH private-key cipher is unsupported",
            Self::UnsupportedKdf => "OpenSSH private-key KDF is unsupported",
            Self::InvalidKdfOptions => "OpenSSH private-key KDF options are invalid",
            Self::InvalidKeyCount => "OpenSSH private-key file must contain exactly one key",
            Self::InvalidCipherBlockSize => {
                "OpenSSH private-key section has an invalid cipher block length"
            }
            Self::WrongPassphrase => "OpenSSH private-key passphrase is incorrect",
            Self::KdfWorkLimitExceeded => "OpenSSH key KDF work limit exceeded",
            Self::UnsupportedKeyType => "OpenSSH private-key algorithm is unsupported",
            Self::InvalidPublicKey => "OpenSSH public-key blob is invalid",
            Self::InvalidPrivateKey => "OpenSSH private-key fields are invalid",
            Self::PublicKeyMismatch => "OpenSSH private and public key halves do not match",
            Self::InvalidPadding => "OpenSSH private-key padding is invalid",
            Self::TrailingData => "OpenSSH private-key data contains trailing bytes",
        }
    }
}

impl fmt::Debug for OpenSshKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl fmt::Display for OpenSshKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for OpenSshKeyError {}

/// One parsed private key from an `openssh-key-v1` file.
///
/// The `Ed25519`, `Rsa`, `Ecdsa`, `EcdsaP384`, and `EcdsaP521` variants expose
/// the exact SSH public-key blob and the raw comment bytes. RSA moduli below
/// 2048 bits are refused, and RSA private keys pass full validation of `d`
/// and the CRT coefficient
/// `iqmp`. With the `mldsa` feature the `Composite` variant carries an
/// `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384` signer. Private components
/// are zeroizing values and are redacted from this type's debug
/// representation.
#[non_exhaustive]
pub enum OpenSshPrivateKey {
    /// An Ed25519 seed and its matching SSH public-key blob.
    Ed25519 {
        /// The 32-byte Ed25519 seed.
        seed: Zeroizing<[u8; ED25519_SEED_LENGTH]>,
        /// The complete `ssh-ed25519` public-key blob.
        public_blob: Vec<u8>,
        /// The raw OpenSSH comment bytes.
        comment: Vec<u8>,
    },
    /// A NIST P-256 ECDSA secret scalar and the matching SSH public-key blob.
    Ecdsa {
        /// The 32-byte P-256 private scalar.
        secret: Zeroizing<[u8; ECDSA_SECRET_SCALAR_LENGTH]>,
        /// The complete `ecdsa-sha2-nistp256` public-key blob.
        public_blob: Vec<u8>,
        /// The raw OpenSSH comment bytes.
        comment: Vec<u8>,
    },
    /// A NIST P-384 ECDSA secret scalar and the matching SSH public-key blob.
    EcdsaP384 {
        /// The 48-byte P-384 private scalar.
        secret: Zeroizing<[u8; ECDSA_P384_SECRET_SCALAR_LENGTH]>,
        /// The complete `ecdsa-sha2-nistp384` public-key blob.
        public_blob: Vec<u8>,
        /// The raw OpenSSH comment bytes.
        comment: Vec<u8>,
    },
    /// A NIST P-521 ECDSA secret scalar and the matching SSH public-key blob.
    EcdsaP521 {
        /// The 66-byte P-521 private scalar.
        secret: Zeroizing<[u8; ECDSA_P521_SECRET_SCALAR_LENGTH]>,
        /// The complete `ecdsa-sha2-nistp521` public-key blob.
        public_blob: Vec<u8>,
        /// The raw OpenSSH comment bytes.
        comment: Vec<u8>,
    },
    /// RSA prime components and the matching SSH public-key blob.
    Rsa {
        /// The unsigned big-endian prime `p`, without an mpint sign byte.
        p: Zeroizing<Vec<u8>>,
        /// The unsigned big-endian prime `q`, without an mpint sign byte.
        q: Zeroizing<Vec<u8>>,
        /// The unsigned big-endian public exponent `e`, without an mpint sign
        /// byte.
        e: Zeroizing<Vec<u8>>,
        /// The complete `ssh-rsa` public-key blob.
        public_blob: Vec<u8>,
        /// The raw OpenSSH comment bytes.
        comment: Vec<u8>,
    },
    /// A composite OpenSSH 10.6+ post-quantum + classical key and its blob.
    ///
    /// Only present with the `mldsa` feature.
    #[cfg(feature = "mldsa")]
    Composite {
        /// The decoded composite signer (zeroized on drop).
        signer: Box<CompositeSigner>,
        /// The complete `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384` public-key blob.
        public_blob: Vec<u8>,
        /// The raw OpenSSH comment bytes.
        comment: Vec<u8>,
    },
}

impl OpenSshPrivateKey {
    /// Parses one private key from a binary OpenSSH v1 file.
    ///
    /// The caller-provided passphrase buffer is zeroized before this method
    /// returns, including on malformed input and decryption failure.
    ///
    /// # Errors
    ///
    /// Returns [`OpenSshKeyError`] for an invalid container, unsupported
    /// cipher or KDF, a wrong passphrase, malformed private fields, invalid
    /// padding, or mismatched public and private key components. RSA component
    /// magnitudes above 8192 bits, and RSA private moduli below 2048 bits, are
    /// rejected as [`OpenSshKeyError::InvalidPublicKey`] or
    /// [`OpenSshKeyError::InvalidPrivateKey`] before RSA arithmetic. An
    /// encrypted header whose bcrypt work exceeds the default budget is
    /// rejected as [`OpenSshKeyError::KdfWorkLimitExceeded`], never reported as
    /// a wrong passphrase. The Docker client's 128-round bcrypt limit is its
    /// own policy, not a limit imposed by this method.
    pub fn parse(bytes: &[u8], passphrase: &mut [u8]) -> Result<Self, OpenSshKeyError> {
        parse_openssh_private_key(bytes, passphrase)
    }

    /// Returns the complete SSH public-key blob.
    #[must_use]
    pub fn public_key_blob(&self) -> &[u8] {
        match self {
            Self::Ed25519 { public_blob, .. }
            | Self::Ecdsa { public_blob, .. }
            | Self::EcdsaP384 { public_blob, .. }
            | Self::EcdsaP521 { public_blob, .. }
            | Self::Rsa { public_blob, .. } => public_blob,
            #[cfg(feature = "mldsa")]
            Self::Composite { public_blob, .. } => public_blob,
        }
    }

    /// Returns the complete SSH public-key blob.
    #[must_use]
    pub fn public_blob(&self) -> &[u8] {
        self.public_key_blob()
    }

    /// Returns the raw OpenSSH comment bytes.
    #[must_use]
    pub fn comment(&self) -> &[u8] {
        match self {
            Self::Ed25519 { comment, .. }
            | Self::Ecdsa { comment, .. }
            | Self::EcdsaP384 { comment, .. }
            | Self::EcdsaP521 { comment, .. }
            | Self::Rsa { comment, .. } => comment,
            #[cfg(feature = "mldsa")]
            Self::Composite { comment, .. } => comment,
        }
    }

    /// Returns the Ed25519 seed, or `None` for any other key type.
    #[must_use]
    pub fn seed(&self) -> Option<&[u8]> {
        match self {
            Self::Ed25519 { seed, .. } => Some(seed.as_slice()),
            Self::Ecdsa { .. }
            | Self::EcdsaP384 { .. }
            | Self::EcdsaP521 { .. }
            | Self::Rsa { .. } => None,
            #[cfg(feature = "mldsa")]
            Self::Composite { .. } => None,
        }
    }

    /// Returns the P-256 secret scalar, or `None` for any other key type.
    #[must_use]
    pub fn ecdsa_secret(&self) -> Option<&[u8; ECDSA_SECRET_SCALAR_LENGTH]> {
        match self {
            Self::Ecdsa { secret, .. } => Some(&**secret),
            Self::Ed25519 { .. }
            | Self::EcdsaP384 { .. }
            | Self::EcdsaP521 { .. }
            | Self::Rsa { .. } => None,
            #[cfg(feature = "mldsa")]
            Self::Composite { .. } => None,
        }
    }

    /// Returns the P-384 secret scalar, or `None` for any other key type.
    #[must_use]
    pub fn ecdsa_p384_secret(&self) -> Option<&[u8; ECDSA_P384_SECRET_SCALAR_LENGTH]> {
        match self {
            Self::EcdsaP384 { secret, .. } => Some(&**secret),
            Self::Ed25519 { .. }
            | Self::Ecdsa { .. }
            | Self::EcdsaP521 { .. }
            | Self::Rsa { .. } => None,
            #[cfg(feature = "mldsa")]
            Self::Composite { .. } => None,
        }
    }

    /// Returns the P-521 secret scalar, or `None` for any other key type.
    #[must_use]
    pub fn ecdsa_p521_secret(&self) -> Option<&[u8; ECDSA_P521_SECRET_SCALAR_LENGTH]> {
        match self {
            Self::EcdsaP521 { secret, .. } => Some(&**secret),
            Self::Ed25519 { .. }
            | Self::Ecdsa { .. }
            | Self::EcdsaP384 { .. }
            | Self::Rsa { .. } => None,
            #[cfg(feature = "mldsa")]
            Self::Composite { .. } => None,
        }
    }

    /// Returns `(p, q, e)` for RSA, or `None` for any other key type.
    #[must_use]
    pub fn rsa_components(&self) -> Option<(&[u8], &[u8], &[u8])> {
        match self {
            Self::Rsa { p, q, e, .. } => Some((p.as_slice(), q.as_slice(), e.as_slice())),
            Self::Ed25519 { .. }
            | Self::Ecdsa { .. }
            | Self::EcdsaP384 { .. }
            | Self::EcdsaP521 { .. } => None,
            #[cfg(feature = "mldsa")]
            Self::Composite { .. } => None,
        }
    }

    /// Returns the composite signer, or `None` for any other key type.
    ///
    /// Only present with the `mldsa` feature.
    #[cfg(feature = "mldsa")]
    #[must_use]
    pub fn composite_signer(&self) -> Option<&CompositeSigner> {
        match self {
            Self::Composite { signer, .. } => Some(signer),
            Self::Ed25519 { .. }
            | Self::Ecdsa { .. }
            | Self::EcdsaP384 { .. }
            | Self::EcdsaP521 { .. }
            | Self::Rsa { .. } => None,
        }
    }
}

impl fmt::Debug for OpenSshPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (key_type, public_len, comment_len) = match self {
            Self::Ed25519 {
                public_blob,
                comment,
                ..
            } => ("ssh-ed25519", public_blob.len(), comment.len()),
            Self::Ecdsa {
                public_blob,
                comment,
                ..
            } => ("ecdsa-sha2-nistp256", public_blob.len(), comment.len()),
            Self::EcdsaP384 {
                public_blob,
                comment,
                ..
            } => ("ecdsa-sha2-nistp384", public_blob.len(), comment.len()),
            Self::EcdsaP521 {
                public_blob,
                comment,
                ..
            } => ("ecdsa-sha2-nistp521", public_blob.len(), comment.len()),
            Self::Rsa {
                public_blob,
                comment,
                ..
            } => ("ssh-rsa", public_blob.len(), comment.len()),
            #[cfg(feature = "mldsa")]
            Self::Composite {
                signer,
                public_blob,
                comment,
            } => (signer.algorithm_name(), public_blob.len(), comment.len()),
        };
        formatter
            .debug_struct("OpenSshPrivateKey")
            .field("key_type", &key_type)
            .field("public_blob_len", &public_len)
            .field("comment_len", &comment_len)
            .field("private_material", &"[redacted]")
            .finish()
    }
}

/// Parses one binary `openssh-key-v1` private-key file.
///
/// The input is the decoded binary container, not a PEM armor wrapper.  Only
/// one key is accepted.  `none`/`none` uses the plaintext container, while
/// `aes256-ctr`/`bcrypt` derives 48 bytes and decrypts the private section in
/// place.  The supplied passphrase buffer is always zeroized before return.
///
/// # Errors
///
/// Returns [`OpenSshKeyError`] when the container is malformed, uses an
/// unsupported cipher or KDF, has a mismatched check integer, contains an
/// unsupported key type, has invalid padding, or has inconsistent public and
/// private key components. RSA components larger than 8192 bits, and RSA
/// private keys whose modulus is below 2048 bits, are rejected as invalid
/// public or private key data. An encrypted header above the KDF
/// work budget is rejected as [`OpenSshKeyError::KdfWorkLimitExceeded`].
pub fn parse_openssh_private_key(
    bytes: &[u8],
    passphrase: &mut [u8],
) -> Result<OpenSshPrivateKey, OpenSshKeyError> {
    let passphrase_guard = PassphraseGuard::new(passphrase);

    let Some(body) = bytes.get(OPENSSH_MAGIC.len()..) else {
        return Err(OpenSshKeyError::InvalidMagic);
    };
    if bytes.get(..OPENSSH_MAGIC.len()) != Some(OPENSSH_MAGIC.as_slice()) {
        return Err(OpenSshKeyError::InvalidMagic);
    }

    let mut reader = Reader::new(body);
    let cipher_name = read_string(&mut reader)?;
    let cipher = match cipher_name {
        value if value == CIPHER_NONE => ProtectionCipher::None,
        value if value == CIPHER_AES256_CTR => ProtectionCipher::Aes256Ctr,
        _ => return Err(OpenSshKeyError::UnsupportedCipher),
    };

    let kdf_name = read_string(&mut reader)?;
    let kdf = match kdf_name {
        value if value == KDF_NONE => ProtectionKdf::None,
        value if value == KDF_BCRYPT => ProtectionKdf::Bcrypt,
        _ => return Err(OpenSshKeyError::UnsupportedKdf),
    };

    let kdf_options = read_string(&mut reader)?;
    let protection = match (cipher, kdf) {
        (ProtectionCipher::None, ProtectionKdf::None) => {
            if !kdf_options.is_empty() {
                return Err(OpenSshKeyError::InvalidKdfOptions);
            }
            Protection::None
        }
        (ProtectionCipher::Aes256Ctr, ProtectionKdf::Bcrypt) => {
            let (salt, rounds) = parse_bcrypt_options(kdf_options)?;
            Protection::Aes256Ctr { salt, rounds }
        }
        _ => return Err(OpenSshKeyError::UnsupportedCipher),
    };

    let key_count = read_uint32(&mut reader)?;
    if key_count != 1 {
        return Err(OpenSshKeyError::InvalidKeyCount);
    }
    let public_blob = read_string_bytes(&mut reader)?;
    let public_material = parse_public_blob(public_blob.as_slice())?;
    let mut private_section = Zeroizing::new(read_string_bytes(&mut reader)?);
    if !reader.is_empty() {
        return Err(OpenSshKeyError::TrailingData);
    }

    let block_size = match protection {
        Protection::None => {
            if private_section.is_empty() || private_section.len() % NONE_BLOCK_SIZE != 0 {
                return Err(OpenSshKeyError::InvalidCipherBlockSize);
            }
            NONE_BLOCK_SIZE
        }
        Protection::Aes256Ctr { salt, rounds } => {
            if private_section.is_empty() || private_section.len() % AES_BLOCK_SIZE != 0 {
                return Err(OpenSshKeyError::InvalidCipherBlockSize);
            }
            decrypt_private_section(
                private_section.as_mut_slice(),
                salt.as_slice(),
                rounds,
                passphrase_guard.bytes,
            )?;
            AES_BLOCK_SIZE
        }
    };

    parse_private_section(
        private_section.as_slice(),
        block_size,
        public_material,
        public_blob,
    )
}

#[derive(Clone, Copy)]
enum ProtectionCipher {
    None,
    Aes256Ctr,
}

#[derive(Clone, Copy)]
enum ProtectionKdf {
    None,
    Bcrypt,
}

enum Protection {
    None,
    Aes256Ctr { salt: Vec<u8>, rounds: u32 },
}

enum PublicKeyMaterial {
    Ed25519([u8; ED25519_SEED_LENGTH]),
    Ecdsa {
        point: Vec<u8>,
    },
    EcdsaP384 {
        point: Vec<u8>,
    },
    EcdsaP521 {
        point: Vec<u8>,
    },
    Rsa {
        e: Vec<u8>,
        n: Vec<u8>,
    },
    #[cfg(feature = "mldsa")]
    Composite {
        algorithm: CompositeAlgorithm,
        public_field: Vec<u8>,
    },
}

enum ParsedPrivate {
    Ed25519 {
        seed: Zeroizing<[u8; ED25519_SEED_LENGTH]>,
    },
    Ecdsa {
        secret: Zeroizing<[u8; ECDSA_SECRET_SCALAR_LENGTH]>,
    },
    EcdsaP384 {
        secret: Zeroizing<[u8; ECDSA_P384_SECRET_SCALAR_LENGTH]>,
    },
    EcdsaP521 {
        secret: Zeroizing<[u8; ECDSA_P521_SECRET_SCALAR_LENGTH]>,
    },
    Rsa {
        p: Zeroizing<Vec<u8>>,
        q: Zeroizing<Vec<u8>>,
        e: Zeroizing<Vec<u8>>,
    },
    #[cfg(feature = "mldsa")]
    Composite { signer: Box<CompositeSigner> },
}

struct PassphraseGuard<'a> {
    bytes: &'a mut [u8],
}

impl<'a> PassphraseGuard<'a> {
    const fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes }
    }
}

impl Drop for PassphraseGuard<'_> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

fn parse_bcrypt_options(options: &[u8]) -> Result<(Vec<u8>, u32), OpenSshKeyError> {
    let mut reader = Reader::new(options);
    let salt = read_string_bytes(&mut reader)?;
    let rounds = read_uint32(&mut reader)?;
    if !reader.is_empty() {
        return Err(OpenSshKeyError::InvalidKdfOptions);
    }
    Ok((salt, rounds))
}

fn decrypt_private_section(
    private_section: &mut [u8],
    salt: &[u8],
    rounds: u32,
    passphrase: &[u8],
) -> Result<(), OpenSshKeyError> {
    let passphrase_copy = Zeroizing::new(passphrase.to_vec());
    let derived =
        openssh_bcrypt::derive_key(passphrase_copy.as_slice(), salt, rounds, DERIVED_KEY_LENGTH)
            .map_err(map_bcrypt_error)?;
    let key_bytes = derived
        .get(..32)
        .ok_or(OpenSshKeyError::InvalidKdfOptions)?;
    let iv_bytes = derived
        .get(32..48)
        .ok_or(OpenSshKeyError::InvalidKdfOptions)?;
    let key = Zeroizing::new(key_bytes.to_vec());
    let iv = Zeroizing::new(iv_bytes.to_vec());

    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key.as_slice(), iv.as_slice())
        .map_err(|_error| OpenSshKeyError::InvalidCipherBlockSize)?;
    cipher.apply_keystream(private_section);
    Ok(())
}

fn map_bcrypt_error(error: OpenSshBcryptError) -> OpenSshKeyError {
    match error {
        OpenSshBcryptError::EmptyPassword => OpenSshKeyError::WrongPassphrase,
        OpenSshBcryptError::RoundsExceedLimit | OpenSshBcryptError::BlocksExceedLimit => {
            OpenSshKeyError::KdfWorkLimitExceeded
        }
        // `PasswordTooLong`, `InvalidRounds`, `InvalidSalt`,
        // `InvalidOutputLength`, and any variant added to the
        // `#[non_exhaustive]` error later are malformed KDF options for this
        // parser, and all of them fail closed.
        _ => OpenSshKeyError::InvalidKdfOptions,
    }
}

fn parse_public_blob(blob: &[u8]) -> Result<PublicKeyMaterial, OpenSshKeyError> {
    let mut reader = Reader::new(blob);
    let key_type = read_public_string(&mut reader)?;
    let material = match key_type {
        value if value == SSH_ED25519 => {
            let point = read_public_string(&mut reader)?;
            let point = point
                .try_into()
                .map_err(|_| OpenSshKeyError::InvalidPublicKey)?;
            PublicKeyMaterial::Ed25519(point)
        }
        value if value == SSH_RSA => {
            let e = read_positive_public_mpint(&mut reader)?.to_vec();
            let n = read_positive_public_mpint(&mut reader)?.to_vec();
            PublicKeyMaterial::Rsa { e, n }
        }
        value if value == SSH_ECDSA_SHA2_NISTP256 => {
            // The curve name is a second string in an `ecdsa-sha2-*` blob.
            let curve = read_public_string(&mut reader)?;
            if curve != ECDSA_CURVE_NISTP256 {
                return Err(OpenSshKeyError::UnsupportedKeyType);
            }
            let point = read_public_string(&mut reader)?.to_vec();
            PublicKeyMaterial::Ecdsa { point }
        }
        value if value == SSH_ECDSA_SHA2_NISTP384 => {
            let curve = read_public_string(&mut reader)?;
            if curve != ECDSA_CURVE_NISTP384 {
                return Err(OpenSshKeyError::UnsupportedKeyType);
            }
            // Validate the whole blob (exact uncompressed SEC1 point and curve
            // membership) through the P-384 public-key type.
            EcdsaP384PublicKey::from_blob(blob).map_err(|_| OpenSshKeyError::InvalidPublicKey)?;
            let point = read_public_string(&mut reader)?.to_vec();
            PublicKeyMaterial::EcdsaP384 { point }
        }
        value if value == SSH_ECDSA_SHA2_NISTP521 => {
            let curve = read_public_string(&mut reader)?;
            if curve != ECDSA_CURVE_NISTP521 {
                return Err(OpenSshKeyError::UnsupportedKeyType);
            }
            EcdsaP521PublicKey::from_blob(blob).map_err(|_| OpenSshKeyError::InvalidPublicKey)?;
            let point = read_public_string(&mut reader)?.to_vec();
            PublicKeyMaterial::EcdsaP521 { point }
        }
        #[cfg(feature = "mldsa")]
        value if value == SSH_MLDSA44_ED25519 => {
            let public_field = read_public_string(&mut reader)?.to_vec();
            CompositePublicKey::from_public_field(
                CompositeAlgorithm::MlDsa44Ed25519,
                &public_field,
            )
            .map_err(|_| OpenSshKeyError::InvalidPublicKey)?;
            PublicKeyMaterial::Composite {
                algorithm: CompositeAlgorithm::MlDsa44Ed25519,
                public_field,
            }
        }
        #[cfg(feature = "mldsa")]
        value if value == SSH_MLDSA87_P384 => {
            let public_field = read_public_string(&mut reader)?.to_vec();
            CompositePublicKey::from_public_field(CompositeAlgorithm::MlDsa87P384, &public_field)
                .map_err(|_| OpenSshKeyError::InvalidPublicKey)?;
            PublicKeyMaterial::Composite {
                algorithm: CompositeAlgorithm::MlDsa87P384,
                public_field,
            }
        }
        _ => return Err(OpenSshKeyError::UnsupportedKeyType),
    };
    if !reader.is_empty() {
        return Err(OpenSshKeyError::InvalidPublicKey);
    }
    Ok(material)
}

fn parse_private_section(
    bytes: &[u8],
    block_size: usize,
    public_material: PublicKeyMaterial,
    public_blob: Vec<u8>,
) -> Result<OpenSshPrivateKey, OpenSshKeyError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(block_size) {
        return Err(OpenSshKeyError::InvalidCipherBlockSize);
    }

    let mut reader = Reader::new(bytes);
    let first_check = read_uint32(&mut reader)?;
    let second_check = read_uint32(&mut reader)?;
    if first_check != second_check {
        return Err(OpenSshKeyError::WrongPassphrase);
    }

    let key_type = read_string(&mut reader)?;
    let private = parse_typed_private(&mut reader, key_type, public_material, &public_blob)?;

    let comment = read_string_bytes(&mut reader)?;
    if !valid_padding(reader.remaining(), block_size) {
        return Err(OpenSshKeyError::InvalidPadding);
    }

    match private {
        ParsedPrivate::Ed25519 { seed } => Ok(OpenSshPrivateKey::Ed25519 {
            seed,
            public_blob,
            comment,
        }),
        ParsedPrivate::Ecdsa { secret } => Ok(OpenSshPrivateKey::Ecdsa {
            secret,
            public_blob,
            comment,
        }),
        ParsedPrivate::EcdsaP384 { secret } => Ok(OpenSshPrivateKey::EcdsaP384 {
            secret,
            public_blob,
            comment,
        }),
        ParsedPrivate::EcdsaP521 { secret } => Ok(OpenSshPrivateKey::EcdsaP521 {
            secret,
            public_blob,
            comment,
        }),
        ParsedPrivate::Rsa { p, q, e } => Ok(OpenSshPrivateKey::Rsa {
            p,
            q,
            e,
            public_blob,
            comment,
        }),
        #[cfg(feature = "mldsa")]
        ParsedPrivate::Composite { signer } => Ok(OpenSshPrivateKey::Composite {
            signer,
            public_blob,
            comment,
        }),
    }
}

/// Parses the typed private fields for `key_type`, checking them against
/// the outer public material. Kept out of `parse_private_section` because
/// the dispatch already exceeds the per-function line budget.
fn parse_typed_private(
    reader: &mut Reader<'_>,
    key_type: &[u8],
    public_material: PublicKeyMaterial,
    public_blob: &[u8],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    Ok(match key_type {
        value if value == SSH_ED25519 => match public_material {
            PublicKeyMaterial::Ed25519(outer_public) => {
                parse_ed25519_private(reader, &outer_public)?
            }
            PublicKeyMaterial::Ecdsa { .. }
            | PublicKeyMaterial::EcdsaP384 { .. }
            | PublicKeyMaterial::EcdsaP521 { .. }
            | PublicKeyMaterial::Rsa { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
            #[cfg(feature = "mldsa")]
            PublicKeyMaterial::Composite { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
        },
        value if value == SSH_ECDSA_SHA2_NISTP256 => match public_material {
            PublicKeyMaterial::Ecdsa { point } => parse_ecdsa_private(reader, &point, public_blob)?,
            PublicKeyMaterial::Ed25519(_)
            | PublicKeyMaterial::EcdsaP384 { .. }
            | PublicKeyMaterial::EcdsaP521 { .. }
            | PublicKeyMaterial::Rsa { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
            #[cfg(feature = "mldsa")]
            PublicKeyMaterial::Composite { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
        },
        value if value == SSH_ECDSA_SHA2_NISTP384 => match public_material {
            PublicKeyMaterial::EcdsaP384 { point } => {
                parse_ecdsa_p384_private(reader, &point, public_blob)?
            }
            PublicKeyMaterial::Ed25519(_)
            | PublicKeyMaterial::Ecdsa { .. }
            | PublicKeyMaterial::EcdsaP521 { .. }
            | PublicKeyMaterial::Rsa { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
            #[cfg(feature = "mldsa")]
            PublicKeyMaterial::Composite { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
        },
        value if value == SSH_ECDSA_SHA2_NISTP521 => match public_material {
            PublicKeyMaterial::EcdsaP521 { point } => {
                parse_ecdsa_p521_private(reader, &point, public_blob)?
            }
            PublicKeyMaterial::Ed25519(_)
            | PublicKeyMaterial::Ecdsa { .. }
            | PublicKeyMaterial::EcdsaP384 { .. }
            | PublicKeyMaterial::Rsa { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
            #[cfg(feature = "mldsa")]
            PublicKeyMaterial::Composite { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
        },
        value if value == SSH_RSA => match public_material {
            PublicKeyMaterial::Rsa { e, n } => parse_rsa_private(reader, &e, &n)?,
            PublicKeyMaterial::Ed25519(_)
            | PublicKeyMaterial::Ecdsa { .. }
            | PublicKeyMaterial::EcdsaP384 { .. }
            | PublicKeyMaterial::EcdsaP521 { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
            #[cfg(feature = "mldsa")]
            PublicKeyMaterial::Composite { .. } => {
                return Err(OpenSshKeyError::PublicKeyMismatch);
            }
        },
        #[cfg(feature = "mldsa")]
        value if value == SSH_MLDSA44_ED25519 => match public_material {
            PublicKeyMaterial::Composite {
                algorithm: CompositeAlgorithm::MlDsa44Ed25519,
                public_field,
            } => parse_mldsa44_ed25519_private(reader, &public_field, public_blob)?,
            _ => return Err(OpenSshKeyError::PublicKeyMismatch),
        },
        #[cfg(feature = "mldsa")]
        value if value == SSH_MLDSA87_P384 => match public_material {
            PublicKeyMaterial::Composite {
                algorithm: CompositeAlgorithm::MlDsa87P384,
                public_field,
            } => parse_mldsa87_p384_private(reader, &public_field, public_blob)?,
            _ => return Err(OpenSshKeyError::PublicKeyMismatch),
        },
        _ => return Err(OpenSshKeyError::UnsupportedKeyType),
    })
}
fn parse_ed25519_private(
    reader: &mut Reader<'_>,
    outer_public: &[u8; ED25519_SEED_LENGTH],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    let declared_public = read_string(reader)?;
    let declared_public: [u8; ED25519_SEED_LENGTH] = declared_public
        .try_into()
        .map_err(|_| OpenSshKeyError::InvalidPrivateKey)?;
    if declared_public != *outer_public {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    let private = read_string(reader)?;
    if private.len() != ED25519_PRIVATE_LENGTH {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let private_public = private
        .get(ED25519_SEED_LENGTH..ED25519_PRIVATE_LENGTH)
        .ok_or(OpenSshKeyError::InvalidPrivateKey)?;
    if private_public != declared_public.as_slice() {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    let seed_bytes = private
        .get(..ED25519_SEED_LENGTH)
        .ok_or(OpenSshKeyError::InvalidPrivateKey)?;
    let mut seed = Zeroizing::new([0_u8; ED25519_SEED_LENGTH]);
    seed.copy_from_slice(seed_bytes);
    let signing_key = SigningKey::from_bytes(&seed);
    let derived_public = signing_key.verifying_key().to_bytes();
    if derived_public != declared_public {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    Ok(ParsedPrivate::Ed25519 { seed })
}

/// Parses the `ecdsa-sha2-nistp256` private fields and checks them.
///
/// The private section repeats the curve name and the uncompressed public point
/// before the secret. The point is checked against the secret rather than
/// trusted, because a public key that does not match its private scalar is a
/// container that would authenticate as a different identity than the one named,
/// and the cheapest place to catch that is here. The comparison is against the
/// blob `EcdsaSigner` itself produces, so it checks the same encoder that will
/// later sign rather than a re-derivation of the point.
fn parse_ecdsa_private(
    reader: &mut Reader<'_>,
    outer_point: &[u8],
    public_blob: &[u8],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    let curve = read_string(reader)?;
    if curve != ECDSA_CURVE_NISTP256 {
        return Err(OpenSshKeyError::UnsupportedKeyType);
    }
    let declared_point = read_string_bytes(reader)?;
    if declared_point != outer_point {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    let scalar = read_positive_mpint(reader)?;
    let mut secret = Zeroizing::new([0_u8; ECDSA_SECRET_SCALAR_LENGTH]);
    if scalar.len() > ECDSA_SECRET_SCALAR_LENGTH {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let scalar_start = ECDSA_SECRET_SCALAR_LENGTH - scalar.len();
    secret[scalar_start..].copy_from_slice(scalar);
    let signer = EcdsaSigner::from_secret_scalar_bytes(&secret)
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    let derived = signer
        .public_key_blob()
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    if derived != public_blob {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    Ok(ParsedPrivate::Ecdsa { secret })
}

/// Parses the `ecdsa-sha2-nistp384` private fields and checks them, mirroring
/// [`parse_ecdsa_private`] for the P-384 curve: the declared point must match
/// the outer public blob, and the scalar-derived blob must equal the outer
/// public blob.
fn parse_ecdsa_p384_private(
    reader: &mut Reader<'_>,
    outer_point: &[u8],
    public_blob: &[u8],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    let curve = read_string(reader)?;
    if curve != ECDSA_CURVE_NISTP384 {
        return Err(OpenSshKeyError::UnsupportedKeyType);
    }
    let declared_point = read_string_bytes(reader)?;
    if declared_point != outer_point {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    // Equality with `outer_point` (already validated as an uncompressed
    // P-384 point in `parse_public_blob`) validates the declared point.
    let scalar = read_positive_mpint(reader)?;
    let mut secret = Zeroizing::new([0_u8; ECDSA_P384_SECRET_SCALAR_LENGTH]);
    if scalar.len() > ECDSA_P384_SECRET_SCALAR_LENGTH {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let scalar_start = ECDSA_P384_SECRET_SCALAR_LENGTH - scalar.len();
    secret[scalar_start..].copy_from_slice(scalar);
    let signer = EcdsaP384Signer::from_slice(secret.as_slice())
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    let derived = signer
        .public_key_blob()
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    if derived != public_blob {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    Ok(ParsedPrivate::EcdsaP384 { secret })
}

/// Parses the `ecdsa-sha2-nistp521` private fields and checks them, mirroring
/// [`parse_ecdsa_private`] for the P-521 curve.
fn parse_ecdsa_p521_private(
    reader: &mut Reader<'_>,
    outer_point: &[u8],
    public_blob: &[u8],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    let curve = read_string(reader)?;
    if curve != ECDSA_CURVE_NISTP521 {
        return Err(OpenSshKeyError::UnsupportedKeyType);
    }
    let declared_point = read_string_bytes(reader)?;
    if declared_point != outer_point {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    let scalar = read_positive_mpint(reader)?;
    let mut secret = Zeroizing::new([0_u8; ECDSA_P521_SECRET_SCALAR_LENGTH]);
    if scalar.len() > ECDSA_P521_SECRET_SCALAR_LENGTH {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let scalar_start = ECDSA_P521_SECRET_SCALAR_LENGTH - scalar.len();
    secret[scalar_start..].copy_from_slice(scalar);
    let signer = EcdsaP521Signer::from_slice(secret.as_slice())
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    let derived = signer
        .public_key_blob()
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    if derived != public_blob {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    Ok(ParsedPrivate::EcdsaP521 { secret })
}

#[cfg(feature = "mldsa")]
fn parse_mldsa44_ed25519_private(
    reader: &mut Reader<'_>,
    outer_public_field: &[u8],
    public_blob: &[u8],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    let declared_public = read_string(reader)?;
    if declared_public != outer_public_field {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    let sk = read_string(reader)?;
    if sk.len() != 2 * COMPOSITE_SEED_LENGTH {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let mut mldsa_seed = Zeroizing::new([0_u8; COMPOSITE_SEED_LENGTH]);
    let mut ed_seed = Zeroizing::new([0_u8; COMPOSITE_SEED_LENGTH]);
    mldsa_seed.copy_from_slice(&sk[..COMPOSITE_SEED_LENGTH]);
    ed_seed.copy_from_slice(&sk[COMPOSITE_SEED_LENGTH..]);
    let signer = CompositeSigner::from_mldsa44_ed25519_seeds(&mut mldsa_seed, &mut ed_seed);
    let derived = signer
        .public_key_blob()
        .map_err(|_| OpenSshKeyError::InvalidPrivateKey)?;
    if derived != public_blob {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    Ok(ParsedPrivate::Composite {
        signer: Box::new(signer),
    })
}

#[cfg(feature = "mldsa")]
fn parse_mldsa87_p384_private(
    reader: &mut Reader<'_>,
    outer_public_field: &[u8],
    public_blob: &[u8],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    let declared_public = read_string(reader)?;
    if declared_public != outer_public_field {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    let skbuf = read_string(reader)?;
    if skbuf.len() <= COMPOSITE_SEED_LENGTH {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let (mldsa_seed_bytes, ec_bytes) = skbuf.split_at(COMPOSITE_SEED_LENGTH);
    let mut inner = Reader::new(ec_bytes);
    let scalar = read_positive_mpint(&mut inner)?;
    if !inner.is_empty() || scalar.len() > P384_SCALAR_LENGTH {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let mut mldsa_seed = Zeroizing::new([0_u8; COMPOSITE_SEED_LENGTH]);
    mldsa_seed.copy_from_slice(mldsa_seed_bytes);
    let mut p384_scalar = Zeroizing::new([0_u8; P384_SCALAR_LENGTH]);
    let scalar_start = P384_SCALAR_LENGTH - scalar.len();
    p384_scalar[scalar_start..].copy_from_slice(scalar);
    let signer = CompositeSigner::from_mldsa87_p384_secrets(&mut mldsa_seed, &mut p384_scalar)
        .map_err(|_| OpenSshKeyError::InvalidPrivateKey)?;
    let derived = signer
        .public_key_blob()
        .map_err(|_| OpenSshKeyError::InvalidPrivateKey)?;
    if derived != public_blob {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }
    Ok(ParsedPrivate::Composite {
        signer: Box::new(signer),
    })
}

fn rsa_uint_from_be(bytes: &[u8]) -> Result<rsa::BoxedUint, OpenSshKeyError> {
    if bytes.is_empty() || bytes.len() > 2048 {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }
    let precision = u32::try_from(
        bytes
            .len()
            .checked_mul(8)
            .ok_or(OpenSshKeyError::InvalidPrivateKey)?,
    )
    .map_err(|_| OpenSshKeyError::InvalidPrivateKey)?;
    rsa::BoxedUint::from_be_slice(bytes, precision).map_err(|_| OpenSshKeyError::InvalidPrivateKey)
}

fn parse_rsa_private(
    reader: &mut Reader<'_>,
    outer_e: &[u8],
    outer_n: &[u8],
) -> Result<ParsedPrivate, OpenSshKeyError> {
    let n_bytes = read_positive_rsa_mpint(reader)?;
    let e_bytes = read_positive_rsa_mpint(reader)?;
    let d_bytes = read_positive_rsa_mpint(reader)?;
    let coefficient_bytes = read_positive_rsa_mpint(reader)?;
    let p_bytes = read_positive_rsa_mpint(reader)?;
    let q_bytes = read_positive_rsa_mpint(reader)?;

    let modulus = Zeroizing::new(rsa_uint_from_be(n_bytes)?);
    let public_exponent = Zeroizing::new(rsa_uint_from_be(e_bytes)?);
    let private_exponent = Zeroizing::new(rsa_uint_from_be(d_bytes)?);
    let coefficient = Zeroizing::new(rsa_uint_from_be(coefficient_bytes)?);
    let prime_p = Zeroizing::new(rsa_uint_from_be(p_bytes)?);
    let prime_q = Zeroizing::new(rsa_uint_from_be(q_bytes)?);

    // SEC-C2: a 1024-bit modulus is below the accepted floor. Apply the same
    // bounds as the public-key boundary before any private-key arithmetic.
    let modulus_bits = usize::try_from(modulus.bit_width_vartime())
        .map_err(|_| OpenSshKeyError::InvalidPrivateKey)?;
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&modulus_bits) {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }

    let product = Zeroizing::new(prime_p.concatenating_mul(&*prime_q));
    if prime_p == prime_q || *product != *modulus {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }

    // SEC-C7: validate the full private key, including `d` and the CRT
    // coefficient, instead of discarding them. `from_components` checks that
    // p*q == n, that both factors are odd and greater than one, and that
    // e*d == 1 mod p-1 and mod q-1.
    let validated = rsa::PrivateKey::from_components(
        (*modulus).clone(),
        (*public_exponent).clone(),
        (*private_exponent).clone(),
        vec![(*prime_p).clone(), (*prime_q).clone()],
    )
    .map_err(|_| OpenSshKeyError::InvalidPrivateKey)?;
    let expected_coefficient = validated
        .crt_coefficient()
        .ok_or(OpenSshKeyError::InvalidPrivateKey)?;
    // OpenSSH stores `iqmp = q^-1 mod p`, which is the CRT coefficient.
    if expected_coefficient != *coefficient {
        return Err(OpenSshKeyError::InvalidPrivateKey);
    }

    let outer_n = rsa_uint_from_be(outer_n)?;
    let outer_e = rsa_uint_from_be(outer_e)?;
    if outer_n != *modulus || outer_e != *public_exponent {
        return Err(OpenSshKeyError::PublicKeyMismatch);
    }

    Ok(ParsedPrivate::Rsa {
        p: Zeroizing::new(p_bytes.to_vec()),
        q: Zeroizing::new(q_bytes.to_vec()),
        e: Zeroizing::new(e_bytes.to_vec()),
    })
}

fn read_string<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], OpenSshKeyError> {
    reader
        .read_string()
        .map_err(|_error| OpenSshKeyError::Malformed)
}

fn read_string_bytes(reader: &mut Reader<'_>) -> Result<Vec<u8>, OpenSshKeyError> {
    reader
        .read_string_bytes()
        .map_err(|_error| OpenSshKeyError::Malformed)
}

fn read_uint32(reader: &mut Reader<'_>) -> Result<u32, OpenSshKeyError> {
    reader
        .read_uint32()
        .map_err(|_error| OpenSshKeyError::Malformed)
}

fn read_public_string<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], OpenSshKeyError> {
    reader
        .read_string()
        .map_err(|_error| OpenSshKeyError::InvalidPublicKey)
}

fn read_positive_public_mpint<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], OpenSshKeyError> {
    let value = reader
        .read_mpint_with_limit(MAX_RSA_COMPONENT_BYTES + 1)
        .map_err(|_error| OpenSshKeyError::InvalidPublicKey)?;
    positive_magnitude(value)
        .filter(|magnitude| magnitude.len() <= MAX_RSA_COMPONENT_BYTES)
        .ok_or(OpenSshKeyError::InvalidPublicKey)
}

fn read_positive_rsa_mpint<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], OpenSshKeyError> {
    let value = reader
        .read_mpint_with_limit(MAX_RSA_COMPONENT_BYTES + 1)
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    positive_magnitude(value)
        .filter(|magnitude| magnitude.len() <= MAX_RSA_COMPONENT_BYTES)
        .ok_or(OpenSshKeyError::InvalidPrivateKey)
}

fn read_positive_mpint<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], OpenSshKeyError> {
    let value = reader
        .read_mpint()
        .map_err(|_error| OpenSshKeyError::InvalidPrivateKey)?;
    positive_magnitude(value).ok_or(OpenSshKeyError::InvalidPrivateKey)
}

fn positive_magnitude(value: &[u8]) -> Option<&[u8]> {
    let first = *value.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let magnitude = if value.len() > 1 && first == 0 {
        value.get(1..)?
    } else {
        value
    };
    if magnitude.is_empty() || magnitude.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(magnitude)
    }
}

fn valid_padding(padding: &[u8], block_size: usize) -> bool {
    // OpenSSH adds padding only while the private section is not block-aligned;
    // an already aligned section therefore has no padding bytes.
    if padding.len() > block_size {
        return false;
    }
    padding
        .iter()
        .enumerate()
        .all(|(index, byte)| u8::try_from(index + 1).is_ok_and(|expected| expected == *byte))
}

fn encode_ed25519_blob(point: &[u8; ED25519_SEED_LENGTH]) -> Result<Vec<u8>, OpenSshKeyError> {
    let mut writer = Writer::new();
    writer
        .write_string(SSH_ED25519)
        .map_err(|_error| OpenSshKeyError::InvalidPublicKey)?;
    writer
        .write_string(point)
        .map_err(|_error| OpenSshKeyError::InvalidPublicKey)?;
    Ok(writer.into_bytes())
}

fn _wire_error_type_is_static(_: Option<WireError>) {}

#[cfg(test)]
mod tests {
    use super::{
        ED25519_SEED_LENGTH, OpenSshKeyError, OpenSshPrivateKey, parse_openssh_private_key,
        valid_padding,
    };
    use ed25519_dalek::SigningKey;
    use neotales_ssh::Writer;

    #[test]
    fn maps_kdf_budget_errors_separately_from_a_wrong_passphrase() {
        use super::map_bcrypt_error;
        use neotales_x509::openssh_bcrypt::OpenSshBcryptError;

        assert_eq!(
            map_bcrypt_error(OpenSshBcryptError::RoundsExceedLimit),
            OpenSshKeyError::KdfWorkLimitExceeded
        );
        assert_eq!(
            map_bcrypt_error(OpenSshBcryptError::BlocksExceedLimit),
            OpenSshKeyError::KdfWorkLimitExceeded
        );
        assert_eq!(
            map_bcrypt_error(OpenSshBcryptError::EmptyPassword),
            OpenSshKeyError::WrongPassphrase
        );
        assert_eq!(
            map_bcrypt_error(OpenSshBcryptError::InvalidSalt),
            OpenSshKeyError::InvalidKdfOptions
        );
        assert_eq!(
            OpenSshKeyError::KdfWorkLimitExceeded.to_string(),
            "OpenSSH key KDF work limit exceeded"
        );
    }

    #[test]
    fn rejects_bad_magic() {
        let mut passphrase = [0_u8; 4];
        assert_eq!(
            parse_openssh_private_key(b"not-an-openssh-key", &mut passphrase).err(),
            Some(OpenSshKeyError::InvalidMagic)
        );
        assert_eq!(passphrase, [0_u8; 4]);
    }

    #[test]
    fn accepts_empty_padding_and_valid_incrementing_padding() {
        assert!(valid_padding(&[], 8));
        assert!(valid_padding(&[1, 2, 3], 8));
        assert!(!valid_padding(&[1, 3], 8));
        assert!(!valid_padding(&[1; 9], 8));
    }

    #[test]
    fn accepts_a_minimal_ed25519_fixture() -> Result<(), Box<dyn std::error::Error>> {
        let seed = [7_u8; ED25519_SEED_LENGTH];
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let public_blob = {
            let mut writer = Writer::new();
            writer.write_string("ssh-ed25519")?;
            writer.write_string(&public)?;
            writer.into_bytes()
        };
        let private = {
            let mut writer = Writer::new();
            writer.write_uint32(9);
            writer.write_uint32(9);
            writer.write_string("ssh-ed25519")?;
            writer.write_string(&public)?;
            let mut secret = seed.to_vec();
            secret.extend_from_slice(&public);
            writer.write_string(&secret)?;
            // This length makes the unpadded private section block-aligned.
            writer.write_string(b"comment123456")?;
            writer.into_bytes()
        };
        let mut input = b"openssh-key-v1\0".to_vec();
        input.extend_from_slice(&ssh_string(b"none"));
        input.extend_from_slice(&ssh_string(b"none"));
        input.extend_from_slice(&ssh_string(&[]));
        input.extend_from_slice(&1_u32.to_be_bytes());
        input.extend_from_slice(&ssh_string(&public_blob));
        let mut padded = private;
        let padding_length = (8 - (padded.len() % 8)) % 8;
        for value in 1..=padding_length {
            padded.push(u8::try_from(value).expect("fixture padding should fit in a byte"));
        }
        input.extend_from_slice(&ssh_string(&padded));

        let mut passphrase = [0_u8; 3];
        let parsed = parse_openssh_private_key(&input, &mut passphrase)?;
        let OpenSshPrivateKey::Ed25519 {
            seed: parsed_seed,
            public_blob: parsed_blob,
            comment,
        } = parsed
        else {
            return Err("unexpected key type".into());
        };
        assert_eq!(parsed_seed.as_slice(), seed);
        assert_eq!(parsed_blob, public_blob);
        assert_eq!(comment, b"comment123456");
        Ok(())
    }

    #[cfg(feature = "mldsa")]
    #[test]
    fn parses_mldsa44_ed25519_and_mldsa87_p384_openssh_key_v1_fixtures()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::CompositeSigner;
        fn wrap_openssh_v1(public_blob: &[u8], private_payload: Vec<u8>) -> Vec<u8> {
            let mut input = b"openssh-key-v1\0".to_vec();
            input.extend_from_slice(&ssh_string(b"none"));
            input.extend_from_slice(&ssh_string(b"none"));
            input.extend_from_slice(&ssh_string(&[]));
            input.extend_from_slice(&1_u32.to_be_bytes());
            input.extend_from_slice(&ssh_string(public_blob));
            let mut padded = private_payload;
            let padding_length = (8 - (padded.len() % 8)) % 8;
            for value in 1..=padding_length {
                padded.push(u8::try_from(value).expect("padding fits in u8"));
            }
            input.extend_from_slice(&ssh_string(&padded));
            input
        }

        // 1. ssh-mldsa44-ed25519 fixture
        let mldsa_seed_raw = [0x12_u8; 32];
        let ed_seed_raw = [0x34_u8; 32];
        let signer_44 = {
            let mut m = mldsa_seed_raw;
            let mut e = ed_seed_raw;
            CompositeSigner::from_mldsa44_ed25519_seeds(&mut m, &mut e)
        };
        let pub_blob_44 = signer_44.public_key_blob()?;
        let pub_field_44 = signer_44.public_key().public_field().to_vec();
        let mut sk_44 = mldsa_seed_raw.to_vec();
        sk_44.extend_from_slice(&ed_seed_raw);
        let priv_44 = {
            let mut w = Writer::new();
            w.write_uint32(7);
            w.write_uint32(7);
            w.write_string("ssh-mldsa44-ed25519")?;
            w.write_string(&pub_field_44)?;
            w.write_string(&sk_44)?;
            w.write_string(b"pq-ed")?;
            w.into_bytes()
        };
        let mut empty_pass = [];
        let parsed_44 =
            parse_openssh_private_key(&wrap_openssh_v1(&pub_blob_44, priv_44), &mut empty_pass)?;
        let parsed_signer_44 = parsed_44
            .composite_signer()
            .ok_or("expected composite signer")?;
        let sig_44 = parsed_signer_44.sign(b"hello-44")?;
        signer_44.public_key().verify(&sig_44, b"hello-44")?;

        // 2. ssh-mldsa87-p384 fixture
        let mldsa87_seed_raw = [0x56_u8; 32];
        let p384_scalar_raw = [0x78_u8; 48];
        let signer_87 = {
            let mut m = mldsa87_seed_raw;
            let mut p = p384_scalar_raw;
            CompositeSigner::from_mldsa87_p384_secrets(&mut m, &mut p)?
        };
        let pub_blob_87 = signer_87.public_key_blob()?;
        let pub_field_87 = signer_87.public_key().public_field().to_vec();
        let mut skbuf_87 = Writer::new();
        skbuf_87.write_raw(&mldsa87_seed_raw);
        skbuf_87.write_mpint(p384_scalar_raw)?;
        let priv_87 = {
            let mut w = Writer::new();
            w.write_uint32(11);
            w.write_uint32(11);
            w.write_string("ssh-mldsa87-p384")?;
            w.write_string(&pub_field_87)?;
            w.write_string(skbuf_87.as_slice())?;
            w.write_string(b"pq-p384")?;
            w.into_bytes()
        };
        let parsed_87 =
            parse_openssh_private_key(&wrap_openssh_v1(&pub_blob_87, priv_87), &mut empty_pass)?;
        let parsed_signer_87 = parsed_87
            .composite_signer()
            .ok_or("expected composite signer")?;
        let sig_87 = parsed_signer_87.sign(b"hello-87")?;
        signer_87.public_key().verify(&sig_87, b"hello-87")?;

        // 3. Reject public-key / private-key mismatch
        let mut mismatched_sk_44 = sk_44;
        mismatched_sk_44[0] ^= 0xff;
        let bad_priv = {
            let mut w = Writer::new();
            w.write_uint32(13);
            w.write_uint32(13);
            w.write_string("ssh-mldsa44-ed25519")?;
            w.write_string(&pub_field_44)?;
            w.write_string(&mismatched_sk_44)?;
            w.write_string(b"bad")?;
            w.into_bytes()
        };
        assert_eq!(
            parse_openssh_private_key(&wrap_openssh_v1(&pub_blob_44, bad_priv), &mut empty_pass)
                .unwrap_err(),
            OpenSshKeyError::PublicKeyMismatch
        );
        Ok(())
    }

    fn ssh_string(value: &[u8]) -> Vec<u8> {
        let mut result = u32::try_from(value.len())
            .expect("test SSH value should fit in a uint32")
            .to_be_bytes()
            .to_vec();
        result.extend_from_slice(value);
        result
    }
}
