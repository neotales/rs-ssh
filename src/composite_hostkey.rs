//! OpenSSH 10.6+ / `draft-ietf-sshm-composite-sigs-01` composite post-quantum
//! host-key and userauth signatures:
//! - `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519)
//! - `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384)

use std::fmt;

use ed25519_dalek::{
    Signer as Ed25519Signer, SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa87, MlDsaParams};
use p384::ecdsa::{
    Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
    signature::hazmat::{
        PrehashSigner as P384PrehashSigner, PrehashVerifier as P384PrehashVerifier,
    },
};
use sha2::{Digest, Sha384, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Reader, Writer, hostkey::HostKeyError};

const COMPOSITE_DOMAIN: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL_MLDSA44_ED25519: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const LABEL_MLDSA87_P384: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

const MLDSA44_PK_LEN: usize = 1312;
const MLDSA44_SIG_LEN: usize = 2420;
const ED25519_KEY_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

const MLDSA87_PK_LEN: usize = 2592;
const MLDSA87_SIG_LEN: usize = 4627;
const P384_SCALAR_LEN: usize = 48;
const P384_UNCOMPRESSED_LEN: usize = 97;
const ECDSA_UNCOMPRESSED_TAG: u8 = 0x04;

/// Supported OpenSSH 10.6+ composite post-quantum + classical signature
/// algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompositeAlgorithm {
    /// Composite ML-DSA-44 + Ed25519 (`ssh-mldsa44-ed25519`).
    MlDsa44Ed25519,
    /// Composite ML-DSA-87 + NIST P-384 ECDSA (`ssh-mldsa87-p384`).
    MlDsa87P384,
}

impl CompositeAlgorithm {
    /// Parses a wire public-key/signature algorithm name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            neotales_x509::ssh_cert::SSH_MLDSA44_ED25519 => Some(Self::MlDsa44Ed25519),
            neotales_x509::ssh_cert::SSH_MLDSA87_P384 => Some(Self::MlDsa87P384),
            _ => None,
        }
    }

    /// Parses a wire certificate algorithm name.
    #[must_use]
    pub fn from_certificate_name(name: &str) -> Option<Self> {
        match name {
            neotales_x509::ssh_cert::SSH_MLDSA44_ED25519_CERT => Some(Self::MlDsa44Ed25519),
            neotales_x509::ssh_cert::SSH_MLDSA87_P384_CERT => Some(Self::MlDsa87P384),
            _ => None,
        }
    }

    /// Returns the SSH wire key/signature algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => neotales_x509::ssh_cert::SSH_MLDSA44_ED25519,
            Self::MlDsa87P384 => neotales_x509::ssh_cert::SSH_MLDSA87_P384,
        }
    }

    /// Returns the OpenSSH certificate algorithm name matching this key type.
    #[must_use]
    pub const fn certificate_name(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => neotales_x509::ssh_cert::SSH_MLDSA44_ED25519_CERT,
            Self::MlDsa87P384 => neotales_x509::ssh_cert::SSH_MLDSA87_P384_CERT,
        }
    }

    const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa44Ed25519 => LABEL_MLDSA44_ED25519,
            Self::MlDsa87P384 => LABEL_MLDSA87_P384,
        }
    }
}

/// Verified composite post-quantum public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositePublicKey {
    algorithm: CompositeAlgorithm,
    public_field: Vec<u8>,
}

impl CompositePublicKey {
    /// Returns the composite algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> CompositeAlgorithm {
        self.algorithm
    }

    /// Returns the wire algorithm identifier string.
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.algorithm.as_str()
    }

    /// Returns the matching OpenSSH certificate algorithm identifier string.
    #[must_use]
    pub const fn certificate_algorithm_name(&self) -> &'static str {
        self.algorithm.certificate_name()
    }

    /// Returns the raw inner `pk` string payload as encoded on the wire.
    #[must_use]
    pub fn public_field(&self) -> &[u8] {
        &self.public_field
    }

    /// Parses and validates a composite public key from its raw inner `pk` field.
    ///
    /// # Errors
    /// Returns [`HostKeyError`] if the component key encodings or lengths are invalid.
    pub fn from_public_field(
        algorithm: CompositeAlgorithm,
        public_field: &[u8],
    ) -> Result<Self, HostKeyError> {
        validate_public_field(algorithm, public_field)?;
        Ok(Self {
            algorithm,
            public_field: public_field.to_vec(),
        })
    }

    /// Parses a wire SSH public-key blob (`string alg || string pk_field`).
    ///
    /// # Errors
    /// Returns [`HostKeyError`] if the blob is malformed, unsupported, or has trailing data.
    pub fn from_blob(blob: &[u8]) -> Result<Self, HostKeyError> {
        let mut reader = Reader::new(blob);
        let name = std::str::from_utf8(reader.read_string()?)
            .map_err(|_| HostKeyError::UnsupportedAlgorithm)?;
        let algorithm =
            CompositeAlgorithm::from_name(name).ok_or(HostKeyError::UnsupportedAlgorithm)?;
        let public_field = reader.read_string()?;
        if !reader.is_empty() {
            return Err(HostKeyError::TrailingData);
        }
        Self::from_public_field(algorithm, public_field)
    }

    /// Encodes the wire SSH public-key blob (`string alg || string pk_field`).
    ///
    /// # Errors
    /// Returns [`HostKeyError::Wire`] if encoding fails.
    pub fn to_blob(&self) -> Result<Vec<u8>, HostKeyError> {
        frame_pair(self.algorithm.as_str(), &self.public_field)
    }

    /// Verifies a composite SSH signature blob against `message`.
    ///
    /// Both the ML-DSA signature and the classical signature must verify over
    /// `M' = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(message)`.
    ///
    /// # Errors
    /// Returns [`HostKeyError`] if the signature blob is malformed, targets a
    /// different algorithm, or either component signature fails verification.
    pub fn verify(&self, signature_blob: &[u8], message: &[u8]) -> Result<(), HostKeyError> {
        let mut reader = Reader::new(signature_blob);
        let name = std::str::from_utf8(reader.read_string()?)
            .map_err(|_| HostKeyError::UnsupportedAlgorithm)?;
        if name != self.algorithm.as_str() {
            return Err(HostKeyError::UnsupportedAlgorithm);
        }
        let sig_field = reader.read_string()?;
        if !reader.is_empty() {
            return Err(HostKeyError::TrailingData);
        }

        let m_prime = message_representative(self.algorithm.label(), message);
        match self.algorithm {
            CompositeAlgorithm::MlDsa44Ed25519 => {
                verify_mldsa44_ed25519(&self.public_field, sig_field, &m_prime)
            }
            CompositeAlgorithm::MlDsa87P384 => {
                verify_mldsa87_p384(&self.public_field, sig_field, &m_prime)
            }
        }
    }
}

enum CompositeKeyPair {
    MlDsa44Ed25519 {
        mldsa: Box<ExpandedSigningKey<MlDsa44>>,
        ed25519: Ed25519SigningKey,
    },
    MlDsa87P384 {
        mldsa: Box<ExpandedSigningKey<MlDsa87>>,
        p384: P384SigningKey,
    },
}

/// Composite post-quantum + classical signer whose secrets are zeroed on drop.
pub struct CompositeSigner {
    key: CompositeKeyPair,
    public: CompositePublicKey,
}

impl Zeroize for CompositeSigner {
    fn zeroize(&mut self) {
        match &mut self.key {
            CompositeKeyPair::MlDsa44Ed25519 { ed25519, .. } => {
                let mut zero = [0_u8; ED25519_KEY_LEN];
                *ed25519 = Ed25519SigningKey::from_bytes(&zero);
                zero.zeroize();
            }
            CompositeKeyPair::MlDsa87P384 { p384, .. } => {
                // Replace signing key with minimal valid unit scalar before drop.
                let mut one = [0_u8; P384_SCALAR_LEN];
                one[P384_SCALAR_LEN - 1] = 1;
                if let Ok(fallback) = P384SigningKey::from_slice(&one) {
                    *p384 = fallback;
                }
                one.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for CompositeSigner {}

impl Drop for CompositeSigner {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for CompositeSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompositeSigner")
            .field("algorithm", &self.public.algorithm)
            .finish_non_exhaustive()
    }
}

impl CompositeSigner {
    /// Generates a fresh composite key pair from CSPRNG entropy.
    ///
    /// # Errors
    /// Returns [`HostKeyError::SigningFailed`] if system entropy fails.
    pub fn generate(algorithm: CompositeAlgorithm) -> Result<Self, HostKeyError> {
        let mut mldsa_seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(mldsa_seed.as_mut()).map_err(|_| HostKeyError::SigningFailed)?;
        match algorithm {
            CompositeAlgorithm::MlDsa44Ed25519 => {
                let mut ed_seed = Zeroizing::new([0_u8; ED25519_KEY_LEN]);
                getrandom::fill(ed_seed.as_mut()).map_err(|_| HostKeyError::SigningFailed)?;
                Ok(Self::from_mldsa44_ed25519_seeds(
                    &mut mldsa_seed,
                    &mut ed_seed,
                ))
            }
            CompositeAlgorithm::MlDsa87P384 => {
                for _ in 0..128 {
                    let mut scalar = Zeroizing::new([0_u8; P384_SCALAR_LEN]);
                    getrandom::fill(scalar.as_mut()).map_err(|_| HostKeyError::SigningFailed)?;
                    if let Ok(signer) =
                        Self::from_mldsa87_p384_secrets(&mut mldsa_seed, &mut scalar)
                    {
                        return Ok(signer);
                    }
                }
                Err(HostKeyError::SigningFailed)
            }
        }
    }

    /// Builds an `ssh-mldsa44-ed25519` signer from raw 32-byte seeds, wiping inputs.
    #[must_use]
    pub fn from_mldsa44_ed25519_seeds(
        mldsa_seed: &mut [u8; 32],
        ed25519_seed: &mut [u8; 32],
    ) -> Self {
        let mldsa_seed_copy = Zeroizing::new(ml_dsa::Seed::from(*mldsa_seed));
        let ed_seed_copy = Zeroizing::new(*ed25519_seed);
        mldsa_seed.zeroize();
        ed25519_seed.zeroize();

        let mldsa = ExpandedSigningKey::<MlDsa44>::from_seed(&mldsa_seed_copy);
        let ed25519 = Ed25519SigningKey::from_bytes(&ed_seed_copy);

        let mut public_field = Vec::with_capacity(MLDSA44_PK_LEN + ED25519_KEY_LEN);
        public_field.extend_from_slice(&mldsa.verifying_key().encode());
        public_field.extend_from_slice(ed25519.verifying_key().as_bytes());

        Self {
            key: CompositeKeyPair::MlDsa44Ed25519 {
                mldsa: Box::new(mldsa),
                ed25519,
            },
            public: CompositePublicKey {
                algorithm: CompositeAlgorithm::MlDsa44Ed25519,
                public_field,
            },
        }
    }

    /// Builds an `ssh-mldsa87-p384` signer from a 32-byte ML-DSA-87 seed and a
    /// big-endian 48-byte P-384 scalar, wiping inputs.
    ///
    /// Both secret inputs are zeroized on every return path, including when the
    /// P-384 scalar is invalid.
    ///
    /// # Errors
    /// Returns [`HostKeyError::InvalidPublicKey`] if the P-384 scalar is zero or >= group order.
    pub fn from_mldsa87_p384_secrets(
        mldsa_seed: &mut [u8; 32],
        p384_scalar: &mut [u8; P384_SCALAR_LEN],
    ) -> Result<Self, HostKeyError> {
        let result = Self::build_mldsa87_p384(mldsa_seed, p384_scalar);
        mldsa_seed.zeroize();
        p384_scalar.zeroize();
        result
    }

    fn build_mldsa87_p384(
        mldsa_seed: &[u8; 32],
        p384_scalar: &[u8; P384_SCALAR_LEN],
    ) -> Result<Self, HostKeyError> {
        let p384 = P384SigningKey::from_slice(p384_scalar.as_slice())
            .map_err(|_| HostKeyError::InvalidPublicKey)?;

        let mldsa_seed_copy = Zeroizing::new(ml_dsa::Seed::from(*mldsa_seed));
        let mldsa = ExpandedSigningKey::<MlDsa87>::from_seed(&mldsa_seed_copy);

        let p384_point = p384.verifying_key().to_sec1_point(false);
        let mut public_writer = Writer::with_capacity(MLDSA87_PK_LEN + 4 + P384_UNCOMPRESSED_LEN);
        public_writer.write_raw(&mldsa.verifying_key().encode());
        public_writer.write_string(p384_point.as_bytes())?;

        Ok(Self {
            key: CompositeKeyPair::MlDsa87P384 {
                mldsa: Box::new(mldsa),
                p384,
            },
            public: CompositePublicKey {
                algorithm: CompositeAlgorithm::MlDsa87P384,
                public_field: public_writer.into_bytes(),
            },
        })
    }

    /// Returns the composite algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> CompositeAlgorithm {
        self.public.algorithm
    }

    /// Returns the SSH wire algorithm identifier string.
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.public.algorithm.as_str()
    }

    /// Returns the matching OpenSSH certificate algorithm identifier string.
    #[must_use]
    pub const fn certificate_algorithm_name(&self) -> &'static str {
        self.public.algorithm.certificate_name()
    }

    /// Returns the signer's public key without exposing secret state.
    #[must_use]
    pub const fn public_key(&self) -> &CompositePublicKey {
        &self.public
    }

    /// Encodes the signer's wire SSH public-key blob.
    ///
    /// # Errors
    /// Returns [`HostKeyError::Wire`] if encoding fails.
    pub fn public_key_blob(&self) -> Result<Vec<u8>, HostKeyError> {
        self.public.to_blob()
    }

    /// Signs `message` using both the ML-DSA and classical algorithms and
    /// returns the SSH composite signature blob.
    ///
    /// # Errors
    /// Returns [`HostKeyError::SigningFailed`] or [`HostKeyError::Wire`] if signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, HostKeyError> {
        let label = self.public.algorithm.label();
        let m_prime = message_representative(label, message);
        match &self.key {
            CompositeKeyPair::MlDsa44Ed25519 { mldsa, ed25519 } => {
                let s1 = mldsa
                    .sign_deterministic(&m_prime, label)
                    .map_err(|_| HostKeyError::SigningFailed)?;
                let s2 = ed25519.sign(&m_prime);
                let mut sig_field = Vec::with_capacity(MLDSA44_SIG_LEN + ED25519_SIG_LEN);
                sig_field.extend_from_slice(&s1.encode());
                sig_field.extend_from_slice(&s2.to_bytes());
                frame_pair(self.algorithm_name(), &sig_field)
            }
            CompositeKeyPair::MlDsa87P384 { mldsa, p384 } => {
                let s1 = mldsa
                    .sign_deterministic(&m_prime, label)
                    .map_err(|_| HostKeyError::SigningFailed)?;
                let digest = Sha384::digest(&m_prime);
                let s2: P384Signature = P384PrehashSigner::sign_prehash(p384, &digest)
                    .map_err(|_| HostKeyError::SigningFailed)?;
                let (r, s) = s2.split_bytes();
                let mut sig_writer =
                    Writer::with_capacity(MLDSA87_SIG_LEN + 2 * (4 + P384_SCALAR_LEN + 1));
                sig_writer.write_raw(&s1.encode());
                write_positive_mpint(&mut sig_writer, r.as_slice())?;
                write_positive_mpint(&mut sig_writer, s.as_slice())?;
                frame_pair(self.algorithm_name(), sig_writer.as_slice())
            }
        }
    }
}

fn frame_pair(algorithm: &str, payload: &[u8]) -> Result<Vec<u8>, HostKeyError> {
    let mut writer = Writer::with_capacity(4 + algorithm.len() + 4 + payload.len());
    writer.write_string(algorithm)?;
    writer.write_string(payload)?;
    Ok(writer.into_bytes())
}

fn message_representative(label: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(COMPOSITE_DOMAIN.len() + label.len() + 1 + 64);
    out.extend_from_slice(COMPOSITE_DOMAIN);
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(&Sha512::digest(message));
    out
}

fn validate_mldsa_vk<P: MlDsaParams>(
    bytes: &[u8],
) -> Result<ml_dsa::VerifyingKey<P>, HostKeyError> {
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(bytes)
        .map_err(|_| HostKeyError::InvalidPublicKey)?;
    Ok(ml_dsa::VerifyingKey::<P>::decode(&encoded))
}

fn validate_public_field(
    algorithm: CompositeAlgorithm,
    public_field: &[u8],
) -> Result<(), HostKeyError> {
    match algorithm {
        CompositeAlgorithm::MlDsa44Ed25519 => {
            if public_field.len() != MLDSA44_PK_LEN + ED25519_KEY_LEN {
                return Err(HostKeyError::InvalidFieldLength);
            }
            let (mldsa_bytes, ed_bytes) = public_field.split_at(MLDSA44_PK_LEN);
            let _ = validate_mldsa_vk::<MlDsa44>(mldsa_bytes)?;
            let ed_arr = <[u8; ED25519_KEY_LEN]>::try_from(ed_bytes)
                .map_err(|_| HostKeyError::InvalidFieldLength)?;
            let ed_vk = Ed25519VerifyingKey::from_bytes(&ed_arr)
                .map_err(|_| HostKeyError::InvalidPublicKey)?;
            if ed_vk.is_weak() {
                return Err(HostKeyError::InvalidPublicKey);
            }
            Ok(())
        }
        CompositeAlgorithm::MlDsa87P384 => {
            if public_field.len() <= MLDSA87_PK_LEN {
                return Err(HostKeyError::InvalidFieldLength);
            }
            let (mldsa_bytes, ec_wire) = public_field.split_at(MLDSA87_PK_LEN);
            let _ = validate_mldsa_vk::<MlDsa87>(mldsa_bytes)?;
            let _ = parse_p384_verifying_key(ec_wire)?;
            Ok(())
        }
    }
}

fn parse_p384_verifying_key(ec_wire: &[u8]) -> Result<P384VerifyingKey, HostKeyError> {
    let mut reader = Reader::new(ec_wire);
    let point = reader.read_string()?;
    if !reader.is_empty() {
        return Err(HostKeyError::TrailingData);
    }
    if point.len() != P384_UNCOMPRESSED_LEN || point.first() != Some(&ECDSA_UNCOMPRESSED_TAG) {
        return Err(HostKeyError::InvalidPublicKey);
    }
    P384VerifyingKey::from_sec1_bytes(point).map_err(|_| HostKeyError::InvalidPublicKey)
}

fn verify_mldsa44_ed25519(
    public_field: &[u8],
    sig_field: &[u8],
    m_prime: &[u8],
) -> Result<(), HostKeyError> {
    if sig_field.len() != MLDSA44_SIG_LEN + ED25519_SIG_LEN {
        return Err(HostKeyError::InvalidFieldLength);
    }
    let (mldsa_pub, ed_pub) = public_field.split_at(MLDSA44_PK_LEN);
    let (mldsa_sig_bytes, ed_sig_bytes) = sig_field.split_at(MLDSA44_SIG_LEN);

    let mldsa_vk = validate_mldsa_vk::<MlDsa44>(mldsa_pub)?;
    let mldsa_sig = ml_dsa::Signature::<MlDsa44>::try_from(mldsa_sig_bytes)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    if !mldsa_vk.verify_with_context(m_prime, LABEL_MLDSA44_ED25519, &mldsa_sig) {
        return Err(HostKeyError::InvalidSignature);
    }

    let ed_pk_arr =
        <[u8; ED25519_KEY_LEN]>::try_from(ed_pub).map_err(|_| HostKeyError::InvalidPublicKey)?;
    let ed_vk =
        Ed25519VerifyingKey::from_bytes(&ed_pk_arr).map_err(|_| HostKeyError::InvalidPublicKey)?;
    if ed_vk.is_weak() {
        return Err(HostKeyError::InvalidPublicKey);
    }
    let ed_sig_arr = <[u8; ED25519_SIG_LEN]>::try_from(ed_sig_bytes)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    let ed_sig = ed25519_dalek::Signature::from_bytes(&ed_sig_arr);
    ed_vk
        .verify_strict(m_prime, &ed_sig)
        .map_err(|_| HostKeyError::InvalidSignature)
}

fn verify_mldsa87_p384(
    public_field: &[u8],
    sig_field: &[u8],
    m_prime: &[u8],
) -> Result<(), HostKeyError> {
    if public_field.len() <= MLDSA87_PK_LEN {
        return Err(HostKeyError::InvalidPublicKey);
    }
    if sig_field.len() <= MLDSA87_SIG_LEN {
        return Err(HostKeyError::InvalidFieldLength);
    }
    let (mldsa_pub, ec_wire) = public_field.split_at(MLDSA87_PK_LEN);
    let (mldsa_sig_bytes, ec_sig_wire) = sig_field.split_at(MLDSA87_SIG_LEN);

    let mldsa_vk = validate_mldsa_vk::<MlDsa87>(mldsa_pub)?;
    let mldsa_sig = ml_dsa::Signature::<MlDsa87>::try_from(mldsa_sig_bytes)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    if !mldsa_vk.verify_with_context(m_prime, LABEL_MLDSA87_P384, &mldsa_sig) {
        return Err(HostKeyError::InvalidSignature);
    }

    let p384_vk = parse_p384_verifying_key(ec_wire)?;
    let mut reader = Reader::new(ec_sig_wire);
    let r = read_positive_scalar::<P384_SCALAR_LEN>(&mut reader)?;
    let s = read_positive_scalar::<P384_SCALAR_LEN>(&mut reader)?;
    if !reader.is_empty() {
        return Err(HostKeyError::TrailingData);
    }
    let ecdsa_sig =
        P384Signature::from_scalars(r, s).map_err(|_| HostKeyError::InvalidSignature)?;
    let digest = Sha384::digest(m_prime);
    P384PrehashVerifier::verify_prehash(&p384_vk, &digest, &ecdsa_sig)
        .map_err(|_| HostKeyError::InvalidSignature)
}

fn write_positive_mpint(writer: &mut Writer, scalar: &[u8]) -> Result<(), crate::Error> {
    let mut value = Vec::with_capacity(scalar.len() + 1);
    if scalar.first().is_some_and(|byte| byte & 0x80 != 0) {
        value.push(0);
    }
    value.extend_from_slice(scalar);
    writer.write_mpint(value.as_slice())?;
    Ok(())
}

fn read_positive_scalar<const N: usize>(reader: &mut Reader<'_>) -> Result<[u8; N], HostKeyError> {
    let encoded = reader.read_mpint()?;
    let Some(first) = encoded.first().copied() else {
        return Err(HostKeyError::InvalidSignature);
    };
    if first & 0x80 != 0 {
        return Err(HostKeyError::InvalidSignature);
    }
    let magnitude = if encoded.len() == N + 1 && encoded.first() == Some(&0) {
        encoded.get(1..).ok_or(HostKeyError::InvalidSignature)?
    } else {
        encoded
    };
    if magnitude.is_empty() || magnitude.len() > N {
        return Err(HostKeyError::InvalidSignature);
    }
    let mut scalar = [0_u8; N];
    let offset = N
        .checked_sub(magnitude.len())
        .ok_or(HostKeyError::InvalidSignature)?;
    let dst = scalar
        .get_mut(offset..)
        .ok_or(HostKeyError::InvalidSignature)?;
    dst.copy_from_slice(magnitude);
    Ok(scalar)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa87_p384_invalid_scalar_wipes_both_secrets() {
        let mut mldsa_seed = [0x5a; 32];
        let mut p384_scalar = [0_u8; P384_SCALAR_LEN];
        assert!(
            CompositeSigner::from_mldsa87_p384_secrets(&mut mldsa_seed, &mut p384_scalar).is_err()
        );
        assert_eq!(mldsa_seed, [0_u8; 32]);
        assert_eq!(p384_scalar, [0_u8; P384_SCALAR_LEN]);
    }

    #[test]
    fn composite_public_field_rejects_a_weak_ed25519_component() {
        let signer = CompositeSigner::generate(CompositeAlgorithm::MlDsa44Ed25519)
            .expect("generate composite key");
        let mut public_field = signer.public_key().public_field().to_vec();
        let mut identity = [0_u8; ED25519_KEY_LEN];
        identity[0] = 1;
        let start = public_field.len() - ED25519_KEY_LEN;
        public_field[start..].copy_from_slice(&identity);
        assert_eq!(
            CompositePublicKey::from_public_field(
                CompositeAlgorithm::MlDsa44Ed25519,
                &public_field
            )
            .err(),
            Some(HostKeyError::InvalidPublicKey)
        );
    }

    #[test]
    fn mldsa44_ed25519_round_trip_and_half_tampering_reject() {
        let mut mldsa_seed = [0x21_u8; 32];
        let mut ed_seed = [0x42_u8; 32];
        let signer = CompositeSigner::from_mldsa44_ed25519_seeds(&mut mldsa_seed, &mut ed_seed);
        assert_eq!(mldsa_seed, [0_u8; 32]);
        assert_eq!(ed_seed, [0_u8; 32]);
        assert!(format!("{signer:?}").contains("MlDsa44Ed25519"));

        let blob = signer.public_key_blob().expect("public blob");
        let parsed = CompositePublicKey::from_blob(&blob).expect("parse blob");
        assert_eq!(&parsed, signer.public_key());

        let msg = b"ssh-exchange-hash-mldsa44-ed25519";
        let sig = signer.sign(msg).expect("sign");
        parsed.verify(&sig, msg).expect("verify");

        let mut bad_mldsa = sig.clone();
        let field_start = 4 + CompositeAlgorithm::MlDsa44Ed25519.as_str().len() + 4;
        bad_mldsa[field_start + 5] ^= 0x01;
        assert!(parsed.verify(&bad_mldsa, msg).is_err());

        let mut bad_ed = sig;
        let last = bad_ed.len() - 1;
        bad_ed[last] ^= 0x01;
        assert!(parsed.verify(&bad_ed, msg).is_err());
    }

    #[test]
    fn mldsa87_p384_generate_round_trip_and_half_tampering_reject() {
        let signer = CompositeSigner::generate(CompositeAlgorithm::MlDsa87P384).expect("generate");
        assert!(format!("{signer:?}").contains("MlDsa87P384"));

        let blob = signer.public_key_blob().expect("public blob");
        let parsed = CompositePublicKey::from_blob(&blob).expect("parse blob");
        assert_eq!(&parsed, signer.public_key());

        let msg = b"ssh-exchange-hash-mldsa87-p384";
        let sig = signer.sign(msg).expect("sign");
        parsed.verify(&sig, msg).expect("verify");

        let mut bad_mldsa = sig.clone();
        let field_start = 4 + CompositeAlgorithm::MlDsa87P384.as_str().len() + 4;
        bad_mldsa[field_start + 12] ^= 0xff;
        assert!(parsed.verify(&bad_mldsa, msg).is_err());

        let mut bad_ecdsa = sig;
        let last = bad_ecdsa.len() - 1;
        bad_ecdsa[last] ^= 0xff;
        assert!(parsed.verify(&bad_ecdsa, msg).is_err());
    }
}
