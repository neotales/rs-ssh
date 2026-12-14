//! Host-key blobs, signing, signature verification, and trust decisions.
//!
//! This module implements the `ssh-ed25519` wire formats defined by RFC 8709
//! and the transport adapters for RSA SHA-2 host keys and ECDSA P-256,
//! P-384, and P-521 host keys. [`HostPublicKey`] also carries callback
//! verified security-key blobs, structurally parsed certificates, and, with
//! the `mldsa` feature, pure ML-DSA and composite keys.
//! Cryptographic signature verification and application trust policy are kept
//! separate: [`verify_host_key_signature`] proves possession of a private key,
//! while [`verify_and_trust_host_key`] additionally requires an explicit
//! application callback before returning a [`VerifiedHostKey`].

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use neotales_ssh::{Error as WireError, Reader, Writer};
use zeroize::Zeroize;

/// A validated public key selected by the transport's host-key negotiation.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HostPublicKey {
    /// Composite OpenSSH 10.6+ PQ + classical key verified directly.
    ///
    /// Only present with the `mldsa` feature.
    #[cfg(feature = "mldsa")]
    Composite(neotales_ssh::composite_hostkey::CompositePublicKey),
    /// Pure ML-DSA key verified with empty context; application trust is separate.
    ///
    /// Only present with the `mldsa` feature.
    #[cfg(feature = "mldsa")]
    Mldsa(neotales_ssh::mldsa_hostkey::MldsaPublicKey),
    /// Callback-verified OpenSSH security-key blob; no hardware provenance claim.
    SecurityKey(Vec<u8>),
    /// Structurally parsed host certificate with verified proof of subject
    /// possession, for any supported host-certificate family: Ed25519,
    /// ECDSA P-256/P-384/P-521, RSA SHA-2 (blob algorithm
    /// `ssh-rsa-cert-v01@openssh.com`, negotiated as
    /// `rsa-sha2-512-cert-v01@openssh.com` or
    /// `rsa-sha2-256-cert-v01@openssh.com`), and, with the `mldsa` feature,
    /// composite ML-DSA certificates. CA/principal/time trust still belongs
    /// to the callback; prefer `ClientConfig::connect_with_known_hosts` for
    /// certificate trust.
    Certificate(Vec<u8>),
    /// Ed25519 host key.
    Ed25519(Ed25519PublicKey),
    /// RSA host key; the negotiated signature must use SHA-256 or SHA-512.
    Rsa(neotales_ssh::rsa_hostkey::RsaPublicKey),
    /// NIST P-256 host key.
    Ecdsa(neotales_ssh::ecdsa_hostkey::EcdsaPublicKey),
    /// NIST P-384 host key.
    EcdsaP384(neotales_ssh::ecdsa_hostkey::EcdsaP384PublicKey),
    /// NIST P-521 host key.
    EcdsaP521(neotales_ssh::ecdsa_hostkey::EcdsaP521PublicKey),
}

impl HostPublicKey {
    /// Encodes the public key as an SSH key blob.
    ///
    /// # Errors
    /// Returns a bounded host-key error if encoding fails.
    pub fn to_blob(&self) -> Result<Vec<u8>, HostKeyError> {
        match self {
            #[cfg(feature = "mldsa")]
            Self::Composite(key) => key.to_blob().map_err(map_composite_error),
            #[cfg(feature = "mldsa")]
            Self::Mldsa(key) => key.to_blob().map_err(|_| HostKeyError::InvalidPublicKey),
            Self::Certificate(blob) | Self::SecurityKey(blob) => Ok(blob.clone()),
            Self::Ed25519(key) => key.to_blob(),
            Self::Rsa(key) => key.to_blob().map_err(|_| HostKeyError::InvalidPublicKey),
            Self::Ecdsa(key) => key.to_blob().map_err(|_| HostKeyError::InvalidPublicKey),
            Self::EcdsaP384(key) => (*key).to_blob().map_err(|_| HostKeyError::InvalidPublicKey),
            Self::EcdsaP521(key) => (*key).to_blob().map_err(|_| HostKeyError::InvalidPublicKey),
        }
    }
}

pub(crate) struct VerifiedServerHostKey {
    pub(crate) key: HostPublicKey,
    pub(crate) algorithm: String,
    pub(crate) legacy: Option<VerifiedHostKey>,
    pub(crate) security_key_verifier: Option<crate::security_key::SecurityKeyVerifier>,
}

pub(crate) fn verify_algorithm_host_key<F, E>(
    algorithm: &str,
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
    security_key_verifier: Option<&crate::security_key::SecurityKeyVerifier>,
    trust: F,
) -> Result<VerifiedServerHostKey, HostKeyError>
where
    F: FnOnce(&HostPublicKey) -> Result<(), E>,
{
    // RSA's key blob name is ssh-rsa, but its signature MUST match the exact
    // SHA-2 algorithm negotiated in KEXINIT. Never infer it from the blob.
    let signature_algorithm = match algorithm {
        neotales_ssh::cert::SSH_ED25519_CERT_V01 => SSH_ED25519,
        #[cfg(feature = "mldsa")]
        neotales_ssh::cert::SSH_MLDSA44_ED25519_CERT => neotales_ssh::cert::SSH_MLDSA44_ED25519,
        #[cfg(feature = "mldsa")]
        neotales_ssh::cert::SSH_MLDSA87_P384_CERT => neotales_ssh::cert::SSH_MLDSA87_P384,
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01 => {
            neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256
        }
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01 => {
            neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384
        }
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01 => {
            neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521
        }
        // OpenSSH RSA v01 certificate blobs always carry the key type
        // `ssh-rsa-cert-v01@openssh.com`, while the negotiated KEXINIT and
        // signature algorithm is `rsa-sha2-512` or `rsa-sha2-256` (RFC 8332 /
        // OpenSSH `PROTOCOL.certkeys`).
        "rsa-sha2-512-cert-v01@openssh.com" => neotales_ssh::rsa_hostkey::SSH_RSA_SHA2_512,
        "rsa-sha2-256-cert-v01@openssh.com" => neotales_ssh::rsa_hostkey::SSH_RSA_SHA2_256,
        _ => algorithm,
    };
    if Reader::new(signature).read_string()? != signature_algorithm.as_bytes() {
        return Err(HostKeyError::UnsupportedAlgorithm);
    }
    let (key, legacy) =
        verify_host_key_for_algorithm(algorithm, blob, signature, hash, security_key_verifier)?;
    match catch_unwind(AssertUnwindSafe(|| trust(&key))) {
        Ok(Ok(())) => Ok(VerifiedServerHostKey {
            key,
            algorithm: algorithm.to_owned(),
            legacy,
            security_key_verifier: security_key_verifier.cloned(),
        }),
        Ok(Err(_)) => Err(HostKeyError::TrustRejected),
        Err(_) => Err(HostKeyError::VerifierPanicked),
    }
}

/// Verifies the host key (or certificate subject key) for one negotiated
/// algorithm, without applying application trust. Kept out of
/// `verify_algorithm_host_key` because the dispatch already exceeds the
/// per-function line budget.
fn verify_host_key_for_algorithm(
    algorithm: &str,
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
    security_key_verifier: Option<&crate::security_key::SecurityKeyVerifier>,
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    Ok(match algorithm {
        #[cfg(feature = "mldsa")]
        neotales_ssh::cert::SSH_MLDSA44_ED25519 | neotales_ssh::cert::SSH_MLDSA87_P384 => {
            verify_composite_host_key(algorithm, blob, signature, hash)?
        }
        #[cfg(feature = "mldsa")]
        neotales_ssh::cert::SSH_MLDSA44_ED25519_CERT
        | neotales_ssh::cert::SSH_MLDSA87_P384_CERT => {
            verify_composite_host_certificate(algorithm, blob, signature, hash)?
        }
        #[cfg(feature = "mldsa")]
        "ssh-mldsa-44" | "ssh-mldsa-65" | "ssh-mldsa-87" => {
            let key = neotales_ssh::mldsa_hostkey::MldsaPublicKey::from_blob(blob)
                .map_err(|_| HostKeyError::InvalidPublicKey)?;
            if key.algorithm().name() != algorithm {
                return Err(HostKeyError::UnsupportedAlgorithm);
            }
            key.verify(signature, hash)
                .map_err(|_| HostKeyError::InvalidSignature)?;
            (HostPublicKey::Mldsa(key), None)
        }
        crate::security_key::ED25519 | crate::security_key::ECDSA => {
            security_key_verifier
                .ok_or(HostKeyError::UnsupportedAlgorithm)?
                .verify(algorithm, blob, signature, hash)?;
            (HostPublicKey::SecurityKey(blob.to_vec()), None)
        }
        neotales_ssh::cert::SSH_ED25519_CERT_V01 => {
            let certificate = neotales_ssh::cert::parse_certificate(blob)
                .map_err(|_| HostKeyError::InvalidPublicKey)?;
            if certificate.algorithm() != algorithm
                || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
                || !certificate.critical_options().is_empty()
            {
                return Err(HostKeyError::TrustRejected);
            }
            let subject = Ed25519PublicKey::from_blob(certificate.subject_public_key_blob())?;
            verify_host_key_signature(&subject, signature, hash)?;
            (HostPublicKey::Certificate(blob.to_vec()), None)
        }
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01 => {
            verify_ecdsa_host_certificate(blob, signature, hash)?
        }
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01 => {
            verify_ecdsa_p384_host_certificate(blob, signature, hash)?
        }
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01 => {
            verify_ecdsa_p521_host_certificate(blob, signature, hash)?
        }
        "rsa-sha2-512-cert-v01@openssh.com" | "rsa-sha2-256-cert-v01@openssh.com" => {
            verify_rsa_host_certificate(algorithm, blob, signature, hash)?
        }
        SSH_ED25519 => {
            let verified = verify_and_trust_host_key(blob, signature, hash, |_| Ok::<(), ()>(()))?;
            (
                HostPublicKey::Ed25519(*verified.public_key()),
                Some(verified),
            )
        }
        "rsa-sha2-256" | "rsa-sha2-512" => verify_rsa_host_key(algorithm, blob, signature, hash)?,
        #[cfg(feature = "legacy-algorithms")]
        "ssh-rsa" => verify_rsa_host_key(algorithm, blob, signature, hash)?,
        "ecdsa-sha2-nistp256" => {
            let key = neotales_ssh::ecdsa_hostkey::EcdsaPublicKey::from_blob(blob)
                .map_err(|_| HostKeyError::InvalidPublicKey)?;
            neotales_ssh::ecdsa_hostkey::verify_host_key_signature(&key, signature, hash)
                .map_err(|_| HostKeyError::InvalidSignature)?;
            (HostPublicKey::Ecdsa(key), None)
        }
        "ecdsa-sha2-nistp384" => {
            let key = neotales_ssh::ecdsa_hostkey::EcdsaP384PublicKey::from_blob(blob)
                .map_err(|_| HostKeyError::InvalidPublicKey)?;
            neotales_ssh::ecdsa_hostkey::verify_p384_host_key_signature(&key, signature, hash)
                .map_err(|_| HostKeyError::InvalidSignature)?;
            (HostPublicKey::EcdsaP384(key), None)
        }
        "ecdsa-sha2-nistp521" => {
            let key = neotales_ssh::ecdsa_hostkey::EcdsaP521PublicKey::from_blob(blob)
                .map_err(|_| HostKeyError::InvalidPublicKey)?;
            neotales_ssh::ecdsa_hostkey::verify_p521_host_key_signature(&key, signature, hash)
                .map_err(|_| HostKeyError::InvalidSignature)?;
            (HostPublicKey::EcdsaP521(key), None)
        }
        _ => return Err(HostKeyError::UnsupportedAlgorithm),
    })
}
/// Verifies an RSA host-key signature for the negotiated name.
///
/// `ssh-rsa` means PKCS#1 v1.5 over SHA-1 and is reachable only with the
/// `legacy-algorithms` feature and only from a policy-gated proposal; the two
/// SHA-2 names are the modern path. Kept out of the dispatch match because the
/// match is already at the line budget.
fn verify_rsa_host_key(
    algorithm: &str,
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    let key = neotales_ssh::rsa_hostkey::RsaPublicKey::from_blob(blob)
        .map_err(|_| HostKeyError::InvalidPublicKey)?;
    #[cfg(feature = "legacy-algorithms")]
    if algorithm == "ssh-rsa" {
        neotales_ssh::rsa_hostkey::verify_legacy_host_key_signature(&key, signature, hash)
            .map_err(|_| HostKeyError::InvalidSignature)?;
        return Ok((HostPublicKey::Rsa(key), None));
    }
    #[cfg(not(feature = "legacy-algorithms"))]
    let _ = algorithm;
    neotales_ssh::rsa_hostkey::verify_host_key_signature(&key, signature, hash)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    Ok((HostPublicKey::Rsa(key), None))
}

/// Parses a host certificate and checks its role and critical options.
///
/// Shared by the ECDSA and RSA certificate arms: only a host certificate with
/// no critical options may proceed to subject-key possession verification,
/// after which the caller returns the certificate blob so `trust` can run
/// `verify_host_certificate`.
fn parse_host_certificate(blob: &[u8]) -> Result<neotales_ssh::cert::Certificate, HostKeyError> {
    let certificate =
        neotales_ssh::cert::parse_certificate(blob).map_err(|_| HostKeyError::InvalidPublicKey)?;
    if certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
        || !certificate.critical_options().is_empty()
    {
        return Err(HostKeyError::TrustRejected);
    }
    Ok(certificate)
}

fn verify_ecdsa_host_certificate(
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    let certificate = parse_host_certificate(blob)?;
    if certificate.algorithm() != neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01 {
        return Err(HostKeyError::TrustRejected);
    }
    let subject = neotales_ssh::ecdsa_hostkey::EcdsaPublicKey::from_blob(
        certificate.subject_public_key_blob(),
    )
    .map_err(|_| HostKeyError::InvalidPublicKey)?;
    neotales_ssh::ecdsa_hostkey::verify_host_key_signature(&subject, signature, hash)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    Ok((HostPublicKey::Certificate(blob.to_vec()), None))
}

fn verify_ecdsa_p384_host_certificate(
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    let certificate = parse_host_certificate(blob)?;
    if certificate.algorithm() != neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01 {
        return Err(HostKeyError::TrustRejected);
    }
    let subject = neotales_ssh::ecdsa_hostkey::EcdsaP384PublicKey::from_blob(
        certificate.subject_public_key_blob(),
    )
    .map_err(|_| HostKeyError::InvalidPublicKey)?;
    neotales_ssh::ecdsa_hostkey::verify_p384_host_key_signature(&subject, signature, hash)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    Ok((HostPublicKey::Certificate(blob.to_vec()), None))
}

fn verify_ecdsa_p521_host_certificate(
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    let certificate = parse_host_certificate(blob)?;
    if certificate.algorithm() != neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01 {
        return Err(HostKeyError::TrustRejected);
    }
    let subject = neotales_ssh::ecdsa_hostkey::EcdsaP521PublicKey::from_blob(
        certificate.subject_public_key_blob(),
    )
    .map_err(|_| HostKeyError::InvalidPublicKey)?;
    neotales_ssh::ecdsa_hostkey::verify_p521_host_key_signature(&subject, signature, hash)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    Ok((HostPublicKey::Certificate(blob.to_vec()), None))
}

/// Verifies an RSA host certificate negotiated as `rsa-sha2-512-cert-...` or
/// `rsa-sha2-256-cert-...`.
///
/// The certificate blob's own algorithm is always
/// `ssh-rsa-cert-v01@openssh.com`; the SHA-2 variant comes from the negotiated
/// name. The signature-string check in [`verify_algorithm_host_key`] has
/// already pinned the signature to that variant (`rsa-sha2-512` selects
/// [`neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::Sha512`], `rsa-sha2-256`
/// selects `Sha256`), and `RsaPublicKey::from_blob` enforces the 2048-bit RSA
/// floor on the subject key.
fn verify_rsa_host_certificate(
    algorithm: &str,
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    let expected = if algorithm == "rsa-sha2-512-cert-v01@openssh.com" {
        neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::Sha512
    } else {
        neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::Sha256
    };
    let certificate = parse_host_certificate(blob)?;
    if certificate.algorithm() != neotales_ssh::cert::SSH_RSA_CERT_V01 {
        return Err(HostKeyError::TrustRejected);
    }
    let subject =
        neotales_ssh::rsa_hostkey::RsaPublicKey::from_blob(certificate.subject_public_key_blob())
            .map_err(|_| HostKeyError::InvalidPublicKey)?;
    // The mapped signature algorithm name must be the expected SHA-2 variant;
    // `verify_host_key_signature` then verifies with that hash internally.
    if expected.name() != signature_algorithm_name(signature)? {
        return Err(HostKeyError::UnsupportedAlgorithm);
    }
    neotales_ssh::rsa_hostkey::verify_host_key_signature(&subject, signature, hash)
        .map_err(|_| HostKeyError::InvalidSignature)?;
    Ok((HostPublicKey::Certificate(blob.to_vec()), None))
}

/// Returns the algorithm string naming a signature blob, without its body.
fn signature_algorithm_name(signature: &[u8]) -> Result<String, HostKeyError> {
    let name = Reader::new(signature).read_string()?;
    String::from_utf8(name.to_vec()).map_err(|_| HostKeyError::UnsupportedAlgorithm)
}

#[cfg(feature = "mldsa")]
#[allow(unreachable_patterns)]
fn map_composite_error(error: neotales_ssh::hostkey::HostKeyError) -> HostKeyError {
    use neotales_ssh::hostkey::HostKeyError as LibError;
    match error {
        LibError::Wire(err) => HostKeyError::Wire(err),
        LibError::UnsupportedAlgorithm => HostKeyError::UnsupportedAlgorithm,
        LibError::InvalidFieldLength => HostKeyError::InvalidFieldLength,
        LibError::TrailingData => HostKeyError::TrailingData,
        LibError::InvalidSignature => HostKeyError::InvalidSignature,
        LibError::SigningFailed => HostKeyError::SigningFailed,
        LibError::TrustRejected => HostKeyError::TrustRejected,
        LibError::VerifierPanicked => HostKeyError::VerifierPanicked,
        // `HostKeyError` is `#[non_exhaustive]`; invalid keys and any future
        // variants fail closed as an invalid public key.
        LibError::InvalidPublicKey | _ => HostKeyError::InvalidPublicKey,
    }
}

#[cfg(feature = "mldsa")]
fn verify_composite_host_key(
    algorithm: &str,
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    let key = neotales_ssh::composite_hostkey::CompositePublicKey::from_blob(blob)
        .map_err(map_composite_error)?;
    if key.algorithm_name() != algorithm {
        return Err(HostKeyError::UnsupportedAlgorithm);
    }
    key.verify(signature, hash).map_err(map_composite_error)?;
    Ok((HostPublicKey::Composite(key), None))
}

#[cfg(feature = "mldsa")]
fn verify_composite_host_certificate(
    algorithm: &str,
    blob: &[u8],
    signature: &[u8],
    hash: &[u8],
) -> Result<(HostPublicKey, Option<VerifiedHostKey>), HostKeyError> {
    let certificate =
        neotales_ssh::cert::parse_certificate(blob).map_err(|_| HostKeyError::InvalidPublicKey)?;
    if certificate.algorithm() != algorithm
        || certificate.certificate_type() != neotales_ssh::cert::CertificateType::Host
        || !certificate.critical_options().is_empty()
    {
        return Err(HostKeyError::TrustRejected);
    }
    let subject = neotales_ssh::composite_hostkey::CompositePublicKey::from_blob(
        certificate.subject_public_key_blob(),
    )
    .map_err(map_composite_error)?;
    if subject.certificate_algorithm_name() != algorithm {
        return Err(HostKeyError::UnsupportedAlgorithm);
    }
    subject
        .verify(signature, hash)
        .map_err(map_composite_error)?;
    Ok((HostPublicKey::Certificate(blob.to_vec()), None))
}

#[derive(Debug)]
pub(crate) enum HostSigner {
    #[cfg(feature = "mldsa")]
    Composite(Box<neotales_ssh::composite_hostkey::CompositeSigner>),
    #[cfg(feature = "mldsa")]
    CompositeCertificate {
        signer: Box<neotales_ssh::composite_hostkey::CompositeSigner>,
        blob: Vec<u8>,
    },
    #[cfg(feature = "mldsa")]
    Mldsa(Box<neotales_ssh::mldsa_hostkey::MldsaSigner>),
    Certificate {
        signer: std::sync::Arc<Ed25519Signer>,
        blob: Vec<u8>,
    },
    Ed25519(std::sync::Arc<Ed25519Signer>),
    Rsa(Box<neotales_ssh::rsa_hostkey::RsaHostSigner>),
    Ecdsa(Box<neotales_ssh::ecdsa_hostkey::EcdsaSigner>),
    EcdsaP384(Box<neotales_ssh::ecdsa_hostkey::EcdsaP384Signer>),
    EcdsaP521(Box<neotales_ssh::ecdsa_hostkey::EcdsaP521Signer>),
    EcdsaCertificate {
        signer: Box<neotales_ssh::ecdsa_hostkey::EcdsaSigner>,
        blob: Vec<u8>,
    },
    EcdsaP384Certificate {
        signer: Box<neotales_ssh::ecdsa_hostkey::EcdsaP384Signer>,
        blob: Vec<u8>,
    },
    EcdsaP521Certificate {
        signer: Box<neotales_ssh::ecdsa_hostkey::EcdsaP521Signer>,
        blob: Vec<u8>,
    },
    RsaCertificate {
        signer: Box<neotales_ssh::rsa_hostkey::RsaHostSigner>,
        blob: Vec<u8>,
    },
}

impl HostSigner {
    pub(crate) fn supports(&self, algorithm: &str) -> bool {
        #[cfg(feature = "mldsa")]
        if let Self::Composite(signer) = self {
            return signer.algorithm_name() == algorithm;
        }
        #[cfg(feature = "mldsa")]
        if let Self::CompositeCertificate { signer, .. } = self {
            return signer.certificate_algorithm_name() == algorithm;
        }
        #[cfg(feature = "mldsa")]
        if let Self::Mldsa(signer) = self {
            return signer.public_key().algorithm().name() == algorithm;
        }
        let supported = matches!(
            (self, algorithm),
            (
                Self::Certificate { .. },
                neotales_ssh::cert::SSH_ED25519_CERT_V01
            ) | (Self::Ed25519(_), SSH_ED25519)
                | (Self::Rsa(_), "rsa-sha2-256" | "rsa-sha2-512")
                | (Self::Ecdsa(_), "ecdsa-sha2-nistp256")
                | (Self::EcdsaP384(_), "ecdsa-sha2-nistp384")
                | (Self::EcdsaP521(_), "ecdsa-sha2-nistp521")
                | (
                    Self::EcdsaCertificate { .. },
                    neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01
                )
                | (
                    Self::EcdsaP384Certificate { .. },
                    neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01
                )
                | (
                    Self::EcdsaP521Certificate { .. },
                    neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01
                )
                | (
                    Self::RsaCertificate { .. },
                    "rsa-sha2-512-cert-v01@openssh.com" | "rsa-sha2-256-cert-v01@openssh.com"
                )
        );
        #[cfg(feature = "legacy-algorithms")]
        if matches!((self, algorithm), (Self::Rsa(_), "ssh-rsa")) {
            return true;
        }
        supported
    }

    pub(crate) fn public_key_blob(&self) -> Result<Vec<u8>, HostKeyError> {
        match self {
            #[cfg(feature = "mldsa")]
            Self::Composite(signer) => signer.public_key_blob().map_err(map_composite_error),
            #[cfg(feature = "mldsa")]
            Self::CompositeCertificate { blob, .. }
            | Self::Certificate { blob, .. }
            | Self::EcdsaCertificate { blob, .. }
            | Self::EcdsaP384Certificate { blob, .. }
            | Self::EcdsaP521Certificate { blob, .. }
            | Self::RsaCertificate { blob, .. } => Ok(blob.clone()),
            #[cfg(feature = "mldsa")]
            Self::Mldsa(signer) => signer
                .public_key()
                .to_blob()
                .map_err(|_| HostKeyError::InvalidPublicKey),
            #[cfg(not(feature = "mldsa"))]
            Self::Certificate { blob, .. }
            | Self::EcdsaCertificate { blob, .. }
            | Self::EcdsaP384Certificate { blob, .. }
            | Self::EcdsaP521Certificate { blob, .. }
            | Self::RsaCertificate { blob, .. } => Ok(blob.clone()),
            Self::Ed25519(signer) => signer.public_key_blob(),
            Self::Rsa(signer) => signer
                .public_key_blob()
                .map_err(|_| HostKeyError::InvalidPublicKey),
            Self::Ecdsa(signer) => signer
                .public_key_blob()
                .map_err(|_| HostKeyError::InvalidPublicKey),
            Self::EcdsaP384(signer) => signer
                .public_key_blob()
                .map_err(|_| HostKeyError::InvalidPublicKey),
            Self::EcdsaP521(signer) => signer
                .public_key_blob()
                .map_err(|_| HostKeyError::InvalidPublicKey),
        }
    }

    pub(crate) fn sign(&self, hash: &[u8], algorithm: &str) -> Result<Vec<u8>, HostKeyError> {
        if !self.supports(algorithm) {
            return Err(HostKeyError::UnsupportedAlgorithm);
        }
        match self {
            #[cfg(feature = "mldsa")]
            Self::Composite(signer) | Self::CompositeCertificate { signer, .. } => {
                signer.sign(hash).map_err(map_composite_error)
            }
            #[cfg(feature = "mldsa")]
            Self::Mldsa(signer) => signer.sign(hash).map_err(|_| HostKeyError::SigningFailed),
            Self::Certificate { signer, .. } | Self::Ed25519(signer) => {
                signer.sign_exchange_hash(hash)
            }
            Self::Rsa(signer) => {
                #[cfg(feature = "legacy-algorithms")]
                let algorithm = if algorithm == "ssh-rsa" {
                    neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::LegacySha1
                } else {
                    neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::from_name(algorithm)
                        .map_err(|_| HostKeyError::UnsupportedAlgorithm)?
                };
                #[cfg(not(feature = "legacy-algorithms"))]
                let algorithm =
                    neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::from_name(algorithm)
                        .map_err(|_| HostKeyError::UnsupportedAlgorithm)?;
                signer
                    .sign_with_algorithm(hash, algorithm)
                    .map_err(|_| HostKeyError::SigningFailed)
            }
            Self::Ecdsa(signer) | Self::EcdsaCertificate { signer, .. } => signer
                .sign_exchange_hash(hash)
                .map_err(|_| HostKeyError::SigningFailed),
            Self::EcdsaP384(signer) | Self::EcdsaP384Certificate { signer, .. } => signer
                .sign_exchange_hash(hash)
                .map_err(|_| HostKeyError::SigningFailed),
            Self::EcdsaP521(signer) | Self::EcdsaP521Certificate { signer, .. } => signer
                .sign_exchange_hash(hash)
                .map_err(|_| HostKeyError::SigningFailed),
            Self::RsaCertificate { signer, .. } => {
                let algorithm = if algorithm == "rsa-sha2-512-cert-v01@openssh.com" {
                    neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::Sha512
                } else {
                    neotales_ssh::rsa_hostkey::RsaHostKeyAlgorithm::Sha256
                };
                signer
                    .sign_with_algorithm(hash, algorithm)
                    .map_err(|_| HostKeyError::SigningFailed)
            }
        }
    }
}

/// The Ed25519 host-key and signature algorithm.
pub const SSH_ED25519: &str = "ssh-ed25519";

/// The length of an Ed25519 seed accepted by [`Ed25519Signer::from_seed`].
pub const ED25519_SEED_LENGTH: usize = 32;

/// The length of a compressed Ed25519 public point.
pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;

/// The length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LENGTH: usize = 64;

/// A safe, non-sensitive error produced by the host-key boundary.
///
/// Error values never contain seeds, key points, signatures, exchange hashes,
/// callback errors, panic payloads, or attacker-controlled algorithm names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HostKeyError {
    /// An RFC 4251 primitive was malformed, truncated, or oversized.
    Wire(WireError),
    /// A host-key or signature algorithm was unsupported in its context.
    UnsupportedAlgorithm,
    /// A public-point or signature field did not have its exact required length.
    InvalidFieldLength,
    /// A host-key or signature blob contained bytes after its defined fields.
    TrailingData,
    /// A public key was invalid for its selected algorithm.
    InvalidPublicKey,
    /// A host-key signature (Ed25519, ECDSA, RSA SHA-2, or, with `mldsa`,
    /// ML-DSA/composite) was malformed or did not authenticate the exchange
    /// hash.
    InvalidSignature,
    /// The local host-key signing operation failed.
    SigningFailed,
    /// The application trust callback explicitly rejected the verified key.
    TrustRejected,
    /// The application trust callback panicked.
    VerifierPanicked,
}

impl fmt::Display for HostKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Wire(error) => return write!(formatter, "SSH host-key wire error: {error}"),
            Self::UnsupportedAlgorithm => "SSH host-key algorithm is unsupported",
            Self::InvalidFieldLength => "SSH host-key field has an invalid length",
            Self::TrailingData => "SSH host-key blob contains trailing data",
            Self::InvalidPublicKey => "SSH host public key is invalid",
            Self::InvalidSignature => "SSH host-key signature is invalid",
            Self::SigningFailed => "SSH host-key signing failed",
            Self::TrustRejected => "SSH host key was rejected by application trust policy",
            Self::VerifierPanicked => "SSH host-key trust callback panicked",
        })
    }
}

impl std::error::Error for HostKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(error) => Some(error),
            _ => None,
        }
    }
}

impl From<WireError> for HostKeyError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// Checks a negotiated host-key algorithm name.
///
/// Only the exact `ssh-ed25519` spelling is accepted by SSH-006.
///
/// # Errors
///
/// Returns [`HostKeyError::UnsupportedAlgorithm`] for every other name.
pub fn check_host_key_algorithm(algorithm: &str) -> Result<(), HostKeyError> {
    if algorithm == SSH_ED25519 {
        Ok(())
    } else {
        Err(HostKeyError::UnsupportedAlgorithm)
    }
}

/// A validated Ed25519 public point with its `ssh-ed25519` wire format.
///
/// The type validates both the 32-byte compressed point and weak/small-order
/// points when it is constructed. It does not by itself express application
/// trust in the key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Ed25519PublicKey(VerifyingKey);

impl Ed25519PublicKey {
    /// Validates a raw 32-byte compressed Ed25519 point.
    ///
    /// # Errors
    ///
    /// Returns [`HostKeyError::InvalidPublicKey`] when the point cannot be
    /// decompressed or is weak/small-order.
    pub fn from_point(point: &[u8; ED25519_PUBLIC_KEY_LENGTH]) -> Result<Self, HostKeyError> {
        let key = VerifyingKey::from_bytes(point).map_err(|_| HostKeyError::InvalidPublicKey)?;
        if key.is_weak() {
            return Err(HostKeyError::InvalidPublicKey);
        }
        Ok(Self(key))
    }

    /// Decodes a complete `string "ssh-ed25519" || string point` public-key blob.
    ///
    /// The algorithm and point length are exact, the point is validated, and
    /// every trailing byte is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`HostKeyError::Wire`] for truncated or oversized SSH strings,
    /// [`HostKeyError::UnsupportedAlgorithm`] for another algorithm,
    /// [`HostKeyError::InvalidFieldLength`] for a point that is not 32 bytes,
    /// [`HostKeyError::TrailingData`] for extra bytes, and
    /// [`HostKeyError::InvalidPublicKey`] for an invalid or weak point.
    pub fn from_blob(blob: &[u8]) -> Result<Self, HostKeyError> {
        let mut reader = Reader::new(blob);
        let algorithm = reader.read_string()?;
        if algorithm != SSH_ED25519.as_bytes() {
            return Err(HostKeyError::UnsupportedAlgorithm);
        }

        let point = reader.read_string()?;
        if point.len() != ED25519_PUBLIC_KEY_LENGTH {
            return Err(HostKeyError::InvalidFieldLength);
        }
        if !reader.is_empty() {
            return Err(HostKeyError::TrailingData);
        }

        let point = point
            .try_into()
            .map_err(|_| HostKeyError::InvalidFieldLength)?;
        Self::from_point(&point)
    }

    /// Returns the algorithm used by this public key.
    #[must_use]
    pub const fn algorithm() -> &'static str {
        SSH_ED25519
    }

    /// Returns the validated compressed public point.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LENGTH] {
        self.0.as_bytes()
    }

    /// Encodes the complete SSH public-key blob.
    ///
    /// # Errors
    ///
    /// Returns [`HostKeyError::Wire`] if the fixed-size value unexpectedly
    /// cannot be represented by the SSH wire encoder.
    pub fn to_blob(self) -> Result<Vec<u8>, HostKeyError> {
        encode_blob(self.as_bytes())
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ed25519PublicKey")
            .field("algorithm", &Self::algorithm())
            .field("point", self.as_bytes())
            .finish()
    }
}

/// A reusable Ed25519 host signer created from a caller-supplied seed.
///
/// The signer never exposes or serializes its secret key. Its debug output is
/// redacted, and the upstream signing key is wiped on drop. Construction also
/// wipes the caller-provided working seed buffer after the upstream copy is
/// initialized.
pub struct Ed25519Signer {
    signing_key: SigningKey,
    public_key: Ed25519PublicKey,
}

impl Ed25519Signer {
    /// Creates a signer from a mutable 32-byte Ed25519 seed.
    ///
    /// The seed is copied into the upstream zeroizing signing key and is then
    /// overwritten in `seed` before this function returns. Callers that need
    /// to retain the seed must make their own protected copy first.
    #[must_use]
    pub fn from_seed(seed: &mut [u8; ED25519_SEED_LENGTH]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        seed.zeroize();

        let public_key = Ed25519PublicKey(signing_key.verifying_key());
        Self {
            signing_key,
            public_key,
        }
    }

    /// Returns the algorithm supported by this signer.
    #[must_use]
    pub const fn algorithm() -> &'static str {
        SSH_ED25519
    }

    /// Returns the public key corresponding to this signer.
    #[must_use]
    pub const fn public_key(&self) -> &Ed25519PublicKey {
        &self.public_key
    }

    /// Encodes the signer's public key as an SSH host-key blob.
    ///
    /// # Errors
    ///
    /// Returns [`HostKeyError::Wire`] if the fixed-size value unexpectedly
    /// cannot be represented by the SSH wire encoder.
    pub fn public_key_blob(&self) -> Result<Vec<u8>, HostKeyError> {
        self.public_key.to_blob()
    }

    /// Signs raw exchange-hash bytes and returns a complete SSH signature blob.
    ///
    /// Ed25519 applies its internal SHA-512 operation to `exchange_hash`; this
    /// function does not wrap the hash in another SSH string. Signatures are
    /// deterministic for a fixed seed and message.
    ///
    /// # Errors
    ///
    /// Returns [`HostKeyError::SigningFailed`] if the upstream signer fails, or
    /// [`HostKeyError::Wire`] if the fixed-size signature cannot be encoded.
    pub fn sign_exchange_hash(&self, exchange_hash: &[u8]) -> Result<Vec<u8>, HostKeyError> {
        let signature = self
            .signing_key
            .try_sign(exchange_hash)
            .map_err(|_| HostKeyError::SigningFailed)?;
        let signature = signature.to_bytes();
        encode_blob(&signature)
    }
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ed25519Signer")
            .field("algorithm", &Self::algorithm())
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// Cryptographically verifies an SSH signature blob over raw exchange-hash bytes.
///
/// This function checks the public key supplied by the caller; it does **not**
/// establish application trust and never returns a [`VerifiedHostKey`]. Client
/// transports must use [`verify_and_trust_host_key`] with an explicit callback.
///
/// # Errors
///
/// Returns [`HostKeyError::UnsupportedAlgorithm`] for a wrong signature
/// algorithm, [`HostKeyError::InvalidFieldLength`] unless the detached
/// signature is exactly 64 bytes, [`HostKeyError::TrailingData`] for extra
/// bytes, and [`HostKeyError::InvalidSignature`] for malformed or incorrect
/// signatures. A bare 64-byte signature is therefore rejected.
pub fn verify_host_key_signature(
    public_key: &Ed25519PublicKey,
    signature_blob: &[u8],
    exchange_hash: &[u8],
) -> Result<(), HostKeyError> {
    let signature = decode_signature_blob(signature_blob)?;
    public_key
        .0
        .verify_strict(exchange_hash, &signature)
        .map_err(|_| HostKeyError::InvalidSignature)
}

/// Verifies a host-key signature and requires an explicit application trust decision.
///
/// Cryptographic verification always completes before `trust_callback` is
/// called. The callback receives the validated public key. `Ok(())` accepts the
/// key, any `Err` value rejects it, and a callback panic is contained and
/// returned as [`HostKeyError::VerifierPanicked`]. There is no optional
/// callback and no default accepting policy.
///
/// # Errors
///
/// Returns any malformed-blob, algorithm, public-key, or signature error from
/// strict verification; [`HostKeyError::TrustRejected`] when the callback
/// returns `Err`; or [`HostKeyError::VerifierPanicked`] when it panics.
pub fn verify_and_trust_host_key<F, E>(
    host_key_blob: &[u8],
    signature_blob: &[u8],
    exchange_hash: &[u8],
    trust_callback: F,
) -> Result<VerifiedHostKey, HostKeyError>
where
    F: FnOnce(&Ed25519PublicKey) -> Result<(), E>,
{
    let public_key = Ed25519PublicKey::from_blob(host_key_blob)?;
    verify_host_key_signature(&public_key, signature_blob, exchange_hash)?;

    match catch_unwind(AssertUnwindSafe(|| trust_callback(&public_key))) {
        Ok(Ok(())) => Ok(VerifiedHostKey(public_key)),
        Ok(Err(_callback_error)) => Err(HostKeyError::TrustRejected),
        Err(_panic_payload) => Err(HostKeyError::VerifierPanicked),
    }
}

/// Proof that a host key passed both cryptographic verification and application trust policy.
///
/// Values of this type can only be produced by [`verify_and_trust_host_key`].
/// The type has no `Default` implementation and no public constructor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedHostKey(Ed25519PublicKey);

impl VerifiedHostKey {
    /// Returns the cryptographically verified and application-trusted public key.
    #[must_use]
    pub const fn public_key(&self) -> &Ed25519PublicKey {
        &self.0
    }

    /// Encodes the trusted public key as an SSH host-key blob.
    ///
    /// # Errors
    ///
    /// Returns [`HostKeyError::Wire`] if the fixed-size value unexpectedly
    /// cannot be represented by the SSH wire encoder.
    pub fn to_blob(self) -> Result<Vec<u8>, HostKeyError> {
        self.0.to_blob()
    }
}

fn encode_blob(bytes: &[u8]) -> Result<Vec<u8>, HostKeyError> {
    let mut writer = Writer::new();
    writer.write_string(SSH_ED25519)?;
    writer.write_string(&bytes)?;
    Ok(writer.into_bytes())
}

fn decode_signature_blob(blob: &[u8]) -> Result<Signature, HostKeyError> {
    let mut reader = Reader::new(blob);
    let algorithm = reader.read_string()?;
    if algorithm != SSH_ED25519.as_bytes() {
        return Err(HostKeyError::UnsupportedAlgorithm);
    }

    let signature = reader.read_string()?;
    if signature.len() != ED25519_SIGNATURE_LENGTH {
        return Err(HostKeyError::InvalidFieldLength);
    }
    if !reader.is_empty() {
        return Err(HostKeyError::TrailingData);
    }

    let signature = signature
        .try_into()
        .map_err(|_| HostKeyError::InvalidFieldLength)?;
    Ok(Signature::from_bytes(&signature))
}

#[cfg(test)]
mod security_key_tests {
    use super::*;

    #[test]
    fn security_key_peer_signature_requires_verifier_before_trust() {
        for algorithm in [crate::security_key::ED25519, crate::security_key::ECDSA] {
            let mut signature = Writer::new();
            signature.write_string(algorithm).unwrap();
            let result = verify_algorithm_host_key(
                algorithm,
                &[],
                signature.as_bytes(),
                b"hash",
                None,
                |_| -> Result<(), ()> { panic!("trust must not be reached without verification") },
            );
            assert!(matches!(result, Err(HostKeyError::UnsupportedAlgorithm)));
        }
    }
}
