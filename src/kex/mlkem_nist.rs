//! RFC 10042 post-quantum hybrid key exchange using ML-KEM and NIST ECDH:
//! - `mlkem768nistp256-sha256`
//! - `mlkem1024nistp384-sha384`

use ml_kem::{Decapsulate, FromSeed, KeyExport, MlKem768, MlKem1024};
use p384::elliptic_curve::{point::AffineCoordinates, sec1::ToSec1Point};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

use super::{KexError, SharedSecret};

/// IANA / RFC 10042 KEX method name for ML-KEM-768 + NIST P-256 + SHA-256.
pub(crate) const MLKEM768_NISTP256_NAME: &str = "mlkem768nistp256-sha256";
/// IANA / RFC 10042 KEX method name for ML-KEM-1024 + NIST P-384 + SHA-384.
pub(crate) const MLKEM1024_NISTP384_NAME: &str = "mlkem1024nistp384-sha384";

const MLKEM_SEED_LEN: usize = 64;
const MLKEM_RANDOMNESS_LEN: usize = 32;
const MLKEM_SHARED_SECRET_LEN: usize = 32;

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const MLKEM1024_EK_LEN: usize = 1568;
const MLKEM1024_CT_LEN: usize = 1568;

const P256_COORD_LEN: usize = 32;
const P256_COMPRESSED_LEN: usize = 33;
const P256_UNCOMPRESSED_LEN: usize = 65;

const P384_COORD_LEN: usize = 48;
const P384_COMPRESSED_LEN: usize = 49;
const P384_UNCOMPRESSED_LEN: usize = 97;

/// Maximum wire size of `mlkem768nistp256-sha256` `C_INIT`.
pub(crate) const MLKEM768_CLIENT_MAX_LEN: usize = MLKEM768_EK_LEN + P256_UNCOMPRESSED_LEN;
/// Maximum wire size of `mlkem768nistp256-sha256` `S_REPLY`.
pub(crate) const MLKEM768_SERVER_MAX_LEN: usize = MLKEM768_CT_LEN + P256_UNCOMPRESSED_LEN;
/// Maximum wire size of `mlkem1024nistp384-sha384` `C_INIT`.
pub(crate) const MLKEM1024_CLIENT_MAX_LEN: usize = MLKEM1024_EK_LEN + P384_UNCOMPRESSED_LEN;
/// Maximum wire size of `mlkem1024nistp384-sha384` `S_REPLY`.
pub(crate) const MLKEM1024_SERVER_MAX_LEN: usize = MLKEM1024_CT_LEN + P384_UNCOMPRESSED_LEN;

enum ClientState {
    M768P256 {
        dk: Box<ml_kem::DecapsulationKey<MlKem768>>,
        ec: p256::SecretKey,
    },
    M1024P384 {
        dk: Box<ml_kem::DecapsulationKey<MlKem1024>>,
        ec: p384::SecretKey,
    },
}

/// Client-side ephemeral state for RFC 10042 ML-KEM + NIST ECDH KEX.
pub(crate) struct Client {
    pub(crate) public: Vec<u8>,
    state: ClientState,
}

impl Client {
    /// Generates fresh ML-KEM and ECDH key pairs for `algorithm`.
    pub(crate) fn new(algorithm: &str) -> Result<Self, KexError> {
        match algorithm {
            MLKEM768_NISTP256_NAME => {
                let (dk, ek_bytes) = kem_generate_768()?;
                let ec = generate_p256()?;
                let point_bytes = ec.public_key().to_sec1_point(false).to_bytes();
                let public = concat_parts(&ek_bytes, point_bytes.as_ref());
                Ok(Self {
                    public,
                    state: ClientState::M768P256 {
                        dk: Box::new(dk),
                        ec,
                    },
                })
            }
            MLKEM1024_NISTP384_NAME => {
                let (dk, ek_bytes) = kem_generate_1024()?;
                let ec = generate_p384()?;
                let point_bytes = ec.public_key().to_sec1_point(false).to_bytes();
                let public = concat_parts(&ek_bytes, point_bytes.as_ref());
                Ok(Self {
                    public,
                    state: ClientState::M1024P384 {
                        dk: Box::new(dk),
                        ec,
                    },
                })
            }
            _ => Err(KexError::AlgorithmMismatch),
        }
    }

    /// Completes the key exchange using the server's `S_REPLY` (`S_CT2 || S_PK1`).
    pub(crate) fn complete(self, server_reply: &[u8]) -> Result<SharedSecret, KexError> {
        match self.state {
            ClientState::M768P256 { dk, ec } => {
                let (ct_bytes, ec_bytes) = split_pair(server_reply, MLKEM768_CT_LEN)?;
                let k_ec = agree_p256(&ec, ec_bytes)?;
                let k_pq = kem_decapsulate_768(dk.as_ref(), ct_bytes)?;
                combine_sha256(k_pq.as_slice(), k_ec.as_slice())
            }
            ClientState::M1024P384 { dk, ec } => {
                let (ct_bytes, ec_bytes) = split_pair(server_reply, MLKEM1024_CT_LEN)?;
                let k_ec = agree_p384(&ec, ec_bytes)?;
                let k_pq = kem_decapsulate_1024(dk.as_ref(), ct_bytes)?;
                combine_sha384(k_pq.as_slice(), k_ec.as_slice())
            }
        }
    }
}

/// Server-side response for RFC 10042 ML-KEM + NIST ECDH KEX.
pub(crate) fn respond(
    algorithm: &str,
    client_init: &[u8],
) -> Result<(Vec<u8>, SharedSecret), KexError> {
    match algorithm {
        MLKEM768_NISTP256_NAME => {
            let (ek_bytes, point_bytes) = split_pair(client_init, MLKEM768_EK_LEN)?;
            let ec = generate_p256()?;
            let k_ec = agree_p256(&ec, point_bytes)?;
            let (ct, k_pq) = kem_encapsulate_768(ek_bytes)?;
            let shared = combine_sha256(k_pq.as_slice(), k_ec.as_slice())?;
            let ec_pub = ec.public_key().to_sec1_point(false).to_bytes();
            Ok((concat_parts(&ct, ec_pub.as_ref()), shared))
        }
        MLKEM1024_NISTP384_NAME => {
            let (ek_bytes, point_bytes) = split_pair(client_init, MLKEM1024_EK_LEN)?;
            let ec = generate_p384()?;
            let k_ec = agree_p384(&ec, point_bytes)?;
            let (ct, k_pq) = kem_encapsulate_1024(ek_bytes)?;
            let shared = combine_sha384(k_pq.as_slice(), k_ec.as_slice())?;
            let ec_pub = ec.public_key().to_sec1_point(false).to_bytes();
            Ok((concat_parts(&ct, ec_pub.as_ref()), shared))
        }
        _ => Err(KexError::AlgorithmMismatch),
    }
}

fn concat_parts(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(first.len().saturating_add(second.len()));
    out.extend_from_slice(first);
    out.extend_from_slice(second);
    out
}

fn split_pair(bytes: &[u8], prefix_len: usize) -> Result<(&[u8], &[u8]), KexError> {
    if bytes.len() <= prefix_len {
        return Err(KexError::InvalidPublicKey);
    }
    Ok(bytes.split_at(prefix_len))
}

fn random_mlkem_seed() -> Result<Zeroizing<ml_kem::Seed>, KexError> {
    let mut seed_bytes = Zeroizing::new([0_u8; MLKEM_SEED_LEN]);
    getrandom::fill(seed_bytes.as_mut()).map_err(|_| KexError::EntropyFailure)?;
    Ok(Zeroizing::new(ml_kem::Seed::from(*seed_bytes)))
}

fn random_mlkem_rnd() -> Result<Zeroizing<ml_kem::B32>, KexError> {
    let mut rnd_bytes = Zeroizing::new([0_u8; MLKEM_RANDOMNESS_LEN]);
    getrandom::fill(rnd_bytes.as_mut()).map_err(|_| KexError::EntropyFailure)?;
    Ok(Zeroizing::new(ml_kem::B32::from(*rnd_bytes)))
}

macro_rules! define_kem_helpers {
    ($param:ident, $gen:ident, $encap:ident, $decap:ident) => {
        fn $gen() -> Result<(ml_kem::DecapsulationKey<$param>, Vec<u8>), KexError> {
            let seed = random_mlkem_seed()?;
            let (dk, ek) = $param::from_seed(&seed);
            Ok((dk, ek.to_bytes().to_vec()))
        }

        fn $encap(
            ek_bytes: &[u8],
        ) -> Result<(Vec<u8>, Zeroizing<[u8; MLKEM_SHARED_SECRET_LEN]>), KexError> {
            let key_array = ml_kem::Key::<ml_kem::EncapsulationKey<$param>>::try_from(ek_bytes)
                .map_err(|_| KexError::InvalidPublicKey)?;
            let ek = ml_kem::EncapsulationKey::<$param>::new(&key_array)
                .map_err(|_| KexError::InvalidPublicKey)?;
            let rnd = random_mlkem_rnd()?;
            let (ct, ss) = ek.encapsulate_deterministic(&rnd);
            let ss_zero = Zeroizing::new(ss);
            let mut out = Zeroizing::new([0_u8; MLKEM_SHARED_SECRET_LEN]);
            out.copy_from_slice(ss_zero.as_slice());
            Ok((ct.to_vec(), out))
        }

        fn $decap(
            dk: &ml_kem::DecapsulationKey<$param>,
            ct_bytes: &[u8],
        ) -> Result<Zeroizing<[u8; MLKEM_SHARED_SECRET_LEN]>, KexError> {
            let ct = ml_kem::Ciphertext::<$param>::try_from(ct_bytes)
                .map_err(|_| KexError::InvalidPublicKey)?;
            let ss = Zeroizing::new(dk.decapsulate(&ct));
            let mut out = Zeroizing::new([0_u8; MLKEM_SHARED_SECRET_LEN]);
            out.copy_from_slice(ss.as_slice());
            Ok(out)
        }
    };
}

define_kem_helpers!(
    MlKem768,
    kem_generate_768,
    kem_encapsulate_768,
    kem_decapsulate_768
);
define_kem_helpers!(
    MlKem1024,
    kem_generate_1024,
    kem_encapsulate_1024,
    kem_decapsulate_1024
);

fn valid_sec1_point_len(bytes: &[u8], compressed: usize, uncompressed: usize) -> bool {
    match bytes.first().copied() {
        Some(0x04) => bytes.len() == uncompressed,
        Some(0x02 | 0x03) => bytes.len() == compressed,
        _ => false,
    }
}

fn generate_p256() -> Result<p256::SecretKey, KexError> {
    for _ in 0..128 {
        let mut raw = Zeroizing::new([0_u8; P256_COORD_LEN]);
        getrandom::fill(raw.as_mut()).map_err(|_| KexError::EntropyFailure)?;
        if let Ok(key) = p256::SecretKey::from_slice(raw.as_slice()) {
            return Ok(key);
        }
    }
    Err(KexError::EntropyFailure)
}

fn generate_p384() -> Result<p384::SecretKey, KexError> {
    for _ in 0..128 {
        let mut raw = Zeroizing::new([0_u8; P384_COORD_LEN]);
        getrandom::fill(raw.as_mut()).map_err(|_| KexError::EntropyFailure)?;
        if let Ok(key) = p384::SecretKey::from_slice(raw.as_slice()) {
            return Ok(key);
        }
    }
    Err(KexError::EntropyFailure)
}

fn agree_p256(
    secret: &p256::SecretKey,
    peer_bytes: &[u8],
) -> Result<Zeroizing<[u8; P256_COORD_LEN]>, KexError> {
    if !valid_sec1_point_len(peer_bytes, P256_COMPRESSED_LEN, P256_UNCOMPRESSED_LEN) {
        return Err(KexError::InvalidPublicKey);
    }
    let peer =
        p256::PublicKey::from_sec1_bytes(peer_bytes).map_err(|_| KexError::InvalidPublicKey)?;
    let scalar = Zeroizing::new(secret.to_nonzero_scalar());
    let point = Zeroizing::new((peer.to_projective() * scalar.as_ref()).to_affine());
    if bool::from(point.is_identity()) {
        return Err(KexError::NonContributorySecret);
    }
    let x = Zeroizing::new(point.x());
    let mut out = Zeroizing::new([0_u8; P256_COORD_LEN]);
    out.copy_from_slice(x.as_slice());
    Ok(out)
}

fn agree_p384(
    secret: &p384::SecretKey,
    peer_bytes: &[u8],
) -> Result<Zeroizing<[u8; P384_COORD_LEN]>, KexError> {
    if !valid_sec1_point_len(peer_bytes, P384_COMPRESSED_LEN, P384_UNCOMPRESSED_LEN) {
        return Err(KexError::InvalidPublicKey);
    }
    let peer =
        p384::PublicKey::from_sec1_bytes(peer_bytes).map_err(|_| KexError::InvalidPublicKey)?;
    let scalar = Zeroizing::new(secret.to_nonzero_scalar());
    let point = Zeroizing::new((peer.to_projective() * scalar.as_ref()).to_affine());
    if bool::from(point.is_identity()) {
        return Err(KexError::NonContributorySecret);
    }
    let x = Zeroizing::new(point.x());
    let mut out = Zeroizing::new([0_u8; P384_COORD_LEN]);
    out.copy_from_slice(x.as_slice());
    Ok(out)
}

fn combine_sha256(k_pq: &[u8], k_cl: &[u8]) -> Result<SharedSecret, KexError> {
    let mut material = Zeroizing::new(Vec::with_capacity(k_pq.len() + k_cl.len()));
    material.extend_from_slice(k_pq);
    material.extend_from_slice(k_cl);
    let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(&*material)));
    SharedSecret::from_raw_string(digest.as_slice())
}

fn combine_sha384(k_pq: &[u8], k_cl: &[u8]) -> Result<SharedSecret, KexError> {
    let mut material = Zeroizing::new(Vec::with_capacity(k_pq.len() + k_cl.len()));
    material.extend_from_slice(k_pq);
    material.extend_from_slice(k_cl);
    let digest = Zeroizing::new(<[u8; 48]>::from(Sha384::digest(&*material)));
    SharedSecret::from_raw_string(digest.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768nistp256_round_trip_and_string_encoding() {
        let client = Client::new(MLKEM768_NISTP256_NAME).expect("client init");
        assert_eq!(client.public.len(), MLKEM768_CLIENT_MAX_LEN);
        let (reply, server_secret) =
            respond(MLKEM768_NISTP256_NAME, &client.public).expect("server respond");
        assert_eq!(reply.len(), MLKEM768_SERVER_MAX_LEN);
        let client_secret = client.complete(&reply).expect("client complete");
        assert_eq!(client_secret.as_bytes(), server_secret.as_bytes());
        // SSH string encoding: 4-byte length prefix (32) + 32-byte digest = 36 bytes.
        assert_eq!(client_secret.as_bytes().len(), 4 + 32);
        assert_eq!(&client_secret.as_bytes()[..4], &[0, 0, 0, 32]);
    }

    #[test]
    fn mlkem1024nistp384_round_trip_and_string_encoding() {
        let client = Client::new(MLKEM1024_NISTP384_NAME).expect("client init");
        assert_eq!(client.public.len(), MLKEM1024_CLIENT_MAX_LEN);
        let (reply, server_secret) =
            respond(MLKEM1024_NISTP384_NAME, &client.public).expect("server respond");
        assert_eq!(reply.len(), MLKEM1024_SERVER_MAX_LEN);
        let client_secret = client.complete(&reply).expect("client complete");
        assert_eq!(client_secret.as_bytes(), server_secret.as_bytes());
        // SSH string encoding: 4-byte length prefix (48) + 48-byte digest = 52 bytes.
        assert_eq!(client_secret.as_bytes().len(), 4 + 48);
        assert_eq!(&client_secret.as_bytes()[..4], &[0, 0, 0, 48]);
    }

    #[test]
    fn tampered_ciphertext_changes_shared_secret_via_implicit_rejection() {
        let client = Client::new(MLKEM768_NISTP256_NAME).expect("client init");
        let (mut reply, server_secret) =
            respond(MLKEM768_NISTP256_NAME, &client.public).expect("server respond");
        reply[0] ^= 0xff;
        let client_secret = client
            .complete(&reply)
            .expect("implicit rejection completes");
        assert_ne!(client_secret.as_bytes(), server_secret.as_bytes());
    }

    #[test]
    fn rejects_invalid_lengths_and_sec1_points() {
        let client = Client::new(MLKEM1024_NISTP384_NAME).expect("client init");
        assert!(respond(MLKEM1024_NISTP384_NAME, &client.public[..100]).is_err());

        let mut bad_point = client.public.clone();
        bad_point.truncate(MLKEM1024_EK_LEN);
        bad_point.push(0x00); // SEC1 point at infinity
        assert!(respond(MLKEM1024_NISTP384_NAME, &bad_point).is_err());

        assert!(client.complete(&[0_u8; 10]).is_err());
    }
}
