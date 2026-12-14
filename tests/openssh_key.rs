// `missing_docs` is a workspace lint aimed at the published API. An integration
// test binary has no public API to document, so the lint firing here is noise
// rather than a finding, and leaving it in makes the real count on the library
// unreadable. Scoped to this file: an undocumented public item in the crate is
// still reported.
#![allow(missing_docs, unreachable_pub)]

// `OpenSshPrivateKey`'s accessors are public and reachable from the crate root;
// this harness compiles `openssh_key.rs` as a private module copy, so
// `unreachable_pub` on an accessor it happens not to call says nothing about
// the API.
#[allow(dead_code, unreachable_pub)]
#[path = "../src/openssh_key.rs"]
mod openssh_key;

use std::error::Error;

use ed25519_dalek::SigningKey;
use neotales_ssh::ecdsa_hostkey::{
    EcdsaP384PublicKey, EcdsaP384Signer, EcdsaP521PublicKey, EcdsaP521Signer, EcdsaSigner,
    verify_p384_host_key_signature, verify_p521_host_key_signature,
};
use neotales_ssh::hostkey::Ed25519Signer;
use neotales_ssh::{Reader, Writer};
use neotales_x509::openssh_bcrypt::derive_key;
use openssh_key::{OpenSshKeyError, parse_openssh_private_key};

use aes::cipher::{KeyIvInit, StreamCipher};

const MAGIC: &[u8] = b"openssh-key-v1\0";
const NONE_BLOCK_SIZE: usize = 8;
const AES_BLOCK_SIZE: usize = 16;
const ROUNDS: u32 = 4;
const SALT: &[u8] = b"openssh-key-v1-test-salt";
const PASSPHRASE: &[u8] = b"correct-passphrase";
const COMMENT: &[u8] = b"fixture-comment";
const SEED: [u8; 32] = [0x42; 32];

#[test]
fn unencrypted_ed25519_round_trips_public_blob_and_signer() -> Result<(), Box<dyn Error>> {
    let (fixture, expected_public_blob) = plaintext_fixture(&SEED)?;
    let mut passphrase = b"unused".to_vec();
    let parsed = parse_openssh_private_key(&fixture, &mut passphrase)?;

    assert_eq!(parsed.public_blob(), expected_public_blob);
    assert_eq!(
        parsed.seed().ok_or(OpenSshKeyError::InvalidPrivateKey)?,
        SEED
    );
    assert!(passphrase.iter().all(|byte| *byte == 0));

    let parsed_seed = parsed.seed().ok_or(OpenSshKeyError::InvalidPrivateKey)?;
    let mut signer_seed = [0_u8; 32];
    signer_seed.copy_from_slice(parsed_seed);
    let signer = Ed25519Signer::from_seed(&mut signer_seed);
    assert_eq!(signer.public_key_blob()?, parsed.public_blob());
    Ok(())
}

#[test]
fn aes256_ctr_bcrypt_fixture_parses_with_the_correct_passphrase() -> Result<(), Box<dyn Error>> {
    let (fixture, expected_public_blob) = encrypted_fixture(&SEED)?;
    let mut passphrase = PASSPHRASE.to_vec();
    let parsed = parse_openssh_private_key(&fixture, &mut passphrase)?;

    assert_eq!(parsed.public_blob(), expected_public_blob);
    assert_eq!(
        parsed.seed().ok_or(OpenSshKeyError::InvalidPrivateKey)?,
        SEED
    );
    assert!(passphrase.iter().all(|byte| *byte == 0));
    Ok(())
}

#[test]
fn encrypted_key_above_default_round_budget_is_a_work_limit_error() -> Result<(), Box<dyn Error>> {
    // The header declares 4,097 bcrypt rounds, one above the default
    // `DEFAULT_MAX_ROUNDS`. The parser must refuse the work before deriving
    // and report a budget refusal, never a wrong passphrase. The ciphertext
    // itself is irrelevant: the KDF check happens first.
    let rounds = 4_097_u32;
    let public = public_point(&SEED);
    let mut private = pad_private_section(ed25519_private_section(&SEED, &public)?, AES_BLOCK_SIZE);
    let derived = derive_key(PASSPHRASE, SALT, ROUNDS, 48)?;
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&derived[..32], &derived[32..])?;
    cipher.apply_keystream(&mut private);

    let mut kdf_options = Vec::new();
    kdf_options.extend_from_slice(&ssh_string(SALT)?);
    kdf_options.extend_from_slice(&rounds.to_be_bytes());
    let fixture = container(
        b"aes256-ctr",
        b"bcrypt",
        &kdf_options,
        1,
        &public_blob(&public)?,
        &private,
    )?;
    let mut passphrase = PASSPHRASE.to_vec();
    assert_eq!(
        parse_openssh_private_key(&fixture, &mut passphrase).err(),
        Some(OpenSshKeyError::KdfWorkLimitExceeded)
    );
    assert!(passphrase.iter().all(|byte| *byte == 0));
    Ok(())
}

#[test]
fn oversized_rsa_private_exponent_and_coefficient_are_rejected() -> Result<(), Box<dyn Error>> {
    for oversized in [2_usize, 3] {
        let mut public = Writer::new();
        public.write_string("ssh-rsa")?;
        public.write_mpint(&[3_u8][..])?;
        public.write_mpint(&[15_u8][..])?;
        let mut private = Writer::new();
        private.write_u32(17);
        private.write_u32(17);
        private.write_string("ssh-rsa")?;
        for (index, small) in [15_u8, 3, 7, 2, 3, 5].into_iter().enumerate() {
            let value = if index == oversized {
                vec![0x41; 1025]
            } else {
                vec![small]
            };
            private.write_mpint(&value[..])?;
        }
        private.write_string(COMMENT)?;
        let section = pad_private_section(private.into_bytes(), NONE_BLOCK_SIZE);
        let fixture = container(b"none", b"none", &[], 1, &public.into_bytes(), &section)?;
        let mut passphrase = b"synthetic-passphrase".to_vec();
        assert_eq!(
            parse_openssh_private_key(&fixture, &mut passphrase).err(),
            Some(OpenSshKeyError::InvalidPrivateKey)
        );
        assert!(passphrase.iter().all(|byte| *byte == 0));
    }
    Ok(())
}

#[test]
fn rsa_component_limits_apply_to_plaintext_and_encrypted_containers() -> Result<(), Box<dyn Error>>
{
    for encrypted in [false, true] {
        for oversized in 0..6 {
            let fixture = synthetic_rsa_fixture(Some(oversized), None, 32 * 1024, encrypted)?;
            let mut passphrase = PASSPHRASE.to_vec();
            let error = parse_openssh_private_key(&fixture, &mut passphrase).unwrap_err();
            assert_eq!(error, OpenSshKeyError::InvalidPrivateKey);
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("CANARY-RSA"));
            assert!(!rendered.contains(std::str::from_utf8(PASSPHRASE)?));
            assert!(passphrase.iter().all(|byte| *byte == 0));
        }
        for oversized in 0..2 {
            let fixture = synthetic_rsa_fixture(None, Some(oversized), 32 * 1024, encrypted)?;
            let mut passphrase = PASSPHRASE.to_vec();
            let error = parse_openssh_private_key(&fixture, &mut passphrase).unwrap_err();
            assert_eq!(error, OpenSshKeyError::InvalidPublicKey);
            assert!(!format!("{error} {error:?}").contains("CANARY-RSA"));
            assert!(passphrase.iter().all(|byte| *byte == 0));
        }
    }
    Ok(())
}

#[test]
fn rsa_component_limit_refuses_more_than_1024_bytes() -> Result<(), Box<dyn Error>> {
    // A structurally consistent fixture needs real RSA components now that
    // private-key validation is complete. This test only exercises the
    // pre-arithmetic wire-size bound, so the payload is synthetic and must be
    // rejected once a component exceeds 1024 bytes.
    for encrypted in [false, true] {
        let fixture = synthetic_rsa_fixture(Some(2), None, 1025, encrypted)?;
        let mut passphrase = PASSPHRASE.to_vec();
        assert_eq!(
            parse_openssh_private_key(&fixture, &mut passphrase).err(),
            Some(OpenSshKeyError::InvalidPrivateKey)
        );
        assert!(passphrase.iter().all(|byte| *byte == 0));
    }
    Ok(())
}

fn synthetic_rsa_fixture(
    oversized_private: Option<usize>,
    oversized_public: Option<usize>,
    component_length: usize,
    encrypted: bool,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut large = vec![b'A'; component_length];
    // Force the canonical positive sign-padding byte, including at the limit.
    large[0] = 0x80;
    large[1..11].copy_from_slice(b"CANARY-RSA");
    let mut public = Writer::new();
    public.write_string("ssh-rsa")?;
    for (index, small) in [3_u8, 15].into_iter().enumerate() {
        let small = [small];
        positive_mpint(
            &mut public,
            if oversized_public == Some(index) {
                &large
            } else {
                &small
            },
        )?;
    }
    let mut private = Writer::new();
    private.write_u32(17);
    private.write_u32(17);
    private.write_string("ssh-rsa")?;
    for (index, small) in [15_u8, 3, 7, 2, 3, 5].into_iter().enumerate() {
        let small = [small];
        positive_mpint(
            &mut private,
            if oversized_private == Some(index) {
                &large
            } else {
                &small
            },
        )?;
    }
    private.write_string(COMMENT)?;
    let block = if encrypted {
        AES_BLOCK_SIZE
    } else {
        NONE_BLOCK_SIZE
    };
    let mut section = pad_private_section(private.into_bytes(), block);
    let mut kdf_options = Writer::new();
    let (cipher_name, kdf_name) = if encrypted {
        let derived = derive_key(PASSPHRASE, SALT, ROUNDS, 48)?;
        let mut cipher =
            ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&derived[..32], &derived[32..])?;
        cipher.apply_keystream(&mut section);
        kdf_options.write_string(SALT)?;
        kdf_options.write_u32(ROUNDS);
        (b"aes256-ctr".as_slice(), b"bcrypt".as_slice())
    } else {
        (b"none".as_slice(), b"none".as_slice())
    };
    container(
        cipher_name,
        kdf_name,
        kdf_options.as_bytes(),
        1,
        &public.into_bytes(),
        &section,
    )
}

#[test]
fn wrong_passphrase_fails_without_echoing_the_passphrase() -> Result<(), Box<dyn Error>> {
    let (fixture, _) = encrypted_fixture(&SEED)?;
    let wrong_passphrase = "wrong-passphrase";
    let mut passphrase = wrong_passphrase.as_bytes().to_vec();
    let error = parse_openssh_private_key(&fixture, &mut passphrase)
        .expect_err("the encrypted fixture must reject a wrong passphrase");

    assert!(!error.to_string().contains(wrong_passphrase));
    assert!(!format!("{error:?}").contains(wrong_passphrase));
    let mut passphrase = wrong_passphrase.as_bytes().to_vec();
    let error = neotales_ssh::private_key::import_openssh(&fixture, &mut passphrase)
        .expect_err("wrong passphrase must not import a signer");
    assert!(!format!("{error:?}").contains(wrong_passphrase));
    assert!(passphrase.iter().all(|byte| *byte == 0));
    let mut passphrase = PASSPHRASE.to_vec();
    let imported = neotales_ssh::private_key::import_openssh(&fixture, &mut passphrase)?;
    assert_eq!(
        imported.public_key_blob()?,
        public_blob(&public_point(&SEED))?
    );
    assert!(passphrase.iter().all(|byte| *byte == 0));
    Ok(())
}

#[test]
fn rejects_a_second_key() -> Result<(), Box<dyn Error>> {
    let public = public_point(&SEED);
    let private = pad_private_section(ed25519_private_section(&SEED, &public)?, NONE_BLOCK_SIZE);
    let public_blob = public_blob(&public)?;
    let fixture = container(b"none", b"none", &[], 2, &public_blob, &private)?;
    let mut passphrase = b"unused".to_vec();

    assert_eq!(
        parse_openssh_private_key(&fixture, &mut passphrase).err(),
        Some(OpenSshKeyError::InvalidKeyCount)
    );
    Ok(())
}

#[test]
fn rejects_an_unknown_cipher_and_an_outer_point_mismatch() -> Result<(), Box<dyn Error>> {
    let public = public_point(&SEED);
    let private = pad_private_section(ed25519_private_section(&SEED, &public)?, NONE_BLOCK_SIZE);
    let encoded_public_blob = public_blob(&public)?;
    let unknown_cipher_fixture = container(
        b"chacha20-poly1305@openssh.com",
        b"none",
        &[],
        1,
        &encoded_public_blob,
        &private,
    )?;
    let mut passphrase = b"unused".to_vec();
    assert_eq!(
        parse_openssh_private_key(&unknown_cipher_fixture, &mut passphrase).err(),
        Some(OpenSshKeyError::UnsupportedCipher)
    );

    let other_public = public_point(&[0x24; 32]);
    let mismatched_fixture = container(
        b"none",
        b"none",
        &[],
        1,
        &public_blob(&other_public)?,
        &private,
    )?;
    let mut passphrase = b"unused".to_vec();
    assert_eq!(
        parse_openssh_private_key(&mismatched_fixture, &mut passphrase).err(),
        Some(OpenSshKeyError::PublicKeyMismatch)
    );
    Ok(())
}

#[test]
fn accepts_a_valid_ecdsa_scalar_with_its_canonical_short_mpint_encoding()
-> Result<(), Box<dyn Error>> {
    let mut scalar = [0_u8; 32];
    scalar[31] = 1;
    let signer = EcdsaSigner::from_secret_scalar_bytes(&scalar)?;
    let public_blob = signer.public_key_blob()?;
    let mut public_reader = Reader::new(&public_blob);
    assert_eq!(public_reader.read_string()?, b"ecdsa-sha2-nistp256");
    assert_eq!(public_reader.read_string()?, b"nistp256");
    let point = public_reader.read_string()?.to_vec();
    assert!(public_reader.is_empty());

    let mut private = Writer::new();
    private.write_uint32(0x1357_9bdf);
    private.write_uint32(0x1357_9bdf);
    private.write_string("ecdsa-sha2-nistp256")?;
    private.write_string("nistp256")?;
    private.write_string(&point)?;
    private.write_mpint(&scalar[..])?;
    private.write_string(COMMENT)?;
    let private = private.into_bytes();
    let private_section = pad_private_section(private, NONE_BLOCK_SIZE);
    let fixture = container(b"none", b"none", &[], 1, &public_blob, &private_section)?;
    let mut passphrase = Vec::new();
    let parsed = parse_openssh_private_key(&fixture, &mut passphrase)?;

    assert_eq!(parsed.ecdsa_secret(), Some(&scalar));
    assert_eq!(parsed.public_blob(), public_blob);
    Ok(())
}

/// Extracts the SEC1 point (third field) from an ECDSA public blob.
fn ecdsa_point(blob: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut reader = Reader::new(blob);
    reader.read_string()?;
    reader.read_string()?;
    let point = reader.read_string()?.to_vec();
    assert!(reader.is_empty());
    Ok(point)
}

/// Builds an `openssh-key-v1` container for an ECDSA key. `scalar` is the
/// mpint magnitude written into the private section (it may be shorter than
/// the padded secret); `public_blob` is the outer blob and `declared_point`
/// the point repeated in the private section, which the mismatch tests vary
/// independently.
fn ecdsa_openssh_fixture(
    algorithm: &[u8],
    curve: &[u8],
    public_blob: &[u8],
    declared_point: &[u8],
    scalar: &[u8],
    encrypted: bool,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut private = Writer::new();
    private.write_uint32(0x1357_9bdf);
    private.write_uint32(0x1357_9bdf);
    private.write_string(algorithm)?;
    private.write_string(curve)?;
    private.write_string(declared_point)?;
    positive_mpint(&mut private, scalar)?;
    private.write_string(COMMENT)?;
    let block = if encrypted {
        AES_BLOCK_SIZE
    } else {
        NONE_BLOCK_SIZE
    };
    let mut section = pad_private_section(private.into_bytes(), block);
    let mut options = Writer::new();
    let (cipher, kdf) = if encrypted {
        let derived = derive_key(PASSPHRASE, SALT, ROUNDS, 48)?;
        let mut cipher =
            ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&derived[..32], &derived[32..])?;
        cipher.apply_keystream(&mut section);
        options.write_string(SALT)?;
        options.write_u32(ROUNDS);
        (b"aes256-ctr".as_slice(), b"bcrypt".as_slice())
    } else {
        (b"none".as_slice(), b"none".as_slice())
    };
    container(cipher, kdf, options.as_bytes(), 1, public_blob, &section)
}

#[test]
fn p384_openssh_key_parses_unencrypted_and_encrypted_and_signs() -> Result<(), Box<dyn Error>> {
    let scalar = [0x2a_u8; 48];
    let signer = EcdsaP384Signer::from_private_bytes(scalar)?;
    let public_blob = signer.public_key_blob()?;
    let point = ecdsa_point(&public_blob)?;
    for encrypted in [false, true] {
        let fixture = ecdsa_openssh_fixture(
            b"ecdsa-sha2-nistp384",
            b"nistp384",
            &public_blob,
            &point,
            &scalar,
            encrypted,
        )?;
        let mut passphrase = if encrypted {
            PASSPHRASE.to_vec()
        } else {
            Vec::new()
        };
        let parsed = parse_openssh_private_key(&fixture, &mut passphrase)?;
        assert_eq!(parsed.ecdsa_p384_secret(), Some(&scalar));
        assert_eq!(parsed.public_blob(), public_blob);
        assert_eq!(parsed.comment(), COMMENT);
        assert!(passphrase.iter().all(|byte| *byte == 0));
        // Signing round-trip from the parsed secret.
        let secret = parsed
            .ecdsa_p384_secret()
            .ok_or(OpenSshKeyError::InvalidPrivateKey)?;
        let parsed_signer = EcdsaP384Signer::from_slice(secret.as_slice())?;
        let signature = parsed_signer.sign_exchange_hash(b"exchange-hash")?;
        let public_key = EcdsaP384PublicKey::from_blob(&public_blob)?;
        verify_p384_host_key_signature(&public_key, &signature, b"exchange-hash")?;
        // And through `import_openssh`.
        let mut pass = if encrypted {
            PASSPHRASE.to_vec()
        } else {
            Vec::new()
        };
        let imported = neotales_ssh::private_key::import_openssh(&fixture, &mut pass)?;
        assert_eq!(imported.algorithm(), "ecdsa-sha2-nistp384");
        assert_eq!(imported.public_key_blob()?, public_blob);
    }
    Ok(())
}

#[test]
fn p521_openssh_key_parses_unencrypted_and_encrypted_and_signs() -> Result<(), Box<dyn Error>> {
    let mut scalar = [0x09_u8; 66];
    scalar[0] = 1;
    scalar[1] = 2;
    let signer = EcdsaP521Signer::from_private_bytes(scalar)?;
    let public_blob = signer.public_key_blob()?;
    let point = ecdsa_point(&public_blob)?;
    for encrypted in [false, true] {
        let fixture = ecdsa_openssh_fixture(
            b"ecdsa-sha2-nistp521",
            b"nistp521",
            &public_blob,
            &point,
            &scalar,
            encrypted,
        )?;
        let mut passphrase = if encrypted {
            PASSPHRASE.to_vec()
        } else {
            Vec::new()
        };
        let parsed = parse_openssh_private_key(&fixture, &mut passphrase)?;
        assert_eq!(parsed.ecdsa_p521_secret(), Some(&scalar));
        assert_eq!(parsed.public_blob(), public_blob);
        assert_eq!(parsed.comment(), COMMENT);
        let secret = parsed
            .ecdsa_p521_secret()
            .ok_or(OpenSshKeyError::InvalidPrivateKey)?;
        let parsed_signer = EcdsaP521Signer::from_slice(secret.as_slice())?;
        let signature = parsed_signer.sign_exchange_hash(b"exchange-hash")?;
        let public_key = EcdsaP521PublicKey::from_blob(&public_blob)?;
        verify_p521_host_key_signature(&public_key, &signature, b"exchange-hash")?;
        let mut pass = if encrypted {
            PASSPHRASE.to_vec()
        } else {
            Vec::new()
        };
        let imported = neotales_ssh::private_key::import_openssh(&fixture, &mut pass)?;
        assert_eq!(imported.algorithm(), "ecdsa-sha2-nistp521");
        assert_eq!(imported.public_key_blob()?, public_blob);
    }
    Ok(())
}

#[test]
fn p384_and_p521_short_scalars_are_left_padded() -> Result<(), Box<dyn Error>> {
    // P-384: scalar 7 encodes as a one-byte mpint but must parse back into
    // the full 48-byte left-padded secret.
    let mut scalar384 = [0_u8; 48];
    scalar384[47] = 7;
    let signer384 = EcdsaP384Signer::from_private_bytes(scalar384)?;
    let blob384 = signer384.public_key_blob()?;
    let fixture384 = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp384",
        b"nistp384",
        &blob384,
        &ecdsa_point(&blob384)?,
        &[7],
        false,
    )?;
    let mut passphrase = Vec::new();
    let parsed384 = parse_openssh_private_key(&fixture384, &mut passphrase)?;
    assert_eq!(parsed384.ecdsa_p384_secret(), Some(&scalar384));

    // P-521: scalar 42, one-byte mpint, 66-byte padded secret.
    let mut scalar521 = [0_u8; 66];
    scalar521[65] = 42;
    let signer521 = EcdsaP521Signer::from_private_bytes(scalar521)?;
    let blob521 = signer521.public_key_blob()?;
    let fixture521 = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp521",
        b"nistp521",
        &blob521,
        &ecdsa_point(&blob521)?,
        &[42],
        true,
    )?;
    let mut passphrase = PASSPHRASE.to_vec();
    let parsed521 = parse_openssh_private_key(&fixture521, &mut passphrase)?;
    assert_eq!(parsed521.ecdsa_p521_secret(), Some(&scalar521));
    Ok(())
}

#[test]
fn p384_and_p521_mismatched_public_point_is_rejected() -> Result<(), Box<dyn Error>> {
    // Outer blob from a different key than the private scalar.
    let scalar384 = [0x2a_u8; 48];
    let signer384 = EcdsaP384Signer::from_private_bytes(scalar384)?;
    let blob384 = signer384.public_key_blob()?;
    let point384 = ecdsa_point(&blob384)?;
    let other384 = EcdsaP384Signer::from_private_bytes([0x2b_u8; 48])?.public_key_blob()?;
    // Declared point (original) does not match the outer blob's point.
    let fixture = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp384",
        b"nistp384",
        &other384,
        &point384,
        &scalar384,
        false,
    )?;
    let mut passphrase = Vec::new();
    assert_eq!(
        parse_openssh_private_key(&fixture, &mut passphrase).err(),
        Some(OpenSshKeyError::PublicKeyMismatch)
    );
    // Declared point matches the outer blob, but the scalar derives a
    // different public key.
    let fixture = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp384",
        b"nistp384",
        &blob384,
        &point384,
        &[0x2b_u8; 48],
        false,
    )?;
    let mut passphrase = Vec::new();
    assert_eq!(
        parse_openssh_private_key(&fixture, &mut passphrase).err(),
        Some(OpenSshKeyError::PublicKeyMismatch)
    );

    // P-521: outer blob from a different key.
    let mut scalar521 = [0_u8; 66];
    scalar521[65] = 9;
    let signer521 = EcdsaP521Signer::from_private_bytes(scalar521)?;
    let blob521 = signer521.public_key_blob()?;
    let point521 = ecdsa_point(&blob521)?;
    let mut other_scalar = [0_u8; 66];
    other_scalar[65] = 10;
    let other521 = EcdsaP521Signer::from_private_bytes(other_scalar)?.public_key_blob()?;
    let fixture = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp521",
        b"nistp521",
        &other521,
        &point521,
        &scalar521,
        true,
    )?;
    let mut passphrase = PASSPHRASE.to_vec();
    assert_eq!(
        parse_openssh_private_key(&fixture, &mut passphrase).err(),
        Some(OpenSshKeyError::PublicKeyMismatch)
    );
    Ok(())
}

/// Builds a complete ECDSA public-key blob from its three string fields.
fn ecdsa_blob(algorithm: &[u8], curve: &[u8], point: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut blob = Writer::new();
    blob.write_string(algorithm)?;
    blob.write_string(curve)?;
    blob.write_string(point)?;
    Ok(blob.into_bytes())
}

#[test]
fn malformed_sec1_points_are_rejected_for_p384_and_p521() -> Result<(), Box<dyn Error>> {
    // P-384: wrong tag, zero point, `0x04 || zeros` (not on the curve),
    // and a truncated point must all be refused as an invalid public key,
    // both directly and through the OpenSSH container parser.
    let scalar384 = [0x2a_u8; 48];
    let valid384 = EcdsaP384Signer::from_private_bytes(scalar384)?.public_key_blob()?;
    let point384 = ecdsa_point(&valid384)?;
    let mut wrong_tag384 = point384.clone();
    wrong_tag384[0] = 0x02;
    let mut off_curve384 = vec![0_u8; point384.len()];
    off_curve384[0] = 0x04;
    for malformed in [
        wrong_tag384,
        vec![0_u8; point384.len()],
        off_curve384,
        point384[..point384.len() - 1].to_vec(),
        vec![0x04_u8, 1, 2],
    ] {
        let blob = ecdsa_blob(b"ecdsa-sha2-nistp384", b"nistp384", &malformed)?;
        assert!(EcdsaP384PublicKey::from_blob(&blob).is_err());
        let fixture = ecdsa_openssh_fixture(
            b"ecdsa-sha2-nistp384",
            b"nistp384",
            &blob,
            &malformed,
            &scalar384,
            false,
        )?;
        let mut passphrase = Vec::new();
        assert_eq!(
            parse_openssh_private_key(&fixture, &mut passphrase).err(),
            Some(OpenSshKeyError::InvalidPublicKey)
        );
    }

    // P-521: the same malformed SEC1 shapes, at the P-521 point length.
    let mut scalar521 = [0_u8; 66];
    scalar521[65] = 9;
    let valid521 = EcdsaP521Signer::from_private_bytes(scalar521)?.public_key_blob()?;
    let point521 = ecdsa_point(&valid521)?;
    let mut wrong_tag521 = point521.clone();
    wrong_tag521[0] = 0x03;
    let mut off_curve521 = vec![0_u8; point521.len()];
    off_curve521[0] = 0x04;
    for malformed in [
        wrong_tag521,
        vec![0_u8; point521.len()],
        off_curve521,
        point521[..point521.len() - 1].to_vec(),
        vec![0x04_u8, 1, 2],
    ] {
        let blob = ecdsa_blob(b"ecdsa-sha2-nistp521", b"nistp521", &malformed)?;
        assert!(EcdsaP521PublicKey::from_blob(&blob).is_err());
        let fixture = ecdsa_openssh_fixture(
            b"ecdsa-sha2-nistp521",
            b"nistp521",
            &blob,
            &malformed,
            &scalar521,
            false,
        )?;
        let mut passphrase = Vec::new();
        assert_eq!(
            parse_openssh_private_key(&fixture, &mut passphrase).err(),
            Some(OpenSshKeyError::InvalidPublicKey)
        );
    }
    Ok(())
}

#[test]
fn p384_and_p521_parsed_key_and_signer_debug_output_is_redacted() -> Result<(), Box<dyn Error>> {
    // The parsed `EcdsaP384` variant prints only its key type and field
    // lengths, never the secret scalar, public blob bytes, or comment.
    let scalar384 = [0x2a_u8; 48];
    let signer384 = EcdsaP384Signer::from_private_bytes(scalar384)?;
    let blob384 = signer384.public_key_blob()?;
    let fixture384 = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp384",
        b"nistp384",
        &blob384,
        &ecdsa_point(&blob384)?,
        &scalar384,
        false,
    )?;
    let mut passphrase = Vec::new();
    let parsed384 = parse_openssh_private_key(&fixture384, &mut passphrase)?;
    let debug384 = format!("{parsed384:?}");
    assert_eq!(
        debug384,
        format!(
            "OpenSshPrivateKey {{ key_type: \"ecdsa-sha2-nistp384\", \
             public_blob_len: {}, comment_len: {}, private_material: \"[redacted]\" }}",
            parsed384.public_blob().len(),
            parsed384.comment().len()
        )
    );
    assert!(!debug384.contains("fixture-comment"));
    assert!(!debug384.contains(&format!("{scalar384:?}")));
    // The signer's own Debug likewise never contains the secret scalar.
    assert!(!format!("{signer384:?}").contains(&format!("{scalar384:?}")));

    // The parsed `EcdsaP521` variant follows the same redaction.
    let mut scalar521 = [0_u8; 66];
    scalar521[65] = 9;
    let signer521 = EcdsaP521Signer::from_private_bytes(scalar521)?;
    let blob521 = signer521.public_key_blob()?;
    let fixture521 = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp521",
        b"nistp521",
        &blob521,
        &ecdsa_point(&blob521)?,
        &scalar521,
        false,
    )?;
    let mut passphrase = Vec::new();
    let parsed521 = parse_openssh_private_key(&fixture521, &mut passphrase)?;
    let debug521 = format!("{parsed521:?}");
    assert_eq!(
        debug521,
        format!(
            "OpenSshPrivateKey {{ key_type: \"ecdsa-sha2-nistp521\", \
             public_blob_len: {}, comment_len: {}, private_material: \"[redacted]\" }}",
            parsed521.public_blob().len(),
            parsed521.comment().len()
        )
    );
    assert!(!debug521.contains("fixture-comment"));
    assert!(!debug521.contains(&format!("{scalar521:?}")));
    assert!(!format!("{signer521:?}").contains(&format!("{scalar521:?}")));
    Ok(())
}

#[test]
fn rsa_private_key_crt_components_are_fully_validated() -> Result<(), Box<dyn Error>> {
    use rsa::traits::PrivateKeyParts;

    let key = rsa::PrivateKey::new(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        2048,
    )?;
    let d = key.d().to_be_bytes_trimmed_vartime();
    let iqmp = key
        .crt_coefficient()
        .ok_or("missing CRT coefficient")?
        .to_be_bytes_trimmed_vartime();
    let p = key.primes()[0].as_ref().to_be_bytes_trimmed_vartime();
    let q = key.primes()[1].as_ref().to_be_bytes_trimmed_vartime();

    let valid = rsa_private_container(&key, &d, &iqmp, &p, &q)?;
    let mut passphrase = Vec::new();
    let parsed = parse_openssh_private_key(&valid, &mut passphrase)?;
    assert!(parsed.rsa_components().is_some());
    let mut passphrase = Vec::new();
    let imported = neotales_ssh::private_key::import_openssh(&valid, &mut passphrase)?;
    assert_eq!(imported.public_key_blob()?, rsa_public_blob_for(&key)?);

    let signer = neotales_ssh::rsa_hostkey::RsaHostSigner::from_private_key(key.clone())?;
    let signature = signer.sign_sha256(b"exchange-hash")?;
    neotales_ssh::rsa_hostkey::verify_host_key_signature(
        signer.public_key(),
        &signature,
        b"exchange-hash",
    )?;

    let mut corrupted_d = d.to_vec();
    *corrupted_d.last_mut().ok_or("empty d")? ^= 1;
    assert_eq!(
        rsa_parse_error(&rsa_private_container(&key, &corrupted_d, &iqmp, &p, &q)?),
        Some(OpenSshKeyError::InvalidPrivateKey)
    );

    let mut corrupted_iqmp = iqmp.to_vec();
    corrupted_iqmp[0] ^= 1;
    assert_eq!(
        rsa_parse_error(&rsa_private_container(&key, &d, &corrupted_iqmp, &p, &q)?),
        Some(OpenSshKeyError::InvalidPrivateKey)
    );

    assert_eq!(
        rsa_parse_error(&rsa_private_container(&key, &d, &iqmp, &[1], &q)?),
        Some(OpenSshKeyError::InvalidPrivateKey)
    );

    let small = rsa::PrivateKey::new(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        1024,
    )?;
    let small_d = small.d().to_be_bytes_trimmed_vartime();
    let small_iqmp = small
        .crt_coefficient()
        .ok_or("missing CRT coefficient")?
        .to_be_bytes_trimmed_vartime();
    let small_p = small.primes()[0].as_ref().to_be_bytes_trimmed_vartime();
    let small_q = small.primes()[1].as_ref().to_be_bytes_trimmed_vartime();
    assert_eq!(
        rsa_parse_error(&rsa_private_container(
            &small,
            &small_d,
            &small_iqmp,
            &small_p,
            &small_q
        )?),
        Some(OpenSshKeyError::InvalidPrivateKey)
    );
    Ok(())
}

fn rsa_public_blob_for(key: &rsa::PrivateKey) -> Result<Vec<u8>, Box<dyn Error>> {
    use rsa::traits::PublicKeyParts;
    let mut public = Writer::new();
    public.write_string("ssh-rsa")?;
    positive_mpint(&mut public, &key.e_bytes())?;
    positive_mpint(&mut public, &key.n_bytes())?;
    Ok(public.into_bytes())
}

fn rsa_private_container(
    key: &rsa::PrivateKey,
    d: &[u8],
    iqmp: &[u8],
    p: &[u8],
    q: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    use rsa::traits::PublicKeyParts;
    let mut private = Writer::new();
    private.write_u32(17);
    private.write_u32(17);
    private.write_string("ssh-rsa")?;
    positive_mpint(&mut private, &key.n_bytes())?;
    positive_mpint(&mut private, &key.e_bytes())?;
    positive_mpint(&mut private, d)?;
    positive_mpint(&mut private, iqmp)?;
    positive_mpint(&mut private, p)?;
    positive_mpint(&mut private, q)?;
    private.write_string(COMMENT)?;
    let section = pad_private_section(private.into_bytes(), NONE_BLOCK_SIZE);
    container(
        b"none",
        b"none",
        &[],
        1,
        &rsa_public_blob_for(key)?,
        &section,
    )
}

fn rsa_parse_error(fixture: &[u8]) -> Option<OpenSshKeyError> {
    let mut passphrase = Vec::new();
    parse_openssh_private_key(fixture, &mut passphrase).err()
}

fn plaintext_fixture(seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), Box<dyn Error>> {
    let public = public_point(seed);
    let private = pad_private_section(ed25519_private_section(seed, &public)?, NONE_BLOCK_SIZE);
    let public_blob = public_blob(&public)?;
    let fixture = container(b"none", b"none", &[], 1, &public_blob, &private)?;
    Ok((fixture, public_blob))
}

fn encrypted_fixture(seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), Box<dyn Error>> {
    let public = public_point(seed);
    let mut private = pad_private_section(ed25519_private_section(seed, &public)?, AES_BLOCK_SIZE);
    let derived = derive_key(PASSPHRASE, SALT, ROUNDS, 48)?;
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&derived[..32], &derived[32..])?;
    cipher.apply_keystream(&mut private);

    let mut kdf_options = Vec::new();
    kdf_options.extend_from_slice(&ssh_string(SALT)?);
    kdf_options.extend_from_slice(&ROUNDS.to_be_bytes());
    let public_blob = public_blob(&public)?;
    let fixture = container(
        b"aes256-ctr",
        b"bcrypt",
        &kdf_options,
        1,
        &public_blob,
        &private,
    )?;
    Ok((fixture, public_blob))
}

fn public_point(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

#[test]
fn identity_import_preserves_all_three_openssh_algorithms_with_and_without_encryption()
-> Result<(), Box<dyn Error>> {
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    let rsa = rsa::PrivateKey::new(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        2048,
    )?;
    let mut rsa_public = Writer::new();
    rsa_public.write_string("ssh-rsa")?;
    positive_mpint(&mut rsa_public, &rsa.e_bytes())?;
    positive_mpint(&mut rsa_public, &rsa.n_bytes())?;
    let mut rsa_fields = Writer::new();
    rsa_fields.write_string("ssh-rsa")?;
    let iqmp = rsa.crt_coefficient().ok_or("missing CRT coefficient")?;
    for value in [
        rsa.n().as_ref(),
        rsa.e(),
        rsa.d(),
        &iqmp,
        rsa.primes()[0].as_ref(),
        rsa.primes()[1].as_ref(),
    ] {
        positive_mpint(&mut rsa_fields, &value.to_be_bytes_trimmed_vartime())?;
    }
    rsa_fields.write_string(COMMENT)?;
    let ecdsa = EcdsaSigner::from_private_bytes([2; 32])?;
    let public = ecdsa.public_key_blob()?;
    let mut reader = Reader::new(&public);
    reader.read_string()?;
    reader.read_string()?;
    let point = reader.read_string()?;
    let mut ecdsa_fields = Writer::new();
    ecdsa_fields.write_string("ecdsa-sha2-nistp256")?;
    ecdsa_fields.write_string("nistp256")?;
    ecdsa_fields.write_string(point)?;
    positive_mpint(&mut ecdsa_fields, &[2; 32])?;
    ecdsa_fields.write_string(COMMENT)?;
    for (public, fields) in [
        (rsa_public.into_bytes(), rsa_fields.into_bytes()),
        (public, ecdsa_fields.into_bytes()),
    ] {
        for encrypted in [false, true] {
            let mut section = Writer::new();
            section.write_uint32(17);
            section.write_uint32(17);
            let mut section = section.into_bytes();
            section.extend_from_slice(&fields);
            let block = if encrypted {
                AES_BLOCK_SIZE
            } else {
                NONE_BLOCK_SIZE
            };
            let mut section = pad_private_section(section, block);
            let mut options = Writer::new();
            let (cipher, kdf) = if encrypted {
                let derived = derive_key(PASSPHRASE, SALT, ROUNDS, 48)?;
                let mut cipher =
                    ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&derived[..32], &derived[32..])?;
                cipher.apply_keystream(&mut section);
                options.write_string(SALT)?;
                options.write_uint32(ROUNDS);
                (b"aes256-ctr".as_slice(), b"bcrypt".as_slice())
            } else {
                (b"none".as_slice(), b"none".as_slice())
            };
            let fixture = container(cipher, kdf, options.as_bytes(), 1, &public, &section)?;
            let mut password = PASSPHRASE.to_vec();
            let imported = neotales_ssh::private_key::import_openssh(&fixture, &mut password)?;
            assert_eq!(imported.public_key_blob()?, public);
            assert!(password.iter().all(|byte| *byte == 0));
            if encrypted {
                let mut wrong = b"synthetic-wrong-passphrase".to_vec();
                let error = neotales_ssh::private_key::import_openssh(&fixture, &mut wrong)
                    .expect_err("wrong passphrase must fail");
                assert_eq!(format!("{error:?}"), "InvalidKey");
                assert!(wrong.iter().all(|byte| *byte == 0));
            }
        }
    }
    Ok(())
}

fn positive_mpint(writer: &mut Writer, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut encoded = Vec::new();
    if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        encoded.push(0);
    }
    encoded.extend_from_slice(bytes);
    writer.write_mpint(&encoded)?;
    Ok(())
}

fn public_blob(point: &[u8; 32]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut writer = Writer::new();
    writer.write_string("ssh-ed25519")?;
    writer.write_string(point)?;
    Ok(writer.into_bytes())
}

fn ed25519_private_section(seed: &[u8; 32], public: &[u8; 32]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut writer = Writer::new();
    writer.write_uint32(0x1357_9bdf);
    writer.write_uint32(0x1357_9bdf);
    writer.write_string("ssh-ed25519")?;
    writer.write_string(public)?;
    let mut private = Vec::with_capacity(64);
    private.extend_from_slice(seed);
    private.extend_from_slice(public);
    writer.write_string(&private)?;
    writer.write_string(COMMENT)?;
    Ok(writer.into_bytes())
}

fn pad_private_section(mut section: Vec<u8>, block_size: usize) -> Vec<u8> {
    let remainder = section.len() % block_size;
    let padding_length = (block_size - remainder) % block_size;
    for value in 1..=padding_length {
        section.push(u8::try_from(value).expect("fixture padding length should fit in one byte"));
    }
    section
}

fn container(
    cipher_name: &[u8],
    kdf_name: &[u8],
    kdf_options: &[u8],
    key_count: u32,
    public_blob: &[u8],
    private_section: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut fixture = Vec::new();
    fixture.extend_from_slice(MAGIC);
    fixture.extend_from_slice(&ssh_string(cipher_name)?);
    fixture.extend_from_slice(&ssh_string(kdf_name)?);
    fixture.extend_from_slice(&ssh_string(kdf_options)?);
    fixture.extend_from_slice(&key_count.to_be_bytes());
    fixture.extend_from_slice(&ssh_string(public_blob)?);
    fixture.extend_from_slice(&ssh_string(private_section)?);
    Ok(fixture)
}

fn ssh_string(value: &[u8]) -> Result<Vec<u8>, neotales_ssh::Error> {
    let mut writer = Writer::new();
    writer.write_string(value)?;
    Ok(writer.into_bytes())
}
