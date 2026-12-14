//! Caller-owned PKCS#8 identity import; no key files or external commands.
use neotales_ssh::{
    Writer,
    auth::{PublicKeySigner, RsaAuthSigner},
    ecdsa_hostkey::{EcdsaP384Signer, EcdsaP521Signer, EcdsaSigner},
    hostkey::Ed25519Signer,
    private_key::{import_openssh, import_pkcs8_der},
};

#[test]
fn pkcs8_imports_ed25519_rsa_and_all_implemented_nist_curves()
-> Result<(), Box<dyn std::error::Error>> {
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    let ed = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let imported = import_pkcs8_der(ed.to_pkcs8_der()?.as_bytes())?;
    assert_eq!(
        imported.public_key_blob()?,
        Ed25519Signer::from_seed(&mut [11; 32]).public_key_blob()?
    );
    let rsa = rsa::PrivateKey::new(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        2048,
    )?;
    let imported = import_pkcs8_der(rsa.to_pkcs8_der()?.as_bytes())?;
    assert_eq!(
        imported.public_key_blob()?,
        RsaAuthSigner::from_private_key(rsa)?.public_key_blob()
    );
    let p256 = p256::SecretKey::from_slice(&[11; 32])?;
    let imported = import_pkcs8_der(p256.to_pkcs8_der()?.as_bytes())?;
    assert_eq!(imported.algorithm(), "ecdsa-sha2-nistp256");
    assert_eq!(
        imported.public_key_blob()?,
        EcdsaSigner::from_private_bytes([11; 32])?.public_key_blob()?
    );
    let p384 = p384::SecretKey::from_slice(&[11; 48])?;
    let imported = import_pkcs8_der(p384.to_pkcs8_der()?.as_bytes())?;
    assert_eq!(imported.algorithm(), "ecdsa-sha2-nistp384");
    assert_eq!(
        imported.public_key_blob()?,
        EcdsaP384Signer::from_private_bytes([11; 48])?.public_key_blob()?
    );
    let mut scalar = [0; 66];
    scalar[65] = 11;
    let p521 = p521::SecretKey::from_slice(&scalar)?;
    let imported = import_pkcs8_der(p521.to_pkcs8_der()?.as_bytes())?;
    assert_eq!(imported.algorithm(), "ecdsa-sha2-nistp521");
    assert_eq!(
        imported.public_key_blob()?,
        EcdsaP521Signer::from_private_bytes(scalar)?.public_key_blob()?
    );
    Ok(())
}

const OPENSSH_TEST_PASSPHRASE: &[u8] = b"stage9-import-passphrase";

/// Builds an `openssh-key-v1` ECDSA fixture (plaintext or bcrypt/AES-256-CTR).
fn ecdsa_openssh_fixture(
    algorithm: &[u8],
    curve: &[u8],
    public_blob: &[u8],
    scalar: &[u8],
    encrypted: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use aes::cipher::{KeyIvInit, StreamCipher};
    use neotales_x509::openssh_bcrypt::derive_key;

    let mut reader = neotales_ssh::Reader::new(public_blob);
    reader.read_string()?;
    reader.read_string()?;
    let point = reader.read_string()?.to_vec();
    let mut private = Writer::new();
    private.write_uint32(99);
    private.write_uint32(99);
    private.write_string(algorithm)?;
    private.write_string(curve)?;
    private.write_string(&point)?;
    // Canonical positive mpint for the scalar magnitude.
    let mut magnitude = Vec::new();
    if scalar.first().is_some_and(|byte| byte & 0x80 != 0) {
        magnitude.push(0);
    }
    magnitude.extend_from_slice(scalar);
    private.write_mpint(&magnitude)?;
    private.write_string(b"import-test")?;
    let block_size = if encrypted { 16 } else { 8 };
    let mut section = private.into_bytes();
    let padding = (block_size - section.len() % block_size) % block_size;
    for value in 1..=padding {
        section.push(u8::try_from(value)?);
    }
    let mut fixture = b"openssh-key-v1\0".to_vec();
    let string = |target: &mut Vec<u8>, value: &[u8]| {
        target.extend_from_slice(&u32::try_from(value.len()).expect("fits").to_be_bytes());
        target.extend_from_slice(value);
    };
    if encrypted {
        let salt = b"stage9-import-salt";
        let derived = derive_key(OPENSSH_TEST_PASSPHRASE, salt, 4, 48)?;
        let mut cipher =
            ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&derived[..32], &derived[32..])?;
        cipher.apply_keystream(&mut section);
        let mut options = Vec::new();
        string(&mut options, salt);
        options.extend_from_slice(&4_u32.to_be_bytes());
        string(&mut fixture, b"aes256-ctr");
        string(&mut fixture, b"bcrypt");
        string(&mut fixture, &options);
    } else {
        string(&mut fixture, b"none");
        string(&mut fixture, b"none");
        string(&mut fixture, &[]);
    }
    fixture.extend_from_slice(&1_u32.to_be_bytes());
    string(&mut fixture, public_blob);
    string(&mut fixture, &section);
    Ok(fixture)
}

/// Authenticates over loopback TCP with `imported` against a server that
/// authorizes exactly `expected_blob`; returns whether the server accepted.
fn authenticate_with_imported(
    expected_blob: &[u8],
    imported: PublicKeySigner,
) -> Result<bool, Box<dyn std::error::Error>> {
    use std::{
        net::{TcpListener, TcpStream},
        time::Duration,
    };

    use neotales_ssh::{
        ClientAuthMethod, ClientConfig, ServerAuthPolicy, ServerConfig, authenticate_client,
        authenticate_server,
    };
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let expected = expected_blob.to_vec();
    let server = std::thread::spawn(move || -> Result<bool, String> {
        let policy = ServerAuthPolicy::new(4)
            .map_err(|error| error.to_string())?
            .with_authorized_key(&expected)
            .map_err(|error| error.to_string())?;
        let (stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| error.to_string())?;
        let mut transport = ServerConfig::new(Ed25519Signer::from_seed(&mut [34; 32]))
            .accept(stream)
            .map_err(|error| error.to_string())?;
        let _ = authenticate_server(&mut transport, &policy);
        Ok(transport.is_authenticated())
    });
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut client = ClientConfig::new().connect(stream, |_| Ok::<(), ()>(()))?;
    let accepted = authenticate_client(
        &mut client,
        "alice",
        &[ClientAuthMethod::public_key(imported)],
        4,
    )
    .is_ok();
    drop(client);
    assert_eq!(server.join().map_err(|_| "server panicked")??, accepted);
    Ok(accepted)
}

#[test]
fn openssh_p384_and_p521_imports_authenticate_unencrypted_and_encrypted()
-> Result<(), Box<dyn std::error::Error>> {
    // P-384, full-width scalar, both containers.
    let scalar384 = [0x2a_u8; 48];
    let blob384 = EcdsaP384Signer::from_private_bytes(scalar384)?.public_key_blob()?;
    for encrypted in [false, true] {
        let fixture = ecdsa_openssh_fixture(
            b"ecdsa-sha2-nistp384",
            b"nistp384",
            &blob384,
            &scalar384,
            encrypted,
        )?;
        let mut passphrase = if encrypted {
            OPENSSH_TEST_PASSPHRASE.to_vec()
        } else {
            Vec::new()
        };
        let imported = import_openssh(&fixture, &mut passphrase)?;
        assert_eq!(imported.algorithm(), "ecdsa-sha2-nistp384");
        assert_eq!(imported.public_key_blob()?, blob384);
        assert!(authenticate_with_imported(&blob384, imported)?);
    }
    // P-521 with a short (one-byte mpint) scalar: left-padding is exercised
    // by the import, and the imported signer authenticates.
    let mut scalar521 = [0_u8; 66];
    scalar521[65] = 7;
    let blob521 = EcdsaP521Signer::from_private_bytes(scalar521)?.public_key_blob()?;
    for encrypted in [false, true] {
        let fixture = ecdsa_openssh_fixture(
            b"ecdsa-sha2-nistp521",
            b"nistp521",
            &blob521,
            &[7],
            encrypted,
        )?;
        let mut passphrase = if encrypted {
            OPENSSH_TEST_PASSPHRASE.to_vec()
        } else {
            Vec::new()
        };
        let imported = import_openssh(&fixture, &mut passphrase)?;
        assert_eq!(imported.algorithm(), "ecdsa-sha2-nistp521");
        assert_eq!(imported.public_key_blob()?, blob521);
        assert!(authenticate_with_imported(&blob521, imported)?);
    }
    Ok(())
}

#[test]
fn openssh_import_rejects_a_mismatched_p384_public_point() -> Result<(), Box<dyn std::error::Error>>
{
    let scalar = [0x2a_u8; 48];
    let blob = EcdsaP384Signer::from_private_bytes(scalar)?.public_key_blob()?;
    let other_blob = EcdsaP384Signer::from_private_bytes([0x2b_u8; 48])?.public_key_blob()?;
    // Private scalar belongs to `blob`, outer blob names the other key's point.
    let fixture = ecdsa_openssh_fixture(
        b"ecdsa-sha2-nistp384",
        b"nistp384",
        &other_blob,
        &scalar,
        false,
    )?;
    assert_ne!(blob, other_blob);
    let mut passphrase = Vec::new();
    let error = import_openssh(&fixture, &mut passphrase).expect_err("mismatch must be rejected");
    assert_eq!(format!("{error:?}"), "InvalidKey");
    Ok(())
}

#[test]
fn malformed_import_errors_are_fixed_and_redacted() {
    for input in [b"synthetic-not-a-key".as_slice(), b"", b"\x30\x81\xff"] {
        let error = import_pkcs8_der(input).expect_err("must reject malformed input");
        assert_eq!(format!("{error:?}"), "InvalidKey");
    }
    // Public signers do not expose private values in Debug.
    let signer = PublicKeySigner::ed25519(Ed25519Signer::from_seed(&mut [11; 32]));
    assert!(!format!("{signer:?}").contains("11, 11"));
}
