//! Connection-level certificate trust. Run: cargo test -p neotales-ssh.
//! Certificates below are synthetic in-memory fixtures; no issuance API or disk.
use neotales_ssh::{
    ClientAuthMethod, ClientConfig, KexInit, ServerAuthPolicy, ServerConfig, Writer,
    authenticate_client, authenticate_server, build_packet_default, decode_packet_default,
    hostkey::Ed25519Signer,
};
use neotales_ssh::{
    auth::PublicKeySigner,
    cert::{CertificateType, SSH_ED25519_CERT_V01, UserCertificateTrust},
    known_hosts::{KnownHosts, encode_base64},
};
use std::{
    cell::RefCell,
    io::{self, Cursor, Read, Write},
    net::{TcpListener, TcpStream},
    rc::Rc,
    time::Duration,
};

fn signer(seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&mut [seed; 32])
}

fn fixture(
    role: CertificateType,
    principal: &str,
    expiry: u64,
    option: Option<&str>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut principals = Writer::new();
    principals.write_string(principal)?;
    let mut options = Writer::new();
    if let Some(option) = option {
        options.write_string(option)?;
        let mut data = Writer::new();
        data.write_string("restricted")?;
        options.write_string(data.as_bytes())?;
    }
    let mut writer = Writer::new();
    writer.write_string(SSH_ED25519_CERT_V01)?;
    writer.write_string(&[1_u8; 32])?;
    let blob = signer(31).public_key_blob()?;
    let mut key = neotales_ssh::Reader::new(&blob);
    key.read_string()?;
    writer.write_string(key.read_string()?)?;
    writer.write_uint64(1);
    writer.write_uint32(role.as_u32());
    writer.write_string("fixture")?;
    writer.write_string(principals.as_bytes())?;
    writer.write_uint64(100);
    writer.write_uint64(expiry);
    writer.write_string(options.as_bytes())?;
    writer.write_string(b"")?;
    writer.write_string(b"")?;
    writer.write_string(&signer(32).public_key_blob()?)?;
    let signature = signer(32).sign_exchange_hash(writer.as_bytes())?;
    writer.write_string(&signature)?;
    Ok(writer.into_bytes())
}

fn hosts(ca: u8) -> Result<KnownHosts, Box<dyn std::error::Error>> {
    Ok(KnownHosts::parse(&format!(
        "@cert-authority peer.example ssh-ed25519 {}\n",
        encode_base64(&signer(ca).public_key_blob()?)
    ))?)
}

fn connect_host(
    certificate: &[u8],
    ca: u8,
    principal: &str,
    now: u64,
) -> Result<bool, Box<dyn std::error::Error>> {
    let config = ServerConfig::new(signer(31)).with_host_certificate(certificate)?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || -> Result<bool, String> {
        let (stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| error.to_string())?;
        Ok(config.accept(stream).is_ok())
    });
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let result =
        ClientConfig::new().connect_with_known_hosts(stream, &hosts(ca)?, principal, 22, now);
    let accepted = result.is_ok();
    if let Ok(client) = &result {
        assert_eq!(
            client
                .host_public_key()
                .ok_or("missing certificate")?
                .to_blob()?,
            certificate
        );
    }
    drop(result);
    assert_eq!(server.join().map_err(|_| "server panicked")??, accepted);
    Ok(accepted)
}

#[test]
fn host_certificate_requires_ca_principal_time_signature_and_no_critical_options()
-> Result<(), Box<dyn std::error::Error>> {
    let valid = fixture(CertificateType::Host, "peer.example", 300, None)?;
    assert!(connect_host(&valid, 32, "peer.example", 200)?);
    assert!(!connect_host(&valid, 33, "peer.example", 200)?);
    assert!(!connect_host(&valid, 32, "wrong.example", 200)?);
    assert!(!connect_host(&valid, 32, "peer.example", 99)?);
    assert!(!connect_host(&valid, 32, "peer.example", 300)?);
    let mut damaged = valid;
    *damaged.last_mut().ok_or("missing signature")? ^= 1;
    assert!(!connect_host(&damaged, 32, "peer.example", 200)?);
    for option in ["force-command", "source-address", "unknown-option"] {
        assert!(!connect_host(
            &fixture(CertificateType::Host, "peer.example", 300, Some(option))?,
            32,
            "peer.example",
            200
        )?);
    }
    Ok(())
}

fn authenticate_user(
    certificate: &[u8],
    ca: u8,
    now: u64,
    principal_allowed: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || -> Result<bool, String> {
        let trust = UserCertificateTrust::new(
            &signer(ca)
                .public_key_blob()
                .map_err(|error| error.to_string())?,
            move || now,
            move |username, _| principal_allowed.then(|| username.to_owned()),
        );
        let policy = ServerAuthPolicy::new(4)
            .map_err(|error| error.to_string())?
            .with_user_certificate_trust(trust);
        let (stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| error.to_string())?;
        let mut transport = ServerConfig::new(signer(34))
            .accept(stream)
            .map_err(|error| error.to_string())?;
        let _result = authenticate_server(&mut transport, &policy);
        Ok(transport.is_authenticated())
    });
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut client = ClientConfig::new()
        .with_extension_info()
        .connect(stream, |_| Ok::<(), ()>(()))?;
    let method = ClientAuthMethod::public_key(PublicKeySigner::ed25519_certificate(
        signer(31),
        certificate,
    )?);
    let accepted = authenticate_client(&mut client, "alice", &[method], 4).is_ok();
    drop(client);
    assert_eq!(server.join().map_err(|_| "server panicked")??, accepted);
    Ok(accepted)
}

#[test]
fn user_certificate_requires_ca_principal_time_signature_and_application_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let valid = fixture(CertificateType::User, "alice", 300, None)?;
    assert!(authenticate_user(&valid, 32, 200, true)?);
    assert!(!authenticate_user(&valid, 33, 200, true)?);
    assert!(!authenticate_user(&valid, 32, 300, true)?);
    assert!(!authenticate_user(&valid, 32, 99, true)?);
    assert!(!authenticate_user(&valid, 32, 200, false)?);
    assert!(!authenticate_user(
        &fixture(CertificateType::User, "bob", 300, None)?,
        32,
        200,
        true
    )?);
    let mut damaged = valid;
    *damaged.last_mut().ok_or("missing signature")? ^= 1;
    assert!(!authenticate_user(&damaged, 32, 200, true)?);
    for option in ["force-command", "source-address", "unknown-option"] {
        assert!(!authenticate_user(
            &fixture(CertificateType::User, "alice", 300, Some(option))?,
            32,
            200,
            true
        )?);
    }
    Ok(())
}

/// A stream that serves a fixed server greeting and records every byte the
/// client writes, so the test can decode the client's first packet.
struct CaptureIo {
    input: Cursor<Vec<u8>>,
    output: Rc<RefCell<Vec<u8>>>,
}

impl Read for CaptureIo {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        self.input.read(target)
    }
}

impl Write for CaptureIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `connect_with_known_hosts` must offer only the certificate host-key
/// algorithms the active feature set can verify: the composite PQ
/// certificates only with `mldsa`, then Ed25519, ECDSA, and RSA SHA-2
/// certificates, ahead of the default raw-key proposal.
#[test]
fn known_hosts_proposal_advertises_only_supported_certificate_algorithms()
-> Result<(), Box<dyn std::error::Error>> {
    let mut input = b"SSH-2.0-test\r\n".to_vec();
    input.extend_from_slice(&build_packet_default(
        &KexInit::new([7; 16]).encode()?,
        |padding| padding.fill(0xa5),
    )?);
    let output = Rc::new(RefCell::new(Vec::new()));
    let stream = CaptureIo {
        input: Cursor::new(input),
        output: Rc::clone(&output),
    };
    // The greeting ends after the server KEXINIT, so the handshake fails
    // when the client looks for the KEX reply. The proposal it already
    // wrote is the value under test.
    let result =
        ClientConfig::new().connect_with_known_hosts(stream, &hosts(32)?, "peer.example", 22, 200);
    assert!(result.is_err());

    let captured = output.borrow();
    let banner_end = captured
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or("client identification was not written")?
        + 1;
    let packet_length = u32::from_be_bytes(
        captured[banner_end..banner_end + 4]
            .try_into()
            .map_err(|_error| "packet length")?,
    );
    let packet_end = banner_end
        .checked_add(usize::try_from(packet_length)?)
        .ok_or("packet length overflow")?
        .checked_add(4)
        .ok_or("packet length overflow")?;
    let packet = decode_packet_default(&captured[banner_end..packet_end])?;
    let proposal = KexInit::decode(&packet.payload)?;
    let offered = &proposal.server_host_key_algorithms;
    // The complete expected proposal: every supported host-certificate name
    // prepended in preference order (composite PQ certificates only with
    // `mldsa`), followed by the default raw host-key proposal.
    let mut expected: Vec<String> = Vec::new();
    #[cfg(feature = "mldsa")]
    expected.extend(
        [
            neotales_ssh::cert::SSH_MLDSA44_ED25519_CERT,
            neotales_ssh::cert::SSH_MLDSA87_P384_CERT,
        ]
        .iter()
        .map(|name| (*name).to_owned()),
    );
    expected.extend(
        [
            neotales_ssh::cert::SSH_ED25519_CERT_V01,
            neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01,
            neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01,
            neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01,
            "rsa-sha2-512-cert-v01@openssh.com",
            "rsa-sha2-256-cert-v01@openssh.com",
        ]
        .iter()
        .map(|name| (*name).to_owned()),
    );
    #[cfg(feature = "mldsa")]
    expected.extend(
        ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"]
            .iter()
            .map(|name| (*name).to_owned()),
    );
    expected.extend(
        [
            "ssh-ed25519",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ]
        .iter()
        .map(|name| (*name).to_owned()),
    );
    assert_eq!(offered, &expected);
    #[cfg(not(feature = "mldsa"))]
    assert!(
        offered.iter().all(|name| !name.contains("mldsa")),
        "no ML-DSA algorithm of any kind is offered without the feature: {offered:?}"
    );
    Ok(())
}

/// Connects to a server built from `config` (already carrying its host
/// certificate) and reports whether `connect_with_known_hosts` accepted,
/// asserting the presented host key is exactly `certificate`.
fn connect_with_config(
    config: ServerConfig,
    certificate: &[u8],
    ca: u8,
    principal: &str,
    now: u64,
) -> Result<bool, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || -> Result<bool, String> {
        let (stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| error.to_string())?;
        Ok(config.accept(stream).is_ok())
    });
    let stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let result =
        ClientConfig::new().connect_with_known_hosts(stream, &hosts(ca)?, principal, 22, now);
    let accepted = result.is_ok();
    if let Ok(client) = &result {
        assert_eq!(
            client
                .host_public_key()
                .ok_or("missing certificate")?
                .to_blob()?,
            certificate
        );
    }
    drop(result);
    assert_eq!(server.join().map_err(|_| "server panicked")??, accepted);
    Ok(accepted)
}

fn principals_field(principal: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut principals = Writer::new();
    principals.write_string(principal)?;
    Ok(principals.into_bytes())
}

#[test]
fn p384_host_certificate_handshake_verifies() -> Result<(), Box<dyn std::error::Error>> {
    use neotales_ssh::ecdsa_hostkey::EcdsaP384Signer;

    let host_signer = EcdsaP384Signer::from_private_bytes([0x11_u8; 48])?;
    let blob = host_signer.public_key_blob()?;
    let mut subject = neotales_ssh::Reader::new(&blob);
    subject.read_string()?;
    let curve = subject.read_string()?.to_vec();
    let point = subject.read_string()?.to_vec();
    assert!(subject.is_empty());
    let mut writer = Writer::new();
    writer.write_string(neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01)?;
    writer.write_string(&[1_u8; 32])?;
    writer.write_string(&curve)?;
    writer.write_string(&point)?;
    writer.write_uint64(1);
    writer.write_uint32(CertificateType::Host.as_u32());
    writer.write_string("fixture")?;
    writer.write_string(&principals_field("peer.example")?)?;
    writer.write_uint64(100);
    writer.write_uint64(300);
    writer.write_string(b"")?;
    writer.write_string(b"")?;
    writer.write_string(b"")?;
    writer.write_string(&signer(32).public_key_blob()?)?;
    let signature = signer(32).sign_exchange_hash(writer.as_bytes())?;
    writer.write_string(&signature)?;
    let certificate = writer.into_bytes();

    let config = ServerConfig::new(signer(31)).with_ecdsa_p384_host_certificate(&certificate, {
        // Rebuild the subject signer; the parsed one was consumed above only
        // through its blob, so a fresh identical signer signs identically.
        EcdsaP384Signer::from_private_bytes([0x11_u8; 48])?
    })?;
    assert!(connect_with_config(
        config,
        &certificate,
        32,
        "peer.example",
        200
    )?);
    let config = ServerConfig::new(signer(31)).with_ecdsa_p384_host_certificate(&certificate, {
        EcdsaP384Signer::from_private_bytes([0x11_u8; 48])?
    })?;
    assert!(!connect_with_config(
        config,
        &certificate,
        33,
        "peer.example",
        200
    )?);
    Ok(())
}

#[test]
fn rsa2048_host_certificate_handshake_verifies() -> Result<(), Box<dyn std::error::Error>> {
    use neotales_ssh::rsa_hostkey::RsaHostSigner;
    use rsa::traits::PublicKeyParts as _;

    fn positive_mpint(writer: &mut Writer, bytes: &[u8]) -> Result<(), neotales_ssh::Error> {
        let mut encoded = Vec::new();
        if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
            encoded.push(0);
        }
        encoded.extend_from_slice(bytes);
        writer.write_mpint(&encoded)
    }

    let key = rsa::PrivateKey::new(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        2048,
    )?;
    let mut writer = Writer::new();
    // The RSA v01 certificate blob algorithm: the SHA-2 variant is negotiated
    // (`rsa-sha2-512-cert-v01@openssh.com`), not carried in the blob.
    writer.write_string(neotales_ssh::cert::SSH_RSA_CERT_V01)?;
    writer.write_string(&[1_u8; 32])?;
    positive_mpint(&mut writer, &key.e_bytes())?;
    positive_mpint(&mut writer, &key.n_bytes())?;
    writer.write_uint64(1);
    writer.write_uint32(CertificateType::Host.as_u32());
    writer.write_string("fixture")?;
    writer.write_string(&principals_field("peer.example")?)?;
    writer.write_uint64(100);
    writer.write_uint64(300);
    writer.write_string(b"")?;
    writer.write_string(b"")?;
    writer.write_string(b"")?;
    writer.write_string(&signer(32).public_key_blob()?)?;
    let signature = signer(32).sign_exchange_hash(writer.as_bytes())?;
    writer.write_string(&signature)?;
    let certificate = writer.into_bytes();

    let config = ServerConfig::new(signer(31))
        .with_rsa_host_certificate(&certificate, RsaHostSigner::from_private_key(key.clone())?)?;
    assert!(connect_with_config(
        config,
        &certificate,
        32,
        "peer.example",
        200
    )?);
    let config = ServerConfig::new(signer(31))
        .with_rsa_host_certificate(&certificate, RsaHostSigner::from_private_key(key)?)?;
    assert!(!connect_with_config(
        config,
        &certificate,
        33,
        "peer.example",
        200
    )?);
    Ok(())
}
