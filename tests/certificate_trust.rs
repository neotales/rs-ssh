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

/// Captures the client host-key proposal `connect_with_known_hosts` writes
/// before the (scripted, reply-less) server KEXINIT exchange fails.
fn captured_host_key_algorithms(
    known_hosts: &KnownHosts,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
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
        ClientConfig::new().connect_with_known_hosts(stream, known_hosts, "peer.example", 22, 200);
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
    Ok(proposal.server_host_key_algorithms.clone())
}

/// Builds a pin-only `KnownHosts`: one plain raw-key line for
/// `peer.example`, and deliberately no `@cert-authority` entry.
fn raw_pin_hosts() -> Result<KnownHosts, Box<dyn std::error::Error>> {
    Ok(KnownHosts::parse(&format!(
        "peer.example ssh-ed25519 {}\n",
        encode_base64(&signer(31).public_key_blob()?)
    ))?)
}

/// Every host-certificate negotiation name the active feature set can
/// verify, in the order `connect_with_known_hosts` prepends them.
fn certificate_algorithms() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    #[cfg(feature = "mldsa")]
    names.extend(
        [
            neotales_ssh::cert::SSH_MLDSA44_ED25519_CERT,
            neotales_ssh::cert::SSH_MLDSA87_P384_CERT,
        ]
        .iter()
        .map(|name| (*name).to_owned()),
    );
    names.extend(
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
    names
}

/// The default raw host-key proposal, in wire order.
fn raw_host_key_algorithms() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    #[cfg(feature = "mldsa")]
    names.extend(
        ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"]
            .iter()
            .map(|name| (*name).to_owned()),
    );
    names.extend(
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
    names
}

/// `connect_with_known_hosts` must prepend certificate host-key algorithms
/// (the composite PQ certificates only with `mldsa`, then Ed25519, ECDSA,
/// and RSA SHA-2 certificates) ahead of the default raw-key proposal only
/// when a `@cert-authority` entry matches the target host/port. With only a
/// raw pin it must prepend nothing, so a dual-offer server negotiates the
/// raw key instead of a certificate the pin cannot verify.
#[test]
fn known_hosts_proposal_advertises_only_supported_certificate_algorithms()
-> Result<(), Box<dyn std::error::Error>> {
    // CA present for peer.example (`hosts` writes the `@cert-authority`
    // line for peer.example): the full supported certificate list is
    // prepended, ahead of the raw proposal.
    let with_ca = captured_host_key_algorithms(&hosts(32)?)?;
    let mut expected = certificate_algorithms();
    expected.extend(raw_host_key_algorithms());
    assert_eq!(with_ca, expected);

    // Pin-only host: no `@cert-authority` matches, so no certificate name
    // of any kind is prepended and the raw proposal goes out unchanged.
    let pin_only = captured_host_key_algorithms(&raw_pin_hosts()?)?;
    assert_eq!(pin_only, raw_host_key_algorithms());
    for certificate_name in certificate_algorithms() {
        assert!(
            !pin_only.contains(&certificate_name),
            "pin-only proposal must not offer {certificate_name}: {pin_only:?}"
        );
    }
    #[cfg(not(feature = "mldsa"))]
    assert!(
        with_ca.iter().all(|name| !name.contains("mldsa"))
            && pin_only.iter().all(|name| !name.contains("mldsa")),
        "no ML-DSA algorithm of any kind is offered without the feature: {with_ca:?} {pin_only:?}"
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

/// The outcome of [`connect_via_known_hosts`]: whether the client
/// accepted, and the presented host-key blob when it did.
type HandshakeOutcome = Result<(bool, Option<Vec<u8>>), Box<dyn std::error::Error>>;

/// Connects from `config` through `connect_with_known_hosts` with an
/// explicit client config and trust store, returning whether the client
/// accepted and, when it did, the exact host-key blob it was presented.
/// The helper asserts the server thread agrees on the outcome.
fn connect_via_known_hosts(
    config: ServerConfig,
    known_hosts: &KnownHosts,
    client_config: &ClientConfig,
) -> HandshakeOutcome {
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
        client_config.connect_with_known_hosts(stream, known_hosts, "peer.example", 22, 200);
    let accepted = result.is_ok();
    let presented = match &result {
        Ok(client) => Some(
            client
                .host_public_key()
                .ok_or("missing host key")?
                .to_blob()?,
        ),
        Err(_) => None,
    };
    drop(result);
    assert_eq!(server.join().map_err(|_| "server panicked")??, accepted);
    Ok((accepted, presented))
}

/// Builds a pin-only `KnownHosts` for `peer.example` holding `blob` under
/// the given (blob) algorithm name.
fn pin_hosts_for(algorithm: &str, blob: &[u8]) -> Result<KnownHosts, Box<dyn std::error::Error>> {
    Ok(KnownHosts::parse(&format!(
        "peer.example {algorithm} {}\n",
        encode_base64(blob)
    ))?)
}

/// A client proposal offering exactly one raw host-key algorithm. The
/// dual-offer tests narrow to a single family this way so the server's
/// always-present primary Ed25519 key cannot pre-empt the family under
/// test; `connect_with_known_hosts` then prepends certificates only when
/// a CA matches, which is the behaviour under test.
fn client_config_for_host_algorithm(algorithm: &str) -> ClientConfig {
    let mut kexinit = KexInit::client_defaults([0; 16]);
    kexinit.server_host_key_algorithms = vec![algorithm.to_owned()];
    ClientConfig::with_kexinit(kexinit)
}

/// Builds an ECDSA host certificate for `peer.example` (valid 100..300),
/// signed by the Ed25519 CA `signer(32)`, from an ECDSA public blob.
fn ecdsa_host_certificate(
    certificate_algorithm: &str,
    public_blob: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut subject = neotales_ssh::Reader::new(public_blob);
    subject.read_string()?;
    let curve = subject.read_string()?.to_vec();
    let point = subject.read_string()?.to_vec();
    assert!(subject.is_empty());
    let mut writer = Writer::new();
    writer.write_string(certificate_algorithm)?;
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
    Ok(writer.into_bytes())
}

fn rsa_positive_mpint(writer: &mut Writer, bytes: &[u8]) -> Result<(), neotales_ssh::Error> {
    let mut encoded = Vec::new();
    if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        encoded.push(0);
    }
    encoded.extend_from_slice(bytes);
    writer.write_mpint(&encoded)
}

/// Builds an RSA host certificate for `peer.example` (valid 100..300),
/// signed by the Ed25519 CA `signer(32)`. The blob algorithm is always
/// `ssh-rsa-cert-v01@openssh.com`; the SHA-2 variant is negotiated.
fn rsa_host_certificate(key: &rsa::PrivateKey) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use rsa::traits::PublicKeyParts as _;

    let mut writer = Writer::new();
    writer.write_string(neotales_ssh::cert::SSH_RSA_CERT_V01)?;
    writer.write_string(&[1_u8; 32])?;
    rsa_positive_mpint(&mut writer, &key.e_bytes())?;
    rsa_positive_mpint(&mut writer, &key.n_bytes())?;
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
    Ok(writer.into_bytes())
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

#[test]
fn p256_host_certificate_handshake_verifies() -> Result<(), Box<dyn std::error::Error>> {
    use neotales_ssh::ecdsa_hostkey::EcdsaSigner;

    let scalar = [0x22_u8; 32];
    let public_blob = EcdsaSigner::from_private_bytes(scalar)?.public_key_blob()?;
    let certificate = ecdsa_host_certificate(
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP256_CERT_V01,
        &public_blob,
    )?;

    let config = ServerConfig::new(signer(31))
        .with_ecdsa_host_certificate(&certificate, EcdsaSigner::from_private_bytes(scalar)?)?;
    assert!(connect_with_config(
        config,
        &certificate,
        32,
        "peer.example",
        200
    )?);
    let config = ServerConfig::new(signer(31))
        .with_ecdsa_host_certificate(&certificate, EcdsaSigner::from_private_bytes(scalar)?)?;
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
fn p521_host_certificate_handshake_verifies() -> Result<(), Box<dyn std::error::Error>> {
    use neotales_ssh::ecdsa_hostkey::EcdsaP521Signer;

    let mut scalar = [0_u8; 66];
    scalar[64] = 1;
    scalar[65] = 9;
    let public_blob = EcdsaP521Signer::from_private_bytes(scalar)?.public_key_blob()?;
    let certificate = ecdsa_host_certificate(
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP521_CERT_V01,
        &public_blob,
    )?;

    let config = ServerConfig::new(signer(31)).with_ecdsa_p521_host_certificate(
        &certificate,
        EcdsaP521Signer::from_private_bytes(scalar)?,
    )?;
    assert!(connect_with_config(
        config,
        &certificate,
        32,
        "peer.example",
        200
    )?);
    let config = ServerConfig::new(signer(31)).with_ecdsa_p521_host_certificate(
        &certificate,
        EcdsaP521Signer::from_private_bytes(scalar)?,
    )?;
    assert!(!connect_with_config(
        config,
        &certificate,
        33,
        "peer.example",
        200
    )?);
    Ok(())
}

/// Forces negotiation of `rsa-sha2-256-cert-v01@openssh.com` specifically
/// (the default RSA certificate path negotiates the 512 variant first) by
/// restricting the server proposal to that one certificate name. The
/// signature must then be `rsa-sha2-256`, even though the certificate blob
/// algorithm remains `ssh-rsa-cert-v01@openssh.com`.
#[test]
fn rsa_sha2_256_host_certificate_handshake_forced() -> Result<(), Box<dyn std::error::Error>> {
    use neotales_ssh::rsa_hostkey::RsaHostSigner;

    let key = rsa::PrivateKey::new(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        2048,
    )?;
    let certificate = rsa_host_certificate(&key)?;
    let mut server_kexinit = KexInit::server_defaults([0; 16]);
    server_kexinit.server_host_key_algorithms =
        vec!["rsa-sha2-256-cert-v01@openssh.com".to_owned()];
    let make_config = || -> Result<ServerConfig, Box<dyn std::error::Error>> {
        Ok(ServerConfig::new(signer(31))
            .with_rsa_host_certificate(&certificate, RsaHostSigner::from_private_key(key.clone())?)?
            .with_kexinit(server_kexinit.clone()))
    };

    let (accepted, presented) =
        connect_via_known_hosts(make_config()?, &hosts(32)?, &ClientConfig::new())?;
    assert!(accepted);
    assert_eq!(presented.as_deref(), Some(certificate.as_slice()));

    let (accepted, presented) =
        connect_via_known_hosts(make_config()?, &hosts(33)?, &ClientConfig::new())?;
    assert!(!accepted);
    assert_eq!(presented, None);
    Ok(())
}

/// Regression test for the pin-only negotiation blocker: a server offering
/// both a raw ECDSA P-384 host key and its certificate must be accepted
/// via the raw key when the client holds only a raw pin, and via the
/// certificate when the client holds a matching `@cert-authority`.
#[test]
fn dual_offer_p384_raw_pin_negotiates_raw_and_ca_negotiates_certificate()
-> Result<(), Box<dyn std::error::Error>> {
    use neotales_ssh::ecdsa_hostkey::EcdsaP384Signer;

    let scalar = [0x11_u8; 48];
    let raw_blob = EcdsaP384Signer::from_private_bytes(scalar)?.public_key_blob()?;
    let certificate = ecdsa_host_certificate(
        neotales_ssh::cert::SSH_ECDSA_SHA2_NISTP384_CERT_V01,
        &raw_blob,
    )?;
    let make_config = || -> Result<ServerConfig, Box<dyn std::error::Error>> {
        Ok(ServerConfig::new(signer(31))
            .with_ecdsa_p384_host_key(EcdsaP384Signer::from_private_bytes(scalar)?)
            .with_ecdsa_p384_host_certificate(
                &certificate,
                EcdsaP384Signer::from_private_bytes(scalar)?,
            )?)
    };

    // Only a raw P-384 pin: no certificate name is offered (see the
    // capture test), negotiation selects the raw key, and the presented
    // blob is the raw public-key blob, not the certificate.
    let (accepted, presented) = connect_via_known_hosts(
        make_config()?,
        &pin_hosts_for("ecdsa-sha2-nistp384", &raw_blob)?,
        &client_config_for_host_algorithm("ecdsa-sha2-nistp384"),
    )?;
    assert!(accepted);
    assert_eq!(presented.as_deref(), Some(raw_blob.as_slice()));

    // A matching `@cert-authority`: certificates are prepended and the
    // P-384 certificate wins negotiation.
    let (accepted, presented) = connect_via_known_hosts(
        make_config()?,
        &hosts(32)?,
        &client_config_for_host_algorithm("ecdsa-sha2-nistp384"),
    )?;
    assert!(accepted);
    assert_eq!(presented.as_deref(), Some(certificate.as_slice()));
    Ok(())
}

/// The RSA analogue of the P-384 dual-offer regression: a server offering
/// both a raw RSA-2048 host key (`rsa-sha2-512`) and its certificate.
#[test]
fn dual_offer_rsa2048_raw_pin_negotiates_raw_and_ca_negotiates_certificate()
-> Result<(), Box<dyn std::error::Error>> {
    use neotales_ssh::rsa_hostkey::RsaHostSigner;

    let key = rsa::PrivateKey::new(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        2048,
    )?;
    let certificate = rsa_host_certificate(&key)?;
    let raw_blob = RsaHostSigner::from_private_key(key.clone())?.public_key_blob()?;
    let make_config = || -> Result<ServerConfig, Box<dyn std::error::Error>> {
        Ok(ServerConfig::new(signer(31))
            .with_rsa_host_key(RsaHostSigner::from_private_key(key.clone())?)
            .with_rsa_host_certificate(
                &certificate,
                RsaHostSigner::from_private_key(key.clone())?,
            )?)
    };

    // Only a raw pin (the blob algorithm of an RSA key is `ssh-rsa`):
    // negotiation selects the raw RSA key.
    let (accepted, presented) = connect_via_known_hosts(
        make_config()?,
        &pin_hosts_for("ssh-rsa", &raw_blob)?,
        &client_config_for_host_algorithm("rsa-sha2-512"),
    )?;
    assert!(accepted);
    assert_eq!(presented.as_deref(), Some(raw_blob.as_slice()));

    // A matching `@cert-authority`: the RSA certificate wins negotiation.
    let (accepted, presented) = connect_via_known_hosts(
        make_config()?,
        &hosts(32)?,
        &client_config_for_host_algorithm("rsa-sha2-512"),
    )?;
    assert!(accepted);
    assert_eq!(presented.as_deref(), Some(certificate.as_slice()));
    Ok(())
}
