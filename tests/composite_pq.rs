//! End-to-end composite OpenSSH 10.6+ PQ host-key, host-certificate, and
//! user-authentication handshakes over loopback TCP.
#![cfg(feature = "mldsa")]

use std::{
    net::{TcpListener, TcpStream},
    time::Duration,
};

use neotales_ssh::{
    ClientAuthMethod, ClientConfig, Reader, ServerAuthPolicy, ServerConfig, Writer,
    auth::{AuthMethodKind, PublicKeySigner},
    authenticate_client, authenticate_server,
    cert::{self, CertificateType, UserCertificateTrust},
    composite_hostkey::{CompositeAlgorithm, CompositeSigner},
    hostkey::{Ed25519Signer, HostPublicKey},
    known_hosts::{KnownHosts, encode_base64},
};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn make_composite_signer(algorithm: CompositeAlgorithm, tag: u8) -> TestResult<CompositeSigner> {
    let mut mldsa_seed = [tag; 32];
    match algorithm {
        CompositeAlgorithm::MlDsa44Ed25519 => {
            let mut ed_seed = [tag.wrapping_add(1); 32];
            Ok(CompositeSigner::from_mldsa44_ed25519_seeds(
                &mut mldsa_seed,
                &mut ed_seed,
            ))
        }
        CompositeAlgorithm::MlDsa87P384 => {
            let mut scalar = [tag.wrapping_add(1); 48];
            Ok(CompositeSigner::from_mldsa87_p384_secrets(
                &mut mldsa_seed,
                &mut scalar,
            )?)
        }
        _ => Err("unsupported composite algorithm".into()),
    }
}

fn build_composite_certificate(
    cert_type: CertificateType,
    principal: &str,
    subject_signer: &CompositeSigner,
    ca_signer: &CompositeSigner,
) -> TestResult<Vec<u8>> {
    let subject_blob = subject_signer.public_key_blob()?;
    let mut subject_reader = Reader::new(&subject_blob);
    let _alg = subject_reader.read_string()?;
    let subject_field = subject_reader.read_string()?;

    let mut principals = Writer::new();
    principals.write_string(principal)?;

    let mut writer = Writer::new();
    writer.write_string(subject_signer.certificate_algorithm_name())?;
    writer.write_string(&[0x55_u8; 32])?;
    writer.write_string(subject_field)?;
    writer.write_uint64(42);
    writer.write_uint32(cert_type.as_u32());
    writer.write_string("pq-test")?;
    writer.write_string(principals.as_bytes())?;
    writer.write_uint64(100);
    writer.write_uint64(500);
    writer.write_string(b"")?;
    writer.write_string(b"")?;
    writer.write_string(b"")?;
    writer.write_string(&ca_signer.public_key_blob()?)?;
    let ca_sig = ca_signer.sign(writer.as_bytes())?;
    writer.write_string(&ca_sig)?;
    Ok(writer.into_bytes())
}

#[test]
fn default_client_prefers_composite_pq_host_keys_over_ed25519() -> TestResult<()> {
    for algorithm in [
        CompositeAlgorithm::MlDsa44Ed25519,
        CompositeAlgorithm::MlDsa87P384,
    ] {
        let host_signer = make_composite_signer(algorithm, 0x11)?;
        let expected_blob = host_signer.public_key_blob()?;
        let server_cfg = ServerConfig::new(Ed25519Signer::from_seed(&mut [0x01; 32]))
            .with_composite_host_key(host_signer);

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<String, String> {
            let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            let transport = server_cfg.accept(stream).map_err(|e| e.to_string())?;
            Ok(transport.host_key_algorithm().to_owned())
        });

        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let _transport =
            ClientConfig::new().connect_with_host_keys(stream, |host_key: &HostPublicKey| {
                assert!(matches!(host_key, HostPublicKey::Composite(_)));
                let blob = host_key.to_blob().map_err(|_| ())?;
                if blob == expected_blob {
                    Ok(())
                } else {
                    Err(())
                }
            })?;
        let negotiated_host_key = server.join().map_err(|_| "server panicked")??;
        assert_eq!(negotiated_host_key, algorithm.as_str());
    }
    Ok(())
}

#[test]
fn composite_host_certificates_authenticate_servers() -> TestResult<()> {
    for algorithm in [
        CompositeAlgorithm::MlDsa44Ed25519,
        CompositeAlgorithm::MlDsa87P384,
    ] {
        let host_signer = make_composite_signer(algorithm, 0x21)?;
        let ca_signer = make_composite_signer(algorithm, 0x31)?;
        let ca_blob = ca_signer.public_key_blob()?;
        let cert_blob = build_composite_certificate(
            CertificateType::Host,
            "srv.example",
            &host_signer,
            &ca_signer,
        )?;

        let server_cfg = ServerConfig::new(Ed25519Signer::from_seed(&mut [0x02; 32]))
            .with_composite_host_certificate(cert_blob, host_signer)?;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<String, String> {
            let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            let transport = server_cfg.accept(stream).map_err(|e| e.to_string())?;
            Ok(transport.host_key_algorithm().to_owned())
        });

        let known_hosts = KnownHosts::parse(&format!(
            "@cert-authority srv.example {} {}\n",
            algorithm.as_str(),
            encode_base64(&ca_blob)
        ))?;
        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let _transport = ClientConfig::new().connect_with_known_hosts(
            stream,
            &known_hosts,
            "srv.example",
            22,
            250,
        )?;
        let negotiated_host_key = server.join().map_err(|_| "server panicked")??;
        assert_eq!(negotiated_host_key, algorithm.certificate_name());
    }
    Ok(())
}

#[test]
fn composite_user_keys_and_user_certificates_authenticate_users() -> TestResult<()> {
    for algorithm in [
        CompositeAlgorithm::MlDsa44Ed25519,
        CompositeAlgorithm::MlDsa87P384,
    ] {
        // 1. Raw composite user key with default ServerAuthPolicy
        let user_signer = make_composite_signer(algorithm, 0x41)?;
        let authorized_blob = user_signer.public_key_blob()?;
        let server_cfg = ServerConfig::new(Ed25519Signer::from_seed(&mut [0x03; 32]));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<bool, String> {
            let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            let mut transport = server_cfg.accept(stream).map_err(|e| e.to_string())?;
            let policy = ServerAuthPolicy::new(4)
                .map_err(|e| e.to_string())?
                .with_authorized_key(&authorized_blob)
                .map_err(|e| e.to_string())?;
            let _ = authenticate_server(&mut transport, &policy).map_err(|e| e.to_string())?;
            Ok(transport.is_authenticated())
        });

        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut transport = ClientConfig::new().connect(stream, |_| Ok::<(), ()>(()))?;
        let success = authenticate_client(
            &mut transport,
            "alice",
            &[ClientAuthMethod::public_key(PublicKeySigner::composite(
                user_signer,
            ))],
            4,
        )?;
        assert_eq!(success.method(), AuthMethodKind::PublicKey);
        drop(transport);
        assert!(server.join().map_err(|_| "server panicked")??);

        // 2. Composite user certificate with UserCertificateTrust
        let cert_user_signer = make_composite_signer(algorithm, 0x51)?;
        let ca_signer = make_composite_signer(algorithm, 0x61)?;
        let ca_blob = ca_signer.public_key_blob()?;
        let user_cert = build_composite_certificate(
            CertificateType::User,
            "bob",
            &cert_user_signer,
            &ca_signer,
        )?;
        let _verified =
            cert::verify_certificate(&user_cert, CertificateType::User, "bob", 250, &[], &ca_blob)?;

        let server_cfg = ServerConfig::new(Ed25519Signer::from_seed(&mut [0x04; 32]));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<bool, String> {
            let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            let mut transport = server_cfg.accept(stream).map_err(|e| e.to_string())?;
            let trust = UserCertificateTrust::new(
                &ca_blob,
                || 250,
                |principal, _| (principal == "bob").then(|| principal.to_owned()),
            );
            let policy = ServerAuthPolicy::new(4)
                .map_err(|e| e.to_string())?
                .with_user_certificate_trust(trust);
            let _ = authenticate_server(&mut transport, &policy).map_err(|e| e.to_string())?;
            Ok(transport.is_authenticated())
        });

        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut transport = ClientConfig::new().connect(stream, |_| Ok::<(), ()>(()))?;
        let signer = PublicKeySigner::composite_certificate(cert_user_signer, &user_cert)?;
        let success = authenticate_client(
            &mut transport,
            "bob",
            &[ClientAuthMethod::public_key(signer)],
            4,
        )?;
        assert_eq!(success.method(), AuthMethodKind::PublicKey);
        drop(transport);
        assert!(server.join().map_err(|_| "server panicked")??);
    }
    Ok(())
}
