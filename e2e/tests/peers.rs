//! The same handshake, pinned-trust, and public-key-authentication cases against
//! native OpenSSH and a digest-pinned testcontainers peer. Never a fake peer.
use base64::{Engine, engine::general_purpose::STANDARD};
use neotales_ssh::{
    ClientConfig,
    auth::{AuthMethodKind, ClientAuthMethod, PublicKeySigner, authenticate_client},
    hostkey::{Ed25519PublicKey, Ed25519Signer},
};
#[cfg(unix)]
use neotales_ssh::{
    ClientTransport, KexInit, ServerAuthPolicy, ServerConfig, ServerSessions, authenticate_server,
    session::{ClientSessions, OwnedSessionRequest, SessionDecision, SessionEvent, SessionRequest},
};
use std::{
    net::{SocketAddr, TcpStream},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use testcontainers::{
    GenericImage, ImageExt,
    core::{ExecCommand, IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};

type Error = Box<dyn std::error::Error + Send + Sync>;
const IMAGE: &str = "lscr.io/linuxserver/openssh-server";
// OCI index inspected with `docker buildx imagetools inspect` on 2026-11-11.
const IMAGE_TAG: &str =
    "latest@sha256:161e0b670b31d9539ca1718bc5943e981779331b4e1c9d32e8929d7652a1f22f";

fn enabled() -> bool {
    if std::env::var("NEOTALES_SSH_E2E").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipping SSH e2e: set NEOTALES_SSH_E2E=1");
    false
}

/// On CI the peer lane is mandatory: a missing Docker daemon or `sshd` is a
/// failure, not a skip. Local runs leave the gate unset and skip gracefully.
fn peer_required() -> bool {
    std::env::var("NEOTALES_SSH_E2E_REQUIRE_DOCKER").as_deref() == Ok("1")
}

/// The ML-DSA PQ lane is mandatory only under this separate gate. Stock
/// Ubuntu CI (`NEOTALES_SSH_E2E_REQUIRE_DOCKER=1`, OpenSSH 10.2p1) cannot
/// run it, so that gate alone must not fail the lane; a runner with
/// OpenSSH >= 10.6 opts in with `NEOTALES_SSH_E2E_REQUIRE_PQ=1`.
#[cfg(unix)]
fn pq_required() -> bool {
    std::env::var("NEOTALES_SSH_E2E_REQUIRE_PQ").as_deref() == Ok("1")
}

/// Returns the installed `ssh -V` version text for diagnostics. OpenSSH
/// prints it to stderr and exits non-successfully, so both streams are
/// consulted and a failed invocation degrades to `"unknown"`.
#[cfg(unix)]
fn ssh_version(ssh: &std::path::Path) -> String {
    match Command::new(ssh).arg("-V").output() {
        Ok(output) => {
            let version = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if version.is_empty() {
                let version = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                if version.is_empty() {
                    "unknown".to_owned()
                } else {
                    version
                }
            } else {
                version
            }
        }
        Err(_) => "unknown".to_owned(),
    }
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn identity(seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&mut [seed; 32])
}

fn authorized_key() -> Result<String, Error> {
    Ok(format!(
        "ssh-ed25519 {} ssh-e2e\n",
        STANDARD.encode(identity(49).public_key_blob()?)
    ))
}

fn public_key(text: &[u8]) -> Result<Ed25519PublicKey, Error> {
    let text = std::str::from_utf8(text)?;
    let encoded = text
        .split_whitespace()
        .nth(1)
        .ok_or("missing host public key")?;
    Ok(Ed25519PublicKey::from_blob(&STANDARD.decode(encoded)?)?)
}

fn connect(address: SocketAddr) -> Result<TcpStream, Error> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let stream = loop {
        match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
            Ok(stream) => break stream,
            Err(error) if Instant::now() >= deadline => return Err(error.into()),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    Ok(stream)
}

fn cases(address: SocketAddr, expected: Ed25519PublicKey, username: &str) -> Result<(), Error> {
    let rejected = ClientConfig::new().connect(connect(address)?, |_| Err::<(), ()>(()));
    assert!(matches!(
        rejected,
        Err(neotales_ssh::client::HandshakeError::HostKey(
            neotales_ssh::hostkey::HostKeyError::TrustRejected
        ))
    ));
    for (seed, authorized) in [(49, true), (50, false)] {
        let mut trusted = false;
        let mut transport = ClientConfig::new().connect(connect(address)?, |key| {
            trusted = *key == expected;
            if trusted { Ok(()) } else { Err(()) }
        })?;
        assert!(trusted);
        assert!(transport.is_established());
        let method = ClientAuthMethod::public_key(PublicKeySigner::ed25519(identity(seed)));
        let result = authenticate_client(&mut transport, username, &[method], 4);
        if authorized {
            assert_eq!(result?.method(), AuthMethodKind::PublicKey);
        } else {
            assert!(result.is_err());
        }
    }
    Ok(())
}

#[tokio::test]
async fn testcontainers_openssh() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    if !docker_available() {
        if peer_required() {
            return Err("NEOTALES_SSH_E2E_REQUIRE_DOCKER=1 but `docker info` failed".into());
        }
        eprintln!("skipping Docker SSH peer: Docker is unavailable");
        return Ok(());
    }
    let container = GenericImage::new(IMAGE, IMAGE_TAG)
        .with_exposed_port(2222.tcp())
        .with_wait_for(WaitFor::seconds(1))
        .with_env_var("USER_NAME", "ssh-e2e")
        .with_env_var("PUBLIC_KEY", authorized_key()?.trim())
        .with_env_var("PASSWORD_ACCESS", "false")
        .with_env_var("SUDO_ACCESS", "false")
        .start()
        .await?;
    let port = container.get_host_port_ipv4(2222.tcp()).await?;
    let address = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    // Wait for the real listener before retrieving its independently trusted
    // public key through Docker's exec API. Never read a private key.
    // `docker-proxy` accepts TCP connections before s6 finishes generating
    // host keys and launching `sshd`, so neither a successful connect nor a
    // single `cat` proves readiness: poll both under one 30-second deadline.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut last_error: Option<Error> = None;
    let Ok(expected) = tokio::time::timeout_at(deadline, async {
        let expected: Ed25519PublicKey = loop {
            let attempt: Result<Ed25519PublicKey, Error> = async {
                let mut output = container
                    .exec(ExecCommand::new([
                        "cat",
                        "/config/ssh_host_keys/ssh_host_ed25519_key.pub",
                    ]))
                    .await?;
                public_key(&output.stdout_to_vec().await?)
            }
            .await;
            match attempt {
                Ok(key) => break key,
                Err(error) => {
                    last_error = Some(error);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        loop {
            let attempt = tokio::time::timeout(Duration::from_secs(1), async {
                let mut stream = tokio::net::TcpStream::connect(address).await?;
                let mut banner = [0u8; 4];
                tokio::io::AsyncReadExt::read_exact(&mut stream, &mut banner).await?;
                if banner == *b"SSH-" {
                    Ok(())
                } else {
                    Err(format!("unexpected SSH identification banner: {banner:?}").into())
                }
            })
            .await;
            match attempt {
                Ok(Ok(())) => break,
                Ok(Err(error)) => {
                    last_error = Some(error);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(elapsed) => {
                    last_error = Some(elapsed.into());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        expected
    })
    .await
    else {
        return Err(last_error.unwrap_or_else(|| {
            "timed out waiting for testcontainers SSH host key and banner".into()
        }));
    };
    cases(address, expected, "ssh-e2e")?;
    Ok(())
}

#[cfg(unix)]
fn program(name: &str) -> Option<std::path::PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .chain([
            std::path::PathBuf::from("/usr/sbin"),
            std::path::PathBuf::from("/usr/bin"),
            std::path::PathBuf::from("/usr/local/sbin"),
        ])
        .map(|directory| directory.join(name))
        .find(|path| path.is_file())
}

#[cfg(unix)]
struct Native(std::process::Child);
#[cfg(unix)]
impl Drop for Native {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// The native fixture runs a real `sshd`, which only exists on Unix. Splitting
// the test per platform keeps the Unix body able to fail: on any other target
// it has nothing to do, and a `Result` that is always `Ok` is a lie.
#[cfg(unix)]
#[test]
fn native_openssh() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    let (Some(sshd), Some(keygen)) = (program("sshd"), program("ssh-keygen")) else {
        if peer_required() {
            return Err(
                "NEOTALES_SSH_E2E_REQUIRE_DOCKER=1 but sshd or ssh-keygen is missing".into(),
            );
        }
        eprintln!("skipping native SSH peer: sshd or ssh-keygen is missing");
        return Ok(());
    };
    let directory = tempfile::tempdir()?;
    let host = directory.path().join("host");
    let status = Command::new(keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&host)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("fixture host-key generation failed".into());
    }
    let expected = public_key(&std::fs::read(host.with_extension("pub"))?)?;
    let authorized = directory.path().join("authorized_keys");
    std::fs::write(&authorized, authorized_key()?)?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    drop(listener);
    let config = directory.path().join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "Port {}\nListenAddress 127.0.0.1\nHostKey \"{}\"\nAuthorizedKeysFile \"{}\"\nPidFile \"{}\"\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\n",
            address.port(),
            host.display(),
            authorized.display(),
            directory.path().join("pid").display()
        ),
    )?;
    let username = Command::new("id").arg("-un").output()?;
    if !username.status.success() {
        return Err("could not identify native fixture user".into());
    }
    let username = std::str::from_utf8(&username.stdout)?.trim();
    let _server = Native(
        Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    cases(address, expected, username)
}

#[cfg(not(unix))]
#[test]
fn native_openssh() {
    eprintln!("skipping native SSH peer: the native fixture requires Unix");
}

// ---------------------------------------------------------------------------
// Stage 7-E2E lanes: reverse peer (OpenSSH client -> this crate's server),
// client-initiated rekey, server-initiated `RekeyLimit` rekey, and delayed
// compression, all against the real system OpenSSH 10.6p2 programs. These
// are Unix-only for the same reason `native_openssh` above is: the native
// `sshd`/`ssh` fixtures they spawn exist on Unix hosts.
// ---------------------------------------------------------------------------

/// Decodes the base64 key blob (second field) of an OpenSSH `.pub` file.
#[cfg(unix)]
fn blob_from_public_key_file(path: &std::path::Path) -> Result<Vec<u8>, Error> {
    let text = std::fs::read_to_string(path)?;
    let encoded = text
        .split_whitespace()
        .nth(1)
        .ok_or("public key file has no key material")?;
    Ok(STANDARD.decode(encoded)?)
}

/// Runs `ssh-keygen` with `kind_args` (for example `-t ecdsa -b 384`), a
/// passphrase, and `-f path`, for the Stage 9 native fixtures below.
#[cfg(unix)]
fn ssh_keygen(
    keygen: &std::path::Path,
    kind_args: &[&str],
    passphrase: &str,
    path: &std::path::Path,
) -> Result<(), Error> {
    let mut command = Command::new(keygen);
    command.arg("-q");
    for arg in kind_args {
        command.arg(arg);
    }
    command.args(["-N", passphrase, "-f"]).arg(path);
    let status = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("ssh-keygen could not create key at {}", path.display()).into());
    }
    Ok(())
}

/// Spawns the native `sshd` with `config` and waits until it accepts TCP
/// connections, returning the guard that stops it on drop.
#[cfg(unix)]
fn spawn_native_sshd(
    sshd: &std::path::Path,
    config: &std::path::Path,
    address: SocketAddr,
) -> Result<Native, Error> {
    let mut child = Command::new(sshd)
        .args(["-D", "-e", "-f"])
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(address).is_ok() {
            break;
        }
        if let Some(status) = child.try_wait()? {
            return Err(
                format!("throwaway sshd exited before becoming reachable: {status}").into(),
            );
        }
        if Instant::now() >= deadline {
            return Err("throwaway sshd did not become reachable".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(Native(child))
}

/// Reads an `ssh-keygen` private-key file and returns the decoded binary
/// `openssh-key-v1` container `private_key::import_openssh` expects (the
/// public import takes the decoded container, not the PEM armor).
#[cfg(unix)]
fn decode_openssh_private_key_file(path: &std::path::Path) -> Result<Vec<u8>, Error> {
    let text = std::fs::read_to_string(path)?;
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    Ok(STANDARD.decode(body.trim())?)
}

/// The current login name, as the native fixtures authenticate as it.
#[cfg(unix)]
fn native_username() -> Result<String, Error> {
    let output = Command::new("id").arg("-un").output()?;
    if !output.status.success() {
        return Err("could not identify native fixture user".into());
    }
    Ok(std::str::from_utf8(&output.stdout)?.trim().to_owned())
}

/// Runs `ssh-keygen` for one throwaway key of `kind` at `path`.
#[cfg(unix)]
fn generate_key(keygen: &std::path::Path, kind: &str, path: &std::path::Path) -> Result<(), Error> {
    let status = Command::new(keygen)
        .args(["-q", "-t", kind, "-N", "", "-f"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("ssh-keygen could not create the {kind} key").into());
    }
    Ok(())
}

/// The `(stdout, stderr, exit_status)` the reverse-peer server answers for
/// one exact `exec` command. Unknown commands succeed.
#[cfg(unix)]
fn reverse_payload(command: &[u8]) -> (&'static [u8], &'static [u8], u32) {
    if command == b"reverse-exit-7".as_slice() {
        (b"reverse-stdout-7\n", b"reverse-stderr-7\n", 7)
    } else {
        (b"reverse-stdout-ok\n", b"reverse-stderr-ok\n", 0)
    }
}

/// Handles one reverse-peer connection: handshake, username-aware public-key
/// authentication for `testuser` only, then `exec` via `ServerSessions`.
#[cfg(unix)]
fn serve_reverse_connection(
    stream: TcpStream,
    config: &ServerConfig,
    policy: &ServerAuthPolicy,
) -> Result<(), String> {
    let mut transport = config
        .accept(stream)
        .map_err(|error| format!("reverse server handshake failed: {error}"))?;
    let success = authenticate_server(&mut transport, policy)
        .map_err(|error| format!("reverse server authentication failed: {error}"))?;
    if success.username() != b"testuser".as_slice() {
        return Err("reverse server authenticated an unexpected username".to_owned());
    }
    let mut sessions = ServerSessions::with_policy(transport, |request| match request {
        SessionRequest::Exec { command } => SessionDecision::accept(reverse_payload(command).2),
        // `SessionRequest` is `#[non_exhaustive]`; reject anything else.
        _ => SessionDecision::reject(),
    });
    loop {
        match sessions.dispatch_one() {
            Ok(SessionEvent::Request {
                session,
                request: OwnedSessionRequest::Exec(command),
                accepted: true,
                ..
            }) => {
                let (stdout, stderr, _) = reverse_payload(&command);
                sessions
                    .send_data(session, stdout)
                    .map_err(|error| error.to_string())?;
                sessions
                    .send_extended_data(session, 1, stderr)
                    .map_err(|error| error.to_string())?;
                sessions
                    .send_exit_status(session)
                    .map_err(|error| error.to_string())?;
                sessions
                    .send_eof(session)
                    .map_err(|error| error.to_string())?;
                sessions
                    .send_close(session)
                    .map_err(|error| error.to_string())?;
            }
            Ok(SessionEvent::Close { .. }) => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(format!("reverse server dispatch failed: {error}")),
        }
    }
}

/// Runs the system `ssh` client once against the reverse server and asserts
/// the exact remote stdout, stderr, and exit status.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn run_ssh_client(
    ssh: &std::path::Path,
    known_hosts: &std::path::Path,
    client_key: &std::path::Path,
    port: u16,
    command: &str,
    expected_status: i32,
    expected_stdout: &[u8],
    expected_stderr: &[u8],
) -> Result<(), Error> {
    let output = Command::new(ssh)
        .args([
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "ConnectTimeout=10",
        ])
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .arg("-i")
        .arg(client_key)
        .arg("-p")
        .arg(port.to_string())
        .arg("testuser@127.0.0.1")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(expected_status),
        "`ssh {command}` did not report exit {expected_status}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout.as_slice(),
        expected_stdout,
        "`ssh {command}` stdout"
    );
    assert_eq!(
        output.stderr.as_slice(),
        expected_stderr,
        "`ssh {command}` stderr"
    );
    Ok(())
}

/// Runs the reverse-peer `ssh` client against this crate's server for both
/// the succeeding and the exit-7 command, with a client identity of
/// `key_kind` (`ed25519` or `ecdsa`) generated by the real `ssh-keygen`.
#[cfg(unix)]
fn run_reverse_case(key_kind: &str) -> Result<(), Error> {
    let (Some(keygen), Some(ssh)) = (program("ssh-keygen"), program("ssh")) else {
        if peer_required() {
            return Err(
                "NEOTALES_SSH_E2E_REQUIRE_DOCKER=1 but ssh-keygen or ssh is missing".into(),
            );
        }
        eprintln!("skipping reverse SSH peer: ssh-keygen or ssh is missing");
        return Ok(());
    };
    let directory = tempfile::tempdir()?;
    let client_key = directory.path().join("id_test");
    generate_key(&keygen, key_kind, &client_key)?;
    let authorized = blob_from_public_key_file(&client_key.with_extension("pub"))?;

    // This crate's server, on a loopback listener the test binds itself.
    let host_signer = identity(61);
    let host_blob = host_signer.public_key_blob()?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let known_hosts = directory.path().join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "[127.0.0.1]:{} ssh-ed25519 {}\n",
            address.port(),
            STANDARD.encode(&host_blob)
        ),
    )?;
    let config = ServerConfig::new(host_signer);
    // `ServerAuthPolicy` holds non-`Send` trait objects, so it is built
    // inside the server thread from the (sendable) authorized blob.
    let server = std::thread::spawn(move || -> Result<(), String> {
        let verifier_key = authorized.clone();
        let policy = ServerAuthPolicy::new(6)
            .map_err(|error| error.to_string())?
            .with_authorized_key(&authorized)
            .map_err(|error| error.to_string())?
            .with_user_public_key_verifier(move |username, _algorithm, key| {
                username == b"testuser".as_slice() && key == verifier_key.as_slice()
            });
        for _ in 0..2 {
            let (stream, _) = listener
                .accept()
                .map_err(|error| format!("reverse server accept failed: {error}"))?;
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .map_err(|error| error.to_string())?;
            stream
                .set_write_timeout(Some(Duration::from_secs(20)))
                .map_err(|error| error.to_string())?;
            serve_reverse_connection(stream, &config, &policy)?;
        }
        Ok(())
    });

    // The real OpenSSH client must verify our host key against the pinned
    // file, authenticate with the generated identity, and surface both
    // streams plus the exact exit status our `ServerSessions` sent.
    let run = (|| -> Result<(), Error> {
        run_ssh_client(
            &ssh,
            &known_hosts,
            &client_key,
            address.port(),
            "reverse-exit-0",
            0,
            b"reverse-stdout-ok\n",
            b"reverse-stderr-ok\n",
        )?;
        run_ssh_client(
            &ssh,
            &known_hosts,
            &client_key,
            address.port(),
            "reverse-exit-7",
            7,
            b"reverse-stdout-7\n",
            b"reverse-stderr-7\n",
        )?;
        Ok(())
    })();
    let joined = match server.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(message)) => Err(message.into()),
        Err(_) => Err("reverse server thread panicked".into()),
    };
    run?;
    joined
}

/// Reverse interoperability with an Ed25519 client identity: the system
/// `ssh` client authenticates to this crate's server and receives stdout,
/// stderr, and exit statuses 0 and 7 exactly as `ServerSessions` sent them.
#[cfg(unix)]
#[test]
fn reverse_openssh_client_ed25519() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    run_reverse_case("ed25519")
}

/// Reverse interoperability with an ECDSA P-256 client identity: the same
/// server lane, proving the username-aware verifier is not Ed25519-only.
#[cfg(unix)]
#[test]
fn reverse_openssh_client_ecdsa() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    run_reverse_case("ecdsa")
}

#[cfg(not(unix))]
#[test]
fn reverse_openssh_client_ed25519() {
    eprintln!("skipping reverse SSH peer: the native fixture requires Unix");
}

#[cfg(not(unix))]
#[test]
fn reverse_openssh_client_ecdsa() {
    eprintln!("skipping reverse SSH peer: the native fixture requires Unix");
}

/// A throwaway native `sshd` for the client-side lanes below.
#[cfg(unix)]
struct NativeFixture {
    _server: Native,
    _directory: tempfile::TempDir,
    address: SocketAddr,
    expected: Ed25519PublicKey,
    username: String,
    log: Option<std::path::PathBuf>,
}

/// Starts a real loopback `sshd` authorizing the seed-49 Ed25519 identity
/// (`authorized_key`). Returns `Ok(None)` when the tools are missing and the
/// lane is not mandatory. `extra_config` lines are appended verbatim; when
/// `use_log` is set the peer log goes to a file the lane can assert on.
#[cfg(unix)]
fn start_native_sshd(extra_config: &str, use_log: bool) -> Result<Option<NativeFixture>, Error> {
    let (Some(sshd), Some(keygen)) = (program("sshd"), program("ssh-keygen")) else {
        if peer_required() {
            return Err(
                "NEOTALES_SSH_E2E_REQUIRE_DOCKER=1 but sshd or ssh-keygen is missing".into(),
            );
        }
        eprintln!("skipping native SSH peer: sshd or ssh-keygen is missing");
        return Ok(None);
    };
    let directory = tempfile::tempdir()?;
    let host = directory.path().join("host");
    let status = Command::new(&keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&host)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("fixture host-key generation failed".into());
    }
    let expected = public_key(&std::fs::read(host.with_extension("pub"))?)?;
    let authorized = directory.path().join("authorized_keys");
    std::fs::write(&authorized, authorized_key()?)?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    drop(listener);
    let log = if use_log {
        Some(directory.path().join("sshd.log"))
    } else {
        None
    };
    let config = directory.path().join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "Port {}\nListenAddress 127.0.0.1\nHostKey \"{}\"\nAuthorizedKeysFile \"{}\"\nPidFile \"{}\"\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\n{}\n{}",
            address.port(),
            host.display(),
            authorized.display(),
            directory.path().join("pid").display(),
            extra_config,
            if use_log { "LogLevel DEBUG3" } else { "" }
        ),
    )?;
    let username_output = Command::new("id").arg("-un").output()?;
    if !username_output.status.success() {
        return Err("could not identify native fixture user".into());
    }
    let username = std::str::from_utf8(&username_output.stdout)?
        .trim()
        .to_owned();
    let mut command = Command::new(sshd);
    command
        .args(["-D"])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(log_path) = &log {
        command.arg("-E").arg(log_path);
    } else {
        command.arg("-e");
    }
    command.arg("-f").arg(&config).stdin(Stdio::null());
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(address).is_ok() {
            break;
        }
        if let Some(status) = child.try_wait()? {
            return Err(
                format!("throwaway sshd exited before becoming reachable: {status}").into(),
            );
        }
        if Instant::now() >= deadline {
            return Err("throwaway sshd did not become reachable".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(Some(NativeFixture {
        _server: Native(child),
        _directory: directory,
        address,
        expected,
        username,
        log,
    }))
}

/// Connects to a native fixture with `config`, pins its host key, and
/// authenticates with the seed-49 identity the fixture authorizes.
#[cfg(unix)]
fn authenticate_native(
    fixture: &NativeFixture,
    config: &ClientConfig,
) -> Result<ClientSessions<ClientTransport<TcpStream>>, Error> {
    let expected = fixture.expected;
    let mut transport = config.connect(connect(fixture.address)?, |key| {
        if *key == expected { Ok(()) } else { Err(()) }
    })?;
    let method = ClientAuthMethod::public_key(PublicKeySigner::ed25519(identity(49)));
    let success = authenticate_client(&mut transport, &fixture.username, &[method], 4)?;
    assert_eq!(success.method(), AuthMethodKind::PublicKey);
    Ok(ClientSessions::new(transport))
}

/// What one `exec` lane observed, end to `Close`.
#[cfg(unix)]
struct CapturedExec {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: Option<u32>,
}

/// Runs one `exec` command to completion, collecting stdout, stderr
/// (extended data type 1), and the exit status. When `grant_window` is set,
/// received data is credited back immediately so outputs larger than one
/// channel window can drain.
#[cfg(unix)]
fn run_exec(
    sessions: &mut ClientSessions<ClientTransport<TcpStream>>,
    command: &[u8],
    grant_window: bool,
) -> Result<CapturedExec, Error> {
    let session = sessions.open_session()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match sessions.dispatch_one()? {
            SessionEvent::Opened { session: opened } if opened == session => break,
            SessionEvent::OpenRejected { .. } => {
                return Err("sshd rejected the session channel".into());
            }
            other if Instant::now() >= deadline => {
                return Err(format!("session was never confirmed; last event: {other:?}").into());
            }
            _ => {}
        }
    }
    sessions.request_exec(session, command, true)?;
    let mut captured = CapturedExec {
        stdout: Vec::new(),
        stderr: Vec::new(),
        status: None,
    };
    loop {
        match sessions.dispatch_one()? {
            SessionEvent::Data {
                session: received,
                data,
            } if received == session => {
                if grant_window {
                    sessions.increase_local_window(session, u32::try_from(data.len())?)?;
                }
                captured.stdout.extend_from_slice(&data);
            }
            SessionEvent::ExtendedData {
                session: received,
                data_type_code: 1,
                data,
            } if received == session => {
                captured.stderr.extend_from_slice(&data);
            }
            SessionEvent::ExitStatus { status, .. } => captured.status = Some(status),
            SessionEvent::Close { session: received } if received == session => break,
            other if Instant::now() >= deadline => {
                return Err(format!("exec never closed; last event: {other:?}").into());
            }
            _ => {}
        }
    }
    // Answer the peer's CLOSE so the channel retires and the connection is
    // quiescent before a caller rekeys on the same transport.
    let _ = sessions.send_close(session);
    Ok(captured)
}

/// Client-initiated rekey against a real `sshd`, once per algorithm: a
/// channel `exec` before the rekey and another after it, on the same
/// connection, must both observe their output and exit status.
#[cfg(unix)]
#[test]
fn native_openssh_client_rekey() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    for algorithm in [
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "mlkem768x25519-sha256",
    ] {
        let Some(fixture) = start_native_sshd("", false)? else {
            return Ok(());
        };
        let mut kexinit: KexInit = ClientConfig::new().kexinit().clone();
        kexinit.kex_algorithms = vec![
            algorithm.to_owned(),
            "kex-strict-c-v00@openssh.com".to_owned(),
        ];
        let mut sessions = authenticate_native(&fixture, &ClientConfig::with_kexinit(kexinit))?;
        let before_command = format!("printf \"before-{algorithm}\"");
        let before = run_exec(&mut sessions, before_command.as_bytes(), false)?;
        assert_eq!(before.stdout, format!("before-{algorithm}").into_bytes());
        assert_eq!(before.status, Some(0), "exec before rekey over {algorithm}");
        sessions.connection_mut().transport_mut().rekey()?;
        let after_command = format!("printf \"after-{algorithm}\"");
        let after = run_exec(&mut sessions, after_command.as_bytes(), false)?;
        assert_eq!(after.stdout, format!("after-{algorithm}").into_bytes());
        assert_eq!(after.status, Some(0), "exec after rekey over {algorithm}");
    }
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn native_openssh_client_rekey() {
    eprintln!("skipping native SSH peer: the native fixture requires Unix");
}

/// Server-initiated rekey: `sshd` with `RekeyLimit 64K 1h` must rekey
/// mid-stream during a multi-window `exec`, the traffic must arrive intact,
/// a second `exec` must work afterwards, and the peer log must show at
/// least the initial and one rekey `NEWKEYS`.
#[cfg(unix)]
#[test]
fn native_openssh_server_rekey_limit() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    let Some(fixture) = start_native_sshd("RekeyLimit 64K 1h", true)? else {
        return Ok(());
    };
    let log_path = fixture
        .log
        .clone()
        .ok_or("server-rekey fixture has no log")?;
    let mut sessions = authenticate_native(&fixture, &ClientConfig::new())?;
    let captured = run_exec(
        &mut sessions,
        b"yes SERVER-REKEY-PROBE | head -n 20000",
        true,
    )?;
    let expected: Vec<u8> = b"SERVER-REKEY-PROBE\n".repeat(20_000);
    assert_eq!(captured.stdout, expected);
    assert_eq!(captured.status, Some(0));
    let after = run_exec(&mut sessions, b"printf \"after-server-rekey\"", false)?;
    assert_eq!(after.stdout, b"after-server-rekey".as_slice());
    assert_eq!(after.status, Some(0));
    // The peer log is flushed by `sshd` itself; poll briefly for the second
    // NEWKEYS rather than asserting on a possibly still-buffered file.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if log.matches("SSH2_MSG_NEWKEYS sent").count() >= 2 {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("no peer rekey in sshd log:\n{log}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn native_openssh_server_rekey_limit() {
    eprintln!("skipping native SSH peer: the native fixture requires Unix");
}

/// Delayed compression against a real `sshd` configured with
/// `Compression delayed`: authentication is uncompressed, then a
/// multi-KiB `exec` output round-trips through `zlib@openssh.com`.
#[cfg(unix)]
#[test]
fn native_openssh_delayed_compression() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    let Some(fixture) = start_native_sshd("Compression delayed", false)? else {
        return Ok(());
    };
    let mut sessions =
        authenticate_native(&fixture, &ClientConfig::new().with_delayed_compression())?;
    let captured = run_exec(
        &mut sessions,
        b"yes delayed-compression-probe | head -n 600",
        false,
    )?;
    let expected: Vec<u8> = b"delayed-compression-probe\n".repeat(600);
    assert_eq!(captured.stdout, expected);
    assert_eq!(captured.status, Some(0));
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn native_openssh_delayed_compression() {
    eprintln!("skipping native SSH peer: the native fixture requires Unix");
}

/// Live OpenSSH 10.6p2 lane: a real P-384 host key with a CA-signed P-384 host
/// certificate, and real P-384 user identities (one unencrypted, one
/// passphrase-protected) generated by `ssh-keygen`, imported through
/// `private_key::import_openssh`, verified with `connect_with_known_hosts`
/// against `@cert-authority 127.0.0.1`, and exercised with an `exec`.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn native_openssh_p384_identity_and_host_cert() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    let (Some(sshd), Some(keygen)) = (program("sshd"), program("ssh-keygen")) else {
        if peer_required() {
            return Err(
                "NEOTALES_SSH_E2E_REQUIRE_DOCKER=1 but sshd or ssh-keygen is missing".into(),
            );
        }
        eprintln!("skipping native SSH peer: sshd or ssh-keygen is missing");
        return Ok(());
    };
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    // Host CA, P-384 host key, and its CA-signed host certificate.
    let ca = root.join("ca");
    ssh_keygen(&keygen, &["-t", "ed25519"], "", &ca)?;
    let host = root.join("host_p384");
    ssh_keygen(&keygen, &["-t", "ecdsa", "-b", "384"], "", &host)?;
    let host_pub = root.join("host_p384.pub");
    let sign_status = Command::new(&keygen)
        .args(["-s"])
        .arg(&ca)
        .args(["-I", "host-p384", "-h", "-n", "127.0.0.1", "-V", "-1h:+52w"])
        .arg(&host_pub)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !sign_status.success() {
        return Err("ssh-keygen could not sign the P-384 host certificate".into());
    }
    let host_cert = root.join("host_p384-cert.pub");
    let expected_cert_blob = blob_from_public_key_file(&host_cert)?;
    // User identities: unencrypted and passphrase-protected P-384 keys.
    let plain_key = root.join("id_p384");
    ssh_keygen(&keygen, &["-t", "ecdsa", "-b", "384"], "", &plain_key)?;
    let encrypted_key = root.join("id_p384_enc");
    ssh_keygen(
        &keygen,
        &["-t", "ecdsa", "-b", "384"],
        "stage9-p384-passphrase",
        &encrypted_key,
    )?;
    let authorized = root.join("authorized_keys");
    let mut authorized_text = std::fs::read_to_string(plain_key.with_extension("pub"))?;
    authorized_text.push_str(&std::fs::read_to_string(
        encrypted_key.with_extension("pub"),
    )?);
    std::fs::write(&authorized, authorized_text)?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    drop(listener);
    let config = root.join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "Port {}\nListenAddress 127.0.0.1\nHostKey \"{}\"\nHostCertificate \"{}\"\nHostKeyAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\nAuthorizedKeysFile \"{}\"\nPidFile \"{}\"\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\n",
            address.port(),
            host.display(),
            host_cert.display(),
            authorized.display(),
            root.join("pid").display()
        ),
    )?;
    let username = native_username()?;
    let _server = spawn_native_sshd(&sshd, &config, address)?;
    let ca_blob = blob_from_public_key_file(&ca.with_extension("pub"))?;
    let hosts = neotales_ssh::known_hosts::KnownHosts::parse(&format!(
        "@cert-authority 127.0.0.1 ssh-ed25519 {}\n",
        STANDARD.encode(&ca_blob)
    ))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    for (key_path, passphrase) in [
        (&plain_key, Vec::new()),
        (&encrypted_key, b"stage9-p384-passphrase".to_vec()),
    ] {
        let key_bytes = decode_openssh_private_key_file(key_path)?;
        let mut pass = passphrase;
        let signer = neotales_ssh::private_key::import_openssh(&key_bytes, &mut pass)?;
        assert_eq!(signer.algorithm(), "ecdsa-sha2-nistp384");
        let mut transport = ClientConfig::new().connect_with_known_hosts(
            connect(address)?,
            &hosts,
            "127.0.0.1",
            22,
            now,
        )?;
        assert_eq!(
            transport
                .host_public_key()
                .ok_or("missing host certificate")?
                .to_blob()?,
            expected_cert_blob
        );
        let method = ClientAuthMethod::public_key(signer);
        assert_eq!(
            authenticate_client(&mut transport, &username, &[method], 4)?.method(),
            AuthMethodKind::PublicKey
        );
        let mut sessions = ClientSessions::new(transport);
        let captured = run_exec(&mut sessions, b"printf \"p384-ok\"", false)?;
        assert_eq!(captured.stdout, b"p384-ok".as_slice());
        assert_eq!(captured.status, Some(0));
    }
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn native_openssh_p384_identity_and_host_cert() {
    eprintln!("skipping native SSH peer: the native fixture requires Unix");
}

/// Kills a daemonized `ssh-agent` started by the ML-DSA lane on drop.
#[cfg(unix)]
struct AgentGuard(String);

#[cfg(unix)]
impl Drop for AgentGuard {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .arg(&self.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Live OpenSSH 10.6p2 lane: real `ssh-mldsa44-ed25519` host and user keys
/// generated by `ssh-keygen`. The host key is verified through the composite
/// host-key path, the user key authenticates both by direct
/// `private_key::import_openssh` import and through a real `ssh-agent`
/// (`ssh-add` plus `AgentKeySigner`), each followed by an `exec`. The e2e
/// package enables `neotales-ssh`'s default features (including `mldsa`), so
/// the composite verifier is compiled in for this lane.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn native_openssh_mldsa44_ed25519_pq() -> Result<(), Error> {
    if !enabled() {
        return Ok(());
    }
    let (Some(sshd), Some(keygen), Some(ssh), Some(agent), Some(add)) = (
        program("sshd"),
        program("ssh-keygen"),
        program("ssh"),
        program("ssh-agent"),
        program("ssh-add"),
    ) else {
        if peer_required() || pq_required() {
            return Err(
                "NEOTALES_SSH_E2E_REQUIRE_DOCKER=1 or NEOTALES_SSH_E2E_REQUIRE_PQ=1 but sshd, ssh-keygen, ssh, ssh-agent or ssh-add is missing"
                    .into(),
            );
        }
        eprintln!("skipping native SSH peer: a required OpenSSH program is missing");
        return Ok(());
    };
    let key_algorithms = Command::new(&ssh).arg("-Q").arg("key").output()?;
    let key_algorithms = String::from_utf8_lossy(&key_algorithms.stdout);
    if !key_algorithms
        .lines()
        .any(|line| line == "ssh-mldsa44-ed25519")
    {
        // Capability gate, compatible with stock Ubuntu CI: OpenSSH before
        // 10.6 (e.g. Ubuntu's 10.2p1) does not list the composite name at
        // all, so `NEOTALES_SSH_E2E_REQUIRE_DOCKER=1` alone must not fail
        // this lane there. When the installed ssh does list the name the
        // full test below always runs strictly. Only the explicit PQ gate
        // turns a missing capability into a failure.
        if pq_required() {
            return Err(format!(
                "installed OpenSSH ({}) does not list ssh-mldsa44-ed25519 in `ssh -Q key`; \
                 NEOTALES_SSH_E2E_REQUIRE_PQ=1 requires OpenSSH >= 10.6 \
                 to run native_openssh_mldsa44_ed25519_pq",
                ssh_version(&ssh)
            )
            .into());
        }
        eprintln!(
            "skipping native_openssh_mldsa44_ed25519_pq: installed OpenSSH does not list \
             ssh-mldsa44-ed25519 (requires OpenSSH >= 10.6; set \
             NEOTALES_SSH_E2E_REQUIRE_PQ=1 to fail instead)"
        );
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let host = root.join("host_mldsa44");
    ssh_keygen(&keygen, &["-t", "mldsa44-ed25519"], "", &host)?;
    let user_key = root.join("id_mldsa44");
    ssh_keygen(&keygen, &["-t", "mldsa44-ed25519"], "", &user_key)?;
    let expected_host_blob = blob_from_public_key_file(&host.with_extension("pub"))?;
    let expected_user_blob = blob_from_public_key_file(&user_key.with_extension("pub"))?;
    let authorized = root.join("authorized_keys");
    std::fs::write(&authorized, std::fs::read(user_key.with_extension("pub"))?)?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    drop(listener);
    let config = root.join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "Port {}\nListenAddress 127.0.0.1\nHostKey \"{}\"\nHostKeyAlgorithms ssh-mldsa44-ed25519\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\nAuthorizedKeysFile \"{}\"\nPidFile \"{}\"\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\n",
            address.port(),
            host.display(),
            authorized.display(),
            root.join("pid").display()
        ),
    )?;
    let username = native_username()?;
    let _server = spawn_native_sshd(&sshd, &config, address)?;

    // Direct `openssh-key-v1` import of the real ML-DSA user key.
    {
        let key_bytes = decode_openssh_private_key_file(&user_key)?;
        let mut empty: [u8; 0] = [];
        let signer = neotales_ssh::private_key::import_openssh(&key_bytes, &mut empty)?;
        assert_eq!(signer.algorithm(), "ssh-mldsa44-ed25519");
        assert_eq!(signer.public_key_blob()?, expected_user_blob);
        let expected = expected_host_blob.clone();
        let mut transport =
            ClientConfig::new().connect_with_host_keys(connect(address)?, |key| {
                if key.to_blob().is_ok_and(|blob| blob == expected) {
                    Ok(())
                } else {
                    Err(())
                }
            })?;
        let method = ClientAuthMethod::public_key(signer);
        assert_eq!(
            authenticate_client(&mut transport, &username, &[method], 4)?.method(),
            AuthMethodKind::PublicKey
        );
        let mut sessions = ClientSessions::new(transport);
        let captured = run_exec(&mut sessions, b"printf \"mldsa-direct-ok\"", false)?;
        assert_eq!(captured.stdout, b"mldsa-direct-ok".as_slice());
        assert_eq!(captured.status, Some(0));
    }

    // The same key held by a real `ssh-agent`, signing through
    // `AgentKeySigner`.
    let agent_output = Command::new(&agent).arg("-s").output()?;
    let agent_text = String::from_utf8_lossy(&agent_output.stdout);
    let mut socket = None;
    let mut pid = None;
    for assignment in agent_text.split(';') {
        let assignment = assignment.trim();
        if let Some((name, value)) = assignment.split_once('=') {
            match name {
                "SSH_AUTH_SOCK" if socket.is_none() => {
                    socket = Some(value.trim().to_owned());
                }
                "SSH_AGENT_PID" if pid.is_none() => {
                    pid = Some(value.trim().to_owned());
                }
                _ => {}
            }
        }
    }
    let socket = socket.ok_or("ssh-agent did not report SSH_AUTH_SOCK")?;
    let _agent_guard = pid.map(AgentGuard);
    let added = Command::new(&add)
        .env("SSH_AUTH_SOCK", &socket)
        .arg(&user_key)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if !added.status.success() {
        return Err(format!(
            "ssh-add could not load the ML-DSA key: {}",
            String::from_utf8_lossy(&added.stderr)
        )
        .into());
    }
    let mut agent_client = neotales_ssh::agent::connect_unix(&socket)?;
    let identities = agent_client.identities()?;
    let identity_blob = identities
        .iter()
        .map(|identity| identity.key_blob().to_vec())
        .find(|blob| *blob == expected_user_blob)
        .ok_or("ssh-agent does not hold the ML-DSA identity")?;
    let agent_signer = neotales_ssh::AgentKeySigner::new(agent_client, &identity_blob)?;
    assert_eq!(agent_signer.algorithm(), "ssh-mldsa44-ed25519");
    assert_eq!(agent_signer.flags(), 0);
    let expected = expected_host_blob.clone();
    let mut transport = ClientConfig::new().connect_with_host_keys(connect(address)?, |key| {
        if key.to_blob().is_ok_and(|blob| blob == expected) {
            Ok(())
        } else {
            Err(())
        }
    })?;
    let method = ClientAuthMethod::public_key(PublicKeySigner::agent(agent_signer));
    assert_eq!(
        authenticate_client(&mut transport, &username, &[method], 4)?.method(),
        AuthMethodKind::PublicKey
    );
    let mut sessions = ClientSessions::new(transport);
    let captured = run_exec(&mut sessions, b"printf \"mldsa-agent-ok\"", false)?;
    assert_eq!(captured.stdout, b"mldsa-agent-ok".as_slice());
    assert_eq!(captured.status, Some(0));
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn native_openssh_mldsa44_ed25519_pq() {
    eprintln!("skipping native SSH peer: the native fixture requires Unix");
}
