# neotales-ssh

SSH-2 wire codec, key exchange, authentication, and transport for Rust clients and servers.

By [x0craft](https://github.com/x0craft).

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-ssh)

[![crates.io](https://img.shields.io/crates/v/neotales-ssh.svg)](https://crates.io/crates/neotales-ssh) [![docs.rs](https://docs.rs/neotales-ssh/badge.svg)](https://docs.rs/neotales-ssh) [![CI](https://github.com/neotales/rs-ssh/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-ssh/actions/workflows/ci.yml)

## Install 📦

```sh
cargo add neotales-ssh
```

| Feature | Default | What it adds |
| --- | --- | --- |
| `mldsa` | yes | ML-DSA and composite host keys |
| `hashed-known-hosts` | yes | OpenSSH `\|1\|` hashed known-hosts entries |
| `legacy-algorithms` | no | `ssh-rsa`, SHA-1 KEX and MAC, CBC ciphers, after `with_legacy_algorithms()` |
| `compression` | no | `zlib` and `zlib@openssh.com` packet compression |
| `sntrup` | no | `sntrup761x25519-sha512@openssh.com`, after you name it in an explicit `KexInit` |
| `test-support` | no | Test-only hooks. Never part of the public API or a default build |

Enabling a feature compiles a mechanism in. One default feature is the
exception: `mldsa` (enabled by default) adds the composite ML-DSA host keys
(`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) to the default host-key
proposals, while pure ML-DSA (`ssh-mldsa-44`, `ssh-mldsa-65`,
`ssh-mldsa-87`) remains explicitly opt-in. The opt-in features
(`sntrup`, `legacy-algorithms`, and `compression`) never alter default
proposals: each still requires explicit runtime opt-in via `KexInit` or
builder methods before a connection offers that mechanism.

## What you can do 🔧

**Connect and run a command.** `SshClient::builder()` takes a host, a username,
and at least one authentication method. Use `.password(...)`, `.identity_file(...)`,
`.identity_file_with_passphrase(...)`, or `.agent(true)` for the running agent.
`build()` dials and authenticates over a synchronous `Read + Write` stream, and
a host key that your `known_hosts` text does not trust is refused. The
`connect_timeout` bounds the TCP connect only. It does not bound DNS resolution.

```rust,no_run
use std::time::Duration;

use neotales_ssh::SshClient;

let mut client = SshClient::builder()
    .host("ssh.example.com")
    .username("deploy")
    .password("secret")
    .connect_timeout(Duration::from_secs(5))
    .known_hosts("ssh.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs")
    .build()
    .expect("connect");

let output = client.exec(b"uname -a").expect("exec");
println!("{}", String::from_utf8_lossy(&output.stdout));
println!("{}", String::from_utf8_lossy(&output.stderr));
assert_eq!(output.exit_status(), Some(0));
```

`exec` returns an `ExecOutput` with separate `stdout` and `stderr`, a
`termination` value, and a 16 MiB combined output cap by default. Pass
`ExecOptions::with_max_output_bytes(...)` to `exec_with_options` to change the
cap. Call `exec_streaming` to write output into your own sinks with no cap.

**Transfer files over SFTP.** `client.sftp()` starts the subsystem and
negotiates version 3. Open a handle with `SftpOpenFlags`, then read or write at
an offset and close the handle. For one in-memory file, `client.upload(...)`
and `client.download(...)` move the bytes over SCP instead.

```rust,no_run
use neotales_ssh::SshClient;
use neotales_ssh::sftp::SftpOpenFlags;

let mut client = SshClient::builder()
    .host("ssh.example.com")
    .username("deploy")
    .password("secret")
    .known_hosts("ssh.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs")
    .build()
    .expect("connect");

let mut sftp = client.sftp().expect("sftp");
let handle = sftp
    .open("notes.txt", SftpOpenFlags::WRITE | SftpOpenFlags::CREAT | SftpOpenFlags::TRUNC)
    .expect("open for writing");
sftp.write(&handle, 0, b"hello\n").expect("write");
sftp.close(&handle).expect("close");

let handle = sftp.open("notes.txt", SftpOpenFlags::READ).expect("open for reading");
let data = sftp.read_bytes(&handle, 0, 4096).expect("read");
sftp.close(&handle).expect("close");
assert_eq!(data, b"hello\n");
```

**Serve an SSH connection.** The crate opens no listener. You bind and accept,
hand the stream to a `ServerConfig`, authenticate with a `ServerAuthPolicy`,
and install a session policy that decides each channel request. The wildcard
arm rejects request kinds your policy does not name.

```rust,no_run
use neotales_ssh::hostkey::Ed25519Signer;
use neotales_ssh::session::{SessionDecision, SessionRequest};
use neotales_ssh::{ServerAuthPolicy, ServerConfig, ServerSessions, authenticate_server};

let listener = std::net::TcpListener::bind("127.0.0.1:2222").expect("bind");
let (stream, _) = listener.accept().expect("accept");

let config = ServerConfig::new(Ed25519Signer::from_seed(&mut [7; 32]));
let mut transport = config.accept(stream).expect("handshake");

let policy = ServerAuthPolicy::new(4)
    .expect("policy")
    .with_user_password_verifier(|username: &[u8], password: &[u8]| {
        username == b"deploy" && password == b"secret"
    });
authenticate_server(&mut transport, &policy).expect("authenticate");

let _server = ServerSessions::with_policy(transport, |request| match request {
    SessionRequest::Exec { .. } | SessionRequest::Shell => SessionDecision::accept(0),
    _ => SessionDecision::reject(),
});
```

**Work with SSH wire values.** `encode_string` writes the SSH length prefix and
bytes. `decode_string` reads that format back.

```rust
use neotales_ssh::{decode_string, encode_string};

let encoded = encode_string(b"hello").expect("encode");
assert_eq!(decode_string(&encoded).expect("decode"), b"hello");
```

## Licence 📜

[MIT](https://github.com/neotales/rs-ssh/blob/dev/LICENSE.md)
