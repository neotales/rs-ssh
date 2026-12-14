# Changelog

All notable changes to `neotales-ssh` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-13

### Migration guide: 0.0.0-alpha.6 to 0.1.0

| Before | Now |
| --- | --- |
| `pub mod recipes` and `recipes::serve` | Removed. Use the crate-root `SshClient`, `SshClientBuilder`, `ExecOutput`, `ExecOptions`, `ClientError`, and `ServerConfig` re-exports. For a server, bind and accept yourself, then call `ServerConfig::accept`, `authenticate_server`, and `ServerSessions::with_policy` |
| `SshClient::exec` returned `Result<(Vec<u8>, u32), SessionError>` and discarded stderr | `exec` returns `Result<ExecOutput, ClientError>`. Read `output.stdout`, `output.stderr`, and `output.termination`, or call `output.exit_status()`. Combined output is capped at 16 MiB by default. Use `exec_with_options` with `ExecOptions` to change the cap, or `exec_streaming` to write into your own sinks with no cap |
| Client lookups failed with a stringly typed error | `ClientError` is a typed `#[non_exhaustive]` enum. Match with a wildcard arm |
| Channel transport failures were untyped | `ChannelTransport::write_channel_payload`, `ChannelTransport::read_channel_payload` (and `read_channel_payload_step`) return the typed `ChannelTransportError` |
| Error, event, algorithm, and config enums were exhaustive | Evolving enums and `ResolvedConfig` are `#[non_exhaustive]`. Add a wildcard arm where you match on them. Small closed wire enums stay exhaustive |
| Duplicate alias paths for `known_hosts`, `sftp::symlink`, `openssh_key`, `packet`, `ServerConfig::new`, and `server_policy` | One canonical path each. `neotales_ssh::known_hosts`, `SftpClient::symlink`, `neotales_ssh::openssh_key`, `neotales_ssh::packet`, `ServerConfig::new` (also at `server::ServerConfig::new`), and `neotales_ssh::server_policy` |
| `ServerAuthState` and `ServerAuthSuccess` were `Copy` and carried no username | Both pin the username from the first authentication request (RFC 4252 section 5) and are `Clone`, not `Copy`. Read the pinned name with `username()` or `username_str()` on `ServerAuthSuccess` |
| Server authentication steps had no progress signal | `ServerAuthStep::MethodProgress` reports a step that advanced an exchange without finishing it |
| `SftpAttributes` accepted unpaired `(uid, gid)` and `(access_time, modify_time)` field pairs | The `(uid, gid)` and `(access_time, modify_time)` pairs apply strictly (`size` is not paired). Half-paired attribute sets are rejected instead of reading as zero |
| `expand_proxy_command` returned a plain `String` | It validates the command, host, and user, and returns `Result<String, ProxyError>` |
| `#[cfg(doctest)] mod msg` mirror exposed `msg` types to doctests | Removed. `KexInit`, `NegotiatedAlgorithms`, `NegotiationError`, `Direction`, `SequenceError`, `KexError`, `PacketProtectionError`, `GssapiMicMechanism`, `RootedTransferError`, and `ChannelTransportError` are re-exported at the crate root |

### Added

- Cargo features `mldsa` (default), `hashed-known-hosts` (default),
  `legacy-algorithms`, `compression`, and `sntrup`. The test-only
  `test-support` feature stays out of the public API and default builds.
- Default key exchange proposals now offer the ML-KEM hybrids
  `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, and
  `mlkem768nistp256-sha256`, plus `curve25519-sha256@libssh.org`.
- `SshClient` builder timeouts (`connect_timeout`, `read_timeout`,
  `write_timeout`, and `io_timeout`), fallible close, and the
  `exec_streaming` path for unbounded output.
- Crate-root re-exports listed in the migration guide, so callers can name
  every type a public signature hands out.
- OpenSSH `openssh-key-v1` import now covers ECDSA P-384 and P-521 (in
  addition to Ed25519, RSA, and P-256, plus composite `ssh-mldsa44-ed25519`
  and `ssh-mldsa87-p384` with `mldsa`), for unencrypted and
  bcrypt/AES-256-CTR containers, with the parsed scalar verified against the
  public blob.
- SSH agent signing accepts the composite PQ keys `ssh-mldsa44-ed25519` and
  `ssh-mldsa87-p384` with flag 0, alongside Ed25519, RSA, and ECDSA
  P-256/P-384/P-521.
- `connect_with_known_hosts` negotiates and verifies ECDSA P-256/P-384/P-521
  and RSA SHA-2 (`rsa-sha2-512`/`rsa-sha2-256`) host certificates alongside
  Ed25519 and composite PQ certificates; the server can present them through
  `ServerConfig::with_ecdsa_host_certificate`,
  `with_ecdsa_p384_host_certificate`, `with_ecdsa_p521_host_certificate`, and
  `with_rsa_host_certificate`.

### Changed

- `SshClient::exec` returns `ExecOutput` with separate `stdout` and
  `stderr`, a `termination` value, and a bounded 16 MiB default cap.
- `ClientError` and `ChannelTransportError` are typed errors.
- `neotales-x509` moved to 0.1.0 with only its minimal SSH features
  (`openssh-cert` and `openssh-bcrypt`, plus `ssh-mldsa` under `mldsa`).
  The normal dependency tree went from 174 Cargo output lines for the
  `0.0.0-alpha.6` graph (which contained `ring`, `rcgen`, `x509-parser`,
  `asn1-rs`, `getrandom 0.2`, and `syn 3`) to 79 unique packages with default
  features (including the root `neotales-ssh` package) and 77 with no default
  features, with 0 duplicate crate versions in either graph.
- The server identification string is `SSH-2.0-neotales_ssh_0.1`.

### Removed

- `pub mod recipes`, including `recipes::serve`. The module implementation
  stays private behind crate-root re-exports.
- Duplicate type and function alias paths consolidated in the migration
  guide, and the doctest-only `msg` mirror.

### Fixed

- Interoperability fixes from the 0001 to 0011 issue series: ProxyCommand
  and `ssh_config` token and `Include` handling, SCP PowerShell quoting and
  basename checks, Windows named-pipe path validation with SQOS flags,
  forwarding binding caps and `permit_open` matching, SFTP positional-write
  and open-flag enforcement, session close and channel lifecycle defects,
  handshake partial-I/O handling in `ServerHandshake::advance`, client
  rekey buffering of in-flight application data,
  `curve25519-sha256@libssh.org` rekey, AEAD ciphers no longer requiring an
  unused standalone MAC, the RFC 8308 second `ext-info` message, canonical
  zero mpint encoding, the standalone `decompress_payload` helper, and
  stream flush ordering.
- `curve25519-sha256@libssh.org` now rekeys. Rekey retains the initial
  algorithm and first exchange hash as the session identifier.

### Security

- RSA keys below 2048 bits are refused in host keys, private-key import,
  and certificates. RSA private keys pass full validation, including the
  private exponent `d` and the CRT coefficient `iqmp`.
- Strict key exchange rejects traffic before the initial `KEXINIT`. The
  legacy CBC plus encrypt-then-MAC length oracle is mitigated. KDF and KEX
  intermediates zeroize. AES-GCM stops at the NIST SP 800-38D per-key
  limits of 2^36 plaintext bytes and 2^32 invocations.
- Unsolicited GSSAPI packets can no longer bypass the attempt budget or
  loop before the service request. The server authenticator pins the
  username across attempts and passes it to password and public-key
  verifiers.
- OpenSSH encrypted keys run through a bounded `neotales-x509` bcrypt KDF.
  Headers above the work budget fail closed instead of consuming unbounded
  CPU.
- Rooted SFTP and SCP transfers, forwarding, ProxyCommand expansion, and
  SCP destination handling reject traversal and injection shapes that
  earlier builds accepted or mishandled. I/O failures can still leave
  partial files, and rooted adapters are path confinement, not a sandbox
  against an active attacker.
