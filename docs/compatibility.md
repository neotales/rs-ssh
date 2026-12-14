# SSH compatibility

This document is the current compatibility reference for `neotales-ssh`
0.1.0. It describes what a handshake offers, accepts, and rekeys, and what
evidence backs each claim. A crate test passing against its own fixtures is
not evidence that another SSH implementation accepts its output. Live-peer
evidence is listed separately near the end.

Enabling a Cargo feature compiles a mechanism in. It never adds that mechanism
to a default proposal. A connection offers an optional mechanism only after
your code asks for it through the runtime API in the tables.

## Key exchange

The default client and server proposals list these names in this order, plus
the strict key exchange marker for the endpoint's own side. A peer that does
not offer the matching strict marker simply does not get strict key exchange.

| Algorithm | Default proposal | Opt-in runtime API | Cargo feature | Rekey supported |
| --- | --- | --- | --- | --- |
| `mlkem768x25519-sha256` | yes | explicit `KexInit` | none | yes |
| `mlkem1024nistp384-sha384` | yes | explicit `KexInit` | none | yes |
| `mlkem768nistp256-sha256` | yes | explicit `KexInit` | none | yes |
| `curve25519-sha256` | yes | explicit `KexInit` | none | yes |
| `curve25519-sha256@libssh.org` | yes | explicit `KexInit` | none | yes |
| `ecdh-sha2-nistp256` | yes | explicit `KexInit` | none | yes |
| `diffie-hellman-group16-sha512` | yes | explicit `KexInit` | none | yes |
| `ecdh-sha2-nistp384` | yes | explicit `KexInit` | none | yes |
| `ecdh-sha2-nistp521` | yes | explicit `KexInit` | none | yes |
| `diffie-hellman-group-exchange-sha256` | yes | explicit `KexInit` | none | yes |
| `sntrup761x25519-sha512@openssh.com` | no | explicit `KexInit` only | `sntrup` | yes, with `sntrup` |
| `diffie-hellman-group1-sha1`, `diffie-hellman-group-exchange-sha1` | no | `with_legacy_algorithms()` | `legacy-algorithms` | yes, with `legacy-algorithms` |
| `diffie-hellman-group14-sha256` | no | none, recognised by the codec only | none | no |

Group exchange is deliberately narrow. The client requests exactly 4096 bits.
The server accepts ordered requests from 2048 to 8192 bits that include 4096,
but selects only the published RFC 3526 group16 safe prime with generator 2.
The client accepts only that prime and generator pair. The SHA-1 group
exchange name selects the same approved pair.

Strict key exchange uses the pre-initialization check in RFC 4253 section 9
as narrowed by the strict KEX draft. Both endpoints reject a peer that sends
other traffic before its `SSH_MSG_KEXINIT`.

## Host keys

The default host-key proposal lists the composite names below first when the
`mldsa` feature is on, then `ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256`, and
ECDSA P-256, P-384, and P-521. A server further restricts its proposal to the
host keys it actually holds. RSA host keys below 2048 bits are refused.
`ssh-rsa` (RSA with SHA-1) is a legacy name. It runs only with the
`legacy-algorithms` feature, `with_legacy_algorithms()`, and an RSA host key.

| Algorithm | Default proposal | Opt-in runtime API | Cargo feature | Rekey supported |
| --- | --- | --- | --- | --- |
| `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384` | yes, filtered to configured keys | `ServerConfig::with_mldsa_host_key`, `ServerConfig::with_composite_host_key`, `with_mldsa_host_keys()` | `mldsa` (default) | n/a |
| `ssh-ed25519` | yes | `ServerConfig::new` | none | n/a |
| `rsa-sha2-512`, `rsa-sha2-256` | yes, filtered to configured keys | `ServerConfig::with_rsa_host_key` | none | n/a |
| `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` | yes, filtered to configured keys | `ServerConfig::with_ecdsa_host_key`, `with_ecdsa_p384_host_key`, `with_ecdsa_p521_host_key` | none | n/a |
| `ssh-ed25519-cert-v01@openssh.com` | no | `ServerConfig::with_host_certificate`, `connect_with_known_hosts` | none | n/a |
| `ecdsa-sha2-nistp256-cert-v01@openssh.com`, `ecdsa-sha2-nistp384-cert-v01@openssh.com`, `ecdsa-sha2-nistp521-cert-v01@openssh.com` | no | `ServerConfig::with_ecdsa_host_certificate`, `with_ecdsa_p384_host_certificate`, `with_ecdsa_p521_host_certificate`, `connect_with_known_hosts` | none | n/a |
| `rsa-sha2-512-cert-v01@openssh.com`, `rsa-sha2-256-cert-v01@openssh.com` | no | `ServerConfig::with_rsa_host_certificate`, `connect_with_known_hosts` | none | n/a |
| `ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87` | no | `with_mldsa_host_keys()`, `ServerConfig::with_mldsa_host_key` | `mldsa` (default) | n/a |
| `ssh-mldsa44-ed25519-cert`, `ssh-mldsa87-p384-cert` | no | certificate trust APIs below | `mldsa` (default) | n/a |
| `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` | no | `with_security_key_verifier(...)` on either config | none | n/a |
| `ssh-rsa` | no | `with_legacy_algorithms()` | `legacy-algorithms` | n/a |

Host-key trust is always an explicit caller decision. The Ed25519-only
`connect` path rejects other key types. Use `connect_with_host_keys` for an
algorithm-aware trust callback and `connect_with_known_hosts` for CA marker,
principal, and time checks on host certificates. An unknown host key is
refused by default. `connect_with_known_hosts` negotiates and verifies
Ed25519, ECDSA P-256/P-384/P-521, RSA SHA-2, and (with `mldsa`) composite PQ
host certificates, but it prepends the host-certificate negotiation names
only when a `@cert-authority` entry in the `KnownHosts` matches the target
host and port. A pin-only host therefore keeps the raw proposal untouched:
a server offering both a raw key and its certificate negotiates the raw
key and is checked against the raw pin.

Three distinct RSA names must not be conflated. The host-certificate
*negotiation* names are `rsa-sha2-512-cert-v01@openssh.com` and
`rsa-sha2-256-cert-v01@openssh.com`; the certificate *blob* always carries
the key type `ssh-rsa-cert-v01@openssh.com`; and the plain SHA-2
*signature* names inside those certificates (and for raw RSA host keys)
are `rsa-sha2-512` and `rsa-sha2-256`, without the `-cert-...` suffix. The
2048-bit RSA floor applies to both raw and certificate RSA keys.

## Ciphers and MACs

The default encryption proposal lists `chacha20-poly1305@openssh.com`,
`aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, and
`aes128-ctr`. The default MAC proposal lists
`hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`,
`hmac-sha2-512`, and `hmac-sha2-256`. AES-GCM and ChaCha20-Poly1305 are AEAD
ciphers. They omit the standalone MAC, and a negotiated MAC name then has no
packet to protect. AES-GCM stops at the NIST SP 800-38D per-key limits of
2^36 plaintext bytes and 2^32 invocations. Legacy CBC ciphers use SSH padding
with continuous chaining across packets, not PKCS#7 padding. RC4 names are
rejected even with `with_legacy_algorithms()`. RFC 8758 deprecates RC4.

| Algorithm | Default proposal | Opt-in runtime API | Cargo feature | Rekey supported |
| --- | --- | --- | --- | --- |
| `chacha20-poly1305@openssh.com` | yes | explicit `KexInit` | none | yes |
| `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` | yes | explicit `KexInit` | none | yes |
| `aes256-ctr`, `aes128-ctr` | yes | explicit `KexInit` | none | yes |
| `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com` | yes | explicit `KexInit` | none | yes |
| `hmac-sha2-512`, `hmac-sha2-256` | yes | explicit `KexInit` | none | yes |
| `aes128-cbc`, `aes256-cbc`, `3des-cbc` | no | `with_legacy_algorithms()` | `legacy-algorithms` | yes, with `legacy-algorithms` |
| `hmac-sha1`, `hmac-sha1-etm@openssh.com` | no | `with_legacy_algorithms()` | `legacy-algorithms` | yes, with `legacy-algorithms` |
| `arcfour`, `arcfour128`, `arcfour256` | no | none | none | no |

Merely naming a legacy algorithm in a custom `KexInit` does not opt in. Both
configs reject a custom legacy proposal without `with_legacy_algorithms()`.
Opt-in appends the legacy names after the existing choices. The same
policy-bound proposals govern later rekeys.

## Compression

The default proposal offers only `none` in each direction.

| Algorithm | Default proposal | Opt-in runtime API | Cargo feature | Rekey supported |
| --- | --- | --- | --- | --- |
| `none` | yes | none needed | none | yes |
| `zlib@openssh.com` | no | `with_delayed_compression()` on either config | `compression` | yes |
| `zlib` | no | `with_immediate_compression()` on either config | `compression` | yes |

Delayed compression (`zlib@openssh.com`) starts after authentication. The
authentication packets, including the success reply, stay uncompressed. Each
direction uses one continuous zlib stream, reset at that direction's
`NEWKEYS` boundary. Immediate `zlib` starts at `NEWKEYS` and compresses
authentication packets. Delayed compression does not imply the immediate
opt-in. The standalone `compress_payload` and `decompress_payload` helpers
handle finished streams, not SSH packet streams.

## Key import and certificates

| Capability | Algorithms and formats | Notes |
| --- | --- | --- |
| OpenSSH binary private key (`openssh_key`, `private_key::import_openssh`) | Ed25519, RSA, ECDSA P-256, P-384, and P-521. Composite `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` with `mldsa` | Unencrypted and `bcrypt` plus `aes256-ctr` encrypted containers. RSA moduli below 2048 bits are refused as invalid public or private keys before RSA arithmetic. The parser validates the full RSA private key, including `d` and the CRT coefficient `iqmp`. Encrypted headers above the `neotales-x509` bcrypt work budget fail with a KDF work-limit error, never as a wrong passphrase. Passphrases are wiped on success and failure |
| PKCS#8 DER (`private_key::import_pkcs8_der`) | Ed25519, RSA, ECDSA P-256, P-384, and P-521 | Unencrypted DER only, at most 1 MiB. No PEM armor, no encrypted PKCS#8, no default path, and no key export. The OpenSSH container import above covers the same curves |
| OpenSSH v01 certificates (`cert`, via `neotales-x509` 0.1.0) | Ed25519, RSA, ECDSA, and ML-DSA and composite names with `mldsa` | Verification takes an explicit `VerificationPolicy` with CA, role, principal, and Unix-seconds time. The 2048-bit RSA floor applies to certificate keys. Host certificates verify through `connect_with_known_hosts` (CA marker, principal, time, CA signature). User certificates use `PublicKeySigner::ed25519_certificate` and `UserCertificateTrust`. Critical options, including source-address and force-command, are rejected unless the policy allows them. No system clock is read and no certificate is issued |
| Callback security keys (`security_key`, `ClientAuthMethod::public_key`) | `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` | Host verification opts in with `ClientConfig::with_security_key_verifier(...)`. `SecurityKeySigner` carries a public blob and handle to a caller callback. The server requires an authorized blob plus `ServerAuthPolicy::with_security_key_verifier(...)`. The verifier owns the cryptographic check and the application, presence, and counter policy. `ResidentKeyEnrollment` delegates one enrollment request to the caller. No device, USB access, or credential file is claimed |
| Agent (RFC 9987, `agent`, `agent_server`) | Identity enumeration and signing for Ed25519, RSA, ECDSA P-256, P-384, and P-521 keys, and composite `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` keys with `mldsa` | `AgentClient::sign` maps the key algorithm to its flags. ECDSA keys, Ed25519, and the composite PQ keys use flag 0 (the agent signs under the key's own format identifier), RSA defaults to SHA-256, and `sign_with_flags` can request SHA-512. `AgentServer` is an in-process keyring built from explicit Ed25519 and RSA signers. `agent::connect_pipe` opens only a caller-supplied Windows pipe path in the `\\.\pipe\` namespace with impersonation SQOS flags. No environment lookup or guessed pipe name exists |

ML-DSA sizes follow draft-sfluhrer-ssh-mldsa-08. Raw public keys are 1312,
1952, and 2592 bytes for ML-DSA-44, 65, and 87. Raw signatures are 2420, 3309,
and 4627 bytes. Public keys and signatures use the `string algorithm, string
raw bytes` framing with pure ML-DSA and an empty FIPS 204 context.

## Also covered

These features have in-process or scripted-peer tests. They are not new
live-peer evidence.

- Sessions cover `exec`, `shell`, `subsystem` (including `sftp`), PTY and
  terminal modes, `env` through `EnvironmentPlan`, and the signal,
  window-change, and break controls. A server control-policy callback must
  accept a control before the library acts on it. The library never signals a
  process or resizes a host PTY.
- SFTP version 3 supports the in-memory server and the rooted filesystem
  adapter. The client implements `posix-rename@openssh.com`,
  `hardlink@openssh.com`, `fsync@openssh.com`, `statvfs@openssh.com`, and
  `limits@openssh.com`, each gated on the advertised extension version. Set
  `SymlinkOrder::OpenSsh` for a known OpenSSH peer. `begin_stat` and
  `finish_stat` pipeline at most 16 requests and cap retained responses.
- SCP keeps a 64 MiB file limit. Rooted transfers need a caller-supplied root
  directory that the adapter canonicalizes and pins at construction. Relative
  paths resolve beneath the root. Absolute paths must start beneath its
  canonical path. Rooted adapter tests use byte pipes, not live peers.
- Authentication covers password, public key, keyboard-interactive for up to
  32 rounds, none only through `with_none_policy`, and GSSAPI with MIC only
  through an explicit `GssapiMicMechanism`. Ordinary failure permits a later
  method only when the server's remaining-method list also permits it.
  `ext-info-c` opts in through `ClientConfig::with_extension_info()`. The
  server sends a second `ext-info` after successful authentication. RSA
  authentication honors `server-sig-algs` for SHA-256 and SHA-512 and never
  selects SHA-1. Transport ping uses messages 192 and 193. The legacy global
  request named `ping@openssh.com` is a different message.
- TCP forwarding (`tunnel`, `tcpip_forward`, `direct_tcpip`) binds only a
  caller-supplied numeric address and port. Streamlocal and X11 helpers are
  wire-only and default to deny. Agent forwarding needs an explicit session
  request and a separate default-deny server policy.
- Plain `ssh_config` parsing reads no files. `Include` directives run only
  through the explicit loader, which confines canonicalized paths to a
  caller-provided root and limits expansion. Ordinary connect does not
  execute `ProxyCommand`. `proxy::spawn_proxy_command` and
  `proxy::spawn_proxy_command_shell` are separate explicit helpers.
  `expand_proxy_command` validates its inputs and returns a `Result`.

## Live and in-process evidence

### Fresh Linux run — OpenSSH 10.6p2, Docker 29.10.1

Recorded on Linux x86_64 against the system `OpenSSH_10.6p2, OpenSSL 4.1.1`
and Docker `29.10.1`, with Rust `1.100.0`. The testcontainers peer is
`lscr.io/linuxserver/openssh-server:latest@sha256:161e0b670b31d9539ca1718bc5943e981779331b4e1c9d32e8929d7652a1f22f`
(see [`e2e/README.md`](../e2e/README.md) for the pinned digest and fixture
lifecycle). These lanes are opt-in; without the gate they skip at runtime,
and a skip is not evidence of interoperability:

```sh
# Opt-in real peers in the separate package (Docker required here).
NEOTALES_SSH_E2E=1 NEOTALES_SSH_E2E_REQUIRE_DOCKER=1 cargo +1.100.0 test -p neotales-ssh-e2e --all-features
# Opt-in native OpenSSH lanes in this package (needs sshd, ssh-keygen,
# and on Unix ssh-agent and ssh-add).
NEOTALES_SSH_E2E=1 cargo +1.100.0 test -p neotales-ssh --all-features -- --ignored
```

The `native_openssh_mldsa44_ed25519_pq` lane is capability-gated on the
installed client: `ssh-mldsa44-ed25519` only exists in OpenSSH 10.6 and
later, so the lane checks `ssh -Q key`. When the installed `ssh` lists the
name, the lane always runs in full. When it does not (for example stock
Ubuntu `ubuntu-latest` CI with OpenSSH 10.2p1, run with
`NEOTALES_SSH_E2E_REQUIRE_DOCKER=1`), the lane prints a skip diagnostic to
stderr and passes, because that gate concerns Docker, not PQ capability.
Set `NEOTALES_SSH_E2E_REQUIRE_PQ=1` to make a missing capability a hard
failure instead; the error names the installed `ssh -V` version and
requires OpenSSH >= 10.6.

Results from that run:

- `neotales-ssh-e2e` — **9 passed, 0 failed**: `native_openssh` and
  `testcontainers_openssh` (pinned host-key acceptance/rejection and
  authorized/unauthorized public-key authentication against the native
  `sshd` and the digest-pinned container); `reverse_openssh_client_ed25519`
  and `reverse_openssh_client_ecdsa` (system `ssh` client against this
  crate's server, asserting stdout, stderr, and exit statuses 0 and 7);
  `native_openssh_client_rekey` (client-initiated rekey with
  `curve25519-sha256`, `curve25519-sha256@libssh.org`, and
  `mlkem768x25519-sha256`, with `exec` before and after the rekey on the
  same connection); `native_openssh_server_rekey_limit` (server-initiated
  rekey under `RekeyLimit 64K`); `native_openssh_delayed_compression`
  (delayed `zlib@openssh.com` against a live `sshd`);
  `native_openssh_p384_identity_and_host_cert` (real P-384 host certificate
  verified through `connect_with_known_hosts` `@cert-authority`, and real
  `ssh-keygen` P-384 user keys — unencrypted and passphrase-protected —
  imported through `import_openssh`, authenticated, and run with `exec`);
  and `native_openssh_mldsa44_ed25519_pq` (real `ssh-mldsa44-ed25519` host
  and user keys from `ssh-keygen`, authenticated both by direct
  `import_openssh` import and through a real `ssh-agent`/`ssh-add` via
  `AgentKeySigner`, each with an `exec`).
- `neotales-ssh -- --ignored` — **22 passed, 0 failed** across the ignored
  lanes in this package: `dh_group16` (2), `openssh_channels` (7),
  `openssh_identities` (4), `openssh_interop` (5),
  `openssh_server_sig_algs` (3), and `transfer_lifecycle` (1).

The seven `openssh_channels` lanes in that count use the native loopback
`sshd` helper on Linux, macOS, and Windows. The former Linux-only Docker
fixture that pointed at a deleted monorepo path has been removed.

### Historical runs at `765e715` — not re-run on this Linux host

The table below is historical. It was recorded in the rust-libraries
monorepo at commit `765e715`. This repository's pipeline did not produce
those runs, and they do not cover mechanisms added after that commit. The
macOS and Windows rows were not re-run locally on this Linux host; the
macOS and Windows lanes run on the GitHub Actions `ci.yml` runners.

| Platform | OpenSSH peer | Live lanes |
| --- | --- | --- |
| Linux x86_64 | OpenSSH 10.5p1 | 16 |
| macOS 13.7.8 x86_64 | OpenSSH 9.0p1 | 16 |
| Windows Server 2025 x86_64 | Windows OpenSSH | 13 applicable |

The historical Windows count excludes three Unix-agent lanes. The
historical Windows runs cover direct ECDSA-key authentication. They do not
cover the Windows named-pipe agent connector with a live `ssh-agent` pipe:
that connector has unit and cross-platform path-validation tests
(`tests/agent_pipe.rs`), and a live pipe run requires a Windows runner.
The five historical packet and handshake lanes include AES-GCM, AES-CTR
with encrypt-then-MAC, ChaCha20-Poly1305, and the ML-KEM hybrid key
exchange. Seven historical channel lanes exercise real channel traffic.
Identity lanes exercise ECDSA and Ed25519 keys and, on Unix, a real
`ssh-agent`.

Missing Docker skips the container peer locally unless
`NEOTALES_SSH_E2E_REQUIRE_DOCKER=1` is set. The lightweight tool-discovery
tests stay in the normal run.

## Not verified or not claimed

- Reverse interoperability and delayed compression are verified only by the
  fresh Linux lanes listed above (`reverse_openssh_client_ed25519`,
  `reverse_openssh_client_ecdsa`, and
  `native_openssh_delayed_compression`); broader claims beyond those lanes
  are not made here. Immediate `zlib` against a live OpenSSH peer is not
  verified here.
- The Windows named-pipe agent connector has no recorded live `ssh-agent`
  pipe run here; it requires a Windows runner (see above).
- Other SSH implementations and versions are not implied by the OpenSSH runs
  above.
- Rooted filesystem adapters check canonical paths before opening on
  platforms without Linux `openat2`. Those checks are not atomic. Callers
  must prevent concurrent modification of the root. Existing hard links,
  mounts, and externally moved open files inside the root are the caller's
  responsibility. The adapter is confinement for resolved paths, not a
  sandbox against an active attacker.
