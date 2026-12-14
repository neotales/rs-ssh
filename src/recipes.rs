//! Convenience client built on the crate's protocol layers.
//!
//! This module is the common-case surface: [`SshClientBuilder`] dials and
//! authenticates, [`SshClient`] owns the authenticated connection, and
//! [`SshClient::exec`], [`SshClient::shell`], [`SshClient::upload`],
//! [`SshClient::download`] and [`SshClient::sftp`] run one operation at a time.
//!
//! These helpers never start a local process and never add peer trust. They do
//! block on the peer: no background reader is started, so every operation must
//! reach a protocol boundary before it returns.
//!
//! # Channel lifecycle
//!
//! A session channel has two independent half-closes on each side: `EOF` ends
//! outgoing data and `CLOSE` tears the channel down. This module tracks
//! `local_eof`, `local_closed`, `remote_eof` and `remote_closed` separately so
//! that a peer which sends `CLOSE` without `EOF` cannot make cleanup wait for a
//! second `CLOSE` that will never arrive. [`SessionStream::finish`] and
//! [`SshSession::finish`] perform the full handshake explicitly; dropping the
//! value without calling `finish` retries it once, best-effort, and discards the
//! error. A cleanly closed channel is removed from the connection and the
//! connection is immediately reusable for the next session.
//!
//! # Output bounds
//!
//! [`ExecOutput`] is bounded by [`ExecOptions`]. The default limit is
//! [`DEFAULT_MAX_EXEC_OUTPUT_BYTES`] for `stdout` and `stderr` combined. Bytes
//! that would exceed the limit fail closed with
//! [`ClientError::OutputLimitExceeded`] and the channel is closed instead of
//! granting more window credit. The bound is enforced on every chunk,
//! including output that arrives before the `exec` request succeeds.
//! [`SshClient::exec_streaming`] never buffers the full output: each chunk —
//! including early output that arrives before success — is written straight
//! to caller-owned sinks. A buffered or streaming `exec` supplies no stdin
//! data, so it sends local `EOF` immediately after the server accepts the
//! request, which is what lets a `cat`-style command that reads stdin to
//! EOF finish instead of waiting forever. Streams returned by
//! [`SshClient::shell`], [`SshClient::upload`], [`SshClient::download`] and
//! [`SshClient::sftp`] discard `stderr`; discarded bytes are capped at
//! [`DEFAULT_MAX_DISCARDED_STDERR_BYTES`] per stream (and 256 consecutive
//! packets per operation), after which the stream fails closed and grants
//! no further window credit.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::auth::{AuthError, ClientAuthMethod};
use crate::channel::{ChannelError, ChannelId, ChannelTransport, MAX_CHANNEL_DATA_SIZE};
use crate::client::{ClientConfig, ClientTransport, HandshakeError};
use crate::hostkey::{Ed25519PublicKey, HostKeyError};
use crate::known_hosts::KnownHostsError;
use crate::openssh_key::OpenSshKeyError;
use crate::proxy::ProxyError;
use crate::scp::{self, ScpError, ScpFile};
use crate::session::{ExitSignal, SessionError, SessionEvent};
use crate::sftp::SftpError;
use crate::ssh_config::SshConfigError;
use crate::transport::TransportError;
use crate::{ClientSessions, KnownHosts};

pub use crate::session::SessionTermination;

/// The default combined `stdout` + `stderr` cap for a buffered [`ExecOutput`].
pub const DEFAULT_MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// The default cap for one identity file read by [`SshClientBuilder`].
pub const DEFAULT_MAX_IDENTITY_FILE_BYTES: usize = 1024 * 1024;

/// The default cap for one `known_hosts` file read by [`SshClientBuilder`].
pub const DEFAULT_MAX_KNOWN_HOSTS_BYTES: usize = 4 * 1024 * 1024;

/// The RFC 4254 extended-data type code that carries `stderr`.
const STDERR_EXTENDED_DATA_CODE: u32 = 1;

/// The most output buffered for a [`SessionStream`] path while setup waits
/// for the request reply.
///
/// Buffered and streaming `exec` paths never accumulate output here: the
/// buffered path counts early chunks against [`ExecOptions`], and the
/// streaming path writes them straight to the caller sinks. This cap covers
/// `shell`, `upload`, `download` and `sftp` setup. Output beyond the cap
/// fails closed before any window credit is replenished for it.
pub const MAX_EARLY_BUFFER_BYTES: usize = 1024 * 1024;

/// The most early output chunks buffered for a [`SessionStream`] path while
/// setup waits for the request reply.
///
/// The byte cap alone does not bound the queue: a peer sending empty or
/// one-byte chunks stays far under [`MAX_EARLY_BUFFER_BYTES`] while growing
/// the entry count without limit. This cap bounds the queue entries
/// themselves; setup output beyond it fails closed before any window credit
/// is replenished for it.
pub const MAX_EARLY_BUFFER_PACKETS: usize = 256;

/// The most `stderr` one [`SessionStream`] discards over its lifetime.
///
/// `shell`, `upload`, `download` and `sftp` streams have no `stderr` sink,
/// so extended data of type 1 is counted and dropped. A peer that floods a
/// stream with discarded `stderr` trips this cap (or the per-operation
/// consecutive-packet cap in `read`/`write`) and the stream fails closed
/// instead of granting window credit without bound.
pub const DEFAULT_MAX_DISCARDED_STDERR_BYTES: usize = 1024 * 1024;

/// The most consecutive discarded-`stderr` packets one blocking stream
/// operation tolerates before failing closed.
///
/// A peer can spin a single `read` forever with tiny `stderr` packets that
/// never reach the byte cap quickly; this bounds the packets one operation
/// will skip in a row. Stdout data resets the consecutive count.
const MAX_CONSECUTIVE_DISCARDED_STDERR_PACKETS: usize = 256;

/// A typed convenience-client failure.
///
/// The enum is `#[non_exhaustive]`: new protocol categories are added as
/// variants, not by widening an existing one. Every wrapper variant returns its
/// inner error from [`std::error::Error::source`]. Values never contain a
/// password, passphrase, private key, or raw channel payload.
#[non_exhaustive]
#[derive(Debug)]
pub enum ClientError {
    /// A caller-supplied value was empty, malformed, or out of range.
    InvalidInput(&'static str),
    /// The underlying byte stream failed, including a bounded file read.
    Io(io::Error),
    /// An SSH client configuration document could not be applied.
    Config(SshConfigError),
    /// A `known_hosts` document or lookup failed.
    KnownHosts(KnownHostsError),
    /// The SSH agent connector or an agent request failed.
    Agent(crate::agent::AgentError),
    /// An OpenSSH private-key document failed to decode.
    OpenSshKey(OpenSshKeyError),
    /// A private-key import or authentication exchange failed.
    Auth(AuthError),
    /// A host-key blob was malformed.
    HostKey(HostKeyError),
    /// The client handshake failed for a non-trust reason.
    Handshake(HandshakeError),
    /// The protected transport failed.
    Transport(TransportError),
    /// A session-channel operation failed.
    Session(SessionError),
    /// A shared channel-multiplexer operation failed.
    Channel(ChannelError),
    /// An SCP transfer failed.
    Scp(ScpError),
    /// An SFTP operation failed.
    Sftp(SftpError),
    /// A proxy-route operation failed.
    Proxy(ProxyError),
    /// Buffered command output exceeded the configured limit.
    OutputLimitExceeded {
        /// The maximum combined `stdout` + `stderr` byte count.
        limit: usize,
    },
    /// Early output buffered during session setup exceeded the packet-count
    /// limit.
    EarlyQueueLimitExceeded {
        /// The maximum number of buffered early output packets.
        limit: usize,
    },
    /// The peer declined the session request.
    RequestRejected,
    /// The verified host key was not trusted by the configured policy.
    HostKeyUntrusted,
    /// A connect attempt exceeded its timeout.
    Timeout,
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(message) => write!(formatter, "invalid SSH client input: {message}"),
            Self::Io(error) => write!(formatter, "SSH client I/O error: {error}"),
            Self::Config(error) => write!(formatter, "SSH client configuration error: {error}"),
            Self::KnownHosts(error) => write!(formatter, "SSH client known-hosts error: {error}"),
            Self::Agent(error) => write!(formatter, "SSH client agent error: {error}"),
            Self::OpenSshKey(error) => write!(formatter, "SSH client key error: {error}"),
            Self::Auth(error) => write!(formatter, "SSH client authentication error: {error}"),
            Self::HostKey(error) => write!(formatter, "SSH client host-key error: {error}"),
            Self::Handshake(error) => write!(formatter, "SSH client handshake error: {error}"),
            Self::Transport(error) => write!(formatter, "SSH client transport error: {error}"),
            Self::Session(error) => write!(formatter, "SSH client session error: {error}"),
            Self::Channel(error) => write!(formatter, "SSH client channel error: {error}"),
            Self::Scp(error) => write!(formatter, "SSH client SCP error: {error}"),
            Self::Sftp(error) => write!(formatter, "SSH client SFTP error: {error}"),
            Self::Proxy(error) => write!(formatter, "SSH client proxy error: {error}"),
            Self::OutputLimitExceeded { limit } => {
                write!(
                    formatter,
                    "SSH command output exceeds the {limit}-byte limit"
                )
            }
            Self::EarlyQueueLimitExceeded { limit } => {
                write!(
                    formatter,
                    "early output packet limit exceeded ({limit} packets)"
                )
            }
            Self::RequestRejected => formatter.write_str("SSH server rejected the session request"),
            Self::HostKeyUntrusted => formatter.write_str("SSH host key is not trusted"),
            Self::Timeout => formatter.write_str("SSH connection attempt timed out"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::KnownHosts(error) => Some(error),
            Self::Agent(error) => Some(error),
            Self::OpenSshKey(error) => Some(error),
            Self::Auth(error) => Some(error),
            Self::HostKey(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::Session(error) => Some(error),
            Self::Channel(error) => Some(error),
            Self::Scp(error) => Some(error),
            Self::Sftp(error) => Some(error),
            Self::Proxy(error) => Some(error),
            Self::InvalidInput(_)
            | Self::OutputLimitExceeded { .. }
            | Self::EarlyQueueLimitExceeded { .. }
            | Self::RequestRejected
            | Self::HostKeyUntrusted
            | Self::Timeout => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<SshConfigError> for ClientError {
    fn from(error: SshConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<KnownHostsError> for ClientError {
    fn from(error: KnownHostsError) -> Self {
        Self::KnownHosts(error)
    }
}

impl From<crate::agent::AgentError> for ClientError {
    fn from(error: crate::agent::AgentError) -> Self {
        Self::Agent(error)
    }
}

impl From<OpenSshKeyError> for ClientError {
    fn from(error: OpenSshKeyError) -> Self {
        Self::OpenSshKey(error)
    }
}

impl From<AuthError> for ClientError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

impl From<HostKeyError> for ClientError {
    fn from(error: HostKeyError) -> Self {
        Self::HostKey(error)
    }
}

impl From<HandshakeError> for ClientError {
    fn from(error: HandshakeError) -> Self {
        match error {
            HandshakeError::HostKey(HostKeyError::TrustRejected) => Self::HostKeyUntrusted,
            other => Self::Handshake(other),
        }
    }
}

impl From<TransportError> for ClientError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<SessionError> for ClientError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<ChannelError> for ClientError {
    fn from(error: ChannelError) -> Self {
        Self::Channel(error)
    }
}

impl From<ScpError> for ClientError {
    fn from(error: ScpError) -> Self {
        Self::Scp(error)
    }
}

impl From<SftpError> for ClientError {
    fn from(error: SftpError) -> Self {
        Self::Sftp(error)
    }
}

impl From<ProxyError> for ClientError {
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

/// Options for one buffered `exec`.
///
/// The struct is `#[non_exhaustive]`, so build it from [`Self::new`] or
/// [`Self::default`] and adjust it with [`Self::with_max_output_bytes`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecOptions {
    max_output_bytes: usize,
}

impl ExecOptions {
    /// Creates options with [`DEFAULT_MAX_EXEC_OUTPUT_BYTES`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_output_bytes: DEFAULT_MAX_EXEC_OUTPUT_BYTES,
        }
    }

    /// Sets the combined `stdout` + `stderr` cap in bytes.
    ///
    /// A cap of zero fails on the first output byte; it never means "unlimited".
    #[must_use]
    pub const fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes;
        self
    }

    /// Returns the combined `stdout` + `stderr` cap in bytes.
    #[must_use]
    pub const fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// The buffered result of one command.
///
/// `stdout` and `stderr` are kept separately and both are bounded by the
/// [`ExecOptions`] that produced this value. [`fmt::Debug`] reports only the
/// two lengths and the termination so diagnostics never echo command output.
#[derive(Clone, Eq, PartialEq)]
pub struct ExecOutput {
    /// Standard output bytes, in receive order.
    pub stdout: Vec<u8>,
    /// Standard error bytes from RFC 4254 extended data type 1.
    pub stderr: Vec<u8>,
    /// The first `exit-status` or `exit-signal` the peer reported.
    pub termination: Option<SessionTermination>,
}

impl fmt::Debug for ExecOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExecOutput")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("termination", &self.termination)
            .finish()
    }
}

impl ExecOutput {
    /// Returns the numeric exit status, if the peer sent one.
    #[must_use]
    pub fn exit_status(&self) -> Option<u32> {
        match &self.termination {
            Some(SessionTermination::ExitStatus(status)) => Some(*status),
            Some(SessionTermination::ExitSignal(_)) | None => None,
        }
    }

    /// Returns the exit signal, if the peer sent one.
    #[must_use]
    pub fn exit_signal(&self) -> Option<&ExitSignal> {
        match &self.termination {
            Some(SessionTermination::ExitSignal(signal)) => Some(signal),
            Some(SessionTermination::ExitStatus(_)) | None => None,
        }
    }

    /// Returns whether the peer reported `exit-status` zero.
    #[must_use]
    pub fn success(&self) -> bool {
        matches!(self.termination, Some(SessionTermination::ExitStatus(0)))
    }
}

/// An authenticated connection for sequential common-case operations.
///
/// No background reader is started; operations may block on the peer.
pub struct SshClient<T: ChannelTransport = crate::ClientTransport<TcpStream>> {
    sessions: ClientSessions<T>,
}

impl<T: ChannelTransport> fmt::Debug for SshClient<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SshClient").finish_non_exhaustive()
    }
}

/// Configuration for a convenience client.
///
/// Clones share explicitly supplied authentication methods through [`Arc`] but
/// independently own their configuration. `SshClientBuilder` is deliberately
/// not declared `Send` or `Sync`: [`ClientAuthMethod`] can carry boxed GSSAPI
/// and keyboard-interactive callbacks whose traits have no `Send` bound, so no
/// wrapper can promise cross-thread movement it does not have. Moving a built
/// [`SshClient`] to another thread is fine when its transport and methods are
/// themselves `Send`; the transport is what carries the protocol state.
pub struct SshClientBuilder {
    host: Option<String>,
    username: Option<String>,
    port: Option<u16>,
    methods: Vec<AuthChoice>,
    pin: Option<Vec<u8>>,
    known_hosts: Option<String>,
    known_hosts_path: Option<std::path::PathBuf>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    max_identity_file_bytes: usize,
    max_known_hosts_bytes: usize,
}

impl Clone for SshClientBuilder {
    fn clone(&self) -> Self {
        Self {
            host: self.host.clone(),
            username: self.username.clone(),
            port: self.port,
            methods: self.methods.clone(),
            pin: self.pin.clone(),
            known_hosts: self.known_hosts.clone(),
            known_hosts_path: self.known_hosts_path.clone(),
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            write_timeout: self.write_timeout,
            max_identity_file_bytes: self.max_identity_file_bytes,
            max_known_hosts_bytes: self.max_known_hosts_bytes,
        }
    }
}

impl Default for SshClientBuilder {
    fn default() -> Self {
        Self {
            host: None,
            username: None,
            port: None,
            methods: Vec::new(),
            pin: None,
            known_hosts: None,
            known_hosts_path: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            max_identity_file_bytes: DEFAULT_MAX_IDENTITY_FILE_BYTES,
            max_known_hosts_bytes: DEFAULT_MAX_KNOWN_HOSTS_BYTES,
        }
    }
}

impl fmt::Debug for SshClientBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshClientBuilder")
            .field("host", &self.host)
            .field("username", &self.username)
            .field("port", &self.port)
            .field("method_count", &self.methods.len())
            .field("pin", &self.pin.is_some())
            .field("known_hosts", &self.known_hosts.is_some())
            .field("known_hosts_path", &self.known_hosts_path.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("max_identity_file_bytes", &self.max_identity_file_bytes)
            .field("max_known_hosts_bytes", &self.max_known_hosts_bytes)
            .finish()
    }
}

#[derive(Clone)]
enum AuthChoice {
    Method(Arc<ClientAuthMethod>),
    Agent,
}

impl fmt::Debug for AuthChoice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Method(method) => formatter.debug_tuple("Method").field(method).finish(),
            Self::Agent => formatter.write_str("Agent"),
        }
    }
}

fn invalid(message: &'static str) -> ClientError {
    ClientError::InvalidInput(message)
}

fn parse_destination(value: &str) -> Result<(Option<&str>, &str, u16), ClientError> {
    let (user, address) = match value.split_once('@') {
        Some((user, address)) => (Some(user), address),
        None => (None, value),
    };
    if user == Some("") || address.is_empty() || address.contains('@') {
        return Err(invalid("username and host required"));
    }
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| invalid("invalid IPv6 host"))?;
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| invalid("invalid IPv6 host"))?;
        let port = if tail.is_empty() {
            22
        } else {
            tail.strip_prefix(':')
                .ok_or_else(|| invalid("invalid port"))?
                .parse::<u16>()
                .map_err(|_| invalid("invalid port"))?
        };
        (host, port)
    } else if let Some((host, port)) = address.split_once(':') {
        (
            host,
            port.parse::<u16>().map_err(|_| invalid("invalid port"))?,
        )
    } else {
        (address, 22)
    };
    if host.is_empty() || port == 0 || host.contains(['[', ']']) {
        return Err(invalid("invalid host or port"));
    }
    Ok((user, host, port))
}

fn default_username() -> Result<String, ClientError> {
    let names: &[&str] = if cfg!(windows) {
        &["USERNAME"]
    } else {
        &["USER", "LOGNAME"]
    };
    names
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
        .ok_or_else(|| invalid("current process username unavailable; specify user@host"))
}

/// Reads at most `limit` bytes from one file, refusing anything longer.
fn read_bounded_file(
    path: &Path,
    limit: usize,
    message: &'static str,
) -> Result<Vec<u8>, ClientError> {
    let file = std::fs::File::open(path)?;
    let maximum = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut reader = file.take(maximum);
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid(message));
    }
    Ok(bytes)
}

/// A resolved builder: everything needed to complete one connection.
struct ConnectionPlan {
    host: String,
    port: u16,
    username: String,
    trust: Trust,
    methods: Vec<Arc<ClientAuthMethod>>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

enum Trust {
    Pin(Ed25519PublicKey),
    KnownHosts {
        hosts: KnownHosts,
        host: String,
        port: u16,
    },
}

impl Trust {
    fn handshake<S: Read + Write>(
        &self,
        config: &ClientConfig,
        stream: S,
    ) -> Result<ClientTransport<S>, ClientError> {
        match self {
            Self::Pin(pin) => config
                .connect(stream, |key| if key == pin { Ok(()) } else { Err(()) })
                .map_err(ClientError::from),
            Self::KnownHosts { hosts, host, port } => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| invalid("system clock is before the Unix epoch"))?
                    .as_secs();
                config
                    .connect_with_known_hosts(stream, hosts, host, *port, now)
                    .map_err(ClientError::from)
            }
        }
    }
}

impl ConnectionPlan {
    fn dial(&self) -> Result<TcpStream, ClientError> {
        let stream = match self.connect_timeout {
            Some(timeout) => {
                let mut connected = None;
                let mut last_error = None;
                for address in (self.host.as_str(), self.port).to_socket_addrs()? {
                    match TcpStream::connect_timeout(&address, timeout) {
                        Ok(stream) => {
                            connected = Some(stream);
                            break;
                        }
                        Err(error) => last_error = Some(error),
                    }
                }
                let Some(stream) = connected else {
                    let error =
                        last_error.ok_or_else(|| invalid("host resolved to no addresses"))?;
                    return Err(if error.kind() == io::ErrorKind::TimedOut {
                        ClientError::Timeout
                    } else {
                        ClientError::Io(error)
                    });
                };
                stream
            }
            None => TcpStream::connect((self.host.as_str(), self.port))?,
        };
        if let Some(timeout) = self.read_timeout {
            stream.set_read_timeout(Some(timeout))?;
        }
        if let Some(timeout) = self.write_timeout {
            stream.set_write_timeout(Some(timeout))?;
        }
        Ok(stream)
    }

    fn authenticate<S: Read + Write>(
        &self,
        transport: &mut ClientTransport<S>,
    ) -> Result<(), ClientError> {
        let mut authenticator = crate::auth::ClientAuthenticator::new(
            transport,
            self.username.as_str(),
            self.methods.len().saturating_mul(2),
        )?;
        authenticator.authenticate_refs(self.methods.iter().map(AsRef::as_ref))?;
        Ok(())
    }
}

impl SshClientBuilder {
    /// Sets the destination host.
    #[must_use]
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }
    /// Sets the login name.
    #[must_use]
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }
    /// Sets the destination port (default 22).
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }
    /// Appends an explicit authentication method.
    ///
    /// The method is shared between clones; the value is not copied.
    #[allow(clippy::arc_with_non_send_sync)]
    #[must_use]
    pub fn method(mut self, method: ClientAuthMethod) -> Self {
        self.methods.push(AuthChoice::Method(Arc::new(method)));
        self
    }

    /// Appends authentication methods in iteration order.
    #[allow(clippy::arc_with_non_send_sync)]
    #[must_use]
    pub fn methods(mut self, methods: impl IntoIterator<Item = ClientAuthMethod>) -> Self {
        self.methods.extend(
            methods
                .into_iter()
                .map(|method| AuthChoice::Method(Arc::new(method))),
        );
        self
    }

    /// Appends a password method whose value is redacted and zeroized.
    #[must_use]
    pub fn password(self, secret: impl Into<String>) -> Self {
        self.method(ClientAuthMethod::password(secret))
    }

    /// Reads one unencrypted OpenSSH or PKCS#8 DER identity.
    ///
    /// The file is read through a bounded reader: anything larger than
    /// [`DEFAULT_MAX_IDENTITY_FILE_BYTES`] (or the configured limit) is
    /// rejected before it is parsed. See [`Self::max_identity_file_bytes`].
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] for an oversized file and an I/O
    /// or authentication error for everything else.
    pub fn identity_file(self, path: impl AsRef<Path>) -> Result<Self, ClientError> {
        self.import_identity(path.as_ref(), &mut [])
    }

    /// Reads one encrypted OpenSSH identity, wiping the passphrase copy.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::identity_file`], including for a wrong
    /// passphrase.
    pub fn identity_file_with_passphrase(
        self,
        path: impl AsRef<Path>,
        passphrase: impl AsRef<[u8]>,
    ) -> Result<Self, ClientError> {
        let mut passphrase = zeroize::Zeroizing::new(passphrase.as_ref().to_vec());
        self.import_identity(path.as_ref(), &mut passphrase)
    }

    fn import_identity(self, path: &Path, passphrase: &mut [u8]) -> Result<Self, ClientError> {
        let bytes = zeroize::Zeroizing::new(read_bounded_file(
            path,
            self.max_identity_file_bytes,
            "identity file exceeds the configured size limit",
        )?);
        let decoded = if bytes.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
            let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid OpenSSH key"))?;
            let body = text
                .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----")
                .and_then(|s| s.trim().strip_suffix("-----END OPENSSH PRIVATE KEY-----"))
                .ok_or_else(|| invalid("invalid OpenSSH key"))?;
            let encoded = zeroize::Zeroizing::new(
                body.chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect::<String>(),
            );
            Some(zeroize::Zeroizing::new(
                crate::known_hosts::decode_base64(&encoded)
                    .map_err(|_| invalid("invalid OpenSSH key"))?,
            ))
        } else {
            None
        };
        let key = decoded
            .as_deref()
            .map_or(bytes.as_slice(), |value| value.as_slice());
        let signer = if key.starts_with(b"openssh-key-v1\0") || decoded.is_some() {
            crate::private_key::import_openssh(key, passphrase)?
        } else {
            crate::private_key::import_pkcs8_der(key)?
        };
        Ok(self.method(ClientAuthMethod::public_key(signer)))
    }

    /// Sets the identity-file size cap.
    ///
    /// The default is [`DEFAULT_MAX_IDENTITY_FILE_BYTES`]. The cap applies when
    /// an identity is read, not when the builder is built.
    #[must_use]
    pub const fn max_identity_file_bytes(mut self, bytes: usize) -> Self {
        self.max_identity_file_bytes = bytes;
        self
    }

    /// Sets the `known_hosts` file size cap.
    ///
    /// The default is [`DEFAULT_MAX_KNOWN_HOSTS_BYTES`]. The cap applies when
    /// the file is read during [`Self::build`].
    #[must_use]
    pub const fn max_known_hosts_bytes(mut self, bytes: usize) -> Self {
        self.max_known_hosts_bytes = bytes;
        self
    }

    /// Enables or disables default-agent authentication without removing other methods.
    /// If the agent is unavailable, explicitly supplied methods remain usable.
    #[must_use]
    pub fn agent(mut self, enabled: bool) -> Self {
        if enabled {
            if !self
                .methods
                .iter()
                .any(|method| matches!(method, AuthChoice::Agent))
            {
                self.methods.push(AuthChoice::Agent);
            }
        } else {
            self.methods
                .retain(|method| !matches!(method, AuthChoice::Agent));
        }
        self
    }
    /// Pins an SSH-format Ed25519 host key; takes precedence over known hosts.
    #[must_use]
    pub fn pin(mut self, blob: impl AsRef<[u8]>) -> Self {
        self.pin = Some(blob.as_ref().to_vec());
        self
    }
    /// Sets known-hosts document text.
    #[must_use]
    pub fn known_hosts(mut self, text: impl Into<String>) -> Self {
        self.known_hosts = Some(text.into());
        self.known_hosts_path = None;
        self
    }
    /// Sets a known-hosts document path, read only during build.
    #[must_use]
    pub fn known_hosts_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.known_hosts_path = Some(path.into());
        self.known_hosts = None;
        self
    }

    /// Bounds the TCP connect attempt per resolved address.
    ///
    /// `.0` applies to each [`TcpStream::connect_timeout`] call. It does **not**
    /// bound name resolution: the standard library resolves the host name with a
    /// synchronous OS call before any address is tried, and this builder does
    /// not add a resolver timeout. A zero duration is rejected at build time.
    #[must_use]
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Sets the TCP read timeout through [`TcpStream::set_read_timeout`].
    ///
    /// A zero duration is rejected at build time.
    #[must_use]
    pub const fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// Sets the TCP write timeout through [`TcpStream::set_write_timeout`].
    ///
    /// A zero duration is rejected at build time.
    #[must_use]
    pub const fn write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = Some(timeout);
        self
    }

    /// Sets both the read and the write timeout.
    ///
    /// A zero duration is rejected at build time.
    #[must_use]
    pub const fn io_timeout(self, timeout: Duration) -> Self {
        self.read_timeout(timeout).write_timeout(timeout)
    }

    #[allow(clippy::arc_with_non_send_sync)]
    fn resolve(self) -> Result<ConnectionPlan, ClientError> {
        let Self {
            host,
            username,
            port,
            methods,
            pin,
            known_hosts,
            known_hosts_path,
            connect_timeout,
            read_timeout,
            write_timeout,
            max_identity_file_bytes: _,
            max_known_hosts_bytes,
        } = self;
        let host = host
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("host required"))?;
        let username = username
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("username required"))?;
        let port = port.unwrap_or(22);
        if port == 0 {
            return Err(invalid("invalid port"));
        }
        if methods.is_empty() {
            return Err(invalid("authentication methods required"));
        }
        for timeout in [connect_timeout, read_timeout, write_timeout]
            .into_iter()
            .flatten()
        {
            if timeout.is_zero() {
                return Err(invalid("timeouts must be nonzero"));
            }
        }
        let has_explicit = methods
            .iter()
            .any(|choice| matches!(choice, AuthChoice::Method(_)));
        let mut resolved = Vec::new();
        for choice in methods {
            match choice {
                AuthChoice::Method(method) => resolved.push(method),
                AuthChoice::Agent => match default_agent_methods() {
                    Ok(agent_methods) => {
                        resolved.extend(agent_methods.into_iter().map(Arc::new));
                    }
                    Err(_) if has_explicit => {}
                    Err(error) => return Err(error),
                },
            }
        }
        let trust = if let Some(blob) = pin {
            Trust::Pin(Ed25519PublicKey::from_blob(&blob)?)
        } else {
            let text = if let Some(text) = known_hosts {
                text
            } else if let Some(path) = known_hosts_path {
                let bytes = read_bounded_file(
                    &path,
                    max_known_hosts_bytes,
                    "known_hosts file exceeds the configured size limit",
                )?;
                String::from_utf8(bytes)
                    .map_err(|_| invalid("known_hosts file is not valid UTF-8"))?
            } else {
                return Err(invalid("known_hosts or builder pin required"));
            };
            Trust::KnownHosts {
                hosts: KnownHosts::parse(&text)?,
                host: host.clone(),
                port,
            }
        };
        Ok(ConnectionPlan {
            host,
            port,
            username,
            trust,
            methods: resolved,
            connect_timeout,
            read_timeout,
            write_timeout,
        })
    }

    /// Connects and authenticates. No unknown host key is accepted.
    ///
    /// # Errors
    /// Returns validation, agent, trust, network, handshake or authentication
    /// errors. An oversized `known_hosts` file is rejected before a socket is
    /// opened.
    pub fn build(self) -> Result<SshClient, ClientError> {
        let plan = self.resolve()?;
        let mut transport = plan.trust.handshake(&ClientConfig::new(), plan.dial()?)?;
        plan.authenticate(&mut transport)?;
        Ok(SshClient {
            sessions: ClientSessions::new(transport),
        })
    }

    /// Performs the handshake and authentication over a caller-supplied stream.
    ///
    /// This is the entry point for a pre-dialed TCP socket, a Unix socket, a
    /// `ProxyCommand` stream, or an in-memory duplex. The caller keeps
    /// responsibility for creating and timing out that stream; the builder
    /// only applies the host-key policy and the authentication methods.
    ///
    /// # Errors
    /// Returns the same validation, agent, trust, handshake and authentication
    /// errors as [`Self::build`], without any network dial.
    pub fn connect_stream<S: Read + Write>(
        self,
        stream: S,
    ) -> Result<SshClient<ClientTransport<S>>, ClientError> {
        let plan = self.resolve()?;
        let mut transport = plan.trust.handshake(&ClientConfig::new(), stream)?;
        plan.authenticate(&mut transport)?;
        Ok(SshClient {
            sessions: ClientSessions::new(transport),
        })
    }
}

#[cfg(unix)]
fn default_agent_methods() -> Result<Vec<ClientAuthMethod>, ClientError> {
    let path = std::env::var_os("SSH_AUTH_SOCK")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| io::Error::other("SSH agent unavailable: SSH_AUTH_SOCK is not set"))?;
    let client = crate::agent::connect_unix(path)
        .map_err(|error| io::Error::other(format!("SSH agent unavailable: {error}")))?;
    agent_methods(client, std::os::unix::net::UnixStream::try_clone)
}

#[cfg(windows)]
fn default_agent_methods() -> Result<Vec<ClientAuthMethod>, ClientError> {
    let client = crate::agent::connect_pipe(r"\\.\pipe\openssh-ssh-agent")
        .map_err(|error| io::Error::other(format!("SSH agent unavailable: {error}")))?;
    agent_methods(client, std::fs::File::try_clone)
}

#[cfg(not(any(unix, windows)))]
fn default_agent_methods() -> Result<Vec<ClientAuthMethod>, ClientError> {
    Err(io::Error::other("SSH agent unavailable on this platform").into())
}

#[cfg(any(unix, windows))]
fn agent_methods<T: Read + Write + Send + 'static>(
    mut client: crate::agent::AgentClient<T>,
    clone_stream: impl Fn(&T) -> io::Result<T>,
) -> Result<Vec<ClientAuthMethod>, ClientError> {
    let identities = client
        .identities()
        .map_err(|error| io::Error::other(format!("SSH agent unavailable: {error}")))?;
    let stream = client.into_inner();
    let mut methods = Vec::new();
    for identity in identities {
        let client = crate::agent::AgentClient::new(clone_stream(&stream)?);
        if let Ok(signer) = crate::AgentKeySigner::new(client, &identity.key_blob) {
            methods.push(ClientAuthMethod::agent(signer));
        }
    }
    if methods.is_empty() {
        return Err(io::Error::other("SSH agent has no supported identities").into());
    }
    Ok(methods)
}

impl SshClient<crate::ClientTransport<TcpStream>> {
    /// Opens a destination using the current process user when omitted, the
    /// default agent, and the existing known-hosts file.
    ///
    /// # Errors
    /// Rejects invalid destinations, unavailable agents, unknown hosts and connection failures.
    pub fn open(destination: &str) -> Result<Self, ClientError> {
        let (username, host, port) = parse_destination(destination)?;
        let username = match username {
            Some(username) => username.to_owned(),
            None => default_username()?,
        };
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .ok_or_else(|| invalid("known_hosts unavailable; builder pin required"))?;
        Self::builder()
            .username(username)
            .host(host)
            .port(port)
            .agent(true)
            .known_hosts_path(
                std::path::PathBuf::from(home)
                    .join(".ssh")
                    .join("known_hosts"),
            )
            .build()
    }

    /// Creates an independently cloneable client configuration.
    #[must_use]
    pub fn builder() -> SshClientBuilder {
        SshClientBuilder::default()
    }

    /// Dials and authenticates with a required SSH-format Ed25519 key blob.
    /// `None` selects port 22. No configuration or credentials are loaded.
    /// The pin is checked only after the server signature has been verified.
    ///
    /// # Errors
    /// Rejects empty methods, invalid pins, dial, handshake and authentication failures.
    pub fn open_pinned(
        host: &str,
        port: Option<u16>,
        username: &str,
        methods: &[ClientAuthMethod],
        pinned_ed25519_blob: &[u8],
    ) -> Result<Self, ClientError> {
        if methods.is_empty() {
            return Err(invalid("authentication methods required"));
        }
        let pin = Ed25519PublicKey::from_blob(pinned_ed25519_blob)?;
        let stream = TcpStream::connect((host, port.unwrap_or(22)))?;
        let mut transport = ClientConfig::new()
            .connect(stream, |key| if *key == pin { Ok(()) } else { Err(()) })?;
        // Two attempts per method: a public-key method spends one on its query
        // and one on the signed request. Keyboard-interactive challenge rounds
        // are capped separately by `MAX_KEYBOARD_INTERACTIVE_ROUNDS` and do not
        // consume this budget, so a multi-round exchange still fits.
        crate::authenticate_client(
            &mut transport,
            username,
            methods,
            methods.len().saturating_mul(2),
        )?;
        Ok(Self {
            sessions: ClientSessions::new(transport),
        })
    }
}

impl<T: ChannelTransport> SshClient<T> {
    /// Opens a session channel borrowing this connection.
    ///
    /// The returned [`SshSession`] owns the channel until it is finished or
    /// dropped, so a failed request cannot leak the open channel.
    ///
    /// # Errors
    /// Returns a validation, channel or transport error, including
    /// [`ClientError::RequestRejected`] when the peer refuses the open.
    pub fn session(&mut self) -> Result<SshSession<'_, T>, ClientError> {
        Ok(SshSession {
            guard: open_guard(&mut self.sessions)?,
        })
    }

    /// Executes command bytes and returns bounded, separate `stdout` and `stderr`.
    ///
    /// Uses [`ExecOptions::default`].
    ///
    /// # Errors
    /// Returns session, request, transport or [`ClientError::OutputLimitExceeded`] errors.
    pub fn exec(&mut self, command: &[u8]) -> Result<ExecOutput, ClientError> {
        self.exec_with_options(command, ExecOptions::default())
    }

    /// Executes command bytes under an explicit output bound.
    ///
    /// # Errors
    /// Returns session, request, transport or [`ClientError::OutputLimitExceeded`] errors.
    pub fn exec_with_options(
        &mut self,
        command: &[u8],
        options: ExecOptions,
    ) -> Result<ExecOutput, ClientError> {
        self.session()?.exec_with_options(command, options)
    }

    /// Executes command bytes, streaming output into caller-owned sinks.
    ///
    /// No output is retained in memory beyond one incoming channel packet, so
    /// this path is suitable for unbounded command output. `stdout` receives
    /// ordinary channel data and `stderr` receives RFC 4254 extended data of
    /// type 1; the termination is the first `exit-status` or `exit-signal` the
    /// peer sent, if any.
    ///
    /// # Errors
    /// Returns session, request, sink I/O or transport errors.
    pub fn exec_streaming<O: Write, E: Write>(
        &mut self,
        command: &[u8],
        stdout: &mut O,
        stderr: &mut E,
    ) -> Result<Option<SessionTermination>, ClientError> {
        self.session()?.exec_streaming(command, stdout, stderr)
    }

    /// Executes the exact script bytes without selecting an interpreter.
    ///
    /// This shares the [`Self::exec`] collection engine; it is not a separate
    /// shell invocation.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::exec`].
    pub fn script(&mut self, bytes: &[u8]) -> Result<ExecOutput, ClientError> {
        self.exec(bytes)
    }

    /// Executes script bytes under an explicit output bound.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::exec_with_options`].
    pub fn script_with_options(
        &mut self,
        bytes: &[u8],
        options: ExecOptions,
    ) -> Result<ExecOutput, ClientError> {
        self.exec_with_options(bytes, options)
    }

    /// Opens a session, requests a shell, and returns its byte stream.
    ///
    /// The stream is an SSH shell channel, not a terminal: no PTY is requested,
    /// so `read` receives whatever the server writes and `write` sends channel
    /// data. Dropping the stream closes the session; call
    /// [`SessionStream::finish`] to see a close error.
    ///
    /// # Errors
    /// Returns session, request or transport errors, including
    /// [`ClientError::RequestRejected`] when the server declines the shell.
    pub fn shell(&mut self) -> Result<SessionStream<'_, T>, ClientError> {
        let mut session = self.session()?;
        session.request_shell()?;
        Ok(session.into_stream())
    }

    /// Uploads one in-memory file and reports payload bytes after success.
    /// Failure may leave a partial remote file; retrying may overwrite it.
    ///
    /// # Errors
    /// Returns channel, SCP or transport errors.
    pub fn upload(
        &mut self,
        path: impl AsRef<[u8]>,
        bytes: &[u8],
        progress: impl Fn(u64),
    ) -> Result<(), ClientError> {
        let mut session = self.session()?;
        session.request_scp_upload(path.as_ref())?;
        let mut stream = session.into_stream();
        scp_upload(&mut stream, path.as_ref(), bytes, &progress)?;
        stream.finish()?;
        Ok(())
    }

    /// Downloads one in-memory file and reports payload bytes after success.
    ///
    /// # Errors
    /// Returns channel, SCP or transport errors.
    pub fn download(
        &mut self,
        path: impl AsRef<[u8]>,
        progress: impl Fn(u64),
    ) -> Result<Vec<u8>, ClientError> {
        let mut session = self.session()?;
        session.request_scp_download(path.as_ref())?;
        let mut stream = session.into_stream();
        let data = scp_download(&mut stream, &progress)?;
        stream.finish()?;
        Ok(data)
    }

    /// Opens an SFTP subsystem borrowing this client until the returned client is dropped.
    ///
    /// # Errors
    /// Returns channel, subsystem or SFTP negotiation errors.
    pub fn sftp(&mut self) -> Result<crate::sftp::SftpClient<SessionStream<'_, T>>, ClientError> {
        let mut session = self.session()?;
        session.request_sftp()?;
        Ok(crate::sftp::SftpClient::connect(session.into_stream())?)
    }
}

/// A single session channel borrowing an authenticated client.
///
/// Dropping an unfinished session closes it, best-effort, and may block on the
/// peer. Call [`Self::finish`] to surface a close error instead of discarding
/// it.
pub struct SshSession<'a, T: ChannelTransport = crate::ClientTransport<TcpStream>> {
    guard: Guard<'a, T>,
}

impl<T: ChannelTransport> fmt::Debug for SshSession<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SshSession").finish_non_exhaustive()
    }
}

impl<'a, T: ChannelTransport> SshSession<'a, T> {
    /// Executes one command and closes the session.
    ///
    /// # Errors
    /// Returns the same errors as [`SshClient::exec`].
    pub fn exec(self, command: &[u8]) -> Result<ExecOutput, ClientError> {
        self.exec_with_options(command, ExecOptions::default())
    }

    /// Executes one command under an explicit output bound.
    ///
    /// # Errors
    /// Returns session, request, transport or [`ClientError::OutputLimitExceeded`] errors.
    pub fn exec_with_options(
        mut self,
        command: &[u8],
        options: ExecOptions,
    ) -> Result<ExecOutput, ClientError> {
        let mut sink = BufferedSink::new(options.max_output_bytes());
        let outcome = self.collect_exec(command, &mut sink);
        let closed = self.guard.finish();
        let termination = outcome?;
        closed?;
        Ok(ExecOutput {
            stdout: sink.stdout,
            stderr: sink.stderr,
            termination,
        })
    }

    /// Executes one command, streaming output into caller-owned sinks.
    ///
    /// # Errors
    /// Returns session, request, sink I/O or transport errors.
    pub fn exec_streaming<O: Write, E: Write>(
        mut self,
        command: &[u8],
        stdout: &mut O,
        stderr: &mut E,
    ) -> Result<Option<SessionTermination>, ClientError> {
        let mut sink = StreamingSink { stdout, stderr };
        let outcome = self.collect_exec(command, &mut sink);
        let closed = self.guard.finish();
        let termination = outcome?;
        closed?;
        Ok(termination)
    }

    /// Executes the exact script bytes without selecting an interpreter.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::exec`].
    pub fn script(self, bytes: &[u8]) -> Result<ExecOutput, ClientError> {
        self.exec(bytes)
    }

    /// Executes script bytes under an explicit output bound.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::exec_with_options`].
    pub fn script_with_options(
        self,
        bytes: &[u8],
        options: ExecOptions,
    ) -> Result<ExecOutput, ClientError> {
        self.exec_with_options(bytes, options)
    }

    /// Sends local `EOF` and `CLOSE` and waits for the peer's `CLOSE`.
    ///
    /// The call is idempotent per half-close: an `EOF` or `CLOSE` already sent
    /// is not sent again, and a `CLOSE` already received is not awaited. It
    /// returns a transport or protocol error instead of discarding it, which is
    /// what separates it from the best-effort [`Drop`] fallback.
    ///
    /// # Errors
    /// Returns a channel, session or transport error from the close handshake.
    pub fn finish(mut self) -> Result<(), ClientError> {
        self.guard.finish()
    }

    fn into_stream(self) -> SessionStream<'a, T> {
        SessionStream {
            guard: self.guard,
            incoming: VecDeque::new(),
            discarded_stderr_bytes: 0,
            consecutive_discarded_stderr_packets: 0,
            stderr_poisoned: false,
        }
    }

    fn request_shell(&mut self) -> Result<(), ClientError> {
        let session = self.guard.state.session;
        self.guard.sessions.request_shell(session, true)?;
        await_request_reply(self.guard.sessions, &mut self.guard.state, None)
    }

    fn request_sftp(&mut self) -> Result<(), ClientError> {
        let session = self.guard.state.session;
        self.guard.sessions.request_sftp(session, true)?;
        await_request_reply(self.guard.sessions, &mut self.guard.state, None)
    }

    fn request_scp_upload(&mut self, path: &[u8]) -> Result<(), ClientError> {
        let session = self.guard.state.session;
        self.guard
            .sessions
            .request_scp_upload(session, path, true)?;
        await_request_reply(self.guard.sessions, &mut self.guard.state, None)
    }

    fn request_scp_download(&mut self, path: &[u8]) -> Result<(), ClientError> {
        let session = self.guard.state.session;
        self.guard
            .sessions
            .request_scp_download(session, path, true)?;
        await_request_reply(self.guard.sessions, &mut self.guard.state, None)
    }

    fn collect_exec(
        &mut self,
        command: &[u8],
        sink: &mut dyn ExecSink,
    ) -> Result<Option<SessionTermination>, ClientError> {
        let session = self.guard.state.session;
        self.guard.sessions.request_exec(session, command, true)?;
        // Early output is delivered to (and, for a buffered sink, charged
        // against) the sink during setup, inside `await_request_reply`, so
        // nothing accumulates unboundedly while success is still pending.
        await_request_reply(self.guard.sessions, &mut self.guard.state, Some(sink))?;
        // This path supplies no stdin data, so signal EOF right away: a
        // command that reads stdin to EOF (`cat`) must not wait for an EOF
        // that only the close handshake would eventually send. `script`
        // shares this engine and likewise writes no stdin bytes, so the
        // same timing applies to it.
        send_local_eof(self.guard.sessions, &mut self.guard.state)?;
        let mut termination = self.guard.state.early_termination.take();
        loop {
            if self.guard.state.remote_closed
                || (self.guard.state.remote_eof && termination.is_some())
            {
                break;
            }
            match next_event(self.guard.sessions, &mut self.guard.state)? {
                RoutedEvent::Data {
                    data_type_code,
                    data,
                } => {
                    if data_type_code == STDERR_EXTENDED_DATA_CODE {
                        sink.write_stderr(&data)?;
                    } else {
                        sink.write_stdout(&data)?;
                    }
                    grant_credit(self.guard.sessions, &mut self.guard.state, data.len())?;
                }
                RoutedEvent::Termination(reported) => {
                    if termination.is_none() {
                        termination = Some(reported);
                    }
                }
                RoutedEvent::RequestFailed => return Err(ClientError::RequestRejected),
                RoutedEvent::RequestSucceeded
                | RoutedEvent::Eof
                | RoutedEvent::Close
                | RoutedEvent::Other => {}
            }
        }
        Ok(termination)
    }
}

/// A session-channel byte stream borrowed from a convenience client.
///
/// Dropping an unfinished stream closes it, best-effort, and may block on the
/// peer. Call [`Self::finish`] to observe the close result.
pub struct SessionStream<'a, T: ChannelTransport> {
    guard: Guard<'a, T>,
    incoming: VecDeque<u8>,
    discarded_stderr_bytes: usize,
    consecutive_discarded_stderr_packets: usize,
    stderr_poisoned: bool,
}

impl<T: ChannelTransport> fmt::Debug for SessionStream<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionStream")
            .finish_non_exhaustive()
    }
}

impl<T: ChannelTransport> SessionStream<'_, T> {
    /// Sends local `EOF` and `CLOSE` and waits for the peer's `CLOSE`.
    ///
    /// Undelivered read data is discarded; callers that care about trailing
    /// bytes read them before finishing. A `CLOSE` already received is not
    /// awaited, so a peer that closes first cannot make this block.
    ///
    /// # Errors
    /// Returns a channel, session or transport error from the close handshake.
    pub fn finish(mut self) -> Result<(), ClientError> {
        self.guard.finish()
    }

    /// Counts one discarded `stderr` packet against the stream caps and, only
    /// if both caps still hold, grants window credit for it.
    ///
    /// Exceeding either cap poisons the stream: the error is returned here
    /// and by every later operation, and no credit is granted for the packet
    /// that crossed the cap or any packet after it.
    fn discard_stderr(&mut self, bytes: usize) -> io::Result<()> {
        if self.stderr_poisoned {
            return Err(discarded_stderr_error());
        }
        let total = self.discarded_stderr_bytes.saturating_add(bytes);
        let consecutive = self.consecutive_discarded_stderr_packets.saturating_add(1);
        if total > DEFAULT_MAX_DISCARDED_STDERR_BYTES
            || consecutive > MAX_CONSECUTIVE_DISCARDED_STDERR_PACKETS
        {
            self.stderr_poisoned = true;
            return Err(discarded_stderr_error());
        }
        self.discarded_stderr_bytes = total;
        self.consecutive_discarded_stderr_packets = consecutive;
        grant_credit(self.guard.sessions, &mut self.guard.state, bytes).map_err(io::Error::other)
    }

    fn dispatch(&mut self) -> io::Result<()> {
        if self.stderr_poisoned {
            return Err(discarded_stderr_error());
        }
        let event = self
            .guard
            .sessions
            .dispatch_one()
            .map_err(io::Error::other)?;
        let routed = self
            .guard
            .state
            .apply(event)
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other(SessionError::UnexpectedMessage))?;
        match routed {
            RoutedEvent::Data {
                data_type_code,
                data,
            } if data_type_code == STDERR_EXTENDED_DATA_CODE => {
                self.discard_stderr(data.len())?;
            }
            RoutedEvent::Data { data, .. } => {
                self.consecutive_discarded_stderr_packets = 0;
                self.incoming.extend(data);
            }
            RoutedEvent::Termination(_)
            | RoutedEvent::RequestSucceeded
            | RoutedEvent::RequestFailed
            | RoutedEvent::Eof
            | RoutedEvent::Close
            | RoutedEvent::Other => {}
        }
        Ok(())
    }
}

/// The fail-closed error for a [`SessionStream`] whose discarded-`stderr`
/// budget is spent. The message is fixed text; it never echoes peer data.
fn discarded_stderr_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "discarded stderr exceeded limit",
    )
}

impl<T: ChannelTransport> Read for SessionStream<'_, T> {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        if target.is_empty() {
            return Ok(0);
        }
        if self.stderr_poisoned {
            return Err(discarded_stderr_error());
        }
        self.consecutive_discarded_stderr_packets = 0;
        loop {
            while let Some(chunk) = self.guard.state.early.pop_front() {
                self.guard.state.early_bytes = self
                    .guard
                    .state
                    .early_bytes
                    .saturating_sub(chunk.data.len());
                if chunk.data_type_code == STDERR_EXTENDED_DATA_CODE {
                    self.discard_stderr(chunk.data.len())?;
                } else {
                    self.consecutive_discarded_stderr_packets = 0;
                    self.incoming.extend(chunk.data);
                }
            }
            if !self.incoming.is_empty() {
                break;
            }
            if self.guard.state.remote_eof {
                return Ok(0);
            }
            self.dispatch()?;
        }
        let count = target.len().min(self.incoming.len());
        grant_credit(self.guard.sessions, &mut self.guard.state, count)
            .map_err(io::Error::other)?;
        for byte in &mut target[..count] {
            *byte = self
                .incoming
                .pop_front()
                .ok_or_else(|| io::Error::other("missing channel byte"))?;
        }
        Ok(count)
    }
}

impl<T: ChannelTransport> Write for SessionStream<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.stderr_poisoned {
            return Err(discarded_stderr_error());
        }
        self.consecutive_discarded_stderr_packets = 0;
        loop {
            if self.guard.state.local_closed || self.guard.state.remote_closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
            }
            let state = self
                .guard
                .sessions
                .connection()
                .channel(self.guard.state.session)
                .ok_or_else(|| io::Error::other(SessionError::UnexpectedMessage))?;
            let count = bytes
                .len()
                .min(state.remote_window() as usize)
                .min(state.remote_maximum_packet_size() as usize)
                .min(MAX_CHANNEL_DATA_SIZE);
            if count > 0 {
                return self
                    .guard
                    .sessions
                    .send_data(self.guard.state.session, &bytes[..count])
                    .map_err(io::Error::other);
            }
            if self.guard.state.remote_eof || state.remote_maximum_packet_size() == 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
            }
            self.dispatch()?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The per-channel half-close state shared by [`SshSession`] and
/// [`SessionStream`].
///
/// `EOF` and `CLOSE` are tracked in both directions independently: RFC 4254
/// §5.3 lets a peer send `CLOSE` without ever sending `EOF`, and a single
/// collapsed "closed" boolean would then wait for a second `CLOSE`.
#[allow(clippy::struct_excessive_bools)]
struct SessionState {
    session: ChannelId,
    remote_eof: bool,
    remote_closed: bool,
    local_eof: bool,
    local_closed: bool,
    early: VecDeque<EarlyChunk>,
    early_bytes: usize,
    early_termination: Option<SessionTermination>,
}

impl SessionState {
    fn new(session: ChannelId) -> Self {
        Self {
            session,
            remote_eof: false,
            remote_closed: false,
            local_eof: false,
            local_closed: false,
            early: VecDeque::new(),
            early_bytes: 0,
            early_termination: None,
        }
    }

    /// Applies one routed event, returning `None` when it belongs to another
    /// channel.
    fn apply(&mut self, event: SessionEvent) -> Result<Option<RoutedEvent>, ClientError> {
        let routed = match event {
            SessionEvent::Data { session, data } if session == self.session => RoutedEvent::Data {
                data_type_code: 0,
                data,
            },
            SessionEvent::ExtendedData {
                session,
                data_type_code,
                data,
            } if session == self.session => RoutedEvent::Data {
                data_type_code,
                data,
            },
            SessionEvent::Eof { session } if session == self.session => {
                self.remote_eof = true;
                RoutedEvent::Eof
            }
            SessionEvent::Close { session } if session == self.session => {
                self.remote_closed = true;
                self.remote_eof = true;
                RoutedEvent::Close
            }
            SessionEvent::RequestSucceeded { session } if session == self.session => {
                RoutedEvent::RequestSucceeded
            }
            SessionEvent::RequestFailed { session } if session == self.session => {
                RoutedEvent::RequestFailed
            }
            SessionEvent::WindowAdjusted { session, .. } if session == self.session => {
                RoutedEvent::Other
            }
            SessionEvent::ExitStatus { session, status } if session == self.session => {
                RoutedEvent::Termination(SessionTermination::ExitStatus(status))
            }
            SessionEvent::ExitSignal {
                session,
                signal_name,
                core_dumped,
                error_message,
                language,
            } if session == self.session => {
                let signal = ExitSignal::new(&signal_name, core_dumped, &error_message, &language)
                    .map_err(ClientError::from)?;
                RoutedEvent::Termination(SessionTermination::ExitSignal(signal))
            }
            _ => return Ok(None),
        };
        Ok(Some(routed))
    }
}

#[derive(Debug)]
struct EarlyChunk {
    data_type_code: u32,
    data: Vec<u8>,
}

enum RoutedEvent {
    Data { data_type_code: u32, data: Vec<u8> },
    Eof,
    Close,
    RequestSucceeded,
    RequestFailed,
    Termination(SessionTermination),
    Other,
}

/// Owns the channel and closes it on drop unless [`Guard::finish`] already ran.
struct Guard<'a, T: ChannelTransport> {
    sessions: &'a mut ClientSessions<T>,
    state: SessionState,
    finished: bool,
}

impl<T: ChannelTransport> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

impl<T: ChannelTransport> Guard<'_, T> {
    fn finish(&mut self) -> Result<(), ClientError> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        finish_session(self.sessions, &mut self.state)
    }
}

/// Reads one event for this session, buffering nothing.
fn next_event<T: ChannelTransport>(
    sessions: &mut ClientSessions<T>,
    state: &mut SessionState,
) -> Result<RoutedEvent, ClientError> {
    let event = sessions.dispatch_one()?;
    state
        .apply(event)?
        .ok_or_else(|| SessionError::UnexpectedMessage.into())
}

/// Sends local `EOF` once, if the channel is still in a state that allows it.
///
/// A channel that already sent `EOF`, already sent `CLOSE`, or already
/// received the peer `CLOSE` (or failed) is left alone; the close handshake
/// in [`finish_session`] applies the same rule.
fn send_local_eof<T: ChannelTransport>(
    sessions: &mut ClientSessions<T>,
    state: &mut SessionState,
) -> Result<(), ClientError> {
    if state.local_eof || state.local_closed || state.remote_closed {
        return Ok(());
    }
    let sendable = sessions
        .connection()
        .channel(state.session)
        .is_some_and(|channel| {
            !channel.failed() && !channel.local_close_sent() && !channel.remote_close_received()
        });
    if sendable {
        sessions.send_eof(state.session)?;
        state.local_eof = true;
    }
    Ok(())
}

/// Waits for the request reply, ignoring legitimate intervening traffic such
/// as `WINDOW_ADJUST`.
///
/// Early output data is handled per path. With an `exec` sink, each chunk is
/// delivered to the sink as it arrives — a buffered sink refuses chunks past
/// its [`ExecOptions`] cap and a streaming sink writes them straight out —
/// and window credit is granted only after that delivery succeeds, so an
/// over-limit chunk fails closed with no credit. Without a sink (the
/// `SessionStream` setups), chunks are buffered in `state.early` under the
/// [`MAX_EARLY_BUFFER_BYTES`] byte cap and the
/// [`MAX_EARLY_BUFFER_PACKETS`] entry cap — the entry cap is what stops a
/// flood of empty or tiny chunks growing the queue past the byte cap — and
/// likewise earn no credit here; the stream grants credit when it later
/// consumes them.
fn await_request_reply<T: ChannelTransport>(
    sessions: &mut ClientSessions<T>,
    state: &mut SessionState,
    mut sink: Option<&mut dyn ExecSink>,
) -> Result<(), ClientError> {
    loop {
        match next_event(sessions, state)? {
            RoutedEvent::RequestSucceeded => return Ok(()),
            RoutedEvent::RequestFailed | RoutedEvent::Close => {
                return Err(ClientError::RequestRejected);
            }
            RoutedEvent::Data {
                data_type_code,
                data,
            } => {
                if let Some(sink) = sink.as_deref_mut() {
                    deliver_chunk(sink, data_type_code, &data)?;
                    grant_credit(sessions, state, data.len())?;
                } else {
                    if state.early.len() >= MAX_EARLY_BUFFER_PACKETS {
                        return Err(ClientError::EarlyQueueLimitExceeded {
                            limit: MAX_EARLY_BUFFER_PACKETS,
                        });
                    }
                    let total = state.early_bytes.saturating_add(data.len());
                    if total > MAX_EARLY_BUFFER_BYTES {
                        return Err(ClientError::OutputLimitExceeded {
                            limit: MAX_EARLY_BUFFER_BYTES,
                        });
                    }
                    state.early_bytes = total;
                    state.early.push_back(EarlyChunk {
                        data_type_code,
                        data,
                    });
                }
            }
            RoutedEvent::Termination(reported) => {
                if state.early_termination.is_none() {
                    state.early_termination = Some(reported);
                }
            }
            RoutedEvent::Eof | RoutedEvent::Other => {}
        }
    }
}

fn channel_present<T: ChannelTransport>(sessions: &ClientSessions<T>, session: ChannelId) -> bool {
    sessions.connection().channel(session).is_some()
}

/// Completes the `EOF`/`CLOSE` handshake for one channel.
///
/// `WINDOW_ADJUST` is only sent while the channel is still open: once the local
/// `CLOSE` has gone out, granting credit is invalid and the bytes are simply
/// discarded. A remote `CLOSE` already received is not awaited.
fn finish_session<T: ChannelTransport>(
    sessions: &mut ClientSessions<T>,
    state: &mut SessionState,
) -> Result<(), ClientError> {
    send_local_eof(sessions, state)?;
    if !state.local_closed {
        match sessions.send_close(state.session) {
            Ok(())
            | Err(SessionError::Channel(
                ChannelError::UnknownChannel | ChannelError::ClosedChannel(_),
            )) => state.local_closed = true,
            Err(error) => return Err(error.into()),
        }
    }
    while !state.remote_closed {
        if !channel_present(sessions, state.session) {
            state.remote_closed = true;
            break;
        }
        match next_event(sessions, state)? {
            RoutedEvent::Data { .. }
            | RoutedEvent::Eof
            | RoutedEvent::Close
            | RoutedEvent::Termination(_)
            | RoutedEvent::RequestSucceeded
            | RoutedEvent::RequestFailed
            | RoutedEvent::Other => {}
        }
    }
    Ok(())
}

fn grant_credit<T: ChannelTransport>(
    sessions: &mut ClientSessions<T>,
    state: &mut SessionState,
    bytes: usize,
) -> Result<(), ClientError> {
    if bytes == 0 || state.local_closed || state.remote_closed {
        return Ok(());
    }
    let credit = u32::try_from(bytes).map_err(|_| SessionError::InvalidRequest)?;
    sessions.increase_local_window(state.session, credit)?;
    Ok(())
}

fn open_guard<T: ChannelTransport>(
    sessions: &mut ClientSessions<T>,
) -> Result<Guard<'_, T>, ClientError> {
    let session = sessions.open_session()?;
    match sessions.dispatch_one()? {
        SessionEvent::Opened { session: opened } if opened == session => {}
        SessionEvent::OpenRejected {
            session: rejected, ..
        } if rejected.is_none() || rejected == Some(session) => {
            return Err(ClientError::RequestRejected);
        }
        _ => return Err(SessionError::UnexpectedMessage.into()),
    }
    Ok(Guard {
        sessions,
        state: SessionState::new(session),
        finished: false,
    })
}

/// A sink for command output chunks.
trait ExecSink {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), ClientError>;
    fn write_stderr(&mut self, data: &[u8]) -> Result<(), ClientError>;
}

fn deliver_chunk(
    sink: &mut dyn ExecSink,
    data_type_code: u32,
    data: &[u8],
) -> Result<(), ClientError> {
    if data_type_code == STDERR_EXTENDED_DATA_CODE {
        sink.write_stderr(data)
    } else {
        sink.write_stdout(data)
    }
}

struct BufferedSink {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    limit: usize,
}

impl BufferedSink {
    const fn new(limit: usize) -> Self {
        Self {
            stdout: Vec::new(),
            stderr: Vec::new(),
            limit,
        }
    }

    fn admit(&self, added: usize) -> Result<(), ClientError> {
        let total = self
            .stdout
            .len()
            .saturating_add(self.stderr.len())
            .saturating_add(added);
        if total > self.limit {
            Err(ClientError::OutputLimitExceeded { limit: self.limit })
        } else {
            Ok(())
        }
    }
}

impl ExecSink for BufferedSink {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.admit(data.len())?;
        self.stdout.extend_from_slice(data);
        Ok(())
    }

    fn write_stderr(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.admit(data.len())?;
        self.stderr.extend_from_slice(data);
        Ok(())
    }
}

struct StreamingSink<'sink, O: Write, E: Write> {
    stdout: &'sink mut O,
    stderr: &'sink mut E,
}

impl<O: Write, E: Write> ExecSink for StreamingSink<'_, O, E> {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.stdout.write_all(data)?;
        Ok(())
    }

    fn write_stderr(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.stderr.write_all(data)?;
        Ok(())
    }
}

fn scp_upload<S: Read + Write>(
    stream: &mut S,
    path: &[u8],
    data: &[u8],
    progress: &impl Fn(u64),
) -> Result<(), ScpError> {
    scp::upload(stream, path, data, None)?;
    progress(u64::try_from(data.len()).unwrap_or(u64::MAX));
    Ok(())
}

fn scp_download<S: Read + Write>(
    stream: &mut S,
    progress: &impl Fn(u64),
) -> Result<Vec<u8>, ScpError> {
    let file: ScpFile = scp::download(stream)?;
    progress(u64::try_from(file.data.len()).unwrap_or(u64::MAX));
    Ok(file.data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Writer;
    use crate::channel::{
        ChannelTransportError, INITIAL_CHANNEL_WINDOW, MAX_CHANNEL_PACKET_SIZE,
        SSH_MSG_CHANNEL_CLOSE, SSH_MSG_CHANNEL_DATA, SSH_MSG_CHANNEL_EOF,
        SSH_MSG_CHANNEL_EXTENDED_DATA, SSH_MSG_CHANNEL_FAILURE, SSH_MSG_CHANNEL_OPEN,
        SSH_MSG_CHANNEL_OPEN_CONFIRMATION, SSH_MSG_CHANNEL_REQUEST, SSH_MSG_CHANNEL_SUCCESS,
        SSH_MSG_CHANNEL_WINDOW_ADJUST,
    };
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn start(message: u8, channel: u32) -> Writer {
        let mut writer = Writer::new();
        writer.write_byte(message);
        writer.write_uint32(channel);
        writer
    }

    fn opened(channel: u32, remote: u32) -> Vec<u8> {
        let mut writer = start(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, channel);
        writer.write_uint32(remote);
        writer.write_uint32(INITIAL_CHANNEL_WINDOW);
        writer.write_uint32(MAX_CHANNEL_PACKET_SIZE);
        writer.into_bytes()
    }

    fn adjust(channel: u32, available: u32) -> Vec<u8> {
        let mut writer = start(SSH_MSG_CHANNEL_WINDOW_ADJUST, channel);
        writer.write_uint32(available);
        writer.into_bytes()
    }

    fn success(channel: u32) -> Vec<u8> {
        start(SSH_MSG_CHANNEL_SUCCESS, channel).into_bytes()
    }

    fn failure(channel: u32) -> Vec<u8> {
        start(SSH_MSG_CHANNEL_FAILURE, channel).into_bytes()
    }

    fn eof(channel: u32) -> Vec<u8> {
        start(SSH_MSG_CHANNEL_EOF, channel).into_bytes()
    }

    fn close(channel: u32) -> Vec<u8> {
        start(SSH_MSG_CHANNEL_CLOSE, channel).into_bytes()
    }

    fn data(channel: u32, bytes: &[u8]) -> Vec<u8> {
        let mut writer = start(SSH_MSG_CHANNEL_DATA, channel);
        writer.write_string(bytes).expect("channel data");
        writer.into_bytes()
    }

    fn extended(channel: u32, data_type_code: u32, bytes: &[u8]) -> Vec<u8> {
        let mut writer = start(SSH_MSG_CHANNEL_EXTENDED_DATA, channel);
        writer.write_uint32(data_type_code);
        writer.write_string(bytes).expect("channel extended data");
        writer.into_bytes()
    }

    fn request(channel: u32, name: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut writer = start(SSH_MSG_CHANNEL_REQUEST, channel);
        writer.write_string(name).expect("request name");
        writer.write_boolean(false);
        let mut packet = writer.into_bytes();
        packet.extend_from_slice(payload);
        packet
    }

    fn exit_status(channel: u32, status: u32) -> Vec<u8> {
        request(channel, b"exit-status", &status.to_be_bytes())
    }

    fn exit_signal(channel: u32, name: &[u8]) -> Vec<u8> {
        let mut body = Writer::new();
        body.write_string(name).expect("signal name");
        body.write_boolean(false);
        body.write_string(b"").expect("empty message");
        body.write_string(b"").expect("empty language");
        request(channel, b"exit-signal", body.as_bytes())
    }

    fn sftp_version() -> Vec<u8> {
        // SFTP packet: uint32 length, byte SSH_FXP_VERSION, uint32 version 3.
        data(0, &[0, 0, 0, 5, 2, 0, 0, 0, 3])
    }

    struct Peer {
        incoming: VecDeque<Vec<u8>>,
        outgoing: Vec<Vec<u8>>,
    }

    impl Peer {
        fn new(packets: impl IntoIterator<Item = Vec<u8>>) -> Self {
            Self {
                incoming: packets.into_iter().collect(),
                outgoing: Vec::new(),
            }
        }

        fn sent_opcodes(&self) -> Vec<u8> {
            self.outgoing
                .iter()
                .filter_map(|packet| packet.first().copied())
                .collect()
        }
    }

    impl ChannelTransport for Peer {
        fn read_channel_payload(&mut self) -> Result<Vec<u8>, ChannelTransportError> {
            self.incoming
                .pop_front()
                .ok_or(ChannelTransportError::closed())
        }

        fn write_channel_payload(&mut self, payload: &[u8]) -> Result<(), ChannelTransportError> {
            self.outgoing.push(payload.to_vec());
            Ok(())
        }
    }

    /// A `cat`-style peer: it answers the `exec` request with success, then
    /// refuses to produce any output until the client sends local `EOF`.
    /// A client that waits for output before sending `EOF` deadlocks against
    /// this peer (its reads fail closed instead of hanging the test).
    struct CatPeer {
        outgoing: Vec<Vec<u8>>,
        stage: usize,
        channel: u32,
    }

    impl CatPeer {
        fn new() -> Self {
            Self {
                outgoing: Vec::new(),
                stage: 0,
                channel: 0,
            }
        }

        fn sent_opcodes(&self) -> Vec<u8> {
            self.outgoing
                .iter()
                .filter_map(|packet| packet.first().copied())
                .collect()
        }

        fn saw_eof(&self) -> bool {
            self.outgoing
                .iter()
                .any(|packet| packet.first() == Some(&SSH_MSG_CHANNEL_EOF))
        }
    }

    impl ChannelTransport for CatPeer {
        fn read_channel_payload(&mut self) -> Result<Vec<u8>, ChannelTransportError> {
            let closed = ChannelTransportError::closed;
            match self.stage {
                0 => {
                    let open = self
                        .outgoing
                        .iter()
                        .find(|packet| packet.first() == Some(&SSH_MSG_CHANNEL_OPEN))
                        .ok_or_else(closed)?;
                    // OPEN payload: opcode, channel-type string, sender channel.
                    let name_length = u32::from_be_bytes(
                        open.get(1..5)
                            .ok_or_else(closed)?
                            .try_into()
                            .map_err(|_| closed())?,
                    ) as usize;
                    let sender = 5usize.saturating_add(name_length);
                    let channel: [u8; 4] = open
                        .get(sender..sender.saturating_add(4))
                        .ok_or_else(closed)?
                        .try_into()
                        .map_err(|_| closed())?;
                    self.channel = u32::from_be_bytes(channel);
                    self.stage = 1;
                    Ok(opened(self.channel, 42))
                }
                1 => {
                    self.stage = 2;
                    Ok(success(self.channel))
                }
                2 => {
                    if !self.saw_eof() {
                        return Err(ChannelTransportError::closed());
                    }
                    self.stage = 3;
                    Ok(data(self.channel, b"cat-out"))
                }
                3 => {
                    self.stage = 4;
                    Ok(exit_status(self.channel, 0))
                }
                4 => {
                    self.stage = 5;
                    Ok(eof(self.channel))
                }
                5 => {
                    self.stage = 6;
                    Ok(close(self.channel))
                }
                _ => Err(ChannelTransportError::closed()),
            }
        }

        fn write_channel_payload(&mut self, payload: &[u8]) -> Result<(), ChannelTransportError> {
            self.outgoing.push(payload.to_vec());
            Ok(())
        }
    }

    fn count_opcode(opcodes: &[u8], opcode: u8) -> usize {
        let mut count = 0;
        for item in opcodes {
            if *item == opcode {
                count += 1;
            }
        }
        count
    }

    fn client(packets: impl IntoIterator<Item = Vec<u8>>) -> SshClient<Peer> {
        SshClient {
            sessions: ClientSessions::new(Peer::new(packets)),
        }
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "neotales-recipes-{}-{unique}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn destination_parsing() -> Result<(), ClientError> {
        assert_eq!(parse_destination("example.org")?, (None, "example.org", 22));
        assert_eq!(
            parse_destination("example.org:2222")?,
            (None, "example.org", 2222)
        );
        assert_eq!(parse_destination("user@host")?, (Some("user"), "host", 22));
        assert_eq!(
            parse_destination("user@host:22")?,
            (Some("user"), "host", 22)
        );
        assert_eq!(
            parse_destination("user@example.org:2222")?,
            (Some("user"), "example.org", 2222)
        );
        assert_eq!(parse_destination("[::1]")?, (None, "::1", 22));
        assert_eq!(parse_destination("[::1]:2222")?, (None, "::1", 2222));
        assert_eq!(
            parse_destination("user@[::1]:2222")?,
            (Some("user"), "::1", 2222)
        );
        for value in [
            "",
            "@host",
            "user@",
            "host@",
            ":22",
            "host:bad",
            "user@host:no",
            "user@host:0",
            "user@::1",
        ] {
            assert!(parse_destination(value).is_err(), "{value}");
        }
        Ok(())
    }

    #[test]
    fn builder_clone_is_independent() {
        let original = SshClient::builder()
            .host("example.org")
            .username("user")
            .port(22)
            .pin(b"key");
        let changed = original.clone().port(2222);
        assert_eq!(original.port, Some(22));
        assert_eq!(changed.port, Some(2222));
        assert_eq!(original.pin, changed.pin);
        assert_eq!(original.host, changed.host);
    }

    #[test]
    fn builder_password_is_redacted_and_clone_appends_independently() {
        let original = SshClient::builder().password("test-secret").agent(true);
        let changed = original.clone().password("other-secret");
        assert_eq!(original.methods.len(), 2);
        assert_eq!(changed.methods.len(), 3);
        assert!(
            matches!(&original.methods[0], AuthChoice::Method(method) if matches!(method.as_ref(), ClientAuthMethod::Password(_)))
        );
        assert!(matches!(&original.methods[1], AuthChoice::Agent));
        assert!(!format!("{changed:?}").contains("secret"));
    }

    #[test]
    fn identity_file_missing_fails() {
        let path = temp_path("missing").join("identity");
        let result = SshClient::builder().identity_file(path);
        assert!(result.is_err());
    }

    #[test]
    fn agent_order_and_explicit_methods_are_preserved() {
        let builder = SshClient::builder()
            .agent(true)
            .password("a")
            .agent(true)
            .method(ClientAuthMethod::None)
            .methods(vec![ClientAuthMethod::password("b")]);
        assert!(matches!(builder.methods[0], AuthChoice::Agent));
        assert!(
            matches!(&builder.methods[1], AuthChoice::Method(method) if matches!(method.as_ref(), ClientAuthMethod::Password(_)))
        );
        assert!(
            matches!(&builder.methods[2], AuthChoice::Method(method) if matches!(method.as_ref(), ClientAuthMethod::None))
        );
        assert_eq!(builder.methods.len(), 4);
        assert_eq!(builder.agent(false).methods.len(), 3);
    }

    fn spawn_pinned_server(
        host_signer: crate::hostkey::Ed25519Signer,
        user_key: Vec<u8>,
    ) -> Result<(u16, std::thread::JoinHandle<Result<(), String>>), ClientError> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let server = std::thread::spawn(move || -> Result<(), String> {
            let run = || -> Result<(), ClientError> {
                let (stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                let mut transport = crate::ServerConfig::new(host_signer)
                    .accept(stream)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                let policy = crate::ServerAuthPolicy::new(4)?.with_authorized_key(&user_key)?;
                crate::authenticate_server(&mut transport, &policy)?;
                Ok(())
            };
            run().map_err(|error| error.to_string())
        });
        Ok((port, server))
    }

    #[test]
    fn pinned_builder_authenticates_public_key() -> Result<(), ClientError> {
        let _serial = crate::test_serial::port_and_spawn();
        let host_signer = crate::hostkey::Ed25519Signer::from_seed(&mut [7; 32]);
        let pin = host_signer.public_key().to_blob()?;
        let user_signer = crate::hostkey::Ed25519Signer::from_seed(&mut [8; 32]);
        let user_key = user_signer.public_key().to_blob()?;
        let (port, server) = spawn_pinned_server(host_signer, user_key)?;
        let method =
            ClientAuthMethod::public_key(crate::auth::PublicKeySigner::Ed25519(user_signer));
        let client = SshClient::builder()
            .host("127.0.0.1")
            .port(port)
            .username("user")
            .methods(vec![method])
            .pin(pin)
            .connect_timeout(Duration::from_secs(5))
            .io_timeout(Duration::from_secs(5))
            .build();
        assert!(client.is_ok(), "{client:?}");
        assert_eq!(
            server
                .join()
                .map_err(|_| io::Error::other("server panicked"))?,
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn connect_stream_authenticates_over_a_caller_stream() -> Result<(), ClientError> {
        let _serial = crate::test_serial::port_and_spawn();
        let host_signer = crate::hostkey::Ed25519Signer::from_seed(&mut [9; 32]);
        let pin = host_signer.public_key().to_blob()?;
        let user_signer = crate::hostkey::Ed25519Signer::from_seed(&mut [10; 32]);
        let user_key = user_signer.public_key().to_blob()?;
        let (port, server) = spawn_pinned_server(host_signer, user_key)?;
        let method =
            ClientAuthMethod::public_key(crate::auth::PublicKeySigner::Ed25519(user_signer));
        let stream = TcpStream::connect(("127.0.0.1", port))?;
        let client = SshClient::builder()
            .host("127.0.0.1")
            .port(port)
            .username("user")
            .methods(vec![method])
            .pin(pin)
            .connect_stream(stream);
        assert!(client.is_ok(), "{client:?}");
        assert_eq!(
            server
                .join()
                .map_err(|_| io::Error::other("server panicked"))?,
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn zero_timeouts_are_rejected_before_dialing() {
        for builder in [
            SshClient::builder()
                .host("127.0.0.1")
                .username("user")
                .method(ClientAuthMethod::None)
                .known_hosts("")
                .connect_timeout(Duration::ZERO),
            SshClient::builder()
                .host("127.0.0.1")
                .username("user")
                .method(ClientAuthMethod::None)
                .known_hosts("")
                .read_timeout(Duration::ZERO),
            SshClient::builder()
                .host("127.0.0.1")
                .username("user")
                .method(ClientAuthMethod::None)
                .known_hosts("")
                .io_timeout(Duration::ZERO),
        ] {
            let error = builder.build().unwrap_err();
            assert!(
                matches!(error, ClientError::InvalidInput(message) if message.contains("timeout")),
                "{error:?}"
            );
        }
    }

    #[test]
    fn oversized_identity_file_is_rejected() -> Result<(), ClientError> {
        let path = temp_path("identity");
        let oversized = vec![b'k'; DEFAULT_MAX_IDENTITY_FILE_BYTES + 1];
        std::fs::write(&path, &oversized)?;
        let result = SshClient::builder().identity_file(&path);
        std::fs::remove_file(&path)?;
        assert!(
            matches!(result, Err(ClientError::InvalidInput(message)) if message.contains("identity")),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn oversized_known_hosts_file_is_rejected() -> Result<(), ClientError> {
        let path = temp_path("known_hosts");
        let oversized = vec![b'#'; DEFAULT_MAX_KNOWN_HOSTS_BYTES + 1];
        std::fs::write(&path, &oversized)?;
        let result = SshClient::builder()
            .host("127.0.0.1")
            .username("user")
            .method(ClientAuthMethod::None)
            .known_hosts_path(&path)
            .build();
        std::fs::remove_file(&path)?;
        assert!(
            matches!(result, Err(ClientError::InvalidInput(message)) if message.contains("known_hosts")),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn builder_debug_redacts_credentials() {
        let builder = SshClient::builder()
            .host("example.org")
            .username("deploy")
            .password("super-secret-value");
        let debug = format!("{builder:?}");
        assert!(!debug.contains("super-secret-value"), "{debug}");
        assert!(debug.contains("method_count"));
    }

    #[test]
    fn client_error_is_send_sync_and_exposes_sources() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<ClientError>();
        let session = ClientError::Session(SessionError::UnexpectedMessage);
        assert!(std::error::Error::source(&session).is_some());
        let io = ClientError::Io(io::Error::other("context"));
        assert!(std::error::Error::source(&io).is_some());
        let rendered = ClientError::RequestRejected.to_string();
        assert_ne!(rendered, "");
        assert!(std::error::Error::source(&ClientError::Timeout).is_none());
    }

    #[test]
    fn exec_returns_stdout_stderr_and_status() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([
            opened(0, 42),
            success(0),
            data(0, b"out"),
            extended(0, 1, b"err"),
            exit_status(0, 7),
            eof(0),
            close(0),
        ]);
        let output = client.exec(b"cmd")?;
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
        assert_eq!(output.exit_status(), Some(7));
        assert!(output.exit_signal().is_none());
        assert!(!output.success());
        let peer = client.sessions.into_inner();
        assert_eq!(
            peer.sent_opcodes().last().copied(),
            Some(SSH_MSG_CHANNEL_CLOSE)
        );
        Ok(())
    }

    #[test]
    fn exec_collects_output_that_arrives_after_exit_status()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([
            opened(0, 42),
            success(0),
            data(0, b"early"),
            exit_status(0, 3),
            data(0, b"late-out"),
            extended(0, 1, b"late-err"),
            eof(0),
            close(0),
        ]);
        let output = client.exec(b"cmd")?;
        assert_eq!(output.stdout, b"earlylate-out");
        assert_eq!(output.stderr, b"late-err");
        assert_eq!(output.exit_status(), Some(3));
        Ok(())
    }

    #[test]
    fn exec_reports_an_exit_signal() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([
            opened(0, 42),
            success(0),
            data(0, b"partial"),
            exit_signal(0, b"TERM"),
            eof(0),
            close(0),
        ]);
        let output = client.exec(b"cmd")?;
        assert_eq!(output.stdout, b"partial");
        assert_eq!(output.exit_status(), None);
        assert_eq!(
            output.exit_signal().map(ExitSignal::signal_name),
            Some(&b"TERM"[..])
        );
        assert!(!output.success());
        Ok(())
    }

    #[test]
    fn exec_fails_closed_when_the_output_limit_is_exceeded() {
        let mut client = client([
            opened(0, 42),
            success(0),
            data(0, b"abcd"),
            eof(0),
            close(0),
        ]);
        let error = client
            .exec_with_options(b"cmd", ExecOptions::new().with_max_output_bytes(2))
            .unwrap_err();
        assert!(
            matches!(error, ClientError::OutputLimitExceeded { limit: 2 }),
            "{error:?}"
        );
        assert_eq!(client.sessions.connection().channel_count(), 0);
    }

    #[test]
    fn exec_streaming_writes_both_sinks() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([
            opened(0, 42),
            success(0),
            data(0, b"out-1"),
            extended(0, 1, b"err-1"),
            data(0, b"out-2"),
            exit_status(0, 0),
            eof(0),
            close(0),
        ]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let termination = client.exec_streaming(b"cmd", &mut stdout, &mut stderr)?;
        assert_eq!(stdout, b"out-1out-2");
        assert_eq!(stderr, b"err-1");
        assert_eq!(termination, Some(SessionTermination::ExitStatus(0)));
        Ok(())
    }

    #[test]
    fn exec_sends_eof_immediately_after_success_for_stdin_reading_command()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut client = SshClient {
            sessions: ClientSessions::new(CatPeer::new()),
        };
        let output = client.exec(b"cat")?;
        assert_eq!(output.stdout, b"cat-out");
        assert_eq!(output.exit_status(), Some(0));
        let peer = client.sessions.into_inner();
        // EOF is the first thing written after the request succeeds: the
        // `cat` peer produced output only because it arrived.
        assert_eq!(
            peer.sent_opcodes(),
            [
                SSH_MSG_CHANNEL_OPEN,
                SSH_MSG_CHANNEL_REQUEST,
                SSH_MSG_CHANNEL_EOF,
                SSH_MSG_CHANNEL_WINDOW_ADJUST,
                SSH_MSG_CHANNEL_CLOSE,
            ]
        );
        Ok(())
    }

    #[test]
    fn exec_streaming_sends_eof_immediately_after_success_for_stdin_reading_command()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut client = SshClient {
            sessions: ClientSessions::new(CatPeer::new()),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let termination = client.exec_streaming(b"cat", &mut stdout, &mut stderr)?;
        assert_eq!(stdout, b"cat-out");
        assert_eq!(stderr, b"");
        assert_eq!(termination, Some(SessionTermination::ExitStatus(0)));
        let peer = client.sessions.into_inner();
        assert_eq!(
            peer.sent_opcodes(),
            [
                SSH_MSG_CHANNEL_OPEN,
                SSH_MSG_CHANNEL_REQUEST,
                SSH_MSG_CHANNEL_EOF,
                SSH_MSG_CHANNEL_WINDOW_ADJUST,
                SSH_MSG_CHANNEL_CLOSE,
            ]
        );
        Ok(())
    }

    #[test]
    fn oversized_early_output_before_success_fails_closed_without_credit() {
        // One early chunk already over the cap: no window credit at all.
        let mut single = client([
            opened(0, 42),
            data(0, b"abcd"),
            success(0),
            eof(0),
            close(0),
        ]);
        let error = single
            .exec_with_options(b"cmd", ExecOptions::new().with_max_output_bytes(2))
            .unwrap_err();
        assert!(
            matches!(error, ClientError::OutputLimitExceeded { limit: 2 }),
            "{error:?}"
        );
        assert_eq!(single.sessions.connection().channel_count(), 0);
        let peer = single.sessions.into_inner();
        assert!(
            !peer.sent_opcodes().contains(&SSH_MSG_CHANNEL_WINDOW_ADJUST),
            "credit was granted for output over the limit: {:?}",
            peer.sent_opcodes()
        );

        // Cumulative: the first early chunk fits and earns credit, the chunk
        // that crosses the cap does not.
        let mut cumulative = client([
            opened(0, 42),
            data(0, b"ab"),
            data(0, b"cde"),
            success(0),
            eof(0),
            close(0),
        ]);
        let error = cumulative
            .exec_with_options(b"cmd", ExecOptions::new().with_max_output_bytes(4))
            .unwrap_err();
        assert!(
            matches!(error, ClientError::OutputLimitExceeded { limit: 4 }),
            "{error:?}"
        );
        let peer = cumulative.sessions.into_inner();
        let adjusts = count_opcode(&peer.sent_opcodes(), SSH_MSG_CHANNEL_WINDOW_ADJUST);
        assert_eq!(adjusts, 1, "only the in-limit chunk may earn credit");
    }

    #[test]
    fn exec_streaming_streams_early_output_before_success() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut client = client([
            opened(0, 42),
            data(0, b"early-out"),
            extended(0, 1, b"early-err"),
            success(0),
            data(0, b"late"),
            exit_status(0, 0),
            eof(0),
            close(0),
        ]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let termination = client.exec_streaming(b"cmd", &mut stdout, &mut stderr)?;
        assert_eq!(stdout, b"early-outlate");
        assert_eq!(stderr, b"early-err");
        assert_eq!(termination, Some(SessionTermination::ExitStatus(0)));
        let peer = client.sessions.into_inner();
        // Credit for both early chunks went out during setup — before the
        // success was consumed, hence before the local EOF that follows it.
        assert_eq!(
            peer.sent_opcodes(),
            [
                SSH_MSG_CHANNEL_OPEN,
                SSH_MSG_CHANNEL_REQUEST,
                SSH_MSG_CHANNEL_WINDOW_ADJUST,
                SSH_MSG_CHANNEL_WINDOW_ADJUST,
                SSH_MSG_CHANNEL_EOF,
                SSH_MSG_CHANNEL_WINDOW_ADJUST,
                SSH_MSG_CHANNEL_CLOSE,
            ]
        );
        Ok(())
    }

    #[test]
    fn session_stream_early_buffer_is_capped_during_setup() {
        let mut sessions =
            ClientSessions::new(Peer::new([opened(0, 42), data(0, b"abcd"), success(0)]));
        let session = sessions.open_session().expect("open session");
        match sessions.dispatch_one().expect("open confirmation") {
            SessionEvent::Opened { session: opened } if opened == session => {}
            _ => panic!("expected open confirmation"),
        }
        let mut state = SessionState::new(session);
        state.early_bytes = MAX_EARLY_BUFFER_BYTES - 2;
        let error = await_request_reply(&mut sessions, &mut state, None).unwrap_err();
        assert!(
            matches!(
                error,
                ClientError::OutputLimitExceeded {
                    limit: MAX_EARLY_BUFFER_BYTES
                }
            ),
            "{error:?}"
        );
        let peer = sessions.into_inner();
        assert!(
            !peer.sent_opcodes().contains(&SSH_MSG_CHANNEL_WINDOW_ADJUST),
            "credit was granted past the early-buffer cap"
        );
    }

    #[test]
    fn session_stream_early_buffer_packet_count_is_capped_during_setup() {
        // One-byte chunks stay far under the byte cap, so only the entry
        // cap can stop the queue growing: the chunk past
        // `MAX_EARLY_BUFFER_PACKETS` fails closed, the queue holds exactly
        // the cap, and no credit was granted for any of it.
        let mut packets = vec![opened(0, 42)];
        for _ in 0..=MAX_EARLY_BUFFER_PACKETS {
            packets.push(data(0, b"x"));
        }
        packets.push(success(0));
        let mut sessions = ClientSessions::new(Peer::new(packets));
        let session = sessions.open_session().expect("open session");
        match sessions.dispatch_one().expect("open confirmation") {
            SessionEvent::Opened { session: opened } if opened == session => {}
            _ => panic!("expected open confirmation"),
        }
        let mut state = SessionState::new(session);
        let error = await_request_reply(&mut sessions, &mut state, None).unwrap_err();
        assert!(
            matches!(
                error,
                ClientError::EarlyQueueLimitExceeded {
                    limit: MAX_EARLY_BUFFER_PACKETS
                }
            ),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("early output packet limit exceeded ({MAX_EARLY_BUFFER_PACKETS} packets)"),
            "a packet-count limit must not be described as a byte limit"
        );
        assert_eq!(state.early.len(), MAX_EARLY_BUFFER_PACKETS);
        let peer = sessions.into_inner();
        assert!(
            !peer.sent_opcodes().contains(&SSH_MSG_CHANNEL_WINDOW_ADJUST),
            "credit was granted past the early-buffer packet cap"
        );
    }

    #[test]
    fn session_stream_stderr_flood_fails_closed_and_poisons()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut packets = vec![opened(0, 42), success(0)];
        for _ in 0..300 {
            packets.push(extended(0, 1, b"x"));
        }
        packets.push(close(0));
        let mut client = client(packets);
        let mut shell = client.shell()?;
        let mut buffer = [0u8; 8];
        let error = shell.read(&mut buffer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .contains("discarded stderr exceeded limit"),
            "{error}"
        );
        // Poisoned: the next read fails the same way without touching the peer.
        let error = shell.read(&mut buffer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(shell);
        let peer = client.sessions.into_inner();
        let adjusts = count_opcode(&peer.sent_opcodes(), SSH_MSG_CHANNEL_WINDOW_ADJUST);
        assert_eq!(
            adjusts, MAX_CONSECUTIVE_DISCARDED_STDERR_PACKETS,
            "credit stopped at the consecutive-stderr cap, got {adjusts}"
        );
        Ok(())
    }

    #[test]
    fn exec_output_debug_reports_lengths_not_payloads() {
        let output = ExecOutput {
            stdout: b"secret-stdout".to_vec(),
            stderr: b"secret-stderr".to_vec(),
            termination: Some(SessionTermination::ExitStatus(0)),
        };
        let debug = format!("{output:?}");
        assert!(!debug.contains("secret-stdout"), "{debug}");
        assert!(!debug.contains("secret-stderr"), "{debug}");
        assert!(debug.contains("stdout_len"));
        assert!(debug.contains("stderr_len"));
        assert!(output.success());
        assert!(output.exit_status().is_some());
    }

    #[test]
    fn session_debug_is_redacted() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([opened(0, 42), success(0), close(0)]);
        let shell = client.shell()?;
        let debug = format!("{shell:?}");
        assert!(debug.contains("SessionStream"));
        assert!(!debug.contains("secret"));
        shell.finish()?;
        Ok(())
    }

    #[test]
    fn shell_reads_writes_and_requests_a_shell() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([opened(0, 42), success(0), data(0, b"$ "), close(0)]);
        let mut shell = client.shell()?;
        let mut buffer = [0u8; 8];
        assert_eq!(shell.read(&mut buffer)?, 2);
        assert_eq!(&buffer[..2], b"$ ");
        shell.write_all(b"ls\n")?;
        drop(shell);
        let peer = client.sessions.into_inner();
        let request = peer
            .outgoing
            .iter()
            .find(|packet| packet.first() == Some(&SSH_MSG_CHANNEL_REQUEST))
            .expect("shell request");
        assert!(request.windows(b"shell".len()).any(|part| part == b"shell"));
        Ok(())
    }

    #[test]
    fn peer_first_close_without_eof_does_not_hang_and_connection_is_reusable()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([
            opened(0, 40),
            success(0),
            data(0, b"x"),
            close(0),
            opened(1, 41),
            success(1),
            data(1, b"y"),
            close(1),
        ]);
        let mut shell = client.shell()?;
        let mut buffer = [0u8; 4];
        assert_eq!(shell.read(&mut buffer)?, 1);
        assert_eq!(&buffer[..1], b"x");
        // The second read consumes the peer CLOSE, which arrives without EOF.
        assert_eq!(shell.read(&mut buffer)?, 0);
        shell.finish()?;
        assert_eq!(client.sessions.connection().channel_count(), 0);
        // The same connection serves another session immediately.
        let output = client.exec(b"next")?;
        assert_eq!(output.stdout, b"y");
        assert_eq!(client.sessions.connection().channel_count(), 0);
        Ok(())
    }

    #[test]
    fn peer_first_close_then_drop_does_not_hang() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([opened(0, 40), success(0), data(0, b"x"), close(0)]);
        let mut shell = client.shell()?;
        let mut buffer = [0u8; 4];
        assert_eq!(shell.read(&mut buffer)?, 1);
        assert_eq!(shell.read(&mut buffer)?, 0);
        drop(shell);
        assert_eq!(client.sessions.connection().channel_count(), 0);
        Ok(())
    }

    #[test]
    fn intervening_window_adjust_before_success_is_accepted()
    -> Result<(), Box<dyn std::error::Error>> {
        // exec
        let mut exec_client = client([
            opened(0, 42),
            adjust(0, 4096),
            success(0),
            data(0, b"ok"),
            exit_status(0, 0),
            eof(0),
            close(0),
        ]);
        assert_eq!(exec_client.exec(b"cmd")?.stdout, b"ok");

        // shell
        let mut shell_client = client([opened(0, 42), adjust(0, 4096), success(0), close(0)]);
        let shell = shell_client.shell()?;
        shell.finish()?;

        // upload
        let mut upload_client = client([
            opened(0, 42),
            adjust(0, 4096),
            success(0),
            data(0, b"\0\0\0"),
            close(0),
        ]);
        upload_client.upload("file", b"abc", |_| {})?;

        // download
        let mut download_client = client([
            opened(0, 42),
            adjust(0, 4096),
            success(0),
            data(0, b"C0644 3 file\nabc\0"),
            close(0),
        ]);
        assert_eq!(download_client.download("file", |_| {})?, b"abc");

        // sftp
        let mut sftp_client = client([
            opened(0, 42),
            adjust(0, 4096),
            success(0),
            sftp_version(),
            close(0),
        ]);
        let sftp = sftp_client.sftp()?;
        drop(sftp);
        Ok(())
    }

    #[test]
    fn repeating_rejected_setup_never_leaks_channels() -> Result<(), Box<dyn std::error::Error>> {
        struct RejectingPeer {
            outgoing: Vec<Vec<u8>>,
            served: usize,
            channel: u32,
        }

        impl ChannelTransport for RejectingPeer {
            fn read_channel_payload(&mut self) -> Result<Vec<u8>, ChannelTransportError> {
                let closed = ChannelTransportError::closed;
                match self.served % 3 {
                    0 => {
                        let open = self
                            .outgoing
                            .iter()
                            .rev()
                            .find(|packet| packet.first() == Some(&SSH_MSG_CHANNEL_OPEN))
                            .ok_or_else(closed)?;
                        // OPEN payload: opcode, channel-type string, sender channel.
                        let name_length =
                            u32::from_be_bytes(open[1..5].try_into().map_err(|_| closed())?)
                                as usize;
                        let sender = 5usize.saturating_add(name_length);
                        let channel: [u8; 4] = open
                            .get(sender..sender.saturating_add(4))
                            .ok_or_else(closed)?
                            .try_into()
                            .map_err(|_| closed())?;
                        self.channel = u32::from_be_bytes(channel);
                        self.served += 1;
                        Ok(opened(self.channel, 42))
                    }
                    1 => {
                        self.served += 1;
                        Ok(failure(self.channel))
                    }
                    _ => {
                        self.served += 1;
                        Ok(close(self.channel))
                    }
                }
            }

            fn write_channel_payload(
                &mut self,
                payload: &[u8],
            ) -> Result<(), ChannelTransportError> {
                self.outgoing.push(payload.to_vec());
                Ok(())
            }
        }

        let attempts = crate::channel::MAX_CHANNELS_PER_CONNECTION + 10;
        let mut client = SshClient {
            sessions: ClientSessions::new(RejectingPeer {
                outgoing: Vec::new(),
                served: 0,
                channel: 0,
            }),
        };
        for _ in 0..attempts {
            match client.shell() {
                Err(ClientError::RequestRejected) => {}
                Err(error) => return Err(error.into()),
                Ok(_) => panic!("server accepted a rejected request"),
            }
            assert_eq!(client.sessions.connection().channel_count(), 0);
        }
        Ok(())
    }

    #[test]
    fn finish_surfaces_transport_failure() -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([opened(0, 42), success(0)]);
        let stream = client.shell()?;
        let error = stream.finish().unwrap_err();
        assert!(
            matches!(
                error,
                ClientError::Session(SessionError::Channel(ChannelError::Transport(_)))
            ),
            "{error:?}"
        );
        Ok(())
    }

    #[test]
    fn finish_does_not_grant_window_credit_after_local_close()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut client = client([opened(0, 42), success(0), data(0, b"late"), close(0)]);
        let stream = client.shell()?;
        stream.finish()?;
        let peer = client.sessions.into_inner();
        assert!(
            peer.sent_opcodes()
                .iter()
                .all(|opcode| *opcode != SSH_MSG_CHANNEL_WINDOW_ADJUST),
            "window credit was granted after the local CLOSE: {:?}",
            peer.sent_opcodes()
        );
        Ok(())
    }

    #[test]
    fn scp_round_trip_reports_payload_progress() -> Result<(), Box<dyn std::error::Error>> {
        let counts = RefCell::new(Vec::new());
        let mut upload = client([opened(0, 42), success(0), data(0, b"\0\0\0"), close(0)]);
        upload.upload("file", b"abc", |count| counts.borrow_mut().push(count))?;
        let peer = upload.sessions.into_inner();
        let wire = peer.outgoing.concat();
        assert!(
            wire.windows(b"C0644 3 file\n".len())
                .any(|part| part == b"C0644 3 file\n")
        );
        assert!(wire.windows(3).any(|part| part == b"abc"));
        let mut download = client([
            opened(0, 42),
            success(0),
            data(0, b"C0644 3 file\nabc\0"),
            close(0),
        ]);
        assert_eq!(
            download.download("file", |count| counts.borrow_mut().push(count))?,
            b"abc"
        );
        assert_eq!(*counts.borrow(), [3, 3]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn current_user_defaults() -> Result<(), ClientError> {
        const CHILD: &str = "NEOTALES_SSH_USER_TEST_CHILD";
        if let Ok(expected) = std::env::var(CHILD) {
            if expected == "missing" {
                assert!(
                    default_username()
                        .unwrap_err()
                        .to_string()
                        .contains("username unavailable")
                );
            } else {
                assert_eq!(default_username()?, expected);
            }
            return Ok(());
        }
        let _serial = crate::test_serial::port_and_spawn();
        for (user, logname, expected) in [
            ("first", "second", "first"),
            ("", "second", "second"),
            ("", "", "missing"),
        ] {
            let status = std::process::Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg("recipes_impl::tests::current_user_defaults")
                .env("USER", user)
                .env("LOGNAME", logname)
                .env(CHILD, expected)
                .status()?;
            assert!(status.success());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn string_open_without_agent_does_not_dial() -> Result<(), ClientError> {
        const CHILD: &str = "NEOTALES_SSH_NO_AGENT_CHILD";
        if let Some(port) = std::env::var_os(CHILD) {
            let error =
                SshClient::open(&format!("127.0.0.1:{}", port.to_string_lossy())).unwrap_err();
            assert!(error.to_string().contains("agent unavailable"), "{error}");
            return Ok(());
        }
        let _serial = crate::test_serial::port_and_spawn();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg("recipes_impl::tests::string_open_without_agent_does_not_dial")
            .env_remove("SSH_AUTH_SOCK")
            .env("USER", "test-user")
            .env(CHILD, listener.local_addr()?.port().to_string())
            .status()?;
        assert!(status.success());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    fn owned_client_rejects_empty_auth_before_dial() {
        assert!(SshClient::open_pinned("invalid.invalid", None, "user", &[], b"").is_err());
    }
}
