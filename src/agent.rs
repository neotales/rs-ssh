//! A bounded client for the OpenSSH agent identity and signing protocol.
//!
//! This module supports identity enumeration, signing and key-management
//! requests. `agent_server::AgentServer` is the optional in-process keyring.
//! No connector creates a timeout thread.
//! [`socket_path_from_env`] reads an explicit environment map for
//! `SSH_AUTH_SOCK`; nothing in this module reads the process environment.
//! Unix socket connections created by [`connect_unix`] apply [`DEFAULT_TIMEOUT`]
//! to the stream, while callers that supply another [`Read`] + [`Write`]
//! transport remain responsible for its I/O policy. `connect_pipe` opens only
//! a caller-supplied local Windows pipe path, without discovery or environment.
//! Every request frame is flushed before its response is read, so a buffered
//! transport delivers the request rather than leaving it in its buffer.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

use neotales_ssh::{Error as WireError, Reader, Writer};

/// The largest accepted or emitted OpenSSH agent frame body, in bytes.
///
/// A frame body contains the message type and payload, but not its four-byte
/// length prefix.
pub const MAX_FRAME_SIZE: usize = 1_048_576;

/// The read and write timeout applied by [`connect_unix`].
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Message number for a generic agent failure response.
pub const SSH_AGENT_FAILURE: u8 = 5;
/// Message number for a request to enumerate available identities.
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// Message number for an identity-enumeration response.
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
/// Message number for a request to sign raw data.
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
/// Message number for a signature response.
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
/// Signature flag requesting RSA with SHA-256.
pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
/// Signature flag requesting RSA with SHA-512.
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;

/// An identity advertised by an SSH agent.
///
/// Both fields retain their wire representation. In particular, `comment` is
/// raw bytes and is not required to be UTF-8.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentIdentity {
    /// The SSH public-key blob identifying the key.
    pub key_blob: Vec<u8>,
    /// The caller-supplied comment associated with the key.
    pub comment: Vec<u8>,
}

impl AgentIdentity {
    /// Returns the SSH public-key blob.
    #[must_use]
    pub fn key_blob(&self) -> &[u8] {
        &self.key_blob
    }

    /// Returns the raw identity comment.
    #[must_use]
    pub fn comment(&self) -> &[u8] {
        &self.comment
    }
}

/// An error produced while talking to an SSH agent.
///
/// Protocol and framing errors contain no wire payload. The generic client
/// performs no timing operation of its own; timeout failures therefore appear
/// as [`AgentError::Io`] from the caller's transport.
#[derive(Debug)]
#[non_exhaustive]
pub enum AgentError {
    /// The underlying transport returned an I/O error.
    Io(io::Error),
    /// An SSH string or integer was malformed.
    Wire(WireError),
    /// A frame or complete response message was structurally invalid.
    InvalidFrame,
    /// A frame exceeded [`MAX_FRAME_SIZE`].
    FrameTooLarge,
    /// The agent returned a message other than the expected response.
    UnexpectedMessage(u8),
    /// The agent returned `SSH_AGENT_FAILURE`.
    AgentFailure,
    /// The default signing path does not support the key's algorithm.
    UnsupportedKey,
    /// The requested agent connector is unavailable on this platform.
    UnsupportedPlatform,
}

impl fmt::Display for AgentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(_) => formatter.write_str("SSH agent transport failed"),
            Self::Wire(error) => write!(formatter, "SSH agent wire error: {error}"),
            Self::InvalidFrame => formatter.write_str("SSH agent frame is malformed"),
            Self::FrameTooLarge => formatter.write_str("SSH agent frame exceeds the size limit"),
            Self::UnexpectedMessage(message) => {
                write!(formatter, "SSH agent returned unexpected message {message}")
            }
            Self::AgentFailure => formatter.write_str("SSH agent rejected the request"),
            Self::UnsupportedKey => formatter.write_str("SSH agent key algorithm is unsupported"),
            Self::UnsupportedPlatform => {
                formatter.write_str("SSH agent connector is unsupported on this platform")
            }
        }
    }
}

impl std::error::Error for AgentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Wire(error) => Some(error),
            Self::InvalidFrame
            | Self::FrameTooLarge
            | Self::UnexpectedMessage(_)
            | Self::AgentFailure
            | Self::UnsupportedKey
            | Self::UnsupportedPlatform => None,
        }
    }
}

impl From<io::Error> for AgentError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<WireError> for AgentError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// A sequential SSH agent protocol client over any byte transport.
///
/// Each request writes one complete frame, flushes the transport, and waits for
/// exactly one complete response frame. The flush is what lets a buffered
/// [`Read`] + [`Write`] transport send the request before the client blocks on
/// the response; it is not a durability signal for the agent. The client itself
/// has no timer; callers using a generic transport must enforce their own
/// read/write budget.
#[derive(Debug)]
pub struct AgentClient<T> {
    transport: T,
}

impl<T> AgentClient<T> {
    /// Wraps an already-open byte transport.
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Returns the wrapped transport.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.transport
    }
}

impl<T> AgentClient<T>
where
    T: Read + Write,
{
    /// Requests the identities currently available from the agent.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::FrameTooLarge`] for an invalid outbound or
    /// inbound frame size, [`AgentError::Wire`] for a malformed SSH value,
    /// [`AgentError::AgentFailure`] for message 5, and
    /// [`AgentError::UnexpectedMessage`] for any other unexpected response.
    /// Transport failures are returned as [`AgentError::Io`].
    pub fn identities(&mut self) -> Result<Vec<AgentIdentity>, AgentError> {
        self.send_frame(&[SSH_AGENTC_REQUEST_IDENTITIES])?;
        let payload = self.read_frame()?;
        let message = payload.first().copied().ok_or(AgentError::InvalidFrame)?;
        if message == SSH_AGENT_FAILURE {
            return Err(AgentError::AgentFailure);
        }
        if message != SSH_AGENT_IDENTITIES_ANSWER {
            return Err(AgentError::UnexpectedMessage(message));
        }

        let mut reader = Reader::new(&payload[1..]);
        let count = reader.read_uint32()?;
        let mut identities = Vec::new();
        for _ in 0..count {
            identities.push(AgentIdentity {
                key_blob: reader.read_string_bytes()?,
                comment: reader.read_string_bytes()?,
            });
        }
        if !reader.is_empty() {
            return Err(AgentError::InvalidFrame);
        }
        Ok(identities)
    }

    /// Alias for [`Self::identities`] that emphasizes the request operation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::identities`].
    pub fn list_identities(&mut self) -> Result<Vec<AgentIdentity>, AgentError> {
        self.identities()
    }

    /// Adds an RFC 9987 private-identity record (algorithm, private fields,
    /// comment), without a message byte. The caller owns and must wipe the
    /// input. This client wipes its encoded request. No file is read.
    ///
    /// # Errors
    /// Returns frame, transport, or generic agent rejection errors.
    pub fn add_identity(&mut self, record: &[u8]) -> Result<(), AgentError> {
        self.identity_command(17, record)
    }

    /// Sends a constrained-add record, including the caller's encoded
    /// constraints. Unsupported constraints must be rejected by the agent.
    ///
    /// # Errors
    /// Returns frame, transport, or generic agent rejection errors.
    pub fn add_identity_constrained(&mut self, record: &[u8]) -> Result<(), AgentError> {
        self.identity_command(25, record)
    }

    /// Removes the exact public-key identity.
    ///
    /// # Errors
    /// Returns framing, transport, or agent rejection errors.
    pub fn remove_identity(&mut self, blob: &[u8]) -> Result<(), AgentError> {
        self.string_command(18, blob)
    }

    /// Removes all identities. A locked agent may refuse this request.
    ///
    /// # Errors
    /// Returns framing, transport, or agent rejection errors.
    pub fn remove_all(&mut self) -> Result<(), AgentError> {
        self.identity_command(19, &[])
    }

    /// Locks the agent with a caller-supplied passphrase. The caller owns the
    /// input; the encoded request copy is wiped. No environment is read.
    ///
    /// # Errors
    /// Returns framing, transport, or generic agent rejection errors.
    pub fn lock(&mut self, passphrase: &[u8]) -> Result<(), AgentError> {
        self.string_command(22, passphrase)
    }

    /// Unlocks with an exact passphrase. Rejection never contains that value.
    ///
    /// # Errors
    /// Returns framing, transport, or generic agent rejection errors.
    pub fn unlock(&mut self, passphrase: &[u8]) -> Result<(), AgentError> {
        self.string_command(23, passphrase)
    }

    fn string_command(&mut self, message: u8, value: &[u8]) -> Result<(), AgentError> {
        if value.len() > MAX_FRAME_SIZE - 5 {
            return Err(AgentError::FrameTooLarge);
        }
        let mut writer = Writer::new();
        writer.write_string(value)?;
        let body = zeroize::Zeroizing::new(writer.into_bytes());
        self.identity_command(message, &body)
    }

    fn identity_command(&mut self, message: u8, record: &[u8]) -> Result<(), AgentError> {
        if record.len() >= MAX_FRAME_SIZE {
            return Err(AgentError::FrameTooLarge);
        }
        let mut request = zeroize::Zeroizing::new(Vec::with_capacity(record.len() + 1));
        request.push(message);
        request.extend_from_slice(record);
        self.send_frame(&request)?;
        match self.read_frame()?.as_slice() {
            [6] => Ok(()),
            [5] => Err(AgentError::AgentFailure),
            _ => Err(AgentError::InvalidFrame),
        }
    }

    /// Requests a signature using the flags implied by the key blob type.
    ///
    /// The first SSH string in `key_blob` must be exactly `ssh-ed25519`,
    /// `ssh-rsa`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, or
    /// `ecdsa-sha2-nistp521`. With the `mldsa` feature,
    /// `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` are also accepted.
    /// Ed25519, ECDSA, and the composite PQ keys use flag 0
    /// because their signature format identifier is the key type name; RSA
    /// requests SHA-256 with flag 2. The data is sent unchanged; this client
    /// does not hash it.
    ///
    /// The ECDSA case is not an inference about what an agent would accept. It
    /// is what OpenSSH does: `agent_decode_alg` in `ssh-agent.c` maps
    /// `SSH_AGENT_RSA_SHA2_256` to `rsa-sha2-256` and returns null for every
    /// other key type, which leaves a non-RSA key signing under its own name.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::UnsupportedKey`] for another key algorithm,
    /// [`AgentError::Wire`] for a malformed key algorithm string, or the same
    /// framing, response, and transport errors as [`Self::identities`].
    pub fn sign(&mut self, key_blob: &[u8], data: &[u8]) -> Result<Vec<u8>, AgentError> {
        let flags = default_signing_flags(key_blob)?;
        self.sign_with_flags(key_blob, data, flags)
    }

    /// Requests a signature with an explicit OpenSSH agent flags word.
    ///
    /// This lower-level path does not inspect the key algorithm. The caller is
    /// responsible for selecting a flag understood by the agent.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Wire`] for malformed SSH values,
    /// [`AgentError::FrameTooLarge`] when the request or response is oversized,
    /// [`AgentError::AgentFailure`] for message 5, and
    /// [`AgentError::UnexpectedMessage`] for any other unexpected response.
    /// Transport failures are returned as [`AgentError::Io`].
    pub fn sign_with_flags(
        &mut self,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, AgentError> {
        // Message byte, two SSH string lengths, and flags. Check the complete
        // payload before Writer owns any caller-supplied bytes.
        let length = key_blob
            .len()
            .checked_add(data.len())
            .and_then(|length| length.checked_add(13));
        if length.is_none_or(|length| length > MAX_FRAME_SIZE) {
            return Err(AgentError::FrameTooLarge);
        }
        let mut request = Writer::new();
        request.write_byte(SSH_AGENTC_SIGN_REQUEST);
        request.write_string(&key_blob)?;
        request.write_string(&data)?;
        request.write_uint32(flags);
        self.send_frame(request.as_bytes())?;

        let payload = self.read_frame()?;
        let message = payload.first().copied().ok_or(AgentError::InvalidFrame)?;
        if message == SSH_AGENT_FAILURE {
            return Err(AgentError::AgentFailure);
        }
        if message != SSH_AGENT_SIGN_RESPONSE {
            return Err(AgentError::UnexpectedMessage(message));
        }

        let mut reader = Reader::new(&payload[1..]);
        let signature = reader.read_string_bytes()?;
        if !reader.is_empty() {
            return Err(AgentError::InvalidFrame);
        }
        Ok(signature)
    }

    fn send_frame(&mut self, payload: &[u8]) -> Result<(), AgentError> {
        if payload.is_empty() {
            return Err(AgentError::InvalidFrame);
        }
        if payload.len() > MAX_FRAME_SIZE {
            return Err(AgentError::FrameTooLarge);
        }
        let length = u32::try_from(payload.len()).map_err(|_| AgentError::FrameTooLarge)?;
        self.transport.write_all(&length.to_be_bytes())?;
        self.transport.write_all(payload)?;
        // A buffered transport holds the request until it is flushed, and the
        // client cannot read a response to a request the agent has not seen.
        self.transport.flush().map_err(AgentError::Io)?;
        Ok(())
    }

    fn read_frame(&mut self) -> Result<Vec<u8>, AgentError> {
        let mut encoded_length = [0_u8; 4];
        self.transport.read_exact(&mut encoded_length)?;
        let length = u32::from_be_bytes(encoded_length);
        if length == 0 {
            return Err(AgentError::InvalidFrame);
        }
        let length = usize::try_from(length).map_err(|_| AgentError::FrameTooLarge)?;
        if length > MAX_FRAME_SIZE {
            return Err(AgentError::FrameTooLarge);
        }
        let mut payload = vec![0_u8; length];
        self.transport.read_exact(&mut payload)?;
        Ok(payload)
    }
}

/// Opens a Unix-domain SSH agent socket and applies the default I/O timeout.
///
/// The caller supplies the socket path explicitly. Use
/// [`socket_path_from_env`] when the path should come from an explicit
/// `SSH_AUTH_SOCK` entry. This function does not implement Windows named pipes.
///
/// # Errors
///
/// Returns [`AgentError::Io`] if the socket cannot be opened or either
/// [`DEFAULT_TIMEOUT`] cannot be configured.
#[cfg(unix)]
pub fn connect_unix(
    path: impl AsRef<Path>,
) -> Result<AgentClient<std::os::unix::net::UnixStream>, AgentError> {
    let stream = std::os::unix::net::UnixStream::connect(path)?;
    stream.set_read_timeout(Some(DEFAULT_TIMEOUT))?;
    stream.set_write_timeout(Some(DEFAULT_TIMEOUT))?;
    Ok(AgentClient::new(stream))
}

/// Reports that Unix-domain SSH agent sockets are unavailable.
///
/// # Errors
///
/// Always returns [`AgentError::UnsupportedPlatform`].
#[cfg(not(unix))]
pub fn connect_unix(path: impl AsRef<Path>) -> Result<AgentClient<io::Empty>, AgentError> {
    let _ = path;
    Err(AgentError::UnsupportedPlatform)
}

/// The literal namespace prefix a local Windows named-pipe path must start with.
const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";

/// `SECURITY_SQOS_PRESENT`: the quality-of-service word is in the open attributes.
#[cfg(windows)]
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;

/// `SECURITY_IDENTIFICATION`: the server may identify the client, never impersonate it.
#[cfg(windows)]
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// Validates a caller-supplied local Windows named-pipe path and returns its name.
///
/// The returned string is the part after `\\.\pipe\`, including any separator
/// between nested components. This function is compiled on every platform and
/// performs no I/O, so the same rules are exercised by tests on Unix.
/// [`connect_pipe`] applies it before opening a pipe on Windows.
///
/// A path is accepted only when:
///
/// - it is valid UTF-8, because the pipe name is later handed to the OS as text;
/// - it starts with the literal `\\.\pipe\` device namespace, which keeps the
///   open inside the local pipe namespace instead of naming a file;
/// - the remaining name is non-empty;
/// - the name contains neither `/` nor a NUL byte, so a Unix-style separator or
///   an over-long name truncated at a NUL cannot masquerade as a pipe; and
/// - no `\`-separated component is empty, `.`, or `..`.
///
/// Refusing `.` and `..` is what stops `\\.\pipe\..\C:\secret` from naming the
/// `C:\secret` file through the device namespace, and refusing empty
/// components also rejects `\\.\pipe\a\\b` and a trailing separator.
///
/// # Errors
///
/// Returns [`AgentError::InvalidFrame`] for any path that fails one of the
/// rules above. Nothing is opened.
pub fn validate_windows_pipe_path(path: &Path) -> Result<&str, AgentError> {
    let encoded = path.to_str().ok_or(AgentError::InvalidFrame)?;
    let name = encoded
        .strip_prefix(WINDOWS_PIPE_PREFIX)
        .ok_or(AgentError::InvalidFrame)?;
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return Err(AgentError::InvalidFrame);
    }
    if name
        .split('\\')
        .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(AgentError::InvalidFrame);
    }
    Ok(name)
}

/// Opens a caller-supplied local Windows named pipe in synchronous byte mode.
///
/// The path must pass [`validate_windows_pipe_path`]: the explicit `\\.\pipe\`
/// namespace, a non-empty name, no `/` or NUL byte, and no empty, `.` or `..`
/// component. The handle requests
/// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so the pipe server may
/// identify this process but cannot impersonate it while answering. No default
/// pipe name or process environment is consulted. The caller owns blocking-I/O
/// policy; unlike `UnixStream`, `File` has no portable timeout setter.
///
/// # Errors
///
/// Returns [`AgentError::InvalidFrame`] for a path that is not a local named
/// pipe, or [`AgentError::Io`] when the pipe is absent, busy, or access is
/// denied. No retries are hidden.
#[cfg(windows)]
pub fn connect_pipe(path: impl AsRef<Path>) -> Result<AgentClient<std::fs::File>, AgentError> {
    use std::os::windows::fs::OpenOptionsExt;

    let path = path.as_ref();
    validate_windows_pipe_path(path)?;
    let stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(path)?;
    Ok(AgentClient::new(stream))
}

/// Reports that Windows named pipes are unavailable on this platform.
///
/// The supplied path is ignored without a filesystem access and without
/// validation, so every call returns [`AgentError::UnsupportedPlatform`] even
/// for a path that [`validate_windows_pipe_path`] would reject. A caller can
/// therefore build the same pipe path on any platform and learn that the
/// connector is absent, rather than have the path mistaken for a file or
/// socket. On Windows, [`validate_windows_pipe_path`] documents the rules
/// [`connect_pipe`] applies before opening.
///
/// # Errors
/// Always returns `AgentError::UnsupportedPlatform`.
#[cfg(not(windows))]
pub fn connect_pipe(path: impl AsRef<Path>) -> Result<AgentClient<io::Empty>, AgentError> {
    let _ = path;
    Err(AgentError::UnsupportedPlatform)
}

/// The environment variable OpenSSH uses for the agent socket path.
pub const SSH_AUTH_SOCK_VARIABLE: &str = "SSH_AUTH_SOCK";

/// Returns the last non-empty `SSH_AUTH_SOCK` value in an explicit environment.
///
/// The input is a caller-supplied map. This function does not read the process
/// environment, open the path, or accept a Windows named pipe. An empty value
/// clears an earlier path, matching a later assignment that unsets the socket.
#[must_use]
pub fn socket_path_from_env<'a, I, K, V>(environment: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a (K, V)>,
    K: AsRef<str> + 'a,
    V: AsRef<str> + 'a,
{
    let mut selected = None;
    for (name, value) in environment {
        if name.as_ref() != SSH_AUTH_SOCK_VARIABLE {
            continue;
        }
        let value = value.as_ref();
        selected = if value.is_empty() { None } else { Some(value) };
    }
    selected
}

fn default_signing_flags(key_blob: &[u8]) -> Result<u32, AgentError> {
    let mut reader = Reader::new(key_blob);
    let algorithm = reader.read_string()?;
    match algorithm {
        // Zero flags: the agent signs under the key's own format identifier.
        b"ssh-ed25519"
        | b"ecdsa-sha2-nistp256"
        | b"ecdsa-sha2-nistp384"
        | b"ecdsa-sha2-nistp521" => Ok(0),
        #[cfg(feature = "mldsa")]
        b"ssh-mldsa44-ed25519" | b"ssh-mldsa87-p384" => Ok(0),
        b"ssh-rsa" => Ok(SSH_AGENT_RSA_SHA2_256),
        _ => Err(AgentError::UnsupportedKey),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{AgentError, validate_windows_pipe_path};

    #[test]
    fn rejects_pipe_paths_that_escape_or_misname_the_namespace() {
        for path in [
            r"\\.\pipe\",
            r"\\.\pipe\..\C:\foo",
            r"\\.\pipe\..\PhysicalDrive0",
            r"\\.\pipe\../UNC/evil",
            r"\\.\pipe\a/b",
            r"\\.\pipe\a\.\b",
            r"\\.\pipe\a\..\b",
            r"\\.\pipe\a\\b",
            "\\\\.\\pipe\\a\0b",
            r"C:\pipe\foo",
        ] {
            assert!(
                matches!(
                    validate_windows_pipe_path(Path::new(path)),
                    Err(AgentError::InvalidFrame)
                ),
                "expected {path:?} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_a_name_without_the_local_pipe_prefix() {
        for path in [
            r"\\.\pipe",
            r"\\.\pipeopenssh-ssh-agent",
            r"\\.\PIPE\openssh-ssh-agent",
            r"\\localhost\pipe\openssh-ssh-agent",
            r"\pipe\openssh-ssh-agent",
            "",
        ] {
            assert!(
                matches!(
                    validate_windows_pipe_path(Path::new(path)),
                    Err(AgentError::InvalidFrame)
                ),
                "expected {path:?} to be rejected"
            );
        }
    }

    #[test]
    fn accepts_only_a_plain_local_pipe_name() {
        let name = validate_windows_pipe_path(Path::new(r"\\.\pipe\openssh-ssh-agent"))
            .expect("a plain local pipe name is accepted");
        assert_eq!(name, "openssh-ssh-agent");

        let nested = validate_windows_pipe_path(Path::new(r"\\.\pipe\sub\agent"))
            .expect("a nested local pipe name is accepted");
        assert_eq!(nested, r"sub\agent");

        // Names that merely look like traversal are still plain components.
        let dotted = validate_windows_pipe_path(Path::new(r"\\.\pipe\a..b"))
            .expect("an embedded double dot is not a traversal component");
        assert_eq!(dotted, "a..b");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_pipe_path_that_is_not_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(b"\\.\\pipe\\\xff"));
        assert!(matches!(
            validate_windows_pipe_path(path),
            Err(AgentError::InvalidFrame)
        ));
    }
}
