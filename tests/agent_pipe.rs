//! Explicit platform connector behavior; protocol runs on scripted byte streams.
#[cfg(not(windows))]
#[test]
fn a_non_windows_host_does_not_open_a_pipe_as_a_file() {
    assert!(matches!(
        neotales_ssh::agent::connect_pipe(r"\\.\pipe\synthetic-test-agent"),
        Err(neotales_ssh::agent::AgentError::UnsupportedPlatform)
    ));
}

#[cfg(windows)]
#[test]
fn opens_only_an_explicit_test_pipe_and_skips_if_absent() -> Result<(), Box<dyn std::error::Error>>
{
    // This deliberately names a test fixture, never the user's default agent.
    match neotales_ssh::agent::connect_pipe(r"\\.\pipe\neotales-ssh-test-agent") {
        Ok(_client) => Ok(()),
        Err(neotales_ssh::agent::AgentError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            eprintln!("skipped: explicit test pipe is absent");
            Ok(())
        }
        Err(error) => Err(Box::new(error)),
    }
}

#[test]
fn pipe_protocol_is_independent_of_the_connector() -> Result<(), Box<dyn std::error::Error>> {
    struct Script {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl std::io::Read for Script {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.input, bytes)
        }
    }
    impl std::io::Write for Script {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let stream = Script {
        input: std::io::Cursor::new(vec![0, 0, 0, 5, 12, 0, 0, 0, 0]),
        output: Vec::new(),
    };
    let mut client = neotales_ssh::agent::AgentClient::new(stream);
    assert_eq!(client.identities()?.len(), 0);
    assert_eq!(client.into_inner().output, [0, 0, 0, 1, 11]);
    Ok(())
}

/// A buffered transport: the scripted server reacts only when the client flushes.
///
/// `write` only accumulates bytes. `flush` is the single point where those
/// bytes become a request the server answers, and `read` returns nothing before
/// that, so a request left in the buffer cannot be confused with a delivered
/// one.
struct FlushGate {
    pending: Vec<u8>,
    request: Vec<u8>,
    response: std::io::Cursor<Vec<u8>>,
}

impl FlushGate {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            request: Vec::new(),
            response: std::io::Cursor::new(Vec::new()),
        }
    }
}

impl std::io::Read for FlushGate {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.response, bytes)
    }
}

impl std::io::Write for FlushGate {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.pending.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.request = std::mem::take(&mut self.pending);
        // Answer exactly one `SSH_AGENTC_REQUEST_IDENTITIES` with an empty
        // `SSH_AGENT_IDENTITIES_ANSWER`; anything else stays unanswered.
        self.response = if self.request == [0, 0, 0, 1, 11] {
            std::io::Cursor::new(vec![0, 0, 0, 5, 12, 0, 0, 0, 0])
        } else {
            std::io::Cursor::new(Vec::new())
        };
        Ok(())
    }
}

#[test]
fn buffered_transport_receives_the_request_only_after_flush()
-> Result<(), Box<dyn std::error::Error>> {
    let mut client = neotales_ssh::agent::AgentClient::new(FlushGate::new());
    assert_eq!(client.identities()?.len(), 0);
    assert_eq!(
        client.into_inner().request,
        [0, 0, 0, 1, 11],
        "the client must flush the complete request frame"
    );
    Ok(())
}

#[test]
fn connector_path_validation_is_available_on_every_platform() {
    use neotales_ssh::agent::{AgentError, validate_windows_pipe_path};
    use std::path::Path;

    assert_eq!(
        validate_windows_pipe_path(Path::new(r"\\.\pipe\openssh-ssh-agent"))
            .expect("a plain local pipe name is accepted"),
        "openssh-ssh-agent"
    );
    for path in [
        r"\\.\pipe\",
        r"\\.\pipe\..\PhysicalDrive0",
        r"\\.\pipe\../UNC/evil",
        r"\\.\pipe\a\.\b",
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
