use super::{
    MAX_SFTP_HANDLE_SIZE, MAX_SFTP_PACKET_SIZE, MAX_SFTP_PATH_SIZE, MAX_SFTP_READ_DATA, OpenPlan,
    PacketBuilder, SSH_FX_EOF, SSH_FX_FAILURE, SSH_FX_NO_SUCH_FILE, SSH_FX_OK,
    SSH_FX_OP_UNSUPPORTED, SSH_FX_PERMISSION_DENIED, SSH_FXP_CLOSE, SSH_FXP_DATA, SSH_FXP_HANDLE,
    SSH_FXP_INIT, SSH_FXP_OPEN, SSH_FXP_READ, SSH_FXP_VERSION, SSH_FXP_WRITE, SftpError,
    SftpServer, decode_attributes, read_packet, read_string, read_u32, read_u64, write_packet,
};
use crate::transfer_root::{
    RootedTransferError, TransferAccess, TransferOpenOptions, TransferRoot,
};
use neotales_ssh::Reader;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Default maximum concurrent open handles for [`RootedSftpServer`].
const DEFAULT_MAX_OPEN_HANDLES: usize = 64;

/// Explicit filesystem-backed SFTP v3 server over a caller-owned byte stream.
///
/// Relative paths are beneath the canonicalized caller-supplied root; absolute
/// paths must be beneath that same root. `..`, escaping links, and special
/// files are rejected. On Linux the root is pinned with `openat2` under
/// `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, and every file open is
/// resolved atomically in the same call under
/// `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`. Non-regular targets are opened
/// with `O_NONBLOCK` and then rejected before any read or write. Other Unix
/// platforms walk each component with
/// `symlink_metadata`, require directories before the final component and a
/// regular file at it, and open with `O_NOFOLLOW | O_NONBLOCK`; this is
/// best-effort and not atomic against concurrent mutation of the root's
/// directories. Windows rejects reparse points and NTFS alternate data streams
/// (`:`) component by component; that is likewise not atomic.
///
/// Open handles pin files, not pathnames; dropping the server closes all
/// handles. Only OPEN, READ, WRITE and CLOSE are implemented. Concurrent open
/// handles are bounded (default 64) and tunable with
/// [`Self::with_max_open_handles`], and handle ids are allocated with checked
/// arithmetic instead of wrapping. No home or host root is used.
#[derive(Debug)]
pub struct RootedSftpServer<T> {
    transport: T,
    root: TransferRoot,
    handles: HashMap<Vec<u8>, RootedHandle>,
    next_handle: u64,
    initialized: bool,
    max_open_handles: usize,
}

/// Per-handle state for the rooted server.
#[derive(Debug)]
struct RootedHandle {
    file: File,
    can_read: bool,
    can_write: bool,
    append: bool,
}

impl<T: Read + Write> RootedSftpServer<T> {
    /// Canonicalizes and pins an existing root directory, without creating it.
    ///
    /// # Errors
    /// Returns [`RootedTransferError::Io`] if the root cannot be opened as a directory.
    pub fn new(transport: T, root: impl AsRef<Path>) -> Result<Self, RootedTransferError> {
        Ok(Self {
            transport,
            root: TransferRoot::new(root.as_ref())?,
            handles: HashMap::new(),
            next_handle: 0,
            initialized: false,
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
        })
    }

    /// Sets the maximum number of concurrently open handles.
    ///
    /// A client that reaches the limit receives `SSH_FX_FAILURE` for further
    /// opens, keeping the adapter bounded instead of exhausting file descriptors.
    #[must_use]
    pub fn with_max_open_handles(mut self, limit: usize) -> Self {
        self.max_open_handles = limit;
        self
    }

    /// Serves one bounded request. File errors become SFTP statuses.
    ///
    /// The response is flushed before returning so a buffered transport sends
    /// the complete frame. A second `SSH_FXP_INIT` fails closed.
    ///
    /// # Errors
    /// Returns protocol/framing or transport errors. Writes are not transactional;
    /// I/O failure may leave partial data. Each READ/WRITE is frame-cap bounded.
    pub fn serve_one(&mut self) -> Result<(), SftpError> {
        let request = read_packet(&mut self.transport)?;
        if request.first() == Some(&SSH_FXP_INIT) {
            if request.len() != 5 || self.initialized {
                return Err(SftpError::InvalidFrame);
            }
            self.initialized = true;
            write_packet(&mut self.transport, &[SSH_FXP_VERSION, 0, 0, 0, 3])?;
            return self.transport.flush().map_err(SftpError::from);
        }
        if !self.initialized {
            return Err(SftpError::NotInitialized);
        }
        let mut reader = Reader::new(request.get(1..).ok_or(SftpError::InvalidFrame)?);
        let id = read_u32(&mut reader)?;
        let result = self.request(request[0], id, &mut reader);
        let reply = match result {
            Ok(reply) => reply,
            Err(SftpError::Io(error)) => status(
                id,
                match error.kind() {
                    io::ErrorKind::NotFound => SSH_FX_NO_SUCH_FILE,
                    io::ErrorKind::PermissionDenied => SSH_FX_PERMISSION_DENIED,
                    _ => SSH_FX_FAILURE,
                },
            )?,
            Err(SftpError::Status(code)) => status(id, code)?,
            Err(error) => return Err(error),
        };
        write_packet(&mut self.transport, &reply)?;
        self.transport.flush().map_err(SftpError::from)
    }

    fn request(&mut self, kind: u8, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, SftpError> {
        match kind {
            SSH_FXP_OPEN => {
                let path = read_string(r, MAX_SFTP_PATH_SIZE)?;
                let raw_flags = read_u32(r)?;
                let _attrs = decode_attributes(r)?;
                complete(r)?;
                let Ok(flags) = OpenPlan::parse(raw_flags) else {
                    return status(id, SSH_FX_FAILURE);
                };
                if self.handles.len() >= self.max_open_handles {
                    return status(id, SSH_FX_FAILURE);
                }
                let Some(next_handle) = self.next_handle.checked_add(1) else {
                    return status(id, SSH_FX_FAILURE);
                };
                let handle = self.next_handle.to_be_bytes().to_vec();
                if self.handles.contains_key(&handle) {
                    return status(id, SSH_FX_FAILURE);
                }
                let options = TransferOpenOptions {
                    access: match (flags.read, flags.write) {
                        (true, false) => TransferAccess::Read,
                        (false, true) => TransferAccess::Write,
                        _ => TransferAccess::ReadWrite,
                    },
                    create: flags.create,
                    exclusive: flags.exclusive,
                    append: flags.append,
                };
                let file = self.root.open(&path, options)?;
                if flags.truncate {
                    file.set_len(0)?;
                }
                self.next_handle = next_handle;
                self.handles.insert(
                    handle.clone(),
                    RootedHandle {
                        file,
                        can_read: flags.read,
                        can_write: flags.write,
                        append: flags.append,
                    },
                );
                let mut p = PacketBuilder::with_capacity(32);
                p.push_byte(SSH_FXP_HANDLE);
                p.push_uint32(id);
                p.push_string(&handle, MAX_SFTP_HANDLE_SIZE, SftpError::InvalidHandle)?;
                p.finish()
            }
            SSH_FXP_CLOSE => {
                let handle = read_string(r, MAX_SFTP_HANDLE_SIZE)?;
                complete(r)?;
                status(
                    id,
                    if self.handles.remove(&handle).is_some() {
                        SSH_FX_OK
                    } else {
                        SSH_FX_FAILURE
                    },
                )
            }
            SSH_FXP_READ | SSH_FXP_WRITE => {
                let handle = read_string(r, MAX_SFTP_HANDLE_SIZE)?;
                let offset = read_u64(r)?;
                // Parse and bound the whole request before touching the file.
                let (length, data) = if kind == SSH_FXP_READ {
                    (read_u32(r)? as usize, Vec::new())
                } else {
                    (0, read_string(r, MAX_SFTP_PACKET_SIZE)?)
                };
                complete(r)?;
                let Some(state) = self.handles.get_mut(&handle) else {
                    return status(id, SSH_FX_FAILURE);
                };
                if (kind == SSH_FXP_READ && !state.can_read)
                    || (kind == SSH_FXP_WRITE && !state.can_write)
                {
                    return status(id, SSH_FX_PERMISSION_DENIED);
                }
                state.file.seek(write_seek(kind, state.append, offset))?;
                if kind == SSH_FXP_WRITE {
                    state.file.write_all(&data)?;
                    status(id, SSH_FX_OK)
                } else {
                    let length = length.min(MAX_SFTP_READ_DATA);
                    let mut data = vec![0; length];
                    let count = state.file.read(&mut data)?;
                    if count == 0 && length != 0 {
                        return status(id, SSH_FX_EOF);
                    }
                    let mut p = PacketBuilder::with_capacity(count + 9);
                    p.push_byte(SSH_FXP_DATA);
                    p.push_uint32(id);
                    p.push_string(&data[..count], MAX_SFTP_READ_DATA, SftpError::FrameTooLarge)?;
                    p.finish()
                }
            }
            _ => status(id, SSH_FX_OP_UNSUPPORTED),
        }
    }
}

/// The position one validated `READ`/`WRITE` starts from.
///
/// `SSH_FXF_APPEND` means every write lands at the current end of file,
/// whatever offset the client asked for. Seeking to the end explicitly
/// keeps that true on platforms whose open flags do not imply append
/// positioning, instead of relying on a POSIX `O_APPEND` mapping.
fn write_seek(kind: u8, append: bool, offset: u64) -> SeekFrom {
    if kind == SSH_FXP_WRITE && append {
        SeekFrom::End(0)
    } else {
        SeekFrom::Start(offset)
    }
}

fn complete(reader: &Reader<'_>) -> Result<(), SftpError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(SftpError::InvalidFrame)
    }
}

fn status(id: u32, code: u32) -> Result<Vec<u8>, SftpError> {
    SftpServer::<io::Cursor<Vec<u8>>>::status_reply(id, code)
}
