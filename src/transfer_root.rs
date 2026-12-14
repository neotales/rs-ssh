//! Shared, descriptor-relative filesystem boundary for explicit disk adapters.
//!
//! Linux resolves every path with the atomic `openat2` syscall under
//! `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` (and `RESOLVE_BENEATH` for
//! transfers). Other Unix platforms validate each component with
//! `symlink_metadata` and then open with `O_NOFOLLOW | O_NONBLOCK`; that check
//! is best-effort because it is not atomic against concurrent mutation of the
//! root's directories. Windows validates components for reparse points and
//! rejects NTFS alternate data streams (`:`) and control bytes; that check is
//! likewise not atomic.

use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::{Component, PathBuf};

#[cfg(target_os = "linux")]
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

/// Failure to construct an explicit rooted file-transfer adapter.
#[non_exhaustive]
pub enum RootedTransferError {
    /// Opening the root failed.
    Io(io::Error),
}

impl std::fmt::Debug for RootedTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "Io",
        })
    }
}

impl std::fmt::Display for RootedTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "opening the file-transfer root failed",
        })
    }
}

impl std::error::Error for RootedTransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for RootedTransferError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) enum TransferAccess {
    #[default]
    Read,
    Write,
    ReadWrite,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TransferOpenOptions {
    pub(crate) access: TransferAccess,
    pub(crate) create: bool,
    pub(crate) exclusive: bool,
    pub(crate) append: bool,
}

/// Pinned, canonicalized directory used by the rooted disk adapters.
///
/// On Linux the directory descriptor is the only path base. On other platforms
/// [`Self::path`] is revalidated component by component before each open, which
/// cannot be atomic against a concurrent directory swap.
pub(crate) struct TransferRoot {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    directory: File,
}

impl std::fmt::Debug for TransferRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TransferRoot")
    }
}

impl TransferRoot {
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn new(root: &Path) -> Result<Self, RootedTransferError> {
        let path = root.canonicalize()?;
        if !path.is_dir() {
            return Err(io::Error::from(io::ErrorKind::NotADirectory).into());
        }
        Ok(Self { path })
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn open(&self, path: &[u8], options: TransferOpenOptions) -> io::Result<File> {
        let path =
            std::str::from_utf8(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let path = Path::new(path);
        if path.as_os_str().is_empty()
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let relative = if path.is_absolute() {
            path.strip_prefix(&self.path)
                .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?
        } else {
            path
        };
        // Reject links, Windows reparse points, alternate data streams, and
        // special files before opening. This is not atomic with open; callers
        // must prevent concurrent modification of the root on platforms without
        // openat2.
        let mut current = self.path.clone();
        let mut components = relative.components().peekable();
        while let Some(component) = components.next() {
            let name = match component {
                Component::Normal(name) => name,
                Component::CurDir => continue,
                _ => return Err(io::ErrorKind::PermissionDenied.into()),
            };
            let name = name
                .to_str()
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            validate_windows_component(name)?;
            current.push(name);
            let is_final = components.peek().is_none();
            match std::fs::symlink_metadata(&current) {
                Ok(metadata) => {
                    let file_type = metadata.file_type();
                    if file_type.is_symlink() || is_reparse_point(&metadata) {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    if is_final {
                        // A FIFO, device, or directory must be rejected before
                        // `open`, which could otherwise block or touch a driver.
                        if !file_type.is_file() {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                    } else if !file_type.is_dir() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    if !current.canonicalize()?.starts_with(&self.path) {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound && is_final && options.create => {}
                Err(error) => return Err(error),
            }
        }
        let mut open = std::fs::OpenOptions::new();
        open.read(matches!(
            options.access,
            TransferAccess::Read | TransferAccess::ReadWrite
        ))
        .write(matches!(
            options.access,
            TransferAccess::Write | TransferAccess::ReadWrite
        ))
        .append(options.append)
        .create(options.create)
        .create_new(options.create && options.exclusive);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Even if a component is swapped after the checks above, the open
            // itself refuses to follow a symlink and does not block on a FIFO.
            open.custom_flags(nofollow_nonblock_flags());
        }
        let file = open.open(current)?;
        if !file.metadata()?.is_file() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn new(root: &Path) -> Result<Self, RootedTransferError> {
        let path = root.canonicalize()?;
        let directory = openat2(
            rustix::fs::CWD,
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(io::Error::from)?;
        Ok(Self {
            path,
            directory: directory.into(),
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open(&self, path: &[u8], options: TransferOpenOptions) -> io::Result<File> {
        let mut flags = match options.access {
            TransferAccess::ReadWrite => OFlags::RDWR,
            TransferAccess::Write => OFlags::WRONLY,
            TransferAccess::Read => OFlags::RDONLY,
        };
        if options.create {
            flags |= OFlags::CREATE;
        }
        if options.exclusive {
            flags |= OFlags::EXCL;
        }
        if options.append {
            flags |= OFlags::APPEND;
        }
        let path = Path::new(std::ffi::OsStr::from_bytes(path));
        if path.as_os_str().is_empty()
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let relative = if path.is_absolute() {
            path.strip_prefix(&self.path)
                .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?
        } else {
            path
        };
        let mode = if flags.intersects(OFlags::CREATE) {
            Mode::RUSR | Mode::WUSR
        } else {
            Mode::empty()
        };
        // The kernel resolves every component beneath the pinned directory in one
        // operation. Canonicalize-then-open alone would permit symlink-swap races.
        // Absolute symlinks are conservatively rejected even if they point inside.
        // `O_NONBLOCK` makes opening a swapped-in FIFO return immediately; the
        // regular-file check below then rejects it. Regular files ignore it.
        let fd = openat2(
            &self.directory,
            relative,
            flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|error| match error {
            rustix::io::Errno::XDEV | rustix::io::Errno::LOOP => {
                io::Error::from(io::ErrorKind::PermissionDenied)
            }
            other => io::Error::from(other),
        })?;
        let file = File::from(fd);
        if !file.metadata()?.is_file() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    }
}

/// Validates one path component for Windows semantics on every platform.
///
/// Rejects the alternate-data-stream separator `:`, NUL, and all control
/// characters. The helper is platform-independent so it can be tested on Linux
/// even though only non-Linux opens call it.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn validate_windows_component(component: &str) -> io::Result<()> {
    if component.is_empty() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for character in component.chars() {
        if character == ':' || character == '\0' || character.is_control() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

/// `O_NOFOLLOW | O_NONBLOCK` for non-Linux Unix targets.
#[cfg(all(unix, not(target_os = "linux")))]
fn nofollow_nonblock_flags() -> i32 {
    // Values from the platform C headers. Unknown targets fall back to the
    // component checks only, which are documented as best-effort.
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        0x0100 | 0x0004
    } else if cfg!(any(target_os = "solaris", target_os = "illumos")) {
        0x2_0000 | 0x80
    } else if cfg!(target_os = "aix") {
        0x0100_0000 | 0x0004
    } else if cfg!(target_os = "hurd") {
        0x10_0000 | 0x0008
    } else if cfg!(target_os = "haiku") {
        0x0008_0000 | 0x0000_0080
    } else if cfg!(target_os = "nto") {
        0o010_000 | 0o000_200
    } else {
        0
    }
}

#[cfg(windows)]
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(any(windows, target_os = "linux")))]
fn is_reparse_point(_: &std::fs::Metadata) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_components_reject_alternate_data_streams_and_control_bytes() {
        assert!(validate_windows_component("file.txt").is_ok());
        for component in ["file.txt:hidden", ":", "", "a\0b", "a\nb", "a\tb", "a\rb"] {
            assert!(
                validate_windows_component(component).is_err(),
                "accepted {component:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_rejects_a_fifo_without_blocking() {
        use rustix::fs::{Mode, mkfifoat};

        let root = tempfile::tempdir().unwrap();
        let fifo = root.path().join("pipe");
        mkfifoat(rustix::fs::CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        let root = TransferRoot::new(root.path()).unwrap();
        let error = root
            .open(
                b"pipe",
                TransferOpenOptions {
                    access: TransferAccess::Read,
                    ..TransferOpenOptions::default()
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
