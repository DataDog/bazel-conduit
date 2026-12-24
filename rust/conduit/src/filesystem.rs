// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

#[cfg(any(not(unix), test))]
use std::ffi::OsStr;
use std::fs::File;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[derive(Clone, Debug)]
pub(crate) struct TrustedRoot {
    path: PathBuf,
    #[cfg(unix)]
    directory: Arc<File>,
}

impl TrustedRoot {
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        let path = path.canonicalize()?;
        #[cfg(unix)]
        {
            let mut options = OpenOptions::new();
            options.read(true);
            options.custom_flags(
                libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            );
            let directory = options.open(&path)?;
            if !directory.metadata()?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "trusted root is not a directory",
                ));
            }
            Ok(Self {
                path,
                directory: Arc::new(directory),
            })
        }
        #[cfg(not(unix))]
        {
            if !path.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "trusted root is not a directory",
                ));
            }
            Ok(Self { path })
        }
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn open_read(&self, path: &Path) -> io::Result<File> {
        let relative = if path.is_absolute() {
            let path = path.canonicalize().or_else(|error| {
                if error.kind() != io::ErrorKind::NotFound {
                    return Err(error);
                }
                let parent = path
                    .parent()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "path has no parent")
                    })?
                    .canonicalize()?;
                let name = path.file_name().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "path has no filename")
                })?;
                Ok(parent.join(name))
            })?;
            path.strip_prefix(&self.path)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "path escapes trusted root")
                })?
                .to_path_buf()
        } else {
            path.to_path_buf()
        };

        let components = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(Ok(name)),
                Component::CurDir => None,
                _ => Some(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path escapes trusted root",
                ))),
            })
            .collect::<io::Result<Vec<_>>>()?;
        if components.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "path is empty"));
        }

        #[cfg(unix)]
        {
            let mut parents = Vec::new();
            let mut parent_fd = self.directory.as_raw_fd();
            for (index, component) in components.iter().enumerate() {
                let name = CString::new(component.as_bytes())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
                let final_component = index + 1 == components.len();
                let flags = libc::O_RDONLY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK
                    | if final_component {
                        0
                    } else {
                        libc::O_DIRECTORY
                    };
                // Each component is opened relative to the already-open parent,
                // so renames and symlink swaps cannot escape the root descriptor.
                let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: openat returned a new owned descriptor.
                let opened = unsafe { File::from_raw_fd(fd) };
                if final_component {
                    if !opened.metadata()?.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "path is not a regular file",
                        ));
                    }
                    return Ok(opened);
                }
                parents.push(opened);
                parent_fd = parents.last().unwrap().as_raw_fd();
            }
            unreachable!();
        }

        #[cfg(not(unix))]
        {
            self.open_read_canonical(&components)
        }
    }

    pub(crate) fn open_read_bounded(
        &self,
        path: &Path,
        max_bytes: u64,
    ) -> io::Result<io::Take<File>> {
        Ok(self.open_read(path)?.take(max_bytes))
    }

    pub(crate) fn read_to_string_limited(&self, path: &Path, max_bytes: u64) -> io::Result<String> {
        let mut buf = Vec::new();
        self.open_read_bounded(path, max_bytes.saturating_add(1))?
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds byte limit",
            ));
        }
        String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub(crate) fn read_prefix_to_string_bounded(
        &self,
        path: &Path,
        max_bytes: u64,
    ) -> io::Result<String> {
        let mut buf = Vec::new();
        self.open_read_bounded(path, max_bytes)?
            .read_to_end(&mut buf)?;
        match String::from_utf8(buf) {
            Ok(s) => Ok(s),
            Err(err) => {
                let utf8_err = err.utf8_error();
                let mut bytes = err.into_bytes();
                // A bounded prefix read may split a trailing multi-byte UTF-8 sequence.
                if bytes.len() as u64 == max_bytes && utf8_err.error_len().is_none() {
                    bytes.truncate(utf8_err.valid_up_to());
                    String::from_utf8(bytes)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
                } else {
                    Err(io::Error::new(io::ErrorKind::InvalidData, utf8_err))
                }
            }
        }
    }

    #[cfg(any(not(unix), test))]
    fn open_read_canonical(&self, components: &[&OsStr]) -> io::Result<File> {
        let mut candidate = self.path.clone();
        for component in components {
            candidate.push(component);
        }
        let path = candidate.canonicalize()?;
        if !path.starts_with(&self.path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path escapes trusted root",
            ));
        }
        // Reject non-files before open so directories return InvalidInput on Windows.
        if !std::fs::metadata(&path)?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not a regular file",
            ));
        }
        let file = File::open(&path)?;
        #[cfg(windows)]
        self.verify_handle_confined(&file)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not a regular file",
            ));
        }
        Ok(file)
    }

    #[cfg(windows)]
    fn verify_handle_confined(&self, file: &File) -> io::Result<()> {
        if !final_path_for_handle(file)?.starts_with(&self.path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path escapes trusted root",
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn final_path_for_handle(file: &File) -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFinalPathNameByHandleW(
            h_file: *mut std::ffi::c_void,
            lpsz_file_path: *mut u16,
            cch_file_path: u32,
            dw_flags: u32,
        ) -> u32;
    }

    let handle = file.as_raw_handle();
    let mut buf = vec![0u16; 260];
    loop {
        // SAFETY: `file` keeps `handle` live, and `buf` is writable for `buf.len()` UTF-16 units.
        let len =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = len as usize;
        if len < buf.len() {
            buf.truncate(len);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        buf.resize(len, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_rejects_regular_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(TrustedRoot::new(file.path()).is_err());
    }

    #[test]
    fn open_read_resolves_relative_path_beneath_root() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub")).unwrap();
        std::fs::write(root.path().join("sub").join("data.txt"), b"hello").unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let mut file = trusted.open_read(Path::new("sub/data.txt")).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello");
    }

    #[test]
    fn open_read_rejects_directory() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub")).unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let err = trusted.open_read(Path::new("sub")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn open_read_canonical_resolves_relative_to_root_not_cwd() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub")).unwrap();
        std::fs::write(root.path().join("sub").join("data.txt"), b"hello").unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let mut file = trusted
            .open_read_canonical(&[OsStr::new("sub"), OsStr::new("data.txt")])
            .unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello");
    }

    #[test]
    fn open_read_canonical_rejects_directory() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub")).unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let err = trusted
            .open_read_canonical(&[OsStr::new("sub")])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn open_read_canonical_returns_not_found_for_missing_file() {
        let root = tempfile::tempdir().unwrap();
        let trusted = TrustedRoot::new(root.path()).unwrap();
        let err = trusted
            .open_read_canonical(&[OsStr::new("missing.txt")])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(all(test, windows))]
    #[test]
    fn verify_handle_confined_rejects_handle_outside_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        let trusted = TrustedRoot::new(root.path()).unwrap();
        let err = trusted
            .verify_handle_confined(outside.as_file())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn open_read_canonical_rejects_symlink_escape() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let err = trusted
            .open_read_canonical(&[OsStr::new("escape")])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_outside_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        let link = root.path().join("metadata");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();

        assert!(
            TrustedRoot::new(root.path())
                .unwrap()
                .open_read(&link)
                .is_err()
        );
    }

    #[test]
    fn open_read_returns_not_found_for_missing_nested_dirs_and_opens_once_created() {
        let root = tempfile::tempdir().unwrap();
        let trusted = TrustedRoot::new(root.path()).unwrap();
        let nested = trusted.path().join("a").join("b").join("exec.log");

        let err = trusted.open_read(&nested).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        std::fs::write(&nested, b"ok").unwrap();
        assert!(trusted.open_read(&nested).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn open_read_rejects_intermediate_symlink_escape() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(outside.path().join("b")).unwrap();
        std::fs::write(outside.path().join("b").join("exec.log"), b"secret").unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let link = trusted.path().join("a");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();

        // Pass a relative path so `open_read` skips absolute canonicalization
        // and directly exercises the per-component `openat(O_NOFOLLOW)` walk.
        let err = trusted.open_read(Path::new("a/b/exec.log")).unwrap_err();
        assert!(
            matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
            "expected ELOOP/ENOTDIR from openat(O_NOFOLLOW), got {err:?}",
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_read_rejects_fifo_without_blocking() {
        let root = tempfile::tempdir().unwrap();
        let fifo = root.path().join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(trusted.open_read(Path::new("pipe")).map(|_| ()));
        });
        let err = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("opening a FIFO must fail fast without blocking")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn open_read_rejects_unix_socket() {
        let root = tempfile::tempdir().unwrap();
        let sock_path = root.path().join("sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        let err = trusted.open_read(Path::new("sock")).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn open_read_rejects_device_node() {
        let trusted = TrustedRoot::new(Path::new("/dev")).unwrap();
        let err = trusted.open_read(Path::new("null")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn read_to_string_limited_enforces_strict_cap() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("exact.txt"), "abcd").unwrap();
        std::fs::write(root.path().join("over.txt"), "abcde").unwrap();
        std::fs::write(root.path().join("utf8_over.txt"), "ab€").unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        assert_eq!(
            trusted
                .read_to_string_limited(Path::new("exact.txt"), 4)
                .unwrap(),
            "abcd"
        );
        assert_eq!(
            trusted
                .read_to_string_limited(Path::new("over.txt"), 4)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            trusted
                .read_to_string_limited(Path::new("utf8_over.txt"), 3)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn read_prefix_to_string_bounded_trims_incomplete_trailing_utf8() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("multi.txt"), "ab€cd").unwrap();
        std::fs::write(root.path().join("bad.txt"), b"ab\xffcd").unwrap();
        std::fs::write(root.path().join("short_bad.txt"), [b'a', 0xe2, 0x82]).unwrap();

        let trusted = TrustedRoot::new(root.path()).unwrap();
        assert_eq!(
            trusted
                .read_prefix_to_string_bounded(Path::new("multi.txt"), 4)
                .unwrap(),
            "ab"
        );
        assert_eq!(
            trusted
                .read_prefix_to_string_bounded(Path::new("multi.txt"), 5)
                .unwrap(),
            "ab€"
        );
        assert_eq!(
            trusted
                .read_prefix_to_string_bounded(Path::new("bad.txt"), 16)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            trusted
                .read_prefix_to_string_bounded(Path::new("short_bad.txt"), 16)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
