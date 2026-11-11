// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2026 Datadog, Inc.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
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
    directory: Arc<File>,
}

impl TrustedRoot {
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        let path = path.canonicalize()?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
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
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?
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
                    | if final_component { 0 } else { libc::O_DIRECTORY };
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
            let path = path.canonicalize()?;
            if !path.starts_with(&self.path) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path escapes trusted root",
                ));
            }
            let file = File::open(path)?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path is not a regular file",
                ));
            }
            Ok(file)
        }
    }
}

pub(crate) fn open_read_beneath(root: &Path, path: &Path) -> io::Result<File> {
    TrustedRoot::new(root)?.open_read(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_symlink_outside_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        let link = root.path().join("metadata");
        symlink(outside.path(), &link).unwrap();

        assert!(open_read_beneath(root.path(), &link).is_err());
    }
}

