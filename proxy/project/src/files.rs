//! Follow legitimate selected symlinks, then open the resolved file without
//! following a replacement symlink at any path component.

#[cfg(unix)]
use std::{
    ffi::CString,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    path::Component,
};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::open_resolved;

#[cfg(target_os = "linux")]
const DIRECTORY_OPEN: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
#[cfg(target_os = "macos")]
const DIRECTORY_OPEN: libc::c_int = libc::O_SEARCH;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const DIRECTORY_OPEN: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;

pub(super) struct SelectedFile {
    pub bytes: Vec<u8>,
    pub path: PathBuf,
}

pub(super) fn read<'a>(
    path: &Path,
    roots: impl Iterator<Item = &'a PathBuf>,
) -> io::Result<SelectedFile> {
    let selected = path.canonicalize()?;
    if !roots
        .filter_map(|root| root.canonicalize().ok())
        .any(|root| selected.starts_with(root))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reference resolves outside selected source roots; add an explicit local binding for the intended source",
        ));
    }
    let mut directory = open_resolved(&selected)?;
    if !directory.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "definition input must be a regular file",
        ));
    }
    let mut bytes = Vec::new();
    directory.read_to_end(&mut bytes)?;
    Ok(SelectedFile {
        bytes,
        path: selected,
    })
}

#[cfg(unix)]
fn open_resolved(selected: &Path) -> io::Result<File> {
    let mut directory = File::options()
        .read(true)
        .custom_flags(DIRECTORY_OPEN | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/")?;
    let components: Vec<_> = selected
        .components()
        .filter_map(|c| match c {
            Component::Normal(v) => Some(v),
            _ => None,
        })
        .collect();
    for (index, component) in components.iter().enumerate() {
        use std::os::unix::ffi::OsStrExt;
        let component = CString::new(component.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
        let final_component = index + 1 == components.len();
        let flags = libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if final_component {
                libc::O_RDONLY
            } else {
                DIRECTORY_OPEN
            };
        // SAFETY: the live directory fd and NUL-terminated relative component
        // are valid for openat. The returned descriptor is adopted once.
        let fd = unsafe { libc::openat(directory.as_raw_fd(), component.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned fd above.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        directory = File::from(fd);
    }
    Ok(directory)
}
