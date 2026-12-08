//! Host-private state uses native permissions and file identities. Unix callers
//! keep their existing modes; Windows uses the executor's protected DACL owner.

#[cfg(unix)]
use std::fs;
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

/// Unix launchers have an executable mode. Windows checks execution rights
/// through its native loader; a Unix mode bit has no counterpart on NTFS.
pub(crate) fn is_executable(path: &Path) -> bool {
    path.metadata().is_ok_and(|metadata| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(windows)]
        {
            metadata.is_file()
        }
    })
}

/// Preserve the selected link text; Windows requires the target's file kind.
pub(crate) fn symlink(source: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(source, destination)
    }
    #[cfg(windows)]
    {
        let selected = if source.is_absolute() {
            source.to_owned()
        } else {
            destination.parent().unwrap_or(Path::new(".")).join(source)
        };
        if selected.metadata()?.is_dir() {
            std::os::windows::fs::symlink_dir(source, destination)
        } else {
            std::os::windows::fs::symlink_file(source, destination)
        }
    }
}

pub(crate) fn lock_state_file(file: &File, nonblocking: bool) -> io::Result<()> {
    if nonblocking {
        file.try_lock().map_err(Into::into)
    } else {
        file.lock()
    }
}

pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::create_private_state_file(path)
    }
}

pub(crate) fn open_private(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::open_private_state_file(&std::path::absolute(path)?)
    }
}

pub(crate) fn read_private(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        File::open(path)
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::read_private_state_file(path)
    }
}

pub(crate) fn append_private(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::append_private_state_file(&std::path::absolute(path)?)
    }
}

pub(crate) fn read_regular(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::open_regular_file(path)
    }
}

pub(crate) fn read_private_string(path: &Path) -> io::Result<String> {
    let mut value = String::new();
    read_private(path)?.read_to_string(&mut value)?;
    Ok(value)
}

pub(crate) fn restrict_private(file: &File, path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = path;
        file.set_permissions(fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::set_private_state_permissions(file, path)
    }
}

#[cfg(windows)]
pub(crate) fn change_time(file: &File) -> io::Result<i128> {
    safeyolo_host_executor::windows::file_change_time(file)
}

pub(crate) fn modified_ns(metadata: &std::fs::Metadata) -> io::Result<i128> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec()))
    }
    #[cfg(windows)]
    {
        let modified = metadata.modified()?;
        Ok(match modified.duration_since(std::time::UNIX_EPOCH) {
            Ok(value) => value.as_nanos() as i128,
            Err(error) => -(error.duration().as_nanos() as i128),
        })
    }
}

pub(crate) fn identity(file: &File) -> io::Result<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::file_identity(file)
    }
}

pub(crate) fn create_private_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::create_dir_all(path)
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::create_private_state_directory(path)
    }
}

/// Rename flushed bytes. Callers record the commit before flushing metadata.
pub(crate) fn persist(temporary: tempfile::NamedTempFile, path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        temporary.persist(path).map_err(|error| error.error)
    }
    #[cfg(windows)]
    {
        safeyolo_host_executor::windows::replace_state_file(temporary.as_file(), path)?;
        // The rename consumed the temporary path; retain this same file handle.
        Ok(temporary.into_file())
    }
}
