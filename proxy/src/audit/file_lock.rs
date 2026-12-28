use std::io;
use std::os::{
    fd::AsRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};

/// Exclusive host state file lock that releases its Open File Description
/// `flock` explicitly on drop before closing the descriptor.
///
/// Closing an fd alone leaves a BSD `flock` held while any sibling thread's
/// concurrently `fork()`ed child is still in the pre-`execve()` window
/// (`O_CLOEXEC` closes on `execve()`, not `fork()`).
#[derive(Debug)]
pub struct HostStateLock(std::fs::File);

impl Drop for HostStateLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn host_state_lock(path: &std::path::Path, nonblocking: bool) -> io::Result<HostStateLock> {
    std::fs::create_dir_all(
        path.parent()
            .ok_or(io::Error::other("host lock has no parent"))?,
    )?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(io::Error::other("unsafe host state lock"));
    }
    if unsafe {
        libc::flock(
            file.as_raw_fd(),
            libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 },
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(HostStateLock(file))
}

#[cfg(test)]
mod tests {
    use super::host_state_lock;

    #[test]
    fn drop_releases_flock_even_when_a_cloned_descriptor_remains_open() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.lock");
        let lock = host_state_lock(&path, true).unwrap();
        // Simulate a concurrently forked child inheriting a duplicate fd to the
        // same open file description prior to execve() running O_CLOEXEC.
        let inherited = lock.0.try_clone().unwrap();
        assert_eq!(
            host_state_lock(&path, true).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(lock);
        let reacquired = host_state_lock(&path, true).expect("Drop must explicitly unlock OFD");
        drop(reacquired);
        drop(inherited);
    }
}
