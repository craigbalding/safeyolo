use std::{
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};
pub use tokio::net::{UnixListener as Listener, UnixStream as Stream};

/// Own only the socket inode created by this listener, across failed startup
/// and replacement. A successful connect never authorizes stale cleanup.
pub struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl SocketPath {
    pub fn is_current(&self) -> io::Result<bool> {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) => Ok(metadata.dev() == self.device && metadata.ino() == self.inode),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}
pub fn bind_owned(path: &Path) -> io::Result<(Listener, SocketPath)> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("listener already active: {}", path.display()),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    let current = fs::symlink_metadata(path)?;
                    if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
                        return Err(io::Error::other(
                            "socket changed during stale listener cleanup",
                        ));
                    }
                    fs::remove_file(path)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(_) => {
            return Err(io::Error::other(format!(
                "socket path is not a socket: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = Listener::bind(path)?;
    let metadata = fs::symlink_metadata(path)?;
    Ok((
        listener,
        SocketPath {
            path: path.into(),
            device: metadata.dev(),
            inode: metadata.ino(),
        },
    ))
}
impl Drop for SocketPath {
    fn drop(&mut self) {
        if self.is_current().unwrap_or(false) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct DisconnectProbe(OwnedFd);
impl<T: AsRawFd> crate::DisconnectSource for T {
    fn disconnect_probe(&self) -> io::Result<DisconnectProbe> {
        let raw = unsafe { libc::fcntl(self.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(DisconnectProbe(unsafe { OwnedFd::from_raw_fd(raw) }))
    }
}
impl DisconnectProbe {
    pub fn closed(&self) -> io::Result<bool> {
        let mut poll = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut byte = 0u8;
        let eof = unsafe {
            libc::recv(
                self.0.as_raw_fd(),
                std::ptr::addr_of_mut!(byte).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        } == 0;
        Ok(poll.revents & (libc::POLLHUP | libc::POLLERR) != 0 || eof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disconnect_probe_cannot_escape_through_child_exec() {
        let (socket, _peer) = Stream::pair().unwrap();
        let probe = crate::disconnect_probe(&socket).unwrap();
        let flags = unsafe { libc::fcntl(probe.0.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
}
