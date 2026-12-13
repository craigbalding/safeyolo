use std::{io, time::Duration};
use tokio::process::{Child, Command};

pub(super) async fn spawn_helper(command: &mut Command) -> io::Result<Child> {
    // A concurrent fork can briefly inherit the closed-on-exec writer on Linux.
    // Retry only before a helper has started. The caller's deadline still applies.
    for delay_ms in [5, 10, 20] {
        match command.spawn() {
            Err(error)
                if cfg!(target_os = "linux") && error.raw_os_error() == Some(libc::ETXTBSY) =>
            {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            result => return result,
        }
    }
    command.spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    fn command_with_start_errors(errors: &[u8]) -> Command {
        use std::{io::Write, os::fd::AsRawFd, os::unix::net::UnixStream};
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(errors).unwrap();
        drop(writer);
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 7"]).kill_on_drop(true);
        // The child's pre-exec hook uses only read and returns a controlled
        // startup error. The pipe advances across failed forks without a VM.
        unsafe {
            command.pre_exec(move || {
                let mut errno = 0u8;
                if libc::read(reader.as_raw_fd(), (&raw mut errno).cast(), 1) != 1 {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                if errno == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(i32::from(errno)))
                }
            });
        }
        command
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn transient_busy_error_retries_only_the_failed_start() {
        let mut command = command_with_start_errors(&[libc::ETXTBSY as u8, 0]);
        assert_eq!(
            spawn_helper(&mut command)
                .await
                .unwrap()
                .wait()
                .await
                .unwrap()
                .code(),
            Some(7)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn persistent_busy_error_preserves_the_start_error() {
        let mut command = command_with_start_errors(&[libc::ETXTBSY as u8; 4]);
        assert_eq!(
            spawn_helper(&mut command).await.unwrap_err().raw_os_error(),
            Some(libc::ETXTBSY)
        );
    }

    #[tokio::test]
    async fn started_helper_keeps_its_nonzero_exit() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 7"]);
        assert_eq!(
            spawn_helper(&mut command)
                .await
                .unwrap()
                .wait()
                .await
                .unwrap()
                .code(),
            Some(7)
        );
    }

    #[tokio::test]
    async fn unrelated_start_error_is_returned() {
        let root = tempfile::tempdir().unwrap();
        let mut command = Command::new(root.path().join("missing-helper"));
        assert_eq!(
            spawn_helper(&mut command).await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
