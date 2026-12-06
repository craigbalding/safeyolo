//! Fork the gofer into the PID namespace prepared by unshare and reap it directly.
use safeyolo_proxy::Error;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::Command,
};

fn private_fd(arg: Option<OsString>) -> Result<File, Error> {
    let fd: RawFd = arg
        .and_then(|s| s.into_string().ok())
        .ok_or("missing share launcher descriptor")?
        .parse()?;
    if fd < 3
        || unsafe { libc::fcntl(fd, libc::F_GETFD) } != 0
        || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err("invalid share launcher descriptor".into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn watch(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let executable = private_fd(args.next())?;
    let report = private_fd(args.next())?;
    let mut exit = private_fd(args.next())?;
    drop(executable);
    // Keep unshare --kill-child semantics. The child is PID 1 in its new
    // namespace, so getppid() cannot identify its parent across this boundary.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let parent = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let mut command = Command::new("/bin/sh");
    command.args(args);
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut poll = libc::pollfd {
                fd: parent.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            match libc::poll(&mut poll, 1, 0) {
                0 => Ok(()),
                -1 => Err(io::Error::last_os_error()),
                _ => Err(io::Error::from_raw_os_error(libc::ESRCH)),
            }
        });
    }
    // Only the child needs the inherited namespace, source and gofer
    // descriptors. Close the launcher's copies so disconnects still propagate.
    let mut inherited = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        let fd: RawFd = entry?.file_name().to_string_lossy().parse()?;
        if fd != 2 && unsafe { libc::fcntl(fd, libc::F_GETFD) } == 0 {
            inherited.push(fd);
        }
    }
    let mut child = command.spawn()?;
    for fd in inherited {
        unsafe { libc::close(fd) };
    }
    let identity: Result<Value, _> = serde_json::from_reader(report.take(64 * 1024));
    let mut observation = match identity {
        Ok(identity)
            if identity["gofer_pid"] == child.id()
                && identity["launcher_pid"] == std::process::id() =>
        {
            identity
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("missing or mismatched gofer launch acknowledgement".into());
        }
    };
    let status = child.wait()?;
    observation["exit_code"] = json!(status.code());
    observation["signal"] = json!(status.signal());
    observation["observed_at"] = time::OffsetDateTime::now_utc().unix_timestamp().into();
    exit.write_all(&serde_json::to_vec(&observation)?)?;
    Ok(())
}
