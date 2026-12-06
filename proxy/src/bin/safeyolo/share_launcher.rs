//! Reap the namespace launcher even after the mount command has exited.
use safeyolo_proxy::Error;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{FromRawFd, RawFd},
        unix::process::ExitStatusExt,
    },
    path::Path,
    process::Command,
};

pub(super) fn watch(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    if unsafe { libc::getuid() } == 0 {
        return Err("run the share launcher as the host account".into());
    }
    let bundle = args.next().ok_or("missing share bundle")?;
    let report: RawFd = args
        .next()
        .and_then(|fd| fd.into_string().ok())
        .ok_or("missing launcher report descriptor")?
        .parse()?;
    if report < 3 || unsafe { libc::fcntl(report, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err("invalid launcher report descriptor".into());
    }
    let mut report = unsafe { File::from_raw_fd(report) };
    let program = args.next().ok_or("missing share launcher")?;
    // Only the child needs the inherited namespace, source and gofer descriptors.
    // Collect them before spawning so the child's own wait handle stays intact.
    let mut inherited = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        let fd: RawFd = entry?.file_name().to_string_lossy().parse()?;
        if fd != 2 && unsafe { libc::fcntl(fd, libc::F_GETFD) } == 0 {
            inherited.push(fd);
        }
    }
    let mut child = Command::new(program).args(args).spawn()?;
    for fd in inherited {
        unsafe { libc::close(fd) };
    }
    let pid = child.id();
    let identity = (|| -> Result<Value, Error> {
        report.write_all(&pid.to_ne_bytes())?;
        let identity: Value = serde_json::from_reader((&report).take(64 * 1024))?;
        if identity["launcher_pid"] != pid || !identity["gofer_token"].is_string() {
            return Err("invalid gofer launch acknowledgement".into());
        }
        Ok(identity)
    })();
    let mut observation = match identity {
        Ok(identity) => identity,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    drop(report);
    // util-linux unshare propagates its child's exit status or terminating
    // signal. Record the process we actually waited for, which could also
    // have been signalled directly.
    let status = child.wait()?;
    observation["exit_code"] = json!(status.code());
    observation["signal"] = json!(status.signal());
    observation["observed_at"] = time::OffsetDateTime::now_utc().unix_timestamp().into();
    // Each run and attachment owns a unique bundle. Never race a later
    // attach/remove by rewriting runtime.json from this independent process.
    safeyolo_proxy::guest_commands::write_json(
        &Path::new(&bundle).join("launcher-exit.json"),
        &observation,
    )?;
    Ok(())
}
