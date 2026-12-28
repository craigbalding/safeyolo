//! Readiness check for synthetic Linux `runsc-sandbox` test backends.
//!
//! `Command::spawn` returns as soon as `fork()` completes, before `execve()`
//! updates `/proc/<pid>/cmdline`. Production `host_runs::authority` validates
//! `/proc/<pid>/cmdline` via `host_boot::is_runsc_boot`, so synthetic test
//! spawners must wait until `cmdline` reflects the exec'd `runsc-sandbox`
//! argv before exposing the backend PID to the proxy.

use std::{
    ffi::OsStr,
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Child,
    time::{Duration, Instant},
};

#[allow(dead_code)]
pub(crate) fn runsc_root_for(instance_root: &Path) -> PathBuf {
    std::env::var_os("SAFEYOLO_RUNSC_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| instance_root.join("run"))
}

fn matches_runsc_boot(command: &[u8], id: &str, root: &Path) -> bool {
    let fields: Vec<&[u8]> = command.split(|byte| *byte == 0).collect();
    let root_bytes = root.as_os_str().as_bytes();
    fields.contains(&id.as_bytes())
        && fields.contains(&b"boot".as_slice())
        && (fields
            .windows(2)
            .any(|pair| pair[0] == b"--root" && pair[1] == root_bytes)
            || fields
                .iter()
                .any(|field| field.strip_prefix(b"--root=") == Some(root_bytes)))
        && fields.first().is_some_and(|arg| {
            Path::new(OsStr::from_bytes(arg))
                .file_name()
                .is_some_and(|name| name == "runsc" || name == "runsc-sandbox")
        })
}

pub(crate) fn wait_for_runsc_cmdline(child: &mut Child, generation: &str, runsc_root: &Path) {
    let pid = child.id();
    let expected_id = format!("safeyolo-{generation}");
    let cmdline_path = PathBuf::from(format!("/proc/{pid}/cmdline"));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(cmdline) = fs::read(&cmdline_path)
            && matches_runsc_boot(&cmdline, &expected_id, runsc_root)
        {
            return;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "synthetic runsc-sandbox child {pid} exited before execve() completed"
        );
        assert!(
            Instant::now() < deadline,
            "synthetic runsc-sandbox child {pid} cmdline did not match expected runsc boot argv within 5s: {:?}",
            fs::read(&cmdline_path)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
