//! Stable live-process identity shared by host and guest supervision.
#[cfg(target_os = "linux")]
pub fn process_token(pid: i64) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    if fields.first() == Some(&"Z") {
        return None;
    }
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(format!("linux:{}:{pid}:{}", boot.trim(), fields.get(19)?))
}

#[cfg(target_os = "macos")]
pub fn process_token(pid: i64) -> Option<String> {
    macos_process_token_detail(pid).ok()
}

/// Observe an exited, unreaped process when macOS no longer exposes its birth.
/// Failed inspection and live processes do not establish exit.
#[cfg(target_os = "macos")]
pub fn macos_process_is_zombie(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    std::process::Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "stat="])
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .trim()
                    .starts_with('Z')
        })
}

#[cfg(target_os = "macos")]
pub fn macos_process_token_detail(pid: i64) -> Result<String, String> {
    let pid = i32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| format!("stage=pid invalid_pid={pid}"))?;
    let mut info = std::mem::MaybeUninit::<DarwinProcessInfo>::zeroed();
    let size = std::mem::size_of::<DarwinProcessInfo>();
    if size != 136 {
        return Err(format!(
            "stage=proc_pidinfo_layout expected=136 observed={size}"
        ));
    }
    let returned = unsafe { proc_pidinfo(pid, 3, 0, info.as_mut_ptr().cast(), size as i32) };
    if returned != size as i32 {
        let errno = if returned <= 0 {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            None
        };
        return Err(format!(
            "stage=proc_pidinfo return={returned} expected={size} errno={errno:?}"
        ));
    }
    let info = unsafe { info.assume_init() };
    if info.first_fields[3] != pid as u32
        || info.started_seconds == 0
        || info.started_microseconds >= 1_000_000
    {
        return Err(format!(
            "stage=process_birth observed_pid={} seconds={} microseconds={}",
            info.first_fields[3], info.started_seconds, info.started_microseconds
        ));
    }
    Ok(format!(
        "darwin:{pid}:{}:{}",
        info.started_seconds, info.started_microseconds
    ))
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct DarwinProcessInfo {
    first_fields: [u32; 12],
    command: [u8; 16],
    name: [u8; 32],
    other_fields: [u32; 5],
    started_seconds: u64,
    started_microseconds: u64,
}

#[cfg(target_os = "macos")]
#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut libc::c_void, size: i32) -> i32;
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn observes_zombies_without_treating_live_processes_as_exited() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let live_token = process_token(i64::from(pid));
        let live_zombie = macos_process_is_zombie(pid);
        child.kill().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let zombie = loop {
            if macos_process_is_zombie(pid) {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let dead_token = process_token(i64::from(pid));
        let signal_zero = unsafe { libc::kill(pid, 0) };
        child.wait().unwrap();
        assert!(live_token.is_some());
        assert!(!live_zombie);
        assert!(zombie);
        assert!(dead_token.is_none());
        assert_eq!(signal_zero, 0);
        assert!(!macos_process_is_zombie(pid));
        assert!(!macos_process_is_zombie(0));
    }
}
