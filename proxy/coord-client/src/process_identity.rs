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
