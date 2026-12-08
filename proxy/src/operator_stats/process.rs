//! Process measurements stay separate from host/container and application views.
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::{fs, io::Read};

#[cfg(target_os = "linux")]
fn text(path: impl AsRef<std::path::Path>) -> Option<String> {
    let mut value = String::new();
    fs::File::open(path)
        .ok()?
        .take(128 * 1024)
        .read_to_string(&mut value)
        .ok()?;
    Some(value)
}

#[cfg(target_os = "linux")]
fn fields(source: &str, multiplier: u64) -> serde_json::Map<String, Value> {
    source
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let value: u64 = rest.split_whitespace().next()?.parse().ok()?;
            Some((key.into(), json!(value.saturating_mul(multiplier))))
        })
        .collect()
}

pub(crate) fn sample(pid: u32) -> Value {
    let Some(identity) = crate::host_lifecycle::process_token(pid.into()) else {
        return json!({"status":"unavailable","pid":pid});
    };
    let mut result = platform(pid);
    // A recycled PID or a disappearing process is a missing sample.
    if crate::host_lifecycle::process_token(pid.into()).as_ref() != Some(&identity) {
        return json!({"status":"unavailable","pid":pid,"reason":"process changed during sample"});
    }
    result["pid"] = json!(pid);
    result["start_identity"] = json!(identity);
    result
}

#[cfg(target_os = "linux")]
fn platform(pid: u32) -> Value {
    let path = format!("/proc/{pid}");
    let Some(status) = text(format!("{path}/status")) else {
        return json!({"status":"unavailable"});
    };
    let status = fields(&status, 1024);
    let stat = text(format!("{path}/stat")).unwrap_or_default();
    let stat: Vec<_> = stat
        .rsplit_once(')')
        .map(|(_, s)| s.split_whitespace().collect())
        .unwrap_or_default();
    let ticks = |index: usize| stat.get(index).and_then(|v| v.parse::<u64>().ok());
    // sysconf is process-independent and returns -1 on an unavailable setting.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let cpu = ticks(11)
        .zip(ticks(12))
        .filter(|_| hz > 0)
        .map(|(user, system)| (user + system) as f64 / hz as f64);
    let private = text(format!("{path}/smaps_rollup")).map(|s| fields(&s, 1024));
    let io = text(format!("{path}/io")).map(|s| fields(&s, 1));
    let fd = fs::read_dir(format!("{path}/fd"))
        .ok()
        .map(|entries| entries.take(16_385).filter_map(Result::ok).count());
    json!({"status":"observed","source":"Linux procfs","rss_bytes":status.get("VmRSS"),"peak_rss_bytes":status.get("VmHWM"),
        "anonymous_resident_bytes":status.get("RssAnon"),"file_resident_bytes":status.get("RssFile"),
        "swap_bytes":status.get("VmSwap"),"cpu_seconds":cpu,"threads":status.get("Threads").and_then(Value::as_u64).map(|v|v/1024),
        "fd_count":fd.map(|count|count.min(16_384)),"fd_count_truncated":fd.map(|count|count>16_384),"io":io,
        "private_bytes":private.as_ref().and_then(|s|Some(s.get("Private_Clean")?.as_u64()?+s.get("Private_Dirty")?.as_u64()?)),
        "shared_bytes":private.as_ref().and_then(|s|Some(s.get("Shared_Clean")?.as_u64()?+s.get("Shared_Dirty")?.as_u64()?)),
        "limits":["RSS/private/shared/swap are process views; do not add them to container totals or application capacities.","Null fields were not available from this process namespace. Descriptor enumeration examines at most 16385 entries; a truncated count is a lower bound."]})
}

#[cfg(target_os = "macos")]
#[allow(
    deprecated,
    reason = "Use libc's native Mach timebase ABI without adding a dependency for one conversion."
)]
fn platform(pid: u32) -> Value {
    // Native libproc structures and constants come from the maintained libc ABI.
    let mut task = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_taskinfo>() as i32;
    let read = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTASKINFO,
            0,
            task.as_mut_ptr().cast(),
            size,
        )
    };
    if read != size {
        return json!({"status":"unavailable","source":"macOS libproc"});
    }
    let task = unsafe { task.assume_init() };
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
    let read = unsafe {
        libc::proc_pid_rusage(pid as i32, libc::RUSAGE_INFO_V2, usage.as_mut_ptr().cast())
    };
    let usage = (read == 0).then(|| unsafe { usage.assume_init() });
    let mut timebase = libc::mach_timebase_info_data_t { numer: 0, denom: 0 };
    let cpu = if unsafe { libc::mach_timebase_info(&mut timebase) } == 0 && timebase.denom != 0 {
        Some(
            (task.pti_total_user as f64 + task.pti_total_system as f64) * timebase.numer as f64
                / timebase.denom as f64
                / 1e9,
        )
    } else {
        None
    };
    let mut descriptors = vec![0_u8; 64 * 1024];
    let fd_bytes = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDLISTFDS,
            0,
            descriptors.as_mut_ptr().cast(),
            descriptors.len() as i32,
        )
    };
    json!({"status":"observed","source":"macOS libproc","rss_bytes":task.pti_resident_size,
        "cpu_seconds":cpu,"threads":task.pti_threadnum,
        "physical_footprint_bytes":usage.as_ref().map(|u|u.ri_phys_footprint),
        "io":{"read_bytes":usage.as_ref().map(|u|u.ri_diskio_bytesread),"write_bytes":usage.as_ref().map(|u|u.ri_diskio_byteswritten)},
        "private_bytes":null,"shared_bytes":null,"swap_bytes":null,"fd_count":(fd_bytes>=0).then_some(fd_bytes as usize/std::mem::size_of::<libc::proc_fdinfo>()),"fd_count_truncated":(fd_bytes>=0).then_some(fd_bytes as usize>=descriptors.len()),
        "limits":["Physical footprint and RSS overlap; do not sum them. Private/shared residency and process swap are unavailable in this sampler. Descriptor collection uses at most 64 KiB; a truncated count is a lower bound."]})
}

#[cfg(windows)]
fn platform(_pid: u32) -> Value {
    json!({"status":"unavailable","source":"Windows native process sampler is not implemented"})
}

pub(crate) fn context() -> Value {
    #[cfg(target_os = "linux")]
    {
        let memory = text("/proc/meminfo").map(|s| fields(&s, 1024));
        let cgroup = text("/proc/self/cgroup").and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        });
        let cgroup = cgroup.filter(|p| !p.split('/').any(|part| part == ".."));
        let root =
            cgroup.map(|p| std::path::Path::new("/sys/fs/cgroup").join(p.trim_start_matches('/')));
        let get = |name: &str| {
            root.as_ref()
                .and_then(|root| text(root.join(name)))
                .map(|s| s.trim().to_owned())
        };
        json!({"boundary":"procfs host/container view visible to the proxy; may be nested, and is not a sum of owned processes",
            "host_total_bytes":memory.as_ref().and_then(|m|m.get("MemTotal")),"host_available_bytes":memory.as_ref().and_then(|m|m.get("MemAvailable")),
            "container_current_bytes":get("memory.current"),"container_limit_bytes":get("memory.max"),
            "container_events":get("memory.events"),"memory_pressure":get("memory.pressure").or_else(|| text("/proc/pressure/memory")),
            "availability":"Null fields are unavailable; cgroup v1 is not collected"})
    }
    #[cfg(target_os = "macos")]
    {
        json!({"boundary":"native macOS host process view; VM guest residency is separate","host_available_bytes":null,"container_limit_bytes":null,"memory_pressure":null,"availability":"host pressure is unavailable in this sampler"})
    }
    #[cfg(windows)]
    {
        json!({"boundary":"native Windows host process view; Hyper-V guests are separate", "availability":"host memory pressure is unavailable in this sampler"})
    }
}

#[cfg(unix)]
pub(crate) fn storage(path: &std::path::Path) -> Value {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return json!({"status":"unavailable"});
    };
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return json!({"status":"unavailable"});
    }
    let stat = unsafe { stat.assume_init() };
    // Darwin's block counts are u32; Linux's are u64 on supported hosts.
    #[cfg(target_os = "macos")]
    let (blocks, available) = (u64::from(stat.f_blocks), u64::from(stat.f_bavail));
    #[cfg(target_os = "linux")]
    let (blocks, available) = (stat.f_blocks, stat.f_bavail);
    json!({"status":"observed","available_bytes":available.saturating_mul(stat.f_frsize),
        "total_bytes":blocks.saturating_mul(stat.f_frsize),"available_inodes":stat.f_favail,
        "boundary":"filesystem containing this instance's data directory; may include unrelated data and may be virtualized"})
}

#[cfg(windows)]
pub(crate) fn storage(path: &std::path::Path) -> Value {
    match safeyolo_host_executor::windows::disk_space(path) {
        Ok((available, total)) => {
            json!({"status":"observed","available_bytes":available,"total_bytes":total,"available_inodes":null,"boundary":"Windows filesystem containing this instance's data directory; may include unrelated data"})
        }
        Err(error) => json!({"status":"unavailable","reason":error.to_string()}),
    }
}
