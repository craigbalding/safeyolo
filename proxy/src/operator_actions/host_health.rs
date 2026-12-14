use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) const ACTION: &str = "host.health";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Parameters {
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u32,
}

fn default_ttl() -> u32 {
    1800
}

impl Parameters {
    pub fn parse(value: Value) -> crate::approvals::Result<Self> {
        let parameters: Self =
            serde_json::from_value(if value.is_null() { json!({}) } else { value })
                .map_err(|_| crate::approvals::invalid("supply only optional ttl_seconds"))?;
        if !(60..=3600).contains(&parameters.ttl_seconds) {
            return Err(crate::approvals::invalid("use 60–3600 seconds"));
        }
        Ok(parameters)
    }
}

pub(crate) fn available() -> bool {
    cfg!(target_os = "linux") && std::path::Path::new("/proc/stat").is_file()
}

pub(crate) async fn observe(view: &str) -> Result<Value, &'static str> {
    #[cfg(target_os = "linux")]
    {
        let read = match view {
            "capacity" => linux::capacity,
            "contributors" => linux::contributors,
            _ => return Err("Unknown host health view"),
        };
        return tokio::task::spawn_blocking(read)
            .await
            .map_err(|_| "Host health observation unavailable");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = view;
        Err("Host health is unavailable on this platform")
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use serde_json::{Value, json};
    use std::{fs, io::Read, path::Path};

    fn text(path: impl AsRef<Path>) -> Option<String> {
        let mut bytes = String::new();
        fs::File::open(path)
            .ok()?
            .take(65_537)
            .read_to_string(&mut bytes)
            .ok()?;
        (bytes.len() <= 65_536).then_some(bytes)
    }

    fn filesystem_capacity(path: &Path) -> Value {
        let mut capacity = crate::operator_stats::process::storage(path);
        if let Some(fields) = capacity.as_object_mut() {
            fields.remove("boundary");
        }
        capacity
    }

    pub(super) fn capacity() -> Value {
        let uptime = text("/proc/uptime")
            .and_then(|line| line.split_whitespace().next()?.parse::<f64>().ok());
        let cpu = text("/proc/stat").and_then(|data| {
            let line = data.lines().next()?.strip_prefix("cpu ")?;
            let ticks: Vec<u64> = line
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            Some(json!(ticks))
        });
        let memory = text("/proc/meminfo");
        let memory_bytes = |key: &str| {
            memory.as_ref()?.lines().find_map(|line| {
                let (field, value) = line.split_once(':')?;
                if field != key {
                    return None;
                }
                value
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(1024)
            })
        };
        // With modes=0 adjtimex reads the local kernel clock discipline.
        let mut clock: libc::timex = unsafe { std::mem::zeroed() };
        let clock_state = unsafe { libc::adjtimex(&mut clock) };
        let local_storage = text("/proc/self/mountinfo").map(|mounts| {
            let mut seen = std::collections::BTreeSet::new();
            mounts.lines().filter_map(|line| {
                let (mount, filesystem) = line.split_once(" - ")?;
                let mut mount = mount.split_whitespace();
                let device = mount.nth(2)?;
                let path = mount.nth(1)?;
                let kind = filesystem.split_whitespace().next()?;
                if !matches!(kind, "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs" | "zfs")
                    || path.contains('\\')
                    || !seen.insert(device)
                {
                    return None;
                }
                Some(json!({"mount":path,"type":kind,"capacity":filesystem_capacity(Path::new(path))}))
            }).take(16).collect::<Vec<_>>()
        });
        json!({
            "uptime_seconds":uptime,
            "clock_synchronized":(clock_state >= 0).then_some(clock_state != libc::TIME_ERROR && clock.status & libc::STA_UNSYNC == 0),
            "cpu_ticks":cpu,
            "cpu_tick_columns":["user","nice","system","idle","iowait","irq","softirq","steal","guest","guest_nice"],
            "memory":{"total_bytes":memory_bytes("MemTotal"),"available_bytes":memory_bytes("MemAvailable")},
            "swap":{"total_bytes":memory_bytes("SwapTotal"),"free_bytes":memory_bytes("SwapFree")},
            "local_filesystems":local_storage,
            "root_filesystem":filesystem_capacity(Path::new("/")),
            "pressure":{"cpu":text("/proc/pressure/cpu"),"memory":text("/proc/pressure/memory"),"io":text("/proc/pressure/io")}
        })
    }

    pub(super) fn contributors() -> Value {
        const MAX_PROCESSES: usize = 4096;
        const MAX_RETURNED: usize = 10;
        let Ok(entries) = fs::read_dir("/proc") else {
            return json!({"status":"unavailable"});
        };
        let mut processes = Vec::new();
        let mut examined = 0;
        let mut complete = true;
        for entry in entries {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if examined == MAX_PROCESSES {
                complete = false;
                break;
            }
            examined += 1;
            let Some(process) = read_process(pid, &entry.path()) else {
                complete = false;
                continue;
            };
            processes.push(process);
        }
        processes.sort_unstable_by_key(|row| {
            (
                std::cmp::Reverse(row["resident_memory_pages"].as_u64()),
                row["pid"].as_u64(),
            )
        });
        let memory: Vec<_> = processes.iter().take(MAX_RETURNED).cloned().collect();
        processes.sort_unstable_by_key(|row| {
            (
                std::cmp::Reverse(row["lifetime_cpu_ticks"].as_u64()),
                row["pid"].as_u64(),
            )
        });
        json!({"top_resident_memory":memory,"top_lifetime_cpu":processes.into_iter().take(MAX_RETURNED).collect::<Vec<_>>(),
            "examined":examined,"complete":complete})
    }

    fn read_process(pid: u32, path: &Path) -> Option<Value> {
        let stat = text(path.join("stat"))?;
        let (prefix, columns) = stat.rsplit_once(") ")?;
        let (_, name) = prefix.split_once(" (")?;
        let mut columns = columns.split_whitespace();
        let user: u64 = columns.nth(11)?.parse().ok()?;
        let system: u64 = columns.next()?.parse().ok()?;
        let resident: u64 = columns.nth(8)?.parse().ok()?;
        Some(
            json!({"pid":pid,"name":name,"resident_memory_pages":resident,"lifetime_cpu_ticks":user.saturating_add(system)}),
        )
    }
}
