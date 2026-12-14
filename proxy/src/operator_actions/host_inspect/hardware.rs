use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub(super) enum Component {
    Cpu,
    Memory,
    Gpu { slot: String },
    Thermal { zone: String },
    Battery { name: String },
    Disk { name: String },
    DiskSmart { name: String },
}

impl Component {
    pub fn subject(&self) -> String {
        match self {
            Self::Cpu => "CPU features and virtualization".into(),
            Self::Memory => "memory and hardware error counters".into(),
            Self::Gpu { slot } => format!("GPU {slot}, driver and status"),
            Self::Thermal { zone } => format!("thermal zone {zone}"),
            Self::Battery { name } => format!("battery {name}"),
            Self::Disk { name } => format!("block device {name} and kernel I/O status"),
            Self::DiskSmart { name } => format!("block device {name} SMART health check"),
        }
    }

    pub fn selected_device(&self) -> bool {
        !matches!(self, Self::Cpu | Self::Memory)
    }

    pub fn valid(&self) -> bool {
        let selector = |value: &str| {
            !value.is_empty()
                && value.len() <= 64
                && value.as_bytes()[0].is_ascii_alphanumeric()
                && value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
        };
        match self {
            Self::Cpu | Self::Memory => true,
            Self::Thermal { zone } => zone.strip_prefix("thermal_zone").is_some_and(|id| {
                !id.is_empty() && id.len() <= 6 && id.bytes().all(|c| c.is_ascii_digit())
            }),
            Self::Battery { name } | Self::Disk { name } | Self::DiskSmart { name } => {
                selector(name)
            }
            Self::Gpu { slot } => {
                let bytes = slot.as_bytes();
                bytes.len() == 12
                    && bytes.iter().enumerate().all(|(i, byte)| match i {
                        4 | 7 => *byte == b':',
                        10 => *byte == b'.',
                        _ => byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase(),
                    })
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::operator_actions::service_triage::linux::read;
    use serde_json::{Value, json};
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, MetadataExt},
        path::{Path, PathBuf},
        process::Stdio,
        time::Duration,
    };

    fn device(component: &Component) -> Option<PathBuf> {
        let link = match component {
            Component::Gpu { slot } => Path::new("/sys/bus/pci/devices").join(slot),
            Component::Thermal { zone } => Path::new("/sys/class/thermal").join(zone),
            Component::Battery { name } => Path::new("/sys/class/power_supply").join(name),
            Component::Disk { name } | Component::DiskSmart { name } => {
                Path::new("/sys/class/block").join(name)
            }
            _ => return None,
        };
        let path = link.canonicalize().ok()?;
        if !path.starts_with("/sys/devices") || path == Path::new("/sys/devices") {
            return None;
        }
        let accepted = match component {
            Component::Gpu { .. } => {
                text(&path, "class").is_some_and(|class| class.starts_with("0x03"))
            }
            Component::Battery { .. } => text(&path, "type").as_deref() == Some("Battery"),
            _ => true,
        };
        accepted.then_some(path)
    }

    fn fingerprint(path: &Path) -> Option<Value> {
        let metadata = fs::metadata(path).ok()?;
        let boot = read("/proc/sys/kernel/random/boot_id")?;
        Some(
            json!({"boot_id":boot.trim(),"device":metadata.dev(),"inode":metadata.ino(),"path":path}),
        )
    }

    pub(in crate::operator_actions::host_inspect) fn pin(component: &Component) -> Option<Value> {
        if !component.selected_device() {
            return Some(Value::Null);
        }
        fingerprint(&device(component)?)
    }

    fn text(path: &Path, field: &str) -> Option<String> {
        let resolved = path.join(field).canonicalize().ok()?;
        if !resolved.starts_with(path) {
            return None;
        }
        read(resolved).map(|value| value.trim().to_owned())
    }

    fn number(path: &Path, field: &str) -> Option<i64> {
        text(path, field)?.parse().ok()
    }

    fn choice(path: &Path, field: &str, values: &[&str]) -> Option<String> {
        text(path, field).filter(|value| values.contains(&value.as_str()))
    }

    fn hex(path: &Path, field: &str) -> Option<u32> {
        u32::from_str_radix(text(path, field)?.strip_prefix("0x")?, 16).ok()
    }

    fn block_identity(sysfs: &Path, node: &Path) -> Option<(u64, u64, u64)> {
        let metadata = node.symlink_metadata().ok()?;
        if !metadata.file_type().is_block_device() || sysfs.join("partition").exists() {
            return None;
        }
        let device = metadata.rdev() as libc::dev_t;
        let number = format!("{}:{}", libc::major(device), libc::minor(device));
        (text(sysfs, "dev")? == number).then_some((metadata.dev(), metadata.ino(), metadata.rdev()))
    }

    async fn smart(name: &str, sysfs: &Path) -> Result<Value, &'static str> {
        use tokio::io::AsyncReadExt;
        let node = Path::new("/dev").join(name);
        let identity =
            block_identity(sysfs, &node).ok_or("Select a matching whole block device")?;
        let mut child = tokio::process::Command::new("/usr/sbin/smartctl")
            .kill_on_drop(true)
            .args(["--json", "--health", "--nocheck=standby", "--"])
            .arg(&node)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "SMART reader is unavailable")?;
        let mut output = Vec::new();
        let limit = 16_384;
        let mut stdout = child
            .stdout
            .take()
            .ok_or("SMART diagnostics unavailable")?
            .take(limit + 1);
        let status = tokio::time::timeout(Duration::from_secs(5), async {
            stdout
                .read_to_end(&mut output)
                .await
                .map_err(|_| "SMART reader failed")?;
            if output.len() as u64 > limit {
                return Err("SMART diagnostics exceeded the read limit");
            }
            child
                .wait()
                .await
                .ok()
                .and_then(|status| status.code())
                .ok_or("SMART reader failed")
        })
        .await
        .map_err(|_| "SMART reader timed out")??;
        if block_identity(sysfs, &node) != Some(identity) {
            return Err("Approved block device changed during SMART inspection");
        }
        if status & 7 != 0 {
            return Err("SMART health unavailable for this device or host account");
        }
        let data: Value =
            serde_json::from_slice(&output).map_err(|_| "SMART diagnostics unavailable")?;
        let passed = data["smart_status"]["passed"]
            .as_bool()
            .ok_or("SMART health unavailable")?;
        Ok(json!({"block_device":name,"smart_passed":passed}))
    }

    fn cpu() -> Value {
        let info = read("/proc/cpuinfo");
        let known = [
            "vmx",
            "svm",
            "hypervisor",
            "aes",
            "avx",
            "avx2",
            "avx512f",
            "sse4_2",
            "asimd",
            "sha2",
        ];
        let features = info.as_ref().map(|info| {
            let mut rows = info.lines().filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                matches!(name.trim(), "flags" | "Features").then_some(value)
            });
            let first = rows.next().unwrap_or("");
            let mut common: Vec<_> = known
                .into_iter()
                .filter(|feature| first.split_whitespace().any(|flag| flag == *feature))
                .collect();
            for row in rows {
                common.retain(|feature| row.split_whitespace().any(|flag| flag == *feature));
            }
            common
        });
        json!({"architecture":std::env::consts::ARCH,
            "available_logical_cpus":std::thread::available_parallelism().ok().map(|value|value.get()),
            "common_features":features,"kvm_device_present":Path::new("/dev/kvm").exists()})
    }

    fn memory() -> Value {
        let info = read("/proc/meminfo");
        let field = |key| {
            info.as_ref()?.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name != key {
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
        json!({"memory_total_bytes":field("MemTotal"),"memory_available_bytes":field("MemAvailable"),
            "hardware_corrupted_bytes":field("HardwareCorrupted")})
    }

    pub(in crate::operator_actions::host_inspect) async fn observe_smart(
        component: &Component,
        approved: &Value,
    ) -> Result<Value, &'static str> {
        let Component::DiskSmart { name } = component else {
            return Err("Select a SMART target");
        };
        let path = device(component).ok_or("Approved hardware device unavailable")?;
        if fingerprint(&path).as_ref() != Some(approved) {
            return Err("Approved hardware device identity changed");
        }
        let result = smart(name, &path).await?;
        if pin(component).as_ref() != Some(approved) {
            return Err("Approved hardware device changed during inspection");
        }
        Ok(result)
    }

    pub(in crate::operator_actions::host_inspect) fn observe(
        component: &Component,
        approved: &Value,
    ) -> Result<Value, &'static str> {
        match component {
            Component::Cpu => return Ok(cpu()),
            Component::Memory => return Ok(memory()),
            _ => {}
        }
        let path = device(component).ok_or("Approved hardware device unavailable")?;
        if fingerprint(&path).as_ref() != Some(approved) {
            return Err("Approved hardware device identity changed");
        }
        let result = match component {
            Component::Gpu { slot } => {
                let driver = fs::read_link(path.join("driver"))
                    .ok()
                    .and_then(|path| path.file_name()?.to_str().map(str::to_owned))
                    .filter(|name| {
                        name.len() <= 64
                            && name
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
                    });
                json!({"slot":slot,"vendor_code":hex(&path,"vendor"),"device_code":hex(&path,"device"),"driver":driver,
                    "runtime_power":choice(&path,"power/runtime_status",&["active","suspended","suspending","resuming","unsupported","error"])})
            }
            Component::Thermal { zone } => {
                json!({"zone":zone,"temperature_millicelsius":number(&path,"temp")})
            }
            Component::Battery { name } => {
                json!({"battery":name,"capacity_percent":number(&path,"capacity"),
                "cycle_count":number(&path,"cycle_count"),
                "status":choice(&path,"status",&["Unknown","Charging","Discharging","Not charging","Full"]),
                "health":choice(&path,"health",&["Unknown","Good","Overheat","Dead","Over voltage","Unspecified failure","Cold","Watchdog timer expire","Safety timer expire","Over current","Calibration required","Warm","Cool","Hot"])})
            }
            Component::Disk { name } => {
                let controller = path.join("device").canonicalize().ok().filter(|device| {
                    device.starts_with("/sys/devices")
                        && device != Path::new("/sys/devices")
                        && device != &path
                        && path.starts_with(device)
                });
                let counters = text(&path, "stat").and_then(|line| {
                    let values: Vec<u64> = line.split_whitespace().map(str::parse).collect::<Result<_,_>>().ok()?;
                    (values.len() >= 11).then(|| json!({"reads_completed":values[0],
                        "writes_completed":values[4],"requests_in_flight":values[8],"io_milliseconds":values[9]}))
                });
                json!({"block_device":name,"size_512_byte_sectors":number(&path,"size"),
                "kernel_state":controller.as_deref().and_then(|device|choice(device,"state",&["running","live","offline","blocked","quiesce","suspended","deleting","dead","new","transport-offline"])),
                "kernel_io_errors":controller.as_deref().and_then(|device|number(device,"ioerr_cnt")),
                "kernel_io":counters,
                "read_only":number(&path,"ro").map(|value|value==1),
                "smart_health":"unavailable_from_sysfs"})
            }
            _ => return Err("Unknown hardware selector"),
        };
        if pin(component).as_ref() != Some(approved) {
            return Err("Approved hardware device changed during inspection");
        }
        Ok(result)
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::{observe, observe_smart, pin};
