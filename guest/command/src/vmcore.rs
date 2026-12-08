//! Prepare kdump only for the selected managed VM; report current kernel facts.
use crate::{Error, Paths, read_json, write_json};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    process::Command,
};

const RECORD: &str = "/safeyolo-status/vmcore.json";
const DESTINATION: &str = "/safeyolo-vmcore";

// Linux asm-generic/unistd.h assigns 294 to kexec_file_load on ARM64.
// libc 0.2.189 omits the constant for ARM64 musl.
#[cfg(all(target_arch = "aarch64", target_env = "musl"))]
const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;
#[cfg(not(all(target_arch = "aarch64", target_env = "musl")))]
const SYS_KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;

fn word(value: &Value, key: &str) -> Result<String, Error> {
    let text = value[key].as_str().ok_or("missing vmcore identity")?;
    if text.is_empty()
        || !text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        return Err(format!("invalid vmcore {key}").into());
    }
    Ok(text.to_owned())
}

fn regular(path: &Path, write: bool) -> Result<File, Error> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(format!(
            "vmcore input/destination is not regular: {}",
            path.display()
        )
        .into());
    }
    Ok(file)
}

fn digest(file: &mut File) -> Result<String, Error> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut bytes = [0; 64 * 1024];
    loop {
        let count = file.read(&mut bytes)?;
        if count == 0 {
            break;
        }
        digest.update(&bytes[..count]);
    }
    file.rewind()?;
    Ok(digest
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn number(path: &str) -> Result<u64, Error> {
    let value = fs::read_to_string(path).map_err(|error| {
        format!("running kernel capture facility {path} is unavailable: {error}; inspect its exact kernel build support")
    })?;
    Ok(value.trim().parse()?)
}

fn load(context: &Value, boot: &str) -> Result<Value, Error> {
    let run = word(context, "generation")?;
    let memory = context["vmcore"]["reserved_memory_mb"]
        .as_u64()
        .ok_or("missing capture memory selection")?;
    let reserved = number("/sys/kernel/kexec_crash_size")?;
    if reserved
        < memory
            .checked_mul(1024 * 1024)
            .ok_or("capture memory overflow")?
        || reserved == 0
    {
        return Err("running kernel has no sufficient crashkernel reservation; stop/start with a supported managed kernel".into());
    }
    let mounted = Command::new("mountpoint")
        .args(["-q", DESTINATION])
        .status()?;
    fs::create_dir_all(DESTINATION)?;
    if !mounted.success() {
        let mounted = Command::new("mount")
            .args(["-t", "virtiofs", "vmcore", DESTINATION])
            .output()?;
        if !mounted.status.success() {
            return Err("selected durable vmcore destination could not be mounted".into());
        }
    }
    let slot = regular(
        &Path::new(DESTINATION).join(format!("vmcore-{run}.incomplete")),
        true,
    )?;
    let expected = context["vmcore"]["reserved_storage_bytes"]
        .as_u64()
        .ok_or("missing capture storage reservation")?;
    if slot.metadata()?.len() < expected {
        return Err("selected durable vmcore destination has no sufficient reserved file".into());
    }
    let mut image = regular(Path::new("/safeyolo/vmcore/Image"), false)?;
    let initrd = regular(Path::new("/safeyolo/vmcore/initramfs.cpio.gz"), false)?;
    let image_sha256 = digest(&mut image)?;
    if context["vmcore"]["image_sha256"] != format!("sha256:{image_sha256}") {
        return Err("staged capture Image differs from its host-recorded identity".into());
    }
    let command = std::ffi::CString::new(format!(
        "console=hvc0 rdinit=/init nr_cpus=1 reset_devices safeyolo.vmcore=1 safeyolo.vmcore_run={run} safeyolo.vmcore_boot={boot} safeyolo.vmcore_image={image_sha256}"
    ))?;
    // KEXEC_FILE_ON_CRASH loads a capture kernel; it does not trigger a panic.
    // Descriptors stay open for the synchronous syscall. Both files are
    // regular, host-staged inputs; the kernel owns ARM64 ELF/DTB preparation.
    let loaded = unsafe {
        libc::syscall(
            SYS_KEXEC_FILE_LOAD,
            image.as_raw_fd(),
            initrd.as_raw_fd(),
            command.as_bytes_with_nul().len(),
            command.as_ptr(),
            2_u64,
        )
    };
    if loaded != 0 {
        return Err(format!(
            "capture kernel load failed: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    if number("/sys/kernel/kexec_crash_loaded")? != 1 {
        return Err("capture load returned without a loaded crash kernel".into());
    }
    Ok(json!({"reserved_memory_bytes":reserved,"image_sha256":format!("sha256:{image_sha256}")}))
}

pub(super) fn prepare(paths: &Paths) -> Result<i32, Error> {
    let context = read_json(&paths.context, 128 * 1024)?;
    if context["vmcore"]["enabled"] != true {
        return Ok(0);
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = boot.trim();
    let mut record = json!({"source":"guest_kernel","generation":word(&context,"generation")?,
        "boot_id":boot,"prepared_at_unix_seconds":crate::now(),"state":"not_ready"});
    let result = load(&context, boot);
    match &result {
        Ok(observed) => {
            record
                .as_object_mut()
                .unwrap()
                .extend(observed.as_object().unwrap().clone());
            record["state"] = json!("ready");
        }
        Err(error) => record["reason"] = json!(error.to_string()),
    }
    write_json(Path::new(RECORD), &record)?;
    println!("{record}");
    Ok(i32::from(result.is_err()))
}

pub(super) fn status(paths: &Paths) -> Result<i32, Error> {
    let context = read_json(&paths.context, 128 * 1024)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let mut observed = json!({"source":"current guest kernel","boot_id":boot.trim(),
        "generation":context["generation"],"observed_at_unix_seconds":crate::now(),
        "running_selection":context["vmcore"],"state":"disabled"});
    if context["vmcore"]["enabled"] == true {
        let record = read_json(Path::new(RECORD), 16 * 1024)?;
        observed["preparation"] = record.clone();
        let current = (|| -> Result<(), Error> {
            observed["crash_loaded"] = json!(number("/sys/kernel/kexec_crash_loaded")? == 1);
            let reserved = number("/sys/kernel/kexec_crash_size")?;
            observed["reserved_memory_bytes"] = json!(reserved);
            if reserved
                < context["vmcore"]["reserved_memory_mb"]
                    .as_u64()
                    .ok_or("missing capture memory selection")?
                    .checked_mul(1024 * 1024)
                    .ok_or("capture memory overflow")?
            {
                return Err("running kernel capture memory reservation is insufficient".into());
            }
            let run = word(&context, "generation")?;
            let slot = regular(
                &Path::new(DESTINATION).join(format!("vmcore-{run}.incomplete")),
                true,
            )?;
            if slot.metadata()?.len()
                < context["vmcore"]["reserved_storage_bytes"]
                    .as_u64()
                    .ok_or("missing capture storage reservation")?
            {
                return Err("selected durable vmcore destination reservation is incomplete".into());
            }
            Ok(())
        })();
        observed["state"] = json!(if record["generation"] != context["generation"]
            || record["boot_id"] != boot.trim()
        {
            "stale"
        } else if current.is_err() || observed["crash_loaded"] != true || record["state"] != "ready"
        {
            "not_ready"
        } else {
            "ready"
        });
        if observed["state"] == "stale" {
            observed["reason"] = json!("capture preparation belongs to another boot or run");
        } else if observed["state"] == "not_ready" {
            observed["reason"] = record["reason"].clone();
            if record["state"] == "ready"
                && let Err(error) = current
            {
                observed["reason"] = json!(error.to_string());
            }
            if observed["reason"].is_null() {
                observed["reason"] = json!("the crash kernel is no longer loaded");
            }
        }
    }
    println!("{observed}");
    Ok(0)
}
