//! Opt-in managed-VM capture inputs and private, run-bound dump storage.
use crate::{Error, host_agents::Agent};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

#[cfg(unix)]
use std::os::{
    fd::AsRawFd,
    unix::fs::{DirBuilderExt, OpenOptionsExt},
};

pub(crate) const DEFAULT_MEMORY_MB: i64 = 128;

#[cfg(unix)]
fn reserve(file: &File, bytes: u64) -> Result<(), Error> {
    let length = i64::try_from(bytes)?;
    #[cfg(target_os = "macos")]
    {
        let mut allocation = libc::fstore_t {
            fst_flags: libc::F_ALLOCATEALL,
            fst_posmode: libc::F_PEOFPOSMODE,
            fst_offset: 0,
            fst_length: length,
            fst_bytesalloc: 0,
        };
        // Reserve physical storage before advertising it. set_len alone is
        // sparse on APFS and would not establish available capture space.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut allocation) } == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    #[cfg(target_os = "linux")]
    {
        let result = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, length) };
        if result != 0 {
            return Err(std::io::Error::from_raw_os_error(result).into());
        }
    }
    file.set_len(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Release only an untouched reservation after its VM is proven stopped.
/// Partial or completed dumps stay with the existing evidence/retention owner.
pub(crate) fn release_unused(context: &Value) -> Result<(), Error> {
    let capture = &context["vmcore"];
    if capture["enabled"] != true {
        return Ok(());
    }
    let directory = Path::new(
        capture["host_directory"]
            .as_str()
            .ok_or("capture directory is missing")?,
    );
    let run = context["generation"]
        .as_str()
        .ok_or("capture run is missing")?;
    let slot = directory.join(format!("vmcore-{run}.incomplete"));
    let mut file = match crate::host_files::read_regular(&slot) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !file.metadata()?.is_file()
        || Some(file.metadata()?.len()) != capture["reserved_storage_bytes"].as_u64()
    {
        return Ok(());
    }
    let mut magic = [0; 4];
    file.read_exact(&mut magic)?;
    // The capture writer starts with the ELF header at byte zero. Even a
    // partial first write changes its first byte; preserve every such result.
    if magic == [0; 4] {
        fs::remove_file(&slot)?;
        match fs::remove_dir(directory) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::NotFound
                ) => {} // Other retained evidence belongs to its owner.
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn stage(
    agent: &Agent,
    _share: &Path,
    _guest_inputs: &Path,
    _run: &str,
    _previous: &Value,
) -> Result<Value, Error> {
    if agent.vmcore {
        return Err("managed vmcore capture is not implemented on native Windows".into());
    }
    Ok(json!({"enabled":false}))
}

#[cfg(unix)]
pub(crate) fn stage(
    agent: &Agent,
    share: &Path,
    guest_inputs: &Path,
    run: &str,
    previous: &Value,
) -> Result<Value, Error> {
    let inputs = share.join("vmcore");
    release_unused(previous)?;
    if !agent.vmcore || !cfg!(any(target_os = "macos", test)) {
        match fs::remove_dir_all(inputs) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        return Ok(json!({"enabled":false}));
    }
    if run.is_empty()
        || !run
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        return Err("invalid capture run identity".into());
    }
    fs::create_dir_all(&inputs)?;
    for name in ["Image", "initramfs.cpio.gz"] {
        let source = guest_inputs.join(name);
        if !fs::symlink_metadata(&source)?.is_file() {
            return Err(format!("capture input must be regular: {}", source.display()).into());
        }
        fs::copy(source, inputs.join(name))?;
    }
    let image_sha256 = format!(
        "sha256:{}",
        crate::guest_acquisition::sha256_file(&inputs.join("Image"))?
    );
    // A failed marker write must precede the large storage reservation.
    let mut marker = File::create(inputs.join("selected"))?;
    marker.write_all(b"vmcore capture selected\n")?;
    let parent = Path::new(
        agent
            .vmcore_directory
            .as_deref()
            .ok_or("vmcore destination is missing")?,
    );
    fs::create_dir_all(parent)?;
    let directory = parent.canonicalize()?.join(format!("vmcore-{run}"));
    // An existing run directory is retained for reconciliation, never replaced.
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    let slot_path = directory.join(format!("vmcore-{run}.incomplete"));
    let slot = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&slot_path)?;
    let bytes = u64::try_from(agent.memory_mb.unwrap_or(4096))?
        .checked_add(1)
        .and_then(|mb| mb.checked_mul(1024 * 1024))
        .ok_or("vmcore storage size overflow")?;
    if let Err(error) = reserve(&slot, bytes) {
        fs::remove_file(&slot_path)?;
        fs::remove_dir(&directory)?;
        return Err(format!("vmcore storage reservation failed: {error}").into());
    }
    let context = json!({"enabled":true,"host_directory":directory,
        "reserved_memory_mb":agent.vmcore_memory_mb.unwrap_or(DEFAULT_MEMORY_MB),
        "reserved_storage_bytes":bytes,"image_sha256":image_sha256});
    Ok(context)
}

pub(crate) async fn observe(agent: &Agent, runtime: &Value) -> Value {
    let view = json!({"state":"not_applicable",
        "selected": {"enabled":agent.vmcore,"directory":agent.vmcore_directory,
            "reserved_memory_mb":agent.vmcore_memory_mb.unwrap_or(DEFAULT_MEMORY_MB),
            "scope":"next managed VZ boot; a changed choice requires stop/start"},
        "reason":"Linux gVisor uses the host kernel; this selection does not capture the host's memory"});
    #[cfg(target_os = "macos")]
    {
        let mut view = view;
        use crate::{host_platform, host_runs};
        use std::time::Duration;
        view["state"] = json!("unknown");
        view["reason"] = Value::Null;
        let probe = async {
            let context = crate::guest_commands::read_state(
                &host_platform::config_dir()
                    .join("agents")
                    .join(&agent.name)
                    .join("config-share/host-launch-context.json"),
            )?;
            let Some(context) = context else {
                return Ok(
                    json!({"state":"not_running","reason":"No VM boot has been recorded; a saved choice is not readiness."}),
                );
            };
            if runtime["runtime_state"] == "stopped" {
                return Ok(
                    json!({"state":"not_running","reason":"The VM is stopped; there is no current capture readiness."}),
                );
            }
            if context["vmcore"]["enabled"] != true {
                return Ok(
                    json!({"state":"not_selected","running_selection":context["vmcore"],
                    "reason":"Capture was not selected for this VM boot."}),
                );
            }
            let before = host_runs::read(&agent.name)?.ok_or("current VM run is missing")?;
            let run = before["run_id"]
                .as_str()
                .ok_or("current VM run identity is missing")?;
            let child = host_platform::spawn_guest_command_with_output(
                &agent.name,
                "sudo -n /safeyolo/safeyolo-guest vmcore status",
                true,
                false,
            )
            .await?;
            let output = host_platform::wait_guest_command_output_bounded(
                child,
                Duration::from_secs(4),
                16 * 1024,
            )
            .await?;
            if output["state"] != "completed"
                || output["exit_code"] != 0
                || output["stdout_truncated"] != false
            {
                return Err("current capture state could not be read; inspect the selected guest and its vmcore preparation result".into());
            }
            let observed: Value = serde_json::from_str(
                output["stdout"]
                    .as_str()
                    .ok_or("missing capture observation")?,
            )?;
            let after = host_runs::read(&agent.name)?
                .ok_or("VM run disappeared during capture observation")?;
            if after["run_id"] != run || observed["generation"] != run {
                return Err(
                    "VM run changed or capture observation is stale; refresh diagnostics".into(),
                );
            }
            Ok::<Value, Error>(observed)
        };
        match tokio::time::timeout(Duration::from_secs(6), probe).await {
            Ok(Ok(observed)) => {
                let state = observed["state"].as_str().filter(|state| {
                    matches!(
                        *state,
                        "not_running"
                            | "not_selected"
                            | "ready"
                            | "not_ready"
                            | "stale"
                            | "disabled"
                    )
                });
                view["state"] = json!(state.unwrap_or("unknown"));
                // Guest observations remain separate from the host's saved
                // choice. Guest-authored fields cannot replace that choice.
                view["running"] = observed;
                view["source"] = json!("guest_observation");
            }
            Ok(Err(error)) => view["reason"] = json!(error.to_string()),
            Err(_) => view["reason"] = json!("capture observation timed out; readiness is unknown"),
        }
        view
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = runtime;
        view
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn vmcore_storage_is_private_opt_in_and_keeps_partial_results() {
        let temporary = tempfile::tempdir().unwrap();
        let share = temporary.path().join("share");
        let guest = temporary.path().join("guest");
        fs::create_dir_all(&guest).unwrap();
        fs::write(guest.join("Image"), b"kernel input").unwrap();
        fs::write(guest.join("initramfs.cpio.gz"), b"capture userspace").unwrap();
        let mut agent = Agent {
            name: "test".into(),
            id: "ag-test".into(),
            folder: None,
            launcher: None,
            host_script: None,
            authentication: None,
            memory_mb: Some(4),
            kfence_sample_interval_ms: None,
            vmcore: false,
            vmcore_directory: Some(temporary.path().join("dumps").to_string_lossy().into()),
            vmcore_memory_mb: Some(1),
            rootfs_overlay: None,
            nested_docker: false,
            user_default_args: vec![],
            mounts: vec![],
            dangerously_allow_unowned: false,
            lifecycle: None,
        };
        assert_eq!(
            stage(&agent, &share, &guest, "disabled", &json!({})).unwrap()["enabled"],
            false
        );
        assert!(!temporary.path().join("dumps").exists());
        agent.vmcore = true;
        let context = stage(&agent, &share, &guest, "one", &json!({})).unwrap();
        let directory = Path::new(context["host_directory"].as_str().unwrap());
        let slot = directory.join("vmcore-one.incomplete");
        assert_eq!(
            fs::metadata(directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&slot).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::metadata(&slot).unwrap().len(), 5 * 1024 * 1024);
        let launch = json!({"generation":"one", "vmcore":context});
        release_unused(&launch).unwrap();
        assert!(!slot.exists());
        let context = stage(&agent, &share, &guest, "two", &json!({})).unwrap();
        let slot =
            Path::new(context["host_directory"].as_str().unwrap()).join("vmcore-two.incomplete");
        OpenOptions::new()
            .write(true)
            .open(&slot)
            .unwrap()
            .write_all(b"\x7fELF")
            .unwrap();
        release_unused(&json!({"generation":"two", "vmcore":context})).unwrap();
        assert!(slot.is_file());
        assert!(stage(&agent, &share, &guest, "two", &json!({})).is_err());
    }
}
