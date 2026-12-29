//! Prepare the installed guest inputs for one stopped sandbox incarnation.

pub(crate) use safeyolo_boot::stage_skills;

use crate::{Error, host_agents::Agent, host_platform::config_dir};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub fn workspace(path: &Path, allow_unowned: bool) -> Result<PathBuf, Error> {
    let path = path.canonicalize().map_err(|error| {
        format!(
            "workspace is missing or unreadable: {} ({error})",
            crate::operator_output::path(path)
        )
    })?;
    crate::instance::check_writable_asset(&path)?;
    let metadata = path.metadata()?;
    if !metadata.is_dir() {
        return Err("workspace must be a directory".into());
    }
    if !allow_unowned && metadata.uid() != unsafe { libc::geteuid() } {
        return Err("workspace is not owned by the operator; use --dangerously-allow-unowned to allow this explicit share".into());
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
// DOC: docs/microvm-architecture.md
pub(crate) fn warn_broad_shares(agent: &Agent) {
    use std::io::Write;

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mounts = agent.mounts.iter().filter_map(|spec| match mount(spec) {
        Ok((host, _, false)) => Some(host),
        _ => None, // Validation reports invalid mounts; read-only shares grant no write access.
    });
    for path in agent.folder.iter().map(PathBuf::from).chain(mounts) {
        if let Some(warning) =
            crate::macos_share_warning::broad_share_warning(&path, home.as_deref())
        {
            // Failure to display advice must not refuse an explicit share.
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                crate::network_guard::sanitize_with_limit(&warning, usize::MAX)
            );
        }
    }
}

/// Select a saved mount without accessing its old host source.
pub(crate) fn mount_destination(spec: &str) -> Result<String, Error> {
    let parts: Vec<_> = spec.split(':').collect();
    if !(parts.len() == 2 || parts.len() == 3 && parts[2] == "ro") {
        return Err("mount requires /host/path:/guest/path[:ro]".into());
    }
    guest_mount_destination(parts[1])
}

pub(crate) fn guest_mount_destination(text: &str) -> Result<String, Error> {
    if text.bytes().any(|b| b.is_ascii_control()) {
        return Err("mount destination is invalid or reserved".into());
    }
    let guest = Path::new(text);
    if !guest.is_absolute()
        || guest
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        || ["/home/agent", "/workspace"]
            .iter()
            .any(|root| Path::new(root).starts_with(guest))
        || ["/dev", "/proc", "/sys", "/safeyolo", "/safeyolo-status"]
            .iter()
            .any(|root| guest.starts_with(root))
    {
        return Err("mount destination is invalid or reserved".into());
    }
    Ok(guest
        .components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .into_owned())
}

pub(crate) fn mount(spec: &str) -> Result<(PathBuf, String, bool), Error> {
    let guest = mount_destination(spec)?;
    let parts: Vec<_> = spec.split(':').collect();
    let host = Path::new(parts[0]).canonicalize()?;
    let source_type = host.metadata()?.file_type();
    if !source_type.is_dir() {
        let kind = if source_type.is_file() {
            "regular file"
        } else if source_type.is_fifo() {
            "FIFO"
        } else if source_type.is_socket() {
            "socket"
        } else if source_type.is_char_device() {
            "character device"
        } else if source_type.is_block_device() {
            "block device"
        } else {
            "non-directory filesystem entry"
        };
        return Err(format!(
            "mount source {} is a {kind}; host mounts require a directory. Put files in a dedicated directory and mount that directory instead.",
            host.display()
        )
        .into());
    }
    let read_only = parts.len() == 3;
    if !read_only {
        crate::instance::check_writable_asset(&host)?;
    }
    if !read_only
        && let Some(protected) = crate::native_config::host_settings()?
            .protected_host_directories
            .iter()
            .find(|directory| host.starts_with(directory))
    {
        return Err(format!(
            "mount source {} is protected by {}; writable extra mounts are refused. Use an explicit :ro mount: {spec}:ro",
            host.display(), protected.display()
        ).into());
    }
    Ok((host, guest, read_only))
}

/// Minimum ext4 data disk size (64 MiB).
pub(crate) const MIN_DISK_BYTES: u64 = 64 * 1024 * 1024;

/// Select a saved block disk by destination without re-parsing its size.
pub(crate) fn disk_destination(spec: &str) -> Result<String, Error> {
    let parts: Vec<_> = spec.split(':').collect();
    if parts.len() != 2 {
        return Err("disk requires /guest/path:SIZE (for example /build-storage:128G)".into());
    }
    guest_mount_destination(parts[0])
}

/// Parse `/guest/path:SIZE` into `(canonical_guest_path, size_bytes, virtio_serial_id)`.
pub(crate) fn disk(spec: &str) -> Result<(String, u64, String), Error> {
    let parts: Vec<_> = spec.split(':').collect();
    if parts.len() != 2 {
        return Err("disk requires /guest/path:SIZE (for example /build-storage:128G)".into());
    }
    let guest = guest_mount_destination(parts[0])?;
    let size_text = parts[1].trim();
    let digit_end = size_text.bytes().take_while(u8::is_ascii_digit).count();
    if digit_end == 0 {
        return Err("disk size must be a positive integer with unit M/MiB, G/GiB, or T/TiB (for example 128G)".into());
    }
    let count: u64 = size_text[..digit_end]
        .parse()
        .map_err(|_| "disk size is out of range")?;
    let unit_bytes: u64 = match size_text[digit_end..].to_ascii_lowercase().as_str() {
        "m" | "mib" => 1024_u64 * 1024,
        "g" | "gib" => 1024_u64 * 1024 * 1024,
        "t" | "tib" => 1024_u64 * 1024 * 1024 * 1024,
        _ => {
            return Err("disk size unit must be M/MiB, G/GiB, or T/TiB (for example 128G)".into());
        }
    };
    let bytes = count
        .checked_mul(unit_bytes)
        .ok_or("disk size overflows supported byte range")?;
    if bytes < MIN_DISK_BYTES {
        return Err("disk size must be at least 64M".into());
    }
    // Linux Virtio-blk serials (VIRTIO_BLK_ID_BYTES) are capped at 20 ASCII bytes.
    let digest = crate::coord_setup::sha256(guest.as_bytes());
    let id = format!("sy-{}", &digest[..16]);
    Ok((guest, bytes, id))
}

fn destinations_overlap(left: &str, right: &str) -> bool {
    let a = Path::new(left);
    let b = Path::new(right);
    a.starts_with(b) || b.starts_with(a)
}

pub(crate) fn validate_disks_and_mounts(disks: &[String], mounts: &[String]) -> Result<(), Error> {
    let mut disk_destinations: Vec<String> = Vec::with_capacity(disks.len());
    for spec in disks {
        let (destination, _, _) = disk(spec)?;
        if let Some(existing) = disk_destinations
            .iter()
            .find(|other| destinations_overlap(other, &destination))
        {
            if existing == &destination {
                return Err(format!("duplicate block disk destination: {destination}").into());
            }
            return Err(format!(
                "block disk destinations {existing} and {destination} cannot overlap"
            )
            .into());
        }
        disk_destinations.push(destination);
    }
    if !disk_destinations.is_empty() {
        for spec in mounts {
            if let Ok(mount_dest) = mount_destination(spec)
                && let Some(disk_dest) = disk_destinations
                    .iter()
                    .find(|d| destinations_overlap(d, &mount_dest))
            {
                return Err(format!(
                    "block disk {disk_dest} cannot overlap host mount {mount_dest}"
                )
                .into());
            }
        }
    }
    Ok(())
}

pub(crate) fn validate(agent: &Agent) -> Result<(), Error> {
    validate_sandbox(agent, crate::host_lifecycle::PolicySource::Saved)?;
    if agent.launcher.is_some() {
        let launcher = crate::host_lifecycle::selected_launcher(agent)?;
        if matches!(launcher["kind"].as_str(), Some("script" | "manager"))
            && let Some(script) = launcher.get("script").and_then(Value::as_str)
        {
            validate_script_for_agent(agent, script, crate::host_lifecycle::PolicySource::Saved)?;
        }
    }
    Ok(())
}

pub(crate) fn validate_sandbox(
    agent: &Agent,
    source: crate::host_lifecycle::PolicySource<'_>,
) -> Result<(), Error> {
    if agent.nested_docker && !cfg!(target_os = "linux") {
        return Err("nested Docker is supported only by the Linux/gVisor sandbox".into());
    }
    if !agent.disks.is_empty() && !cfg!(target_os = "macos") {
        return Err("block disks are supported only by the macOS VZ sandbox".into());
    }
    workspace(
        Path::new(
            agent
                .folder
                .as_deref()
                .ok_or("agent workspace is not configured")?,
        ),
        agent.dangerously_allow_unowned,
    )?;
    if agent.cpus.unwrap_or(crate::host_agents::DEFAULT_CPUS) <= 0 {
        return Err("agent cpus must be positive".into());
    }
    if agent.memory_mb.unwrap_or(4096) <= 0 {
        return Err("agent memory_mb must be positive".into());
    }
    for spec in &agent.mounts {
        mount(spec)?;
    }
    validate_disks_and_mounts(&agent.disks, &agent.mounts)?;
    if let Some(script) = &agent.host_script {
        validate_script_for_agent(agent, script, source)?;
    }
    Ok(())
}

pub(crate) fn validate_script_for_agent(
    agent: &Agent,
    script: &str,
    source: crate::host_lifecycle::PolicySource<'_>,
) -> Result<(), Error> {
    let path = Path::new(script).canonicalize().map_err(|error| {
        format!(
            "host setup script is missing or unreadable: {} ({error})",
            crate::operator_output::path(Path::new(script))
        )
    })?;
    source.validate_script(&path)?;
    let mut writable = vec![workspace(
        Path::new(agent.folder.as_deref().ok_or("missing workspace")?),
        agent.dangerously_allow_unowned,
    )?];
    for spec in &agent.mounts {
        let (host, _, ro) = mount(spec)?;
        if !ro {
            writable.push(host);
        }
    }
    if writable.iter().any(|root| path.starts_with(root)) {
        return Err("host script is inside an agent-writable mount".into());
    }
    Ok(())
}

/// Host setup is an explicit operator configuration action, never a start hook.
/// The caller holds the agent's setup lock and has proved its backend stopped.
pub(crate) async fn setup(
    agent: &Agent,
    factory: Option<(&Path, &str, bool)>,
    copy_host_state: Option<bool>,
) -> Result<(), Error> {
    let root = config_dir();
    let home = root.join("agents").join(&agent.name).join("home");
    crate::coord_setup::directory(&home)?;
    let script = Path::new(
        agent
            .host_script
            .as_deref()
            .ok_or("host script is missing")?,
    )
    .canonicalize()?;
    validate_script_for_agent(
        agent,
        script.to_str().ok_or("invalid host script path")?,
        crate::host_lifecycle::PolicySource::Saved,
    )?;
    let mut command = tokio::process::Command::new(&script);
    command
        .stdout(std::process::Stdio::from(std::io::stderr()))
        .env("SAFEYOLO_AGENT_NAME", &agent.name)
        .env("SAFEYOLO_AGENT_HOME", &home)
        .env(
            "SAFEYOLO_AGENT_FOLDER",
            agent.folder.as_deref().ok_or("missing workspace")?,
        )
        .env(
            "SAFEYOLO_WORKSPACE",
            agent.folder.as_deref().ok_or("missing workspace")?,
        )
        .env("SAFEYOLO_CONFIG_DIR", &root)
        .env(
            "SAFEYOLO_NATIVE_CONFIG_PATH",
            crate::host_platform::config_path(),
        )
        .env("SAFEYOLO_EXECUTABLE", root.join("bin/safeyolo"))
        .env("SAFEYOLO_COORD_EXECUTABLE", root.join("bin/safeyolo-coord"))
        .env(
            "SAFEYOLO_COORD_GUEST_BINARY",
            root.join("assets/guest/safeyolo-coord"),
        );
    if let Some(copy) = copy_host_state {
        command.env(
            "SAFEYOLO_CLAUDE_COPY_HOST_STATE",
            if copy { "1" } else { "0" },
        );
    }
    // Bind only this setup invocation. Process-global environment changes
    // would race another instance or another role's approved snapshot.
    if let Some((snapshot, role, preparing)) = factory {
        command
            .env("SAFEYOLO_FACTORY_SNAPSHOT", snapshot)
            .env("SAFEYOLO_FACTORY_ROLE", role)
            .env(
                "SAFEYOLO_FACTORY_PREPARE_ONLY",
                if preparing { "1" } else { "0" },
            );
    }
    let shipped = crate::host_harness::installed(&root, &script).is_some();
    let result = if shipped {
        // The parent already presented host setup and workspace consent.
        // Retain failed helper diagnostics; successful plumbing is not a screen.
        let output = command
            .stdin(std::process::Stdio::inherit())
            .output()
            .await?;
        if !output.status.success() {
            return Err(format!(
                "Host setup failed ({}): {}. Saved state retained.",
                output.status,
                crate::network_guard::sanitize_with_limit(
                    &String::from_utf8_lossy(&output.stderr),
                    usize::MAX
                )
            )
            .into());
        }
        output.status
    } else {
        command.status().await?
    };
    if !result.success() {
        return Err(format!(
            "host setup script failed ({result}); saved configuration is unchanged"
        )
        .into());
    }
    crate::coord_supervisor::atomic_write(
        &root
            .join("agents")
            .join(&agent.name)
            .join("host-setup.json"),
        &serde_json::to_vec(&setup_identity(agent)?)?,
        0o600,
    )?;
    Ok(())
}

pub(crate) fn setup_identity(agent: &Agent) -> Result<Value, Error> {
    let script = std::fs::canonicalize(
        agent
            .host_script
            .as_deref()
            .ok_or("host script is missing")?,
    )?;
    Ok(json!({"agent_id":agent.id,"script":script,
        "sha256":crate::coord_setup::sha256(&std::fs::read(&script)?)}))
}

pub async fn stage(agent: &Agent, ip: &str, run_id: &str) -> Result<Value, Error> {
    stage_with_policy(
        agent,
        ip,
        run_id,
        crate::host_lifecycle::PolicySource::Saved,
    )
    .await
}

pub(crate) async fn stage_with_policy(
    agent: &Agent,
    ip: &str,
    run_id: &str,
    source: crate::host_lifecycle::PolicySource<'_>,
) -> Result<Value, Error> {
    validate_sandbox(agent, source)?;
    let root = config_dir();
    crate::instance::verify_guest_assets(&root)?;
    crate::instance::check_agent_socket_paths(&root, &agent.name)?;
    let (host_package, guest_inputs) = crate::guest_acquisition::selected_boot_inputs(&root)?;
    let directory = root.join("agents").join(&agent.name);
    let home = directory.join("home");
    let share = directory.join("config-share");
    let status = directory.join("status");
    for path in [&directory, &share, &status] {
        fs::create_dir_all(path)?;
    }
    crate::coord_setup::directory(&home)?;
    crate::signals::stage_startup(&root, &agent.name, run_id)?;
    let workspace = workspace(
        Path::new(agent.folder.as_deref().ok_or("missing workspace")?),
        agent.dangerously_allow_unowned,
    )?;
    #[cfg(target_os = "macos")]
    {
        let lock = root.join("data/vm-ssh-key.lock");
        let _lock =
            tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock))
                .await??;
        let key = root.join("data/vm_ssh_key");
        if !key.is_file() {
            let generated = tokio::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key)
                .status()
                .await?;
            if !generated.success() {
                return Err(
                    "could not generate the instance's guest SSH key; no sandbox was started"
                        .into(),
                );
            }
            fs::set_permissions(key, fs::Permissions::from_mode(0o600))?;
        }
    }
    let mut shares = Vec::new();
    for spec in &agent.mounts {
        let entry = mount(spec)?;
        shares.retain(|(_, guest, _)| guest != &entry.1);
        shares.push(entry);
    }
    let mut block_disks = Vec::new();
    for spec in &agent.disks {
        let entry = disk(spec)?;
        block_disks.retain(|(guest, _, _)| guest != &entry.0);
        block_disks.push(entry);
    }
    let previous = crate::guest_commands::read_state(&share.join("host-launch-context.json"))?
        .unwrap_or(Value::Null);
    let mut context = json!({"generation":run_id,"agent_id":agent.id,"ip":ip,"workspace":workspace,"cpus":agent.cpus.unwrap_or(crate::host_agents::DEFAULT_CPUS),"memory_mb":agent.memory_mb.unwrap_or(4096),
        "kfence_sample_interval_ms":agent.kfence_sample_interval_ms,
        "guest_inputs":guest_inputs,"host_package":host_package,
        "extra_shares":shares.iter().map(|(host,guest,ro)| json!({"host_path":host,"guest_path":guest,"read_only":ro})).collect::<Vec<_>>(),
        "block_disks":block_disks.iter().map(|(guest,size_bytes,id)| json!({"id":id,"guest_path":guest,"size_bytes":size_bytes})).collect::<Vec<_>>(),
        "writable_mounts":shares.iter().filter(|(_,_,ro)| !ro).map(|(host,_,_)| host).collect::<Vec<_>>(),
        "command_payloads":previous.get("command_payloads").cloned().unwrap_or_else(|| json!({}))});
    stage_skills(&host_package.join("assets/skills"), &share).await?;
    for name in ["agent_token", "authorized_keys"] {
        let source = if name == "agent_token" {
            crate::native_config::read(&crate::host_platform::config_path())?
                .data_dir()
                .join("agent_token")
        } else {
            root.join("data/vm_ssh_key.pub")
        };
        if source.is_file() {
            fs::copy(source, share.join(name))?;
            fs::set_permissions(share.join(name), fs::Permissions::from_mode(0o644))?;
        }
    }
    fs::copy(
        root.join("certs/mitmproxy-ca-cert.pem"),
        share.join("mitmproxy-ca-cert.pem"),
    )?;
    let guest_sudo = host_package.join("assets/guest/guest-sudo");
    if guest_sudo.is_file() {
        crate::guest_commands::copy_executable(
            &guest_sudo,
            &share.join("guest-sudo"),
            guest_sudo.metadata()?.permissions().mode(),
        )?;
    }
    fs::write(share.join("agent-name"), &agent.name)?;
    fs::write(
        share.join("agent.env"),
        b"export SAFEYOLO_YOLO_MODE=1\nexport SAFEYOLO_DETACH=1\n",
    )?;
    fs::write(
        share.join("network.env"),
        format!("GUEST_IP=127.0.0.1\nGATEWAY_IP=127.0.0.1\nAGENT_IP={ip}\nNETMASK=255.255.255.0\n"),
    )?;
    // Both shells and sudo read this file after guest-init copies it to
    // /etc/environment. Sudo does not expand shell variable references.
    fs::write(
        share.join("proxy.env"),
        "export HTTP_PROXY=http://127.0.0.1:8080\nexport HTTPS_PROXY=http://127.0.0.1:8080\nexport http_proxy=http://127.0.0.1:8080\nexport https_proxy=http://127.0.0.1:8080\nexport NO_PROXY=localhost,127.0.0.1\nexport no_proxy=localhost,127.0.0.1\nexport SSL_CERT_FILE=/usr/local/share/ca-certificates/safeyolo.crt\nexport REQUESTS_CA_BUNDLE=/usr/local/share/ca-certificates/safeyolo.crt\nexport NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/safeyolo.crt\nexport HOME=/home/agent\n",
    )?;
    fs::write(
        share.join("host-mounts"),
        shares
            .iter()
            .enumerate()
            .map(|(i, (_, guest, _))| format!("extra{i}:{guest}\n"))
            .collect::<String>(),
    )?;
    fs::write(
        share.join("block-mounts"),
        block_disks
            .iter()
            .map(|(guest, _, id)| format!("{id}:{guest}\n"))
            .collect::<String>(),
    )?;
    fs::create_dir_all(share.join("proxy"))?;
    fs::create_dir_all(share.join("extra-mounts"))?;
    #[cfg(target_os = "linux")]
    {
        let rootfs = if directory.join("rootfs").is_dir() {
            directory.join("rootfs")
        } else {
            guest_inputs.join("rootfs-tree")
        };
        if !rootfs.is_dir() {
            return Err(format!("installed rootfs tree is missing: {}", rootfs.display()).into());
        }
        let mapping = crate::linux_host::selected_mapping()?;
        if rootfs.metadata()?.uid() != mapping.uid_base
            || rootfs.metadata()?.gid() != mapping.gid_base
        {
            return Err(format!(
                "rootfs tree must be owned by sandbox root {}:{}: {}",
                mapping.uid_base,
                mapping.gid_base,
                rootfs.display()
            )
            .into());
        }
        for target in [
            "etc",
            "workspace",
            "safeyolo",
            "safeyolo-status",
            "home/agent",
        ] {
            if !rootfs.join(target).is_dir() {
                return Err(format!("rootfs is missing a host-traversable bind target: {target}; rebuild with guest/install-guest-common.sh").into());
            }
        }
        if !rootfs
            .join("usr/local/share/ca-certificates/safeyolo.crt")
            .is_file()
        {
            return Err("rootfs is missing the public CA bind target; rebuild with guest/install-guest-common.sh".into());
        }
        let rootfs = rootfs.canonicalize()?;
        let spec = oci(
            run_id,
            &root,
            &directory,
            &rootfs,
            &guest_inputs,
            &workspace,
            &shares,
            agent.rootfs_overlay.as_deref() == Some("memory"),
            agent.nested_docker,
        )?;
        crate::guest_commands::write_json(&directory.join("config.json"), &spec)?;
    }
    // Select the new context and command wrappers only after host preparation
    // succeeds. Command staging restores unwrapped inputs if publication fails.
    context["vmcore"] =
        crate::kernel_vmcore::stage(agent, &share, &guest_inputs, run_id, &previous)?;
    let staged = crate::guest_commands::stage(
        &home,
        &share,
        &host_package.join("assets/guest"),
        context.clone(),
    );
    if let Err(error) = &staged
        && let Err(cleanup) = crate::kernel_vmcore::release_unused(&context)
    {
        return Err(format!(
            "{error}; unused vmcore storage retained at {}: {cleanup}",
            context["vmcore"]["host_directory"]
        )
        .into());
    }
    staged
}

#[cfg(target_os = "linux")]
pub(crate) use safeyolo_boot::oci;
#[cfg(test)]
mod mount_tests {
    use super::*;

    #[test]
    fn block_disk_sizes_and_serials_use_the_normalized_destination() {
        let disk128 = disk("/build-storage:128G").unwrap();
        assert_eq!(disk128.0, "/build-storage");
        assert_eq!(disk128.1, 128 * 1024_u64.pow(3));
        assert_eq!(disk128.2.len(), 19);
        assert_eq!(disk("/build-storage//./:128GiB").unwrap(), disk128);
        assert_eq!(disk("/build-storage:64MiB").unwrap().1, MIN_DISK_BYTES);
        assert_eq!(disk("/build-storage:1T").unwrap().1, 1024_u64.pow(4));
        assert_eq!(disk("/build-storage:256G").unwrap().2, disk128.2);
        assert_ne!(disk("/other:128G").unwrap().2, disk128.2);
        for invalid in [
            "/data:0G",
            "/data:63M",
            "/data:1.5G",
            "/data:-1G",
            "/data:1",
            "/data:18446744073709551615T",
            "/data:18446744073709551616M",
            "/data:64M:ro",
            "/data\n:64M",
            "data:64M",
            "/workspace:64M",
        ] {
            assert!(disk(invalid).is_err(), "{invalid}");
        }
    }
    use std::{ffi::CString, os::unix::fs::symlink, os::unix::net::UnixListener};

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_docker_adds_only_virtual_cgroups_and_guest_namespace_authority() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let directory = root.join("agents/alice");
        fs::create_dir_all(&directory).unwrap();
        let ordinary = oci(
            "test-generation",
            root,
            &directory,
            root,
            root,
            root,
            &[],
            false,
            false,
        )
        .unwrap();
        assert_eq!(ordinary["hostname"], "alice");
        let nested = oci(
            "test-generation",
            root,
            &directory,
            root,
            root,
            root,
            &[],
            false,
            true,
        )
        .unwrap();
        let mut expected_mounts = ordinary["mounts"].as_array().unwrap().clone();
        expected_mounts.push(json!({"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup","options":["nosuid","noexec","nodev","rw"]}));
        assert_eq!(nested["mounts"], json!(expected_mounts));
        assert_eq!(nested["root"], ordinary["root"]);
        assert_eq!(
            nested["linux"]["namespaces"],
            ordinary["linux"]["namespaces"]
        );
        for key in ["bounding", "effective", "permitted", "ambient"] {
            let mut expected = ordinary["process"]["capabilities"][key]
                .as_array()
                .unwrap()
                .clone();
            assert!(!expected.contains(&json!("CAP_SYS_ADMIN")));
            assert!(!expected.contains(&json!("CAP_NET_RAW")));
            expected.push(json!("CAP_SYS_ADMIN"));
            assert_eq!(nested["process"]["capabilities"][key], json!(expected));
        }
        assert_eq!(
            ordinary["linux"]["seccomp"]["syscalls"],
            json!([{"names":["unshare"],"action":"SCMP_ACT_ERRNO","errnoRet":1}])
        );
        assert_eq!(nested["linux"]["seccomp"]["syscalls"], json!([]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_extra_sources_are_absent_from_the_root_gofer_spec() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let directory = root.join("agents/alice");
        fs::create_dir_all(directory.join("home")).unwrap();
        fs::create_dir(root.join("outside")).unwrap();
        symlink(root.join("outside"), directory.join("home/reference")).unwrap();
        let shares = vec![
            (root.join("writable"), "/mnt/shared".into(), false),
            (
                root.join("readonly"),
                "/home/agent/reference/nested".into(),
                true,
            ),
        ];
        let spec = oci(
            "test-generation",
            root,
            &directory,
            &root.join("rootfs"),
            root,
            &root.join("workspace"),
            &shares,
            false,
            false,
        )
        .unwrap();
        let mounts = spec["mounts"].as_array().unwrap();
        let proxy = mounts
            .iter()
            .find(|mount| mount["destination"] == "/safeyolo/proxy")
            .unwrap();
        assert_eq!(proxy["source"], json!(directory.join("proxy")));
        assert!(
            proxy["options"]
                .as_array()
                .unwrap()
                .iter()
                .any(|option| option == "ro")
        );

        for (source, target, _) in shares {
            assert!(!mounts.iter().any(|mount| mount["source"] == json!(source) || mount["destination"] == target));
        }
        for target in [
            "/workspace",
            "/home/agent",
            "/safeyolo",
            "/safeyolo-status",
            "/safeyolo/proxy",
        ] {
            assert!(mounts.iter().any(|mount| mount["destination"] == target));
        }
        assert!(
            !root.join("outside/nested").exists(),
            "OCI preparation must not follow guest home links on the host"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn oci_entry_waits_for_shares_before_guest_setup() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let directory = root.join("agents/alice");
        fs::create_dir_all(&directory).unwrap();
        let spec = oci(
            "test-generation",
            root,
            &directory,
            root,
            root,
            root,
            &[],
            false,
            false,
        )
        .unwrap();
        assert!(
            spec["process"]["env"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == "BASH_ENV=")
        );
        assert!(
            spec["process"]["env"]
                .as_array()
                .unwrap()
                .contains(&json!("SAFEYOLO_RELAY_RUN_ID=test-generation"))
        );
        let entry = spec["process"]["args"][2].as_str().unwrap();
        let prefix = entry.split_once("mkdir -p /var/log").unwrap().0;
        let gate = root.join("per-run-go");
        let started = root.join("guest-setup-started");
        let script = format!(
            "{} printf started > '{}'",
            prefix.replace("/safeyolo/per-run-go", gate.to_str().unwrap()),
            started.display()
        );
        let mut child = tokio::process::Command::new("/bin/bash")
            .args(["-c", &script])
            .env_remove("BASH_ENV")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!started.exists());
        assert!(child.try_wait().unwrap().is_none());
        fs::write(&gate, "").unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(3), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        assert_eq!(fs::read_to_string(started).unwrap(), "started");
    }

    #[test]
    fn non_directory_sources_report_the_resolved_path_and_type() {
        let fixture = tempfile::tempdir().unwrap();
        let file = fixture.path().join("settings.json");
        fs::write(&file, "{}").unwrap();
        let link = fixture.path().join("file-link");
        symlink(&file, &link).unwrap();
        let fifo = fixture.path().join("fifo");
        let name = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let socket = fixture.path().join("socket");
        let _listener = UnixListener::bind(&socket).unwrap();
        for (source, kind) in [
            (file, "regular file"),
            (link, "regular file"),
            (fifo, "FIFO"),
            (socket, "socket"),
            (PathBuf::from("/dev/null"), "character device"),
        ] {
            let error = mount(&format!("{}:/opt/settings:ro", source.display()))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(source.canonicalize().unwrap().to_str().unwrap()),
                "{error}"
            );
            for expected in [kind, "directory", "dedicated directory"] {
                assert!(error.contains(expected), "{error}");
            }
        }
    }

    #[test]
    fn directories_and_directory_symlinks_preserve_read_only_and_destination_rules() {
        let fixture = tempfile::tempdir().unwrap();
        let link = fixture.path().join("directory-link");
        symlink(fixture.path(), &link).unwrap();
        for source in [fixture.path(), link.as_path()] {
            for (suffix, read_only) in [("", false), (":ro", true)] {
                let parsed = mount(&format!(
                    "{}:/opt//settings/./config{suffix}",
                    source.display()
                ))
                .unwrap();
                assert_eq!(
                    parsed,
                    (
                        fixture.path().canonicalize().unwrap(),
                        "/opt/settings/config".into(),
                        read_only
                    )
                );
            }
        }
        for guest in [
            "relative",
            "/",
            "/home",
            "/home/agent",
            "/workspace",
            "/dev/file",
            "/proc/file",
            "/sys/file",
            "/safeyolo/file",
            "/safeyolo-status/file",
            "/opt/../etc",
        ] {
            assert!(
                mount(&format!("{}:{guest}:ro", fixture.path().display()))
                    .unwrap_err()
                    .to_string()
                    .contains("mount destination is invalid or reserved")
            );
        }
        for suffix in [":rw", ":ro:ro"] {
            assert!(
                mount(&format!(
                    "{}:/opt/settings{suffix}",
                    fixture.path().display()
                ))
                .unwrap_err()
                .to_string()
                .contains("mount requires")
            );
        }
    }
}
