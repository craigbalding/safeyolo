//! Staged boot files and platform input selection. Callers own runtime authority.
#[cfg(target_os = "linux")]
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
use std::{
    fs,
    path::{Path, PathBuf},
};
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub async fn stage_skills(source: &Path, share: &Path) -> Result<(), Error> {
    if !source.join("safeyolo/SKILL.md").is_file() {
        return Err(format!(
            "installed SafeYolo skills are missing: {}",
            source.display()
        )
        .into());
    }
    // Replace the stopped guest's whole skill tree so removed files cannot
    // survive an artifact refresh. Keep the prior tree if staging fails.
    let temporary = tempfile::TempDir::new_in(share)?;
    let staged = temporary.path().join("skills");
    let copied = tokio::process::Command::new("cp")
        .arg("-R")
        .arg(source)
        .arg(&staged)
        .status()
        .await?;
    if !copied.success() {
        return Err("could not stage installed SafeYolo skills; prior skills remain intact".into());
    }
    let destination = share.join("skills");
    let backup = temporary.path().join("previous");
    let previous = destination.try_exists()?;
    if previous {
        fs::rename(&destination, &backup)?;
    }
    if let Err(error) = fs::rename(&staged, &destination) {
        if previous {
            fs::rename(&backup, &destination)?;
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
// Keep the staged filesystem paths and the two guest modes explicit at this
// boundary rather than introducing another configuration record for OCI output.
#[allow(clippy::too_many_arguments)]
pub fn oci(
    run_id: &str,
    root: &Path,
    directory: &Path,
    rootfs: &Path,
    guest_inputs: &Path,
    workspace: &Path,
    shares: &[(PathBuf, String, bool)],
    ephemeral: bool,
    nested_docker: bool,
) -> Result<Value, Error> {
    let name = directory
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("agent directory has no name")?;
    let bind = |host: &Path, guest: &str, ro: bool| json!({"destination":guest,"type":"bind","source":host,"options":if ro {vec!["rbind","ro","nosuid","nodev"]} else {vec!["rbind","rw","nosuid","nodev","dcache=0"]}});
    let mut mounts = vec![
        json!({"destination":"/proc","type":"proc","source":"proc"}),
        json!({"destination":"/dev","type":"tmpfs","source":"tmpfs","options":["nosuid","strictatime","mode=755","size=65536k"]}),
        json!({"destination":"/sys","type":"sysfs","source":"sysfs","options":["nosuid","noexec","nodev","ro"]}),
        json!({"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev","mode=1777"]}),
        bind(workspace, "/workspace", false),
        bind(&directory.join("config-share"), "/safeyolo", true),
        bind(&directory.join("status"), "/safeyolo-status", false),
        bind(&directory.join("home"), "/home/agent", false),
        bind(
            &root.join("certs/mitmproxy-ca-cert.pem"),
            "/usr/local/share/ca-certificates/safeyolo.crt",
            true,
        ),
        bind(&directory.join("proxy"), "/safeyolo/proxy", true),
    ];
    if nested_docker {
        // This is gVisor's virtual cgroup filesystem, not a bind of host
        // cgroups. The outer sandbox keeps its existing host resource limits.
        mounts.push(json!({"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup","options":["nosuid","noexec","nodev","rw"]}));
    }
    // runsc's file-backed tmpfs upper disappears with the sandbox. Keep the
    // native queues in this agent's existing overlay directory instead. A
    // reset of that directory removes them; memory mode uses the fresh rootfs.
    if !ephemeral
        && rootfs
            .join("usr/local/lib/safeyolo/scheduling.sh")
            .is_file()
    {
        let spool = directory.join("overlay/var/spool/cron");
        fs::create_dir_all(&spool)?;
        mounts.push(bind(&spool, "/var/spool/cron", false));
    }
    // Extra sources are served by isolated Gofers after runsc start. Their
    // guest targets are prepared inside the sentry, not through host home
    // paths. An OCI bind would leave the source in the root Gofer tree.
    let caches = directory.join("cache-paths.txt");
    let caches = if caches.is_file() {
        caches
    } else {
        guest_inputs.join("cache-paths.txt")
    };
    if caches.is_file() {
        for guest in fs::read_to_string(caches)?
            .lines()
            .filter(|line| !line.is_empty())
        {
            if shares.iter().any(|(_, selected, _)| selected == guest) {
                continue;
            }
            if !Path::new(guest).is_absolute()
                || Path::new(guest)
                    .components()
                    .any(|part| part == std::path::Component::ParentDir)
            {
                return Err("invalid rootfs cache path".into());
            }
            let host = directory.join("cache").join(guest.trim_start_matches('/'));
            fs::create_dir_all(&host)?;
            fs::set_permissions(&host, fs::Permissions::from_mode(0o755))?;
            mounts.push(bind(&host, guest, false));
        }
    }
    let mut caps = vec![
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE",
        "CAP_SYS_CHROOT",
        "CAP_NET_ADMIN",
        "CAP_MKNOD",
        "CAP_AUDIT_WRITE",
        "CAP_SETFCAP",
        "CAP_SYS_PTRACE",
    ];
    if nested_docker {
        // runc needs mounts and namespaces inside the sentry. Guest
        // capabilities are never granted to the host kernel. Host networking
        // and bridge=none avoid a need for raw or packet-socket writes.
        caps.push("CAP_SYS_ADMIN");
    }
    let syscalls = if nested_docker {
        json!([])
    } else {
        json!([{"names":["unshare"],"action":"SCMP_ACT_ERRNO","errnoRet":1}])
    };
    Ok(
        json!({"ociVersion":"1.0.0","root":{"path":rootfs,"readonly":false},"hostname":name,
        "process":{"terminal":false,"user":{"uid":0,"gid":0},"cwd":"/",
            "args":["/bin/bash","-c","while [ ! -f /safeyolo/per-run-go ]; do /bin/sleep 0.1; done; export BASH_ENV=/etc/mise-activate.sh; mkdir -p /var/log /safeyolo-status && : > /safeyolo-status/boot.log && ln -sf /safeyolo-status/boot.log /var/log/safeyolo-boot.log && exec /safeyolo/guest-init >> /safeyolo-status/boot.log 2>&1"],
            "env":[format!("SAFEYOLO_RELAY_RUN_ID={run_id}"),"PATH=/home/agent/.mise/shims:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME=/home/agent","USER=agent","TERM=xterm-256color","BASH_ENV=","MISE_DATA_DIR=/home/agent/.mise","MISE_CONFIG_DIR=/home/agent/.mise","MISE_CACHE_DIR=/home/agent/.mise/cache","MISE_OVERRIDE_CONFIG_FILENAMES=/etc/safeyolo/mise-project-config-disabled.toml","MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES=none"],
            "capabilities":{"bounding":caps,"effective":caps,"permitted":caps,"ambient":caps},"rlimits":[{"type":"RLIMIT_NOFILE","hard":65536,"soft":65536}],"noNewPrivileges":false},
        "mounts":mounts,"linux":{"namespaces":[{"type":"pid"},{"type":"ipc"},{"type":"uts"},{"type":"mount"}],"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64","SCMP_ARCH_AARCH64"],"syscalls":syscalls}}}),
    )
}

pub fn vz_boot_inputs(
    config: &std::path::Path,
    directory: &std::path::Path,
    launch_context: &serde_json::Value,
) -> (PathBuf, PathBuf, PathBuf) {
    // stage() captured one complete selection for this incarnation. Reading
    // the moving default here could combine another guest's kernel and rootfs.
    let guest_inputs = launch_context
        .get("guest_inputs")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| config.join("share"));
    let rootfs = if directory.join("rootfs.ext4").is_file() {
        directory.join("rootfs.ext4")
    } else {
        guest_inputs.join("rootfs-base.ext4")
    };
    (
        rootfs,
        guest_inputs.join("Image"),
        guest_inputs.join("initramfs.cpio.gz"),
    )
}

#[cfg(target_os = "linux")]
pub fn is_runsc_boot(command: &[u8], id: &str, root: &std::path::Path) -> bool {
    let fields = command.split(|b| *b == 0).collect::<Vec<_>>();
    let root = root.as_os_str().as_bytes();
    // gVisor serializes sentry argv as runsc-sandbox and --root=PATH.
    // Keep the original runsc/--root PATH form and exact root/run checks.
    fields.contains(&id.as_bytes())
        && fields.contains(&b"boot".as_slice())
        && (fields
            .windows(2)
            .any(|pair| pair[0] == b"--root" && pair[1] == root)
            || fields
                .iter()
                .any(|field| field.strip_prefix(b"--root=") == Some(root)))
        && fields.first().is_some_and(|arg| {
            std::path::Path::new(std::ffi::OsStr::from_bytes(arg))
                .file_name()
                .is_some_and(|name| name == "runsc" || name == "runsc-sandbox")
        })
}

#[cfg(test)]
#[path = "../../component-tests/boot.rs"]
mod tests;
