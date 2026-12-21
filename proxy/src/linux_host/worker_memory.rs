//! The memory boundary of one Linux worker incarnation.

use serde_json::{Value, json};
use std::{
    fs, io,
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::process::Command;

const MOUNT: &str = "/sys/fs/cgroup";

// The existing failed-start ownership fixture uses a shell in place of runsc.
// Keep that fixture independent of a real cgroup delegation. The placement
// failure and record tests use production code. This mock is absent from binaries.
#[cfg(test)]
tokio::task_local! { pub(crate) static MOCK_BOUNDARY: (); }

fn failure(path: &Path, bytes: u64, error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "cannot enforce worker memory limit: requested_bytes={bytes}, backend=cgroup_v2, scope={}: {error}; delegate an empty cgroup v2 memory subtree to the launcher account, run the launcher in a separate control leaf inside that delegation, and set linux.worker_cgroup to its path; no workload was released",
        path.display()
    ))
}

fn bytes(memory_mb: u64) -> io::Result<u64> {
    memory_mb
        .checked_mul(1024 * 1024)
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            io::Error::other("worker memory limit must be a positive MiB value that fits in bytes")
        })
}

fn cgroup2(path: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let cpath = CString::new(path.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { stat.assume_init() }.f_type != libc::CGROUP2_SUPER_MAGIC {
        return Err(io::Error::other(
            "the selected path is not a cgroup v2 mount",
        ));
    }
    Ok(())
}

fn membership(pid: u32) -> io::Result<PathBuf> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let relative = text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| io::Error::other("unified cgroup membership is unavailable"))?;
    let path = Path::new(MOUNT).join(relative.trim_start_matches('/'));
    // A namespace-relative /.. membership cannot establish a visible boundary.
    if Path::new(relative)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(io::Error::other(
            "cgroup membership is outside the visible hierarchy",
        ));
    }
    Ok(path)
}

fn snapshot(path: &Path, requested: u64) -> io::Result<Value> {
    cgroup2(path)?;
    let enforced = fs::read_to_string(path.join("memory.max"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| io::Error::other("memory.max is not a finite byte limit"))?;
    if enforced != requested {
        return Err(io::Error::other(format!(
            "memory.max is {enforced} bytes; expected {requested}"
        )));
    }
    let mut ancestors = Vec::new();
    let mut effective = enforced;
    let mut parent = path.parent();
    while let Some(directory) = parent.filter(|p| p.starts_with(MOUNT)) {
        let value = match fs::read_to_string(directory.join("memory.max")) {
            Ok(value) => value,
            // The global root has no memory.max. A namespace or bind-mounted
            // root can have one; retain that visible enclosing constraint.
            Err(error)
                if directory == Path::new(MOUNT) && error.kind() == io::ErrorKind::NotFound =>
            {
                break;
            }
            Err(error) => return Err(error),
        };
        let value = value.trim();
        if value != "max" {
            effective = effective.min(value.parse::<u64>().map_err(io::Error::other)?);
        }
        ancestors.push(json!({"path":directory,"memory_max":value}));
        parent = directory.parent();
    }
    let events = fs::read_to_string(path.join("memory.events"))?;
    let mut counters = serde_json::Map::new();
    for line in events.lines() {
        let (key, value) = line
            .split_once(' ')
            .ok_or_else(|| io::Error::other("invalid memory.events"))?;
        counters.insert(
            key.to_owned(),
            value
                .trim()
                .parse::<u64>()
                .map_err(io::Error::other)?
                .into(),
        );
    }
    Ok(
        json!({"requested_bytes":requested,"enforced_bytes":enforced,"effective_bytes":effective,
        "ancestor_constraints":ancestors,"ancestor_visibility":"visible cgroup hierarchy",
        "memory_events":counters,"oom_group":fs::read_to_string(path.join("memory.oom.group"))?.trim(),
        "observed_at_ms":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_millis()}),
    )
}

fn record(name: &str) -> io::Result<Option<Value>> {
    let Some(run) = crate::host_runs::read(name).map_err(io::Error::other)? else {
        return Ok(None);
    };
    let memory = &run["worker_memory"];
    if memory.is_null() {
        return Ok(None);
    }
    let id = crate::host_runs::id(name).map_err(io::Error::other)?;
    if memory["run_id"] != run["run_id"]
        || memory["run_id"].as_str() != id.strip_prefix("safeyolo-")
    {
        return Err(io::Error::other(
            "worker memory record does not identify this run",
        ));
    }
    Ok(Some(memory.clone()))
}

fn path(record: &Value) -> io::Result<PathBuf> {
    let path = PathBuf::from(
        record["path"]
            .as_str()
            .ok_or_else(|| io::Error::other("worker cgroup path is missing"))?,
    );
    if !path.starts_with(MOUNT)
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(io::Error::other(
            "worker cgroup is outside the visible cgroup mount",
        ));
    }
    if record["backend"] == "cgroup_v2"
        && path.file_name().and_then(|s| s.to_str())
            != Some(&format!(
                "safeyolo-{}",
                record["run_id"].as_str().unwrap_or("")
            ))
    {
        return Err(io::Error::other(
            "worker cgroup does not identify this incarnation",
        ));
    }
    Ok(path)
}

fn save(name: &str, memory: Value) -> io::Result<()> {
    let mut run = crate::host_runs::read(name)
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("worker run record is missing"))?;
    let id = crate::host_runs::id(name).map_err(io::Error::other)?;
    if memory["run_id"] != run["run_id"]
        || memory["run_id"].as_str() != id.strip_prefix("safeyolo-")
    {
        return Err(io::Error::other(
            "worker memory incarnation changed; state was preserved",
        ));
    }
    run["worker_memory"] = memory;
    crate::host_runs::save(name, &run).map_err(io::Error::other)
}

pub(crate) fn prepare(name: &str, memory_mb: u64) -> io::Result<()> {
    #[cfg(test)]
    if MOCK_BOUNDARY.try_with(|_| ()).is_ok() {
        return Ok(());
    }
    let requested = bytes(memory_mb)?;
    let delegated = crate::native_config::host_settings()
        .map_err(io::Error::other)?
        .linux
        .and_then(|s| s.worker_cgroup)
        .unwrap_or_else(|| {
            PathBuf::from(format!("{MOUNT}/safeyolo-{}", unsafe { libc::getuid() }))
        });
    let prepare = || -> io::Result<()> {
        cgroup2(&delegated)?;
        let delegated = delegated.canonicalize()?;
        if !delegated.starts_with(MOUNT) || delegated == Path::new(MOUNT) {
            return Err(io::Error::other(
                "select a delegated subtree below /sys/fs/cgroup",
            ));
        }
        if !membership(std::process::id())?.starts_with(&delegated) {
            return Err(io::Error::other(
                "launcher is outside its delegation; child placement requires common-ancestor cgroup.procs access",
            ));
        }
        if !fs::read_to_string(delegated.join("cgroup.procs"))?
            .trim()
            .is_empty()
            || fs::read_to_string(delegated.join("cgroup.type"))?.trim() != "domain"
        {
            return Err(io::Error::other(
                "delegated domain must be empty; keep launcher and control services in a separate leaf",
            ));
        }
        if !fs::read_to_string(delegated.join("cgroup.controllers"))?
            .split_whitespace()
            .any(|c| c == "memory")
        {
            return Err(io::Error::other(
                "memory controller is unavailable in the delegated subtree",
            ));
        }
        fs::write(delegated.join("cgroup.subtree_control"), "+memory")?;
        let id = crate::host_runs::id(name).map_err(io::Error::other)?;
        let leaf = delegated.join(&id);
        fs::create_dir(&leaf)?; // Never reuse a retained leaf or another run's membership.
        let result = (|| {
            fs::write(leaf.join("memory.max"), requested.to_string())?;
            fs::write(leaf.join("memory.oom.group"), "1")?;
            let mut observed = snapshot(&leaf, requested)?;
            if observed["oom_group"] != "1" {
                return Err(io::Error::other("memory.oom.group was not applied"));
            }
            observed["backend"] = "cgroup_v2".into();
            observed["path"] = json!(leaf);
            observed["run_id"] = id.trim_start_matches("safeyolo-").into();
            observed["state"] = "prepared".into();
            save(name, observed)
        })();
        if result.is_err() {
            fs::remove_dir(&leaf)?;
        }
        result
    };
    prepare().map_err(|error| failure(&delegated, requested, error))
}

/// Attach only the forked child, before nsenter or runsc can fork or allocate.
pub(crate) fn attach(name: &str, command: &mut Command) -> io::Result<()> {
    #[cfg(test)]
    if MOCK_BOUNDARY.try_with(|_| ()).is_ok() {
        return Ok(());
    }
    let memory = record(name)?.ok_or_else(|| {
        io::Error::other("native worker memory boundary is missing; no child was launched")
    })?;
    let path = path(&memory)?;
    let requested = memory["requested_bytes"]
        .as_u64()
        .ok_or_else(|| io::Error::other("worker memory bytes are missing"))?;
    snapshot(&path, requested).map_err(|error| failure(&path, requested, error))?;
    if memory["backend"] != "cgroup_v2" {
        return Err(io::Error::other(
            "native child placement requires a native cgroup boundary",
        ));
    }
    let procs = fs::OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.procs"))?;
    place_child(command, procs);
    Ok(())
}

fn place_child(command: &mut Command, procs: fs::File) {
    unsafe {
        command.as_std_mut().pre_exec(move || {
            // write(2) is async-signal-safe. No allocation, locks or path lookup
            // occur between fork and exec. Zero means this child, never proxy.
            if libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub(crate) fn adopt_scope(name: &str, memory_mb: u64, backend: u32) -> io::Result<()> {
    let path = membership(backend)?;
    let mut memory = snapshot(&path, bytes(memory_mb)?)?;
    memory["path"] = json!(path);
    memory["backend"] = "systemd_scope".into();
    memory["run_id"] = crate::host_runs::id(name)
        .map_err(io::Error::other)?
        .trim_start_matches("safeyolo-")
        .into();
    memory["state"] = "prepared".into();
    save(name, memory)
}

/// The gate remains closed until both long-lived runtime processes are observed.
pub(crate) fn verify(name: &str, backend: u32) -> io::Result<()> {
    #[cfg(test)]
    if MOCK_BOUNDARY.try_with(|_| ()).is_ok() {
        return Ok(());
    }
    let mut memory =
        record(name)?.ok_or_else(|| io::Error::other("worker memory boundary is missing"))?;
    let path = path(&memory)?;
    let requested = memory["requested_bytes"]
        .as_u64()
        .ok_or_else(|| io::Error::other("worker memory bytes are missing"))?;
    let observed = snapshot(&path, requested)?;
    if membership(backend)? != path || membership(std::process::id())? == path {
        return Err(failure(
            &path,
            requested,
            "Sentry placement is unverified or proxy shares the worker leaf",
        ));
    }
    let mut gofers = Vec::new();
    let procs = fs::read_to_string(path.join("cgroup.procs"))?;
    for process in procs.split_whitespace() {
        let pid = process.parse::<u32>().map_err(io::Error::other)?;
        let command = match fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(command) => command,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue, // A short-lived helper exited.
            Err(error) => return Err(error),
        };
        if command
            .split(|b| *b == 0)
            .any(|arg| arg == b"gofer" || arg.ends_with(b"/runsc-gofer"))
        {
            if membership(pid)? != path {
                return Err(io::Error::other("gofer left the worker cgroup"));
            }
            let token = crate::host_lifecycle::process_token(i64::from(pid))
                .ok_or_else(|| io::Error::other("gofer process identity is unavailable"))?;
            gofers.push(json!({"pid":pid,"process_token":token}));
        }
    }
    if gofers.is_empty() || crate::host_platform::backend_pid(name) != Some(backend) {
        return Err(failure(
            &path,
            requested,
            "live Sentry and gofer identities could not be verified",
        ));
    }
    memory
        .as_object_mut()
        .unwrap()
        .extend(observed.as_object().unwrap().clone());
    memory["sentry_pid"] = backend.into();
    memory["gofers"] = json!(gofers);
    memory["state"] = "verified".into();
    save(name, memory)
}

pub(crate) fn diagnostics(name: &str) -> Value {
    match record(name) {
        Ok(Some(mut memory)) => {
            if memory["state"] != "removed" {
                let observed = path(&memory).and_then(|path| {
                    snapshot(&path, memory["requested_bytes"].as_u64().unwrap_or(0))
                });
                memory["current"] = match observed {
                    Ok(value) => value,
                    Err(error) => json!({"state":"unavailable","error":error.to_string()}),
                };
            }
            memory
        }
        Ok(None) => {
            json!({"state":"unavailable","reason":"no recorded memory boundary for this run"})
        }
        Err(error) => json!({"state":"unavailable","error":error.to_string()}),
    }
}

pub(crate) async fn cleanup(name: &str) -> io::Result<()> {
    let Some(mut memory) = record(name)? else {
        return Ok(());
    };
    if memory["state"] == "removed" {
        return Ok(());
    }
    let path = path(&memory)?;
    let requested = memory["requested_bytes"]
        .as_u64()
        .ok_or_else(|| io::Error::other("worker memory bytes are missing"))?;
    // Retain OOM evidence before stopping residual gofers or removing the leaf.
    memory["final"] = match snapshot(&path, requested) {
        Ok(value) => value,
        // The confirmed audit and final counters precede removal. Recover a
        // completed removal if the last runtime-state write was interrupted.
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && memory["backend"] == "cgroup_v2"
                && memory["state"] == "retiring"
                && memory["final"].is_object() =>
        {
            memory["state"] = "removed".into();
            return save(name, memory);
        }
        Err(error)
            if memory["backend"] == "systemd_scope" && error.kind() == io::ErrorKind::NotFound =>
        {
            json!({"state":"unavailable","reason":"systemd retired the scope"})
        }
        Err(error) => return Err(error),
    };
    save(name, memory.clone())?;
    if memory["backend"] == "cgroup_v2" {
        cgroup2(&path)?;
        fs::write(path.join("cgroup.kill"), "1")?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let events = fs::read_to_string(path.join("cgroup.events"))?;
            if events.lines().any(|line| line == "populated 0") {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::other(
                    "worker cgroup remains populated; state and OOM counters were preserved",
                ));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        memory["final"] = snapshot(&path, requested)?;
        save(name, memory.clone())?;
        crate::host_events::write_confirmed(
            name,
            "agent.memory_limit",
            "agent",
            "Worker memory boundary stopped".into(),
            None,
            memory.clone(),
        ).await.map_err(|error| io::Error::other(format!(
            "worker memory counters could not be retained in the audit log: {error}; cgroup {} and run {} were preserved; repair the audit destination, then run agent stop {name}", path.display(), memory["run_id"]
        )))?;
        memory["state"] = "retiring".into();
        save(name, memory.clone())?;
        fs::remove_dir(&path)?;
    }
    memory["state"] = "removed".into();
    save(name, memory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_bytes_reject_zero_and_overflow() {
        assert_eq!(bytes(4096).unwrap(), 4_294_967_296);
        assert!(bytes(0).is_err());
        assert!(bytes(u64::MAX).is_err());
    }

    #[tokio::test]
    async fn failed_child_placement_does_not_execute_the_command() {
        let scratch = tempfile::tempdir().unwrap();
        let marker = scratch.path().join("executed");
        let mut command = Command::new("/usr/bin/touch");
        command.arg(&marker);
        // A failed kernel membership write must abort exec. This exercises the
        // real fork/exec error channel, including failure after opening the FD.
        place_child(
            &mut command,
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        );
        assert_eq!(
            command.status().await.unwrap_err().raw_os_error(),
            Some(libc::ENOSPC)
        );
        assert!(!marker.exists());
    }

    #[test]
    fn native_leaf_cannot_select_another_run_or_an_ancestor() {
        let generation = "0123456789abcdef0123456789abcdef";
        let valid = json!({"backend":"cgroup_v2","run_id":generation,
            "path":format!("{MOUNT}/safeyolo-1000/safeyolo-{generation}")});
        assert!(path(&valid).is_ok());
        for selected in [
            MOUNT.to_owned(),
            format!("{MOUNT}/safeyolo-1000"),
            format!("{MOUNT}/safeyolo-1000/safeyolo-dead"),
            format!("{MOUNT}/../safeyolo-{generation}"),
        ] {
            let mut record = valid.clone();
            record["path"] = selected.into();
            assert!(path(&record).is_err());
        }
    }

    #[tokio::test]
    async fn stale_run_cannot_place_helpers_or_remove_a_cgroup() {
        let root = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(root.path().to_owned(), async {
            let directory = root.path().join("agents/alice/config-share");
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("host-launch-context.json"),
                br#"{"generation":"0123456789abcdef0123456789abcdef"}"#).unwrap();
            crate::host_runs::save("alice", &json!({"run_id":"0123456789abcdef0123456789abcdef",
                "worker_memory":{"run_id":"fedcba9876543210fedcba9876543210","backend":"cgroup_v2","path":MOUNT}})).unwrap();
            assert!(attach("alice", &mut Command::new("true")).is_err());
            assert!(save("alice", json!({"run_id":"fedcba9876543210fedcba9876543210"})).is_err());
            assert!(cleanup("alice").await.is_err());
        }).await;
    }

    #[test]
    fn ordinary_directory_is_not_an_enforced_memory_boundary() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("memory.max"), "1048576").unwrap();
        assert!(
            snapshot(root.path(), 1048576)
                .unwrap_err()
                .to_string()
                .contains("not a cgroup v2 mount")
        );
    }

    #[tokio::test]
    async fn native_create_requires_a_retained_boundary() {
        let root = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(root.path().to_owned(), async {
            let error = attach("alice", &mut Command::new("/bin/true")).unwrap_err();
            assert!(error.to_string().contains("no child was launched"));
        })
        .await;
    }

    #[tokio::test]
    async fn cleanup_recovers_after_removal_and_preserves_final_counters() {
        let root = tempfile::tempdir().unwrap();
        let generation = uuid::Uuid::new_v4().simple().to_string();
        crate::host_platform::in_instance(root.path().to_owned(), async {
            let directory = root.path().join("agents/alice/config-share");
            fs::create_dir_all(&directory).unwrap();
            fs::write(
                directory.join("host-launch-context.json"),
                json!({"generation":generation}).to_string(),
            )
            .unwrap();
            let missing = format!("{MOUNT}/safeyolo-2117-test/safeyolo-{generation}");
            let memory = json!({"run_id":generation,"backend":"cgroup_v2","path":missing,
                "requested_bytes":1048576,"state":"verified"});
            crate::host_runs::save(
                "alice",
                &json!({"run_id":generation,"worker_memory":memory}),
            )
            .unwrap();
            // An unrecorded disappearance does not prove cleanup completed.
            assert!(cleanup("alice").await.is_err());
            let mut run = crate::host_runs::read("alice").unwrap().unwrap();
            run["worker_memory"]["state"] = "retiring".into();
            run["worker_memory"]["final"] = json!({"memory_events":{"oom_kill":1}});
            crate::host_runs::save("alice", &run).unwrap();
            cleanup("alice").await.unwrap();
            let retained = record("alice").unwrap().unwrap();
            assert_eq!(retained["state"], "removed");
            assert_eq!(retained["final"]["memory_events"]["oom_kill"], 1);
        })
        .await;
    }
}
