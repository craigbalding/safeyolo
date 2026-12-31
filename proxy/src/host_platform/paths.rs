//! Shared host paths, task-local instance context, name checks, and state locks.

use std::{io, path::PathBuf};

pub use safeyolo_audit_log::HostStateLock;
use safeyolo_audit_log::host_state_lock;

tokio::task_local! { static INSTANCE_ROOT: PathBuf; }
tokio::task_local! { static INSTANCE_CONFIG: PathBuf; }

pub fn config_dir() -> PathBuf {
    if let Ok(root) = INSTANCE_ROOT.try_with(Clone::clone) {
        return root;
    }
    std::env::var_os("SAFEYOLO_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".safeyolo")
        })
}

pub fn config_path() -> PathBuf {
    if let Ok(path) = INSTANCE_CONFIG.try_with(Clone::clone) {
        return path;
    }
    if let Ok(root) = INSTANCE_ROOT.try_with(Clone::clone) {
        return root.join("config.toml");
    }
    std::env::var_os("SAFEYOLO_NATIVE_CONFIG_PATH")
        .map(PathBuf::from)
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "toml")
        })
        .unwrap_or_else(|| config_dir().join("config.toml"))
}

pub async fn in_config<T>(path: PathBuf, work: impl std::future::Future<Output = T>) -> T {
    let root = path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_owned();
    INSTANCE_ROOT
        .scope(root, INSTANCE_CONFIG.scope(path, work))
        .await
}

pub async fn in_instance<T>(root: PathBuf, work: impl std::future::Future<Output = T>) -> T {
    INSTANCE_ROOT.scope(root, work).await
}

pub fn with_config<T>(path: PathBuf, work: impl FnOnce() -> T) -> T {
    let root = path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_owned();
    INSTANCE_ROOT.sync_scope(root, || INSTANCE_CONFIG.sync_scope(path, work))
}

/// Only this directory is mounted into the Linux guest's proxy share.
pub fn agent_proxy_dir(name: &str) -> PathBuf {
    config_dir().join("agents").join(name).join("proxy")
}

#[cfg(target_os = "linux")]
pub fn runsc_root() -> PathBuf {
    std::env::var_os("SAFEYOLO_RUNSC_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| config_dir().join("run"))
}

pub fn lock_host_state(path: &std::path::Path) -> io::Result<HostStateLock> {
    host_state_lock(path, false)
}

pub fn try_lock_host_state(path: &std::path::Path) -> io::Result<HostStateLock> {
    host_state_lock(path, true)
}

pub async fn lock_host_state_async(path: &std::path::Path) -> io::Result<HostStateLock> {
    loop {
        match try_lock_host_state(path) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
}

pub fn valid_agent_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}
