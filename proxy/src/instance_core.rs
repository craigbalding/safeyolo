//! Core ephemeral-instance manifest and configuration-path validation retained
//! in `safeyolo-proxy-runtime`. Temporary-instance CLI creation and cleanup
//! live in `safeyolo-host-lifecycle`.

use std::{
    fs,
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

use crate::{Error, host_platform};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub instance_id: String,
    pub root: PathBuf,
    pub runtime: PathBuf,
    pub runner_pid: u32,
    pub runner_token: String,
    pub assets: Vec<Asset>,
}

pub fn manifest(root: &Path) -> PathBuf {
    root.join("data/ephemeral-instance.json")
}

pub fn read(root: &Path) -> Result<Instance, Error> {
    let selected: Instance = serde_json::from_slice(&fs::read(manifest(root))?)?;
    if selected.root != root.canonicalize()?
        || fs::read_to_string(root.join("data/instance_id"))?.trim() != selected.instance_id
    {
        return Err(
            "ephemeral instance identity differs from this root; files were preserved".into(),
        );
    }
    Ok(selected)
}

pub fn validate_config_path(path: &Path) -> Result<(), Error> {
    let root = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    if manifest(&root).try_exists()? {
        read(&root)?;
        if path.canonicalize()?.parent() != Some(root.as_path()) {
            return Err(format!(
                "ephemeral config path escapes {}: {}; select a configuration inside this instance",
                root.display(),
                path.display()
            )
            .into());
        }
    }
    Ok(())
}

pub fn validate_config(config: &crate::Config) -> Result<(), Error> {
    let Some(root) = config.native_config_dir.as_deref() else {
        return Ok(());
    };
    if !manifest(root).try_exists()? {
        return Ok(());
    }
    read(root)?;
    // Every writer and control endpoint of this disposable instance must stay
    // under its immutable root, including through links and parent components.
    let paths = [
        config.data_dir.as_deref(),
        config.policy_file.as_deref(),
        config.admin_api_token_file.as_deref(),
        Some(config.readiness_file.as_path()),
        config.audit_log_path.as_deref(),
        Some(config.flow_store_db_path.as_path()),
        config.circuit_state_file.as_deref(),
        config.gateway_services_dir.as_deref(),
    ];
    for path in paths
        .into_iter()
        .flatten()
        .chain(
            config
                .listeners
                .iter()
                .map(|listener| listener.socket_path.as_path()),
        )
        .chain(
            config
                .native_settings
                .iter()
                .flat_map(|settings| {
                    [
                        &settings.packet_capture.file,
                        &settings.packet_capture.secrets_token_file,
                    ]
                })
                .filter_map(Option::as_deref),
        )
    {
        if !crate::native_config::resolve_protected_directory(path)?.starts_with(root) {
            return Err(format!(
                "ephemeral instance path escapes {}: {}; choose a path inside this instance",
                root.display(),
                path.display()
            )
            .into());
        }
    }
    if config.data_dir.as_deref() != Some(root.join("data").as_path()) {
        return Err(
            "ephemeral data_dir must remain data; instance identity and Coord belong to this root"
                .into(),
        );
    }
    Ok(())
}

/// Hash link text rather than following links inside a rootfs. Never read devices.
pub fn asset_digest(path: &Path) -> Result<String, Error> {
    fn walk(path: &Path, relative: &Path, hash: &mut Context) -> Result<(), Error> {
        let metadata = fs::symlink_metadata(path)?;
        let kind = metadata.file_type();
        let name = relative.as_os_str().as_bytes();
        hash.update(&(name.len() as u64).to_le_bytes());
        hash.update(name);
        hash.update(&(metadata.permissions().mode() & 0o177777).to_le_bytes());
        if kind.is_symlink() {
            let target = fs::read_link(path)?;
            let bytes = target.as_os_str().as_bytes();
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        } else if kind.is_dir() {
            let mut entries = fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                walk(&entry.path(), &relative.join(entry.file_name()), hash)?;
            }
        } else if kind.is_file() {
            hash.update(&metadata.len().to_le_bytes());
            let mut input = fs::File::open(path)?;
            let mut buffer = [0; 64 * 1024];
            loop {
                let size = input.read(&mut buffer)?;
                if size == 0 {
                    break;
                }
                hash.update(&buffer[..size]);
            }
        } else {
            // Rootfs device nodes and FIFOs have metadata, not file contents.
            // Opening them would have effects or block a fingerprint read.
            hash.update(&metadata.rdev().to_le_bytes());
        }
        Ok(())
    }
    let mut hash = Context::new(&SHA256);
    walk(path, Path::new(""), &mut hash)?;
    Ok(hash
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn check_writable_asset(path: &Path) -> Result<(), Error> {
    let root = host_platform::config_dir();
    if !manifest(&root).try_exists()? {
        return Ok(());
    }
    let path = path.canonicalize()?;
    for asset in read(&root)?.assets {
        if path.starts_with(&asset.path) || asset.path.starts_with(&path) {
            return Err(format!("reused guest asset {} is read-only; select a different workspace or use an explicit :ro extra mount", asset.path.display()).into());
        }
    }
    Ok(())
}
