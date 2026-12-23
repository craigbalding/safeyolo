//! Local verified guest selection and boot-input readers.
//!
//! Network OCI registry acquisition lives in `safeyolo-host` (backed by
//! `safeyolo-guest-archive`'s optional `oci` feature) so the core proxy
//! runtime and daemon never compile or link `oci-client` or `reqwest`.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

use crate::{
    Error,
    guest_oci::{self, ConsumerPlatform, Descriptor},
};

#[path = "guest_acquisition/runtime_archive.rs"]
pub mod archive;
#[cfg(target_os = "linux")]
#[path = "guest_acquisition/namespace.rs"]
mod namespace;

pub use safeyolo_guest_archive::{PackageGuest, PackageUse, consumer_platform};

pub fn hash_file(path: &Path) -> Result<String, Error> {
    let mut input = fs::File::open(path)?;
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let size = input.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(hash
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub(crate) use hash_file as sha256_file;

#[cfg(target_os = "linux")]
pub(crate) fn validate_prepared_linux_assets(
    path: &Path,
    mapping: crate::linux_host::Mapping,
) -> Result<(), Error> {
    archive::validate_assets(path, consumer_platform()?, mapping)
}

/// The installed selection records standard OCI identities, independently of host source.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestSelection {
    pub version: String,
    pub repository: String,
    pub compatibility: String,
    pub platform: String,
    pub index: Descriptor,
    pub manifest: Descriptor,
    pub archive: Descriptor,
    pub assets: PathBuf,
    // Initial installations use share/. Upgrades retain a separate backend
    // installation, so an existing sandbox can keep using its original files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_assets: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Box<GuestSelection>>,
}

impl GuestSelection {
    pub fn validate(&self, package: &PackageGuest) -> Result<(), Error> {
        let (os, architecture) = package.platform.os_architecture();
        if self.repository != package.repository
            || self.compatibility != package.compatibility
            || self.platform != format!("{os}/{architecture}")
        {
            return Err("installed guest selection differs from the host package's compatibility, repository or platform; selection was preserved".into());
        }
        for descriptor in [&self.index, &self.manifest, &self.archive] {
            guest_oci::sha256_hex(&descriptor.digest)?;
        }
        Ok(())
    }

    pub fn inputs(&self, root: &Path) -> PathBuf {
        self.installed_assets
            .clone()
            .unwrap_or_else(|| root.join("share"))
    }

    pub fn validate_inputs(&self, root: &Path, platform: ConsumerPlatform) -> Result<(), Error> {
        let mapping = crate::linux_host::mapping_for_root(root)?;
        archive::validate_assets(&self.assets, platform, mapping)?;
        let inputs = self.inputs(root);
        archive::validate_assets(&inputs, platform, mapping)?;
        if platform != ConsumerPlatform::DarwinArm64
            && inputs.join("rootfs-tree").canonicalize()?
                != self.assets.join("rootfs-tree").canonicalize()?
        {
            return Err("installed rootfs tree differs from the retained guest selection".into());
        }
        Ok(())
    }
}

pub fn installed(root: &Path, package: &PackageGuest) -> Result<Option<GuestSelection>, Error> {
    let path = root.join("share/guest-selection.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let selection: GuestSelection = serde_json::from_slice(&fs::read(path)?)?;
    selection.validate(package)?;
    selection.validate_inputs(root, package.platform)?;
    Ok(Some(selection))
}

pub fn current_set(root: &Path) -> Result<Option<PathBuf>, Error> {
    let link = root.join("current");
    match fs::symlink_metadata(&link) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(metadata) if metadata.is_symlink() => {
            let set = link.canonicalize()?;
            if set.parent() != Some(root.join("versions").as_path()) {
                return Err(
                    "installed current link does not select a retained component pair".into(),
                );
            }
            Ok(Some(set))
        }
        Ok(_) => Err("installed current path is not a component selection link".into()),
    }
}

pub fn host_path(root: &Path, set: Option<&Path>) -> PathBuf {
    set.filter(|set| *set != root.join("versions/initial") || set.join("share").is_dir())
        .map_or_else(|| root.to_path_buf(), |set| set.join("host"))
}

pub fn installed_paths(root: &Path) -> Result<(PathBuf, PathBuf), Error> {
    let root = root.canonicalize()?;
    let set = current_set(&root)?;
    let host = host_path(&root, set.as_deref());
    if host == root {
        return Ok((host, root.join("share")));
    }
    Ok((
        host,
        set.map_or_else(|| root.join("share"), |set| set.join("share")),
    ))
}

pub fn retained_host_binaries(root: &Path, name: &str) -> Result<Vec<PathBuf>, Error> {
    let mut binaries = vec![root.join("bin").join(name)];
    let initial = root.join("versions/initial/host/bin").join(name);
    if initial.is_file() {
        binaries.push(initial);
    }
    let packages = root.join("host-packages");
    if packages.try_exists()? {
        for entry in fs::read_dir(packages)? {
            let entry = entry?;
            // Incomplete stages are not retained executable identities.
            let filename = entry.file_name();
            let Some(filename) = filename.to_str() else {
                continue;
            };
            if filename.len() == 64 && filename.bytes().all(|b| b.is_ascii_hexdigit()) {
                binaries.push(entry.path().join("bin").join(name));
            }
        }
    }
    Ok(binaries)
}

/// Read one complete local selection. Boot never performs registry discovery.
pub fn selected_boot_inputs(root: &Path) -> Result<(PathBuf, PathBuf), Error> {
    let (host, share) = installed_paths(root)?;
    let guest = selected_inputs_at(&host, &share)?;
    Ok((host, guest))
}

/// The same selected platform inputs and mapping checks used by acquisition.
/// Reading this diagnosis does not acquire, unpack or repair a guest.
pub fn inspect_boot_inputs(root: &Path) -> Result<PathBuf, Error> {
    let (_, inputs) = selected_boot_inputs(root)?;
    archive::validate_assets(
        &inputs,
        consumer_platform()?,
        crate::linux_host::mapping_for_root(root)?,
    )?;
    Ok(inputs)
}

pub(crate) fn reusable_boot_inputs(runtime: &Path, source: &Path) -> Result<PathBuf, Error> {
    let (host, share) = installed_paths(source)?;
    let inputs = selected_inputs_at(&host, &share)?;
    if runtime.join("package-info").try_exists()?
        && share.join("guest-selection.json").try_exists()?
    {
        let package = PackageGuest::read(&runtime.join("package-info"), PackageUse::NewTarget)?;
        let selection: GuestSelection =
            serde_json::from_slice(&fs::read(share.join("guest-selection.json"))?)?;
        selection.validate(&package)?;
    }
    Ok(inputs)
}

#[cfg(target_os = "linux")]
pub(crate) fn asset_digest_in_namespace(root: &Path, path: &Path) -> Result<String, Error> {
    let mut namespace =
        namespace::ImportNamespace::start(root, crate::linux_host::mapping_for_root(root)?)?;
    let output = namespace
        .command(root.join("bin/safeyolo"))?
        .args(["instance", "asset-digest"])
        .arg(path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "guest asset digest failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let hash = String::from_utf8(output.stdout)?.trim().to_owned();
    guest_oci::sha256_hex(&format!("sha256:{hash}"))?;
    Ok(hash)
}

fn selected_inputs_at(host: &Path, share: &Path) -> Result<PathBuf, Error> {
    if !share.join("guest-selection.json").try_exists()? {
        return Ok(share.to_path_buf());
    }
    let package = PackageGuest::read(&host.join("package-info"), PackageUse::Installed)?;
    let selection: GuestSelection =
        serde_json::from_slice(&fs::read(share.join("guest-selection.json"))?)?;
    selection.validate(&package)?;
    // Boot validates the inputs it consumes. Explicit per-agent files may
    // replace default files, and do not require unused cached inputs.
    Ok(selection
        .installed_assets
        .unwrap_or_else(|| share.to_path_buf()))
}

pub fn write_selection(selection: &GuestSelection, path: &Path) -> Result<(), Error> {
    crate::coord_supervisor::atomic_write(path, &serde_json::to_vec_pretty(selection)?, 0o600)?;
    eprintln!(
        "Prepared guest {} {}",
        selection.version, selection.archive.digest
    );
    println!("{}", selection.assets.display());
    Ok(())
}

pub fn guest_store_directory(store: Option<PathBuf>) -> Result<PathBuf, Error> {
    Ok(match store {
        Some(store) => store,
        None => PathBuf::from(
            std::env::var_os("HOME")
                .ok_or("HOME is required for the persistent guest directory")?,
        )
        .join(".local/share/safeyolo/guests"),
    })
}
