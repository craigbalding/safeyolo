//! Core mount and block-disk path validation retained in
//! `safeyolo-proxy-runtime` (`host_agents`, `host_platform`, `approvals`,
//! `policy`, `decision_assessment`, `services`). Guest boot staging and host
//! script setup live in `safeyolo-host-lifecycle`.

use std::path::{Path, PathBuf};

use crate::Error;

pub use safeyolo_boot::stage_skills;

/// Minimum ext4 data disk size (64 MiB).
pub const MIN_DISK_BYTES: u64 = 64 * 1024 * 1024;

/// Select a saved mount without accessing its old host source.
pub fn mount_destination(spec: &str) -> Result<String, Error> {
    let parts: Vec<_> = spec.split(':').collect();
    if !(parts.len() == 2 || parts.len() == 3 && parts[2] == "ro") {
        return Err("mount requires /host/path:/guest/path[:ro]".into());
    }
    guest_mount_destination(parts[1])
}

pub fn guest_mount_destination(text: &str) -> Result<String, Error> {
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

pub fn mount(spec: &str) -> Result<(PathBuf, String, bool), Error> {
    use std::os::unix::fs::FileTypeExt;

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
            host.display(),
            protected.display()
        )
        .into());
    }
    Ok((host, guest, read_only))
}

/// Select a saved block disk by destination without re-parsing its size.
pub fn disk_destination(spec: &str) -> Result<String, Error> {
    let parts: Vec<_> = spec.split(':').collect();
    if parts.len() != 2 {
        return Err("disk requires /guest/path:SIZE (for example /build-storage:128G)".into());
    }
    guest_mount_destination(parts[0])
}

/// Parse `/guest/path:SIZE` into `(canonical_guest_path, size_bytes, virtio_serial_id)`.
pub fn disk(spec: &str) -> Result<(String, u64, String), Error> {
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

pub fn validate_disks_and_mounts(disks: &[String], mounts: &[String]) -> Result<(), Error> {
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
