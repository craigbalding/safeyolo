//! Optional status-only projections of large accepted files. All effect paths
//! read the canonical payload. Old files, broken hints and interrupted writes
//! use the same canonical status reader as before.
use crate::Error;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const MIN_PAYLOAD: u64 = 32 * 1024;
const MAX_HINT: u64 = 64 * 1024;

fn version(metadata: &fs::Metadata) -> Value {
    json!([
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec()
    ])
}

pub(crate) fn write<T: Serialize>(
    path: &Path,
    hint: &Path,
    data: &impl Serialize,
    projection: impl FnOnce() -> T,
) -> Result<(), Error> {
    let file = crate::guest_commands::write_json_file(path, &serde_json::to_value(data)?, 0o600)?;
    // Cache failure cannot change the canonical write result. Bind to the
    // descriptor returned by rename, even if a concurrent writer replaces it.
    let publish = || -> Option<()> {
        let metadata = file.metadata().ok()?;
        if metadata.len() < MIN_PAYLOAD {
            // A small replacement or withdrawal has no separate projection.
            let _ = fs::remove_file(hint);
            return None;
        }
        let payload = json!([version(&metadata), projection()]);
        let bytes = serde_json::to_vec(&payload).ok()?;
        if bytes.len() + 128 > MAX_HINT as usize {
            return None;
        }
        let dir = hint.parent()?;
        fs::create_dir_all(dir).ok()?;
        let mut temp = tempfile::NamedTempFile::new_in(dir).ok()?;
        let checksum = crate::policy::checks::content_digest(&bytes);
        temp.write_all(&serde_json::to_vec(&json!({"v1":payload,"checksum":checksum})).ok()?)
            .ok()?;
        temp.persist(hint).ok()?;
        Some(())
    };
    publish();
    Ok(())
}

pub(crate) fn read<T: DeserializeOwned>(path: &Path, hint: &Path, limit: u64) -> Option<T> {
    let mut hint = crate::guest_commands::read_state_bounded(hint, MAX_HINT).ok()??;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || !(MIN_PAYLOAD..=limit).contains(&metadata.len()) {
        return None;
    }
    let payload = &hint["v1"];
    if payload.get(0)? != &version(&metadata)
        || hint["checksum"]
            != crate::policy::checks::content_digest(&serde_json::to_vec(payload).ok()?)
    {
        return None;
    }
    serde_json::from_value(hint.get_mut("v1")?.get_mut(1)?.take()).ok()
}
