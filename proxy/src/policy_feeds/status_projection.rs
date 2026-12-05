//! Optional status-only projections of large accepted files. All effect paths
//! read the canonical payload. Old files, broken hints and interrupted writes
//! use the same canonical status reader as before.
use crate::Error;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Seek, Write},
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
    let canonical = serde_json::to_value(data)?;
    let file = crate::guest_commands::write_json_file(path, &canonical, 0o600)?;
    // Cache failure cannot change the canonical write result.
    publish(file, hint, &canonical, projection);
    Ok(())
}

fn publish<T: Serialize>(
    mut file: fs::File,
    hint: &Path,
    canonical: &Value,
    projection: impl FnOnce() -> T,
) -> Option<()> {
    let metadata = file.metadata().ok()?;
    if metadata.len() < MIN_PAYLOAD {
        let _ = fs::remove_file(hint);
        return None;
    }
    // An in-place editor can change the published inode even before the first
    // metadata sample. Verify the bytes through that same open descriptor.
    let mut expected = serde_json::to_vec(canonical).ok()?;
    expected.push(b'\n');
    if metadata.len() != expected.len() as u64 {
        return None;
    }
    file.rewind().ok()?;
    let mut buffer = [0; 8192];
    for chunk in expected.chunks(buffer.len()) {
        let actual = &mut buffer[..chunk.len()];
        file.read_exact(actual).ok()?;
        if actual != chunk {
            return None;
        }
    }
    let stamp = version(&metadata);
    if stamp != version(&file.metadata().ok()?) {
        return None;
    }
    let payload = json!([stamp, projection()]);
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_place_edit_between_rename_and_projection_cannot_publish_the_old_result() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accepted.json");
        let hint = dir.path().join("accepted.status");
        let make = |revision, entry: &str| json!({"revision":revision,"entries":[entry],"padding":"x".repeat(40000)});
        let original = make(4, "before");
        let mut malformed = serde_json::to_vec(&original).unwrap();
        malformed[0] = b'!';
        for mut changed in [
            serde_json::to_vec(&make(7, "before")).unwrap(),
            serde_json::to_vec(&make(4, "edited")).unwrap(),
            malformed,
        ] {
            changed.push(b'\n');
            let file = crate::guest_commands::write_json_file(&path, &original, 0o600).unwrap();
            fs::write(&path, &changed).unwrap();
            assert!(
                publish(
                    file,
                    &hint,
                    &original,
                    || json!({"revision":4,"entries":["before"]})
                )
                .is_none()
            );
            assert!(read::<Value>(&path, &hint, 100000).is_none());
            assert_eq!(fs::read(&path).unwrap(), changed);
        }
    }
}
