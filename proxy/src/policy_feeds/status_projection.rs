//! Optional status-only projections of large accepted files. Full payloads
//! remain authoritative for all effects. Populate on the first status read.
use crate::{Error, guest_commands};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{fs, io::Write, path::Path};

const MIN_PAYLOAD: u64 = 32 * 1024;
const MAX_HINT: u64 = 64 * 1024;

#[cfg(unix)]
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

fn file_version(file: &fs::File) -> Option<Value> {
    #[cfg(unix)]
    {
        Some(version(&file.metadata().ok()?))
    }
    #[cfg(windows)]
    {
        Some(json!([
            crate::policy::checks::FileVersion::from_file(file).ok()?,
            crate::host_files::change_time(file).ok()?,
        ]))
    }
}

fn cached<T: DeserializeOwned>(path: &Path, stamp: &Value) -> Option<T> {
    let mut hint = guest_commands::read_state_bounded(path, MAX_HINT).ok()??;
    let payload = &hint["v1"];
    if payload.get(0)? != stamp
        || hint["checksum"]
            != crate::policy::checks::content_digest(&serde_json::to_vec(payload).ok()?)
    {
        return None;
    }
    serde_json::from_value(hint.get_mut("v1")?.get_mut(1)?.take()).ok()
}
fn publish<T: Serialize>(path: &Path, stamp: Value, projection: &T) -> Option<()> {
    let payload = json!([stamp, projection]);
    let bytes = serde_json::to_vec(&payload).ok()?;
    if bytes.len() + 128 > MAX_HINT as usize {
        return None;
    }
    let dir = path.parent()?;
    fs::create_dir_all(dir).ok()?;
    let mut temp = tempfile::NamedTempFile::new_in(dir).ok()?;
    let checksum = crate::policy::checks::content_digest(&bytes);
    temp.write_all(&serde_json::to_vec(&json!({"v1":payload,"checksum":checksum})).ok()?)
        .ok()?;
    temp.persist(path).ok()?;
    Some(())
}

pub(crate) fn read<T: Serialize + DeserializeOwned>(
    path: &Path,
    hint: &Path,
    limit: u64,
    project: impl FnOnce(Value) -> Result<(T, bool), Error>,
) -> Result<Option<T>, Error> {
    let Some((file, metadata)) = guest_commands::open_state(path)? else {
        return Ok(None);
    };
    let large = (MIN_PAYLOAD..=limit).contains(&metadata.len());
    let stamp = large.then(|| file_version(&file)).flatten();
    if let Some(view) = stamp.as_ref().and_then(|stamp| cached(hint, stamp)) {
        return Ok(Some(view));
    }

    // Decode the canonical descriptor once. A concurrent rename cannot change
    // this descriptor; an in-place edit invalidates its observed version.
    let (view, cacheable) = project(guest_commands::read_open_state_bounded(&file, limit)?)?;
    if cacheable
        && let Some(stamp) = stamp
        && file_version(&file).as_ref() == Some(&stamp)
    {
        publish(hint, stamp, &view);
    }
    Ok(Some(view))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_place_edits_between_status_decode_and_cache_publication_use_the_canonical_file() {
        let make = |revision, entry: &str| json!({"revision":revision,"entries":[entry],"padding":"x".repeat(40000)});
        let original = make(4, "before");
        let mut malformed = serde_json::to_vec(&original).unwrap();
        malformed[0] = b'!';
        for mut changed in [
            serde_json::to_vec(&make(7, "before")).unwrap(),
            serde_json::to_vec(&make(4, "edited")).unwrap(),
            malformed,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("accepted.json");
            let hint = dir.path().join("accepted.status");
            guest_commands::write_json(&path, &original).unwrap();
            assert!(!hint.exists());
            changed.push(b'\n');
            let view = read(&path, &hint, 100000, |value| {
                fs::write(&path, &changed).unwrap();
                Ok((value["entries"].clone(), true))
            })
            .unwrap()
            .unwrap();
            assert_eq!(view, original["entries"]);
            assert!(!hint.exists());
            let next = read(&path, &hint, 100000, |value| Ok((value, true)));
            match serde_json::from_slice::<Value>(&changed) {
                Ok(value) => assert_eq!(next.unwrap().unwrap(), value),
                Err(_) => assert!(next.is_err()),
            }
        }
    }
}
