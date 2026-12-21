//! Durable bounded JSON state shared by guest and host callers.
use crate::Error;
use serde_json::Value;
use std::{
    fs,
    io::{BufWriter, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub fn write_json(path: &Path, value: &Value) -> Result<(), Error> {
    write_json_with_mode(path, value, 0o600)
}

pub fn write_json_with_mode(path: &Path, value: &Value, mode: u32) -> Result<(), Error> {
    prepare_json(path, value, mode)?.persist(path)?;
    fs::File::open(path.parent().ok_or("state has no parent")?)?.sync_all()?;
    Ok(())
}

pub fn prepare_json(
    path: &Path,
    value: &Value,
    mode: u32,
) -> Result<tempfile::NamedTempFile, Error> {
    let parent = path.parent().ok_or("state has no parent")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    {
        let mut output = BufWriter::new(&mut temporary);
        serde_json::to_writer(&mut output, value)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    temporary.as_file().sync_all()?;
    Ok(temporary)
}

pub fn read_state(path: &Path) -> Result<Option<Value>, Error> {
    read_state_bounded(path, 128 * 1024)
}

pub fn read_state_bounded(path: &Path, limit: u64) -> Result<Option<Value>, Error> {
    let Some((file, _)) = open_state(path)? else {
        return Ok(None);
    };
    read_open_state_bounded(&file, limit).map(Some)
}

/// Use the same no-follow regular-file boundary for descriptor-bound status reads.
pub fn open_state(path: &Path) -> Result<Option<(fs::File, fs::Metadata)>, Error> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("command state must be a regular file; completion is unverified".into());
    }
    Ok(Some((file, metadata)))
}

pub fn read_open_state_bounded(file: &fs::File, limit: u64) -> Result<Value, Error> {
    let mut source = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut source)?;
    if source.len() as u64 > limit {
        return Err("command state exceeds the diagnostic limit".into());
    }
    Ok(serde_json::from_slice(&source)?)
}
