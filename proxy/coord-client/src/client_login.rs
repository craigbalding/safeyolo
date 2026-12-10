//! The existing bounded, no-follow local login-file inspection boundary.
use crate::Error;
use serde_json::Value;
use std::{fs, io::Read, os::unix::fs::OpenOptionsExt, path::Path};
use zeroize::Zeroizing;
pub enum LoginFile {
    Unsupported(&'static str),
    Document {
        bytes: Zeroizing<Vec<u8>>,
        codex_api_key: bool,
    },
}
pub fn read(path: &Path) -> Result<LoginFile, Error> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Ok(LoginFile::Unsupported(
            "expected a bounded ordinary login file",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.by_ref()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 {
        return Err("login file changed while reading".into());
    }
    let mut document: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => {
            return Ok(LoginFile::Unsupported("not supported login JSON"));
        }
    };
    let api_key = document["OPENAI_API_KEY"]
        .as_str()
        .is_some_and(|key| !key.is_empty());
    safeyolo_python_json::wipe_json(&mut document);
    Ok(LoginFile::Document {
        bytes,
        codex_api_key: api_key,
    })
}
pub(crate) fn codex_api_key(path: &Path) -> bool {
    matches!(
        read(path),
        Ok(LoginFile::Document {
            codex_api_key: true,
            ..
        })
    )
}
