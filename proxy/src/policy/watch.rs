//! File dependencies retained with the accepted policy.
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    ErrorKind, Format, Policy, PolicyError, Result, TimestampPaths, decode_policy_value, invalid,
    normalize_toml,
};

/// Metadata detects replacements and edits that preserve modification time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileStamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileStamp {
    pub(crate) fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListFileTimes {
    files: Vec<(PathBuf, Option<FileStamp>)>,
}

impl ListFileTimes {
    fn changed(&self) -> bool {
        self.files
            .iter()
            .any(|(path, previous)| optional_file_stamp(path) != *previous)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PolicyFileTimes {
    baseline: Option<FileStamp>,
    addons: Option<FileStamp>,
    lists: ListFileTimes,
    feeds: Option<FileStamp>,
}

impl PolicyFileTimes {
    pub(crate) fn record_own_expiry_write(&mut self, baseline: FileStamp) {
        self.baseline = Some(baseline);
    }
}

impl Policy {
    /// Observe dependencies of saved bytes before an owned restoration.
    pub(crate) fn saved_list_files(path: &Path, source: &str) -> Result<ListFileTimes> {
        source_list_files(path, source)
    }

    /// Acknowledge only the owned restore. Keep the pre-restore list observations
    /// so a later dependency edit remains visible without activating saved bytes.
    pub(crate) fn observe_restored_native_file(&mut self, lists: ListFileTimes) -> Result<()> {
        if let (Some(path), Some(times)) = (&self.baseline_path, &mut self.file_times) {
            times.baseline = observe(path)?;
            times.lists = lists;
        }
        Ok(())
    }

    /// Idle observation uses retained dependency paths and metadata only.
    pub fn baseline_files_changed(&self) -> Result<bool> {
        let (Some(path), Some(previous)) = (&self.baseline_path, &self.file_times) else {
            return Ok(false);
        };
        Ok(observe(path)? != previous.baseline
            || (self.native_controls().is_none()
                && observe(&path.with_file_name("addons.yaml"))? != previous.addons)
            || previous.lists.changed()
            || optional_file_stamp(&path.with_file_name("policy-feeds.toml")) != previous.feeds
            || !self.named_checks().feeds_current()
            || if let Some(native) = &self.native {
                let registry = self.gateway().and_then(|gateway| gateway.registry());
                crate::host_execution::catalogues_changed(
                    &native.catalogues,
                    registry.as_deref(),
                    crate::host_execution::now(),
                )
                .map_err(|error| invalid(format!("host catalogue discovery: {error}")))?
            } else {
                false
            })
    }

    /// Capture metadata before source compilation. Later changes stay visible
    /// after publication. Dependency discovery runs only during preparation.
    pub(crate) fn capture_baseline_files(
        path: &Path,
        previous: Option<&Policy>,
    ) -> Result<PolicyFileTimes> {
        Self::capture_baseline_files_for(path, previous, false)
    }

    pub(crate) fn capture_native_baseline_files(
        path: &Path,
        previous: Option<&Policy>,
    ) -> Result<PolicyFileTimes> {
        Self::capture_baseline_files_for(path, previous, true)
    }

    fn capture_baseline_files_for(
        path: &Path,
        _previous: Option<&Policy>,
        native: bool,
    ) -> Result<PolicyFileTimes> {
        let baseline = Some(FileStamp::from_metadata(
            &fs::metadata(path).map_err(read_error)?,
        ));
        let addons = if native {
            None
        } else {
            observe(&path.with_file_name("addons.yaml"))?
        };
        let source = fs::read_to_string(path)
            .map(Zeroizing::new)
            .map_err(read_error)?;
        let lists = source_list_files(path, &source)?;
        Ok(PolicyFileTimes {
            baseline,
            addons,
            lists,
            feeds: optional_file_stamp(&path.with_file_name("policy-feeds.toml")),
        })
    }

    pub(crate) fn adopt_baseline_files(&mut self, times: PolicyFileTimes) {
        self.file_times = Some(times);
    }

    pub fn observe_baseline_files(&mut self, previous: Option<&Policy>) -> Result<()> {
        let Some(path) = &self.baseline_path else {
            return Ok(());
        };
        self.file_times = Some(Self::capture_baseline_files_for(
            path,
            previous,
            self.native_controls().is_some(),
        )?);
        Ok(())
    }
}

fn read_error(error: io::Error) -> PolicyError {
    PolicyError {
        kind: ErrorKind::Read,
        message: error.to_string(),
    }
}

// Keep failed optional dependency metadata as unavailable, as before. The
// loader still reports unreadable required inputs. A transition from a readable
// file to unavailable remains a change and reaches that validation path.
fn optional_file_stamp(path: &Path) -> Option<FileStamp> {
    fs::metadata(path)
        .ok()
        .map(|metadata| FileStamp::from_metadata(&metadata))
}

fn observe(path: &Path) -> Result<Option<FileStamp>> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some(FileStamp::from_metadata(&metadata))),
        Err(error) if matches!(error.kind(), io::ErrorKind::NotFound) => Ok(None),
        Err(error) => Err(read_error(error)),
    }
}

fn source_list_files(path: &Path, source: &str) -> Result<ListFileTimes> {
    let format = match path.extension().and_then(|value| value.to_str()) {
        Some("toml") => Format::Toml,
        Some("yaml" | "yml") => Format::Yaml,
        _ => Format::Json,
    };
    let Ok((mut raw, mut timestamps)) = decode_policy_value(source, format) else {
        // The existing native decoder has documented representation gaps; this
        // preserves the file-decode failure boundary without another parser.
        return Ok(ListFileTimes::default());
    };
    if matches!(format, Format::Toml) {
        let Value::Object(document) = raw else {
            unreachable!("TOML decoder returns a table");
        };
        raw = match normalize_toml(document, &mut timestamps) {
            Ok(document) => Value::Object(document),
            Err(_) => return Ok(ListFileTimes::default()),
        };
    }
    let result = raw_list_files(path, &raw, &timestamps);
    crate::credentials::wipe_json(&mut raw);
    result
}

fn raw_list_files(path: &Path, raw: &Value, timestamps: &TimestampPaths) -> Result<ListFileTimes> {
    if timestamps.value_at(&[]).is_some() {
        return Err(invalid(
            "raw baseline is not a mapping for list observation",
        ));
    }
    let truthy = match raw {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    };
    if !truthy {
        return Ok(ListFileTimes::default());
    }
    let raw = raw
        .as_object()
        .ok_or_else(|| invalid("raw baseline is not a mapping for list observation"))?;
    let Some(lists) = raw.get("lists").and_then(Value::as_object) else {
        return Ok(ListFileTimes::default());
    };
    if timestamps.value_at(&["lists"]).is_some() {
        return Ok(ListFileTimes::default());
    }
    let mut files = Vec::new();
    for (name, value) in lists {
        if timestamps.value_at(&["lists", name]).is_some() {
            continue;
        }
        let managed_path;
        let value = if let Some(value) = value.as_str() {
            value
        } else if let Some(feed) = value.get("feed").and_then(Value::as_str) {
            managed_path =
                crate::policy_feeds::snapshot_path(path.parent().unwrap_or(Path::new(".")), feed)
                    .map_err(|error| invalid(error.to_string()))?;
            managed_path
                .to_str()
                .ok_or_else(|| invalid("managed list path is not Unicode"))?
        } else {
            continue;
        };
        if value.as_bytes().contains(&0) {
            // Python stat raises ValueError here; the per-list handler catches
            // OSError only. Do not collapse this into an ignored read failure.
            return Err(invalid("list path contains a NUL byte"));
        }
        let list = Path::new(value);
        let list = if list.is_absolute() {
            list.to_owned()
        } else {
            path.parent().unwrap_or_else(|| Path::new("")).join(list)
        };
        files.push((list.clone(), optional_file_stamp(&list)));
    }
    Ok(ListFileTimes { files })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod expiry_replay;
