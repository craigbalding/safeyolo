//! Source baseline/addons/list observations owned by the accepted policy.
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{fs, io, path::Path};

use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    ErrorKind, Format, Policy, PolicyError, Result, TimestampPaths, decode_policy_value, invalid,
    normalize_toml,
};

#[derive(Clone, Copy, Default, PartialEq)]
pub(crate) struct PolicyFileTimes {
    baseline: f64,
    addons: f64,
    lists: f64,
    feeds: f64,
}

impl PolicyFileTimes {
    pub(crate) fn record_own_expiry_write(&mut self, baseline: f64) {
        self.baseline = baseline;
    }
}

impl Policy {
    /// Observe the lists named by saved bytes before an owned restoration.
    /// These observations do not compile or activate that saved policy.
    pub(crate) fn saved_lists_mtime(path: &Path, source: &str) -> Result<f64> {
        source_lists_max_mtime(path, source)
    }

    /// A rejected native apply restored only saved bytes. Acknowledge that
    /// owned write without replacing the live source, list inputs or controls.
    pub(crate) fn observe_restored_native_file(&mut self, list_mtime: f64) -> Result<()> {
        if let (Some(path), Some(times)) = (&self.baseline_path, &mut self.file_times) {
            let baseline = modified(path)?;
            times.baseline = baseline;
            // Use the pre-restoration observation, so a later list edit stays
            // visible even if it precedes this runtime publication.
            times.lists = list_mtime;
        }
        Ok(())
    }

    /// A watcher performs all three observations before deciding to reload.
    /// A later observation error can preempt an earlier changed flag.
    pub fn baseline_files_changed(&self) -> Result<bool> {
        let (Some(path), Some(previous)) = (&self.baseline_path, self.file_times) else {
            return Ok(false);
        };
        let mut changed = false;
        if exists(path)? && modified(path)? > previous.baseline {
            changed = true;
        }
        if self.native_controls().is_none() {
            let addons = path.with_file_name("addons.yaml");
            if exists(&addons)? && modified(&addons)? > previous.addons {
                changed = true;
            }
        }
        let lists = lists_max_mtime(path)?;
        let feeds = modified(&path.with_file_name("policy-feeds.toml")).unwrap_or(0.);
        let catalogue_changed = if let Some(native) = &self.native {
            let registry = self.gateway().and_then(|g| g.registry());
            crate::host_execution::catalogues_changed(
                &native.authored,
                registry.as_deref(),
                crate::host_execution::now(),
            )
            .map_err(|error| invalid(format!("host catalogue discovery: {error}")))?
        } else {
            false
        };
        Ok(changed
            || lists > previous.lists
            || feeds != previous.feeds
            || !self.named_checks().feeds_current()
            || catalogue_changed)
    }

    /// Capture the watermark before reading source content. A later write must
    /// remain visible after this candidate is published.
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
        previous: Option<&Policy>,
        native: bool,
    ) -> Result<PolicyFileTimes> {
        let prior = previous
            .filter(|previous| previous.baseline_path.as_deref() == Some(path))
            .and_then(|previous| previous.file_times)
            .unwrap_or_default();
        let baseline = modified(path)?;
        let addons_path = path.with_file_name("addons.yaml");
        // Source retains an earlier addon watermark if the sibling is absent.
        let addons = if !native && exists(&addons_path)? {
            modified(&addons_path)?
        } else {
            prior.addons
        };
        let lists = lists_max_mtime(path)?;
        Ok(PolicyFileTimes {
            baseline,
            addons,
            lists,
            feeds: modified(&path.with_file_name("policy-feeds.toml")).unwrap_or(0.),
        })
    }

    pub(crate) fn adopt_baseline_files(&mut self, times: PolicyFileTimes) {
        self.file_times = Some(times);
    }

    /// Post-compile observation is still used by startup after legacy grant
    /// normalization and by the source watcher oracle.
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

fn exists(path: &Path) -> Result<bool> {
    // Source Path.exists catches ValueError for concrete NUL-bearing paths.
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Ok(false);
    }
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::EBADF | libc::ELOOP)
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(read_error(error)),
    }
}

fn modified(path: &Path) -> Result<f64> {
    fs::metadata(path)
        .map(|metadata| mtime(&metadata))
        .map_err(read_error)
}

pub(super) fn mtime(metadata: &fs::Metadata) -> f64 {
    #[cfg(unix)]
    {
        // Compare floating st_mtime, not the catalog's exact nanoseconds/size key.
        metadata.mtime() as f64 + metadata.mtime_nsec() as f64 * 1e-9
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Windows file times are 100 ns ticks since 1601, observed directly
        // from the same metadata snapshot rather than a second path lookup.
        metadata.last_write_time() as f64 * 1e-7 - 11_644_473_600.0
    }
}

fn lists_max_mtime(path: &Path) -> Result<f64> {
    // _lists_max_mtime catches OSError/ValueError from _load_file; the source
    // file reader itself also catches decode/read failures and returns None.
    if !exists(path).unwrap_or(false) {
        return Ok(0.0);
    }
    let Ok(source) = fs::read_to_string(path).map(Zeroizing::new) else {
        return Ok(0.0);
    };
    source_lists_max_mtime(path, &source)
}

fn source_lists_max_mtime(path: &Path, source: &str) -> Result<f64> {
    let format = match path.extension().and_then(|value| value.to_str()) {
        Some("toml") => Format::Toml,
        Some("yaml" | "yml") => Format::Yaml,
        _ => Format::Json,
    };
    let Ok((mut raw, mut timestamps)) = decode_policy_value(source, format) else {
        // The existing native decoder has documented representation gaps; this
        // preserves the file-decode failure boundary without another parser.
        return Ok(0.0);
    };
    if matches!(format, Format::Toml) {
        let Value::Object(document) = raw else {
            unreachable!("TOML decoder returns a table");
        };
        raw = match normalize_toml(document, &mut timestamps) {
            Ok(document) => Value::Object(document),
            Err(_) => return Ok(0.0),
        };
    }
    let result = raw_lists_max(path, &raw, &timestamps);
    crate::credentials::wipe_json(&mut raw);
    result
}

fn raw_lists_max(path: &Path, raw: &Value, timestamps: &TimestampPaths) -> Result<f64> {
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
        return Ok(0.0);
    }
    let raw = raw
        .as_object()
        .ok_or_else(|| invalid("raw baseline is not a mapping for list observation"))?;
    let Some(lists) = raw.get("lists").and_then(Value::as_object) else {
        return Ok(0.0);
    };
    if timestamps.value_at(&["lists"]).is_some() {
        return Ok(0.0);
    }
    let mut maximum = 0.0;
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
        if let Ok(metadata) = fs::metadata(list) {
            let current = mtime(&metadata);
            if current > maximum {
                maximum = current;
            }
        }
    }
    Ok(maximum)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod expiry_replay;
