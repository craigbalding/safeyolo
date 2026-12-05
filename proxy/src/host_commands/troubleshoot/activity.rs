//! Page retained evidence through the audit owner's parser and rotation layout.
use super::state::{PAGE_SIZE, hex_identity, request_id, request_links};
use crate::Error;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

fn identity(meta: &std::fs::Metadata) -> String {
    format!("{:x}-{:x}", meta.dev(), meta.ino())
}

fn project(row: &Value, filter: Option<&str>, local: Option<&str>) -> Option<Value> {
    let details = &row["details"];
    let request = row["request_id"].as_str().filter(|id| request_id(id));
    let instance = details["instance_id"].as_str();
    let local_scope = local.is_some() && instance == local;
    // Unscoped legacy records can be candidates by request ID. Records
    // explicitly owned by another instance cannot establish a local link.
    let candidate = details["instance_id"].is_null() || local_scope;
    let runtime = details["runtime_id"].as_str().filter(|id| hex_identity(id));
    let agent = details["sandbox_run"]["agent_id"]
        .as_str()
        .or(details["agent_id"].as_str())
        .filter(|id| safeyolo_host_executor::valid_agent_id(id) && id.len() <= 128);
    let launch = details["launch_id"]
        .as_str()
        .filter(|id| crate::host_lifecycle::valid_launch_id(id));
    if let Some(key) = filter
        && !(candidate && request == Some(key))
        && !(local_scope && (agent == Some(key) || launch == Some(key)))
    {
        return None;
    }
    let mut links = request
        .filter(|_| candidate)
        .map(request_links)
        .unwrap_or_default();
    if local_scope {
        if let Some(id) = agent {
            links.push(format!("agents/{id}"));
        }
        if let Some(id) = launch {
            links.push(format!("activity/{id}"));
        }
    }
    let event_id = row["event_id"]
        .as_str()
        .filter(|id| uuid::Uuid::parse_str(id.strip_prefix("evt-").unwrap_or(id)).is_ok());
    Some(
        json!({"event_id":event_id, "ts":row["ts"], "kind":row["kind"], "severity":row["severity"],
        "decision":row["decision"], "request_id":request,"agent_id":agent,"launch_id":launch,
        "instance_id":instance.filter(|id|hex_identity(id.strip_prefix("sy-").unwrap_or(id))),
        "runtime_id":runtime, "sandbox_run_id":details["sandbox_run"]["run_id"].as_str().filter(|id|hex_identity(id)),
        "verified_instance_scope":local_scope,"references":links}),
    )
}

pub(super) fn page(
    config: &crate::Config,
    key: Option<&str>,
    after: Option<&str>,
) -> Result<(Value, Option<String>), Error> {
    let path = config
        .audit_log_path
        .as_ref()
        .ok_or("audit is not configured")?;
    let backups = config
        .native_settings
        .as_ref()
        .ok_or("missing settings")?
        .audit
        .writer_settings()
        .backups;
    let files = safeyolo_audit_log::retained(path, &backups)?;
    if files.is_empty() {
        return Err("retained audit is absent".into());
    }
    let cursor = after
        .map(|s| -> Result<_, Error> {
            let (file, offset) = s.split_once('.').ok_or("invalid cursor")?;
            Ok((file, offset.parse::<u64>()?))
        })
        .transpose()?;
    let open = |path: &std::path::Path| -> Result<_, Error> {
        let file = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err("audit is not a regular file".into());
        }
        Ok(file)
    };
    let mut files = files.iter();
    let (file, file_id, offset) = loop {
        let Some(path) = files.next() else {
            return Ok((json!({"coverage":"stale","records":[]}), None));
        };
        let file = open(path)?;
        let meta = file.metadata()?;
        let id = identity(&meta);
        if cursor.is_none_or(|(wanted, _)| wanted == id) {
            let offset = cursor.map_or(0, |(_, offset)| offset);
            if offset > meta.len() {
                return Ok((json!({"coverage":"stale","records":[]}), None));
            }
            break (file, id, offset);
        }
    };
    let local = crate::peer_support::instance_id().ok();
    // Bound a single read, including a corrupt unterminated record. Resume
    // skipping fragments on the next page without interpreting them as events.
    const RECORD_BYTES: u64 = 8 * 1024 * 1024;
    let mut previous = [0];
    let mut fragment = offset > 0 && {
        file.read_exact_at(&mut previous, offset - 1)?;
        previous[0] != b'\n'
    };
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(offset))?;
    let mut position = offset;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    let mut records = Vec::new();
    let mut incomplete = false;
    for _ in 0..PAGE_SIZE {
        bytes.clear();
        let size = (&mut reader)
            .take(RECORD_BYTES)
            .read_until(b'\n', &mut bytes)?;
        if size == 0 {
            break;
        }
        position += size as u64;
        if fragment || (size as u64 == RECORD_BYTES && bytes.last() != Some(&b'\n')) {
            incomplete = true;
            fragment = bytes.last() != Some(&b'\n');
        } else if let Some(mut row) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|line| crate::audit::parse_record(line).ok())
        {
            if let Some(metadata) = project(&row, key, local.as_deref()) {
                records.push(metadata);
            }
            crate::credentials::wipe_json(&mut row);
        } else {
            incomplete = true;
        }
        if position - offset >= RECORD_BYTES {
            break;
        }
    }
    let next = if !reader.fill_buf()?.is_empty() {
        Some(format!("{file_id}.{position}"))
    } else if let Some(next) = files.next() {
        Some(format!("{}.0", identity(&std::fs::metadata(next)?)))
    } else {
        None
    };
    Ok((
        json!({"coverage":if incomplete {"incomplete"} else {"retained"}, "records":records,
        "request_correlation":"Request-ID matches are candidates. Compare recorded instance and runtime identities before joining evidence."}),
        next,
    ))
}
