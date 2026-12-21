//! Retained JSONL lookup for the concrete Agent API explain workflow.
//! File order, per-file tail and read/freshness failures follow AgentAPI.

use std::{
    collections::{HashSet, VecDeque},
    fmt,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::Duration,
};

use num_bigint::BigInt;
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use super::{Writer, wipe, writer};
use safeyolo_python_json::circuit_value::CircuitValue;

const MAX_LINES: usize = 10_000;
// Only request-local copies of the authenticated owner's candidate records are
// retained. Above this budget, linked explain uses the original rescan path.
const LINK_REPLAY_BYTES: usize = 1 << 20;
const DRAIN: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExplainErrorKind {
    UnicodeDecode,
    Value,
    Permission,
    Io,
}

/// Errors contain neither paths nor retained event data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExplainError(ExplainErrorKind);

impl ExplainError {
    pub fn kind(self) -> ExplainErrorKind {
        self.0
    }
}
impl fmt::Display for ExplainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ExplainErrorKind::UnicodeDecode => "audit file text decoding failed",
            ExplainErrorKind::Value => "audit lookup value cannot be converted",
            ExplainErrorKind::Permission => "audit file metadata permission denied",
            ExplainErrorKind::Io => "audit file metadata unavailable",
        })
    }
}
impl std::error::Error for ExplainError {}
type Result<T> = std::result::Result<T, ExplainError>;

pub(super) fn explain(
    writer: &Writer,
    current: &Path,
    backups: &BigInt,
    request_id: &str,
    agent: &str,
    attempt_scope: Option<&super::RequestScope>,
) -> Result<CircuitValue> {
    // Failure to inspect/drain the queue does not prevent scanning retained
    // evidence. A successful timeout remains pending even if the queue drains
    // later, while the scan is running.
    let freshness = writer.pending_count().and_then(|count| {
        if count > 0 {
            writer.wait_for_drain(DRAIN).map(|drained| !drained)
        } else {
            Ok(false)
        }
    });
    let pending = freshness.unwrap_or_else(|_| {
        let _ = writeln!(
            std::io::stderr().lock(),
            "Audit explain freshness observation failed"
        );
        false
    });
    let files = retained(current, backups)?;
    let mut scan = if let Some(scope) = attempt_scope {
        scan_attempt(&files, request_id, agent, scope)?
    } else {
        scan_scoped(&files, request_id, Some(agent))?
    };
    if !scan.related_ids.is_empty() {
        let ids = std::iter::once(request_id)
            .chain(scan.related_ids.iter().map(|id| id.as_str()))
            .collect::<HashSet<_>>();
        if let Some(rows) = scan.replay.take() {
            let mut events = Vec::new();
            scan.observations = Default::default();
            for (id, line) in rows {
                if ids.contains(id.as_str()) {
                    // This exact owner-scoped byte sequence passed parse_record above.
                    let entry = serde_json::from_slice::<Value>(&line)
                        .expect("validated retained audit record");
                    scan.observations.push(&entry);
                    events.push(CircuitValue::from(entry));
                }
            }
            wipe(&mut scan.events);
            scan.events = CircuitValue::Array(events);
        } else {
            let mut linked = scan_requests(&files, &ids, Some(agent), None, None)?;
            linked.read_error |= scan.read_error;
            linked.incomplete |= scan.incomplete;
            scan = linked;
        }
    }
    let status = if scan.read_error || freshness.is_err() {
        "error"
    } else if pending {
        "pending"
    } else if scan.incomplete {
        "incomplete_search"
    } else {
        "complete"
    };
    let mut result = indexmap::IndexMap::from([
        ("request_id".into(), json!(request_id).into()),
        ("status".into(), json!(status).into()),
        (
            "events".into(),
            std::mem::replace(&mut scan.events, CircuitValue::Array(Vec::new())),
        ),
    ]);
    if attempt_scope.is_some() {
        let facts = scan.observations.facts();
        let correlation = if scan.ambiguous {
            "ambiguous"
        } else if facts.is_empty() {
            "unavailable"
        } else {
            "observed"
        };
        let id = scan.observations.facts().first().map(|f| &f["request_id"]);
        result.insert("attempt_id".into(), json!(request_id).into());
        result.insert("request_id".into(), json!(id).into());
        result.insert("correlation".into(), json!(correlation).into());
    }
    let diagnoses = scan.observations.diagnoses();
    if !diagnoses.is_empty() {
        result.insert("diagnoses".into(), Value::Array(diagnoses).into());
    }
    if !scan.observations.facts().is_empty() {
        result.insert(
            "facts".into(),
            Value::Array(std::mem::take(&mut scan.observations).into_facts()).into(),
        );
    }
    if scan.incomplete {
        result.insert("searched_lines_per_file".into(), json!(MAX_LINES).into());
    }
    Ok(CircuitValue::Object(result))
}

fn exists(path: &Path) -> Result<bool> {
    // Python Path.exists also suppresses a non-encodable (NUL) path ValueError.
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
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(ExplainError(ExplainErrorKind::Permission))
        }
        Err(_) => Err(ExplainError(ExplainErrorKind::Io)),
    }
}

pub fn retained(current: &Path, backups: &BigInt) -> Result<Vec<PathBuf>> {
    // pathlib.Path("") denotes the current directory, unlike metadata("").
    let current = if current.as_os_str().is_empty() {
        Path::new(".")
    } else {
        current
    };
    let mut files = Vec::new();
    if exists(current)? {
        files.push(current.into());
    }
    let mut index = BigInt::from(1);
    while &index <= backups {
        let rotated = match current.components().next_back() {
            Some(Component::Normal(_)) => writer::backup(current, &index),
            // Python preserves the '..' filename for with_suffix; Rust treats
            // it as a component instead. Do not change writer rotation here.
            Some(Component::ParentDir) => current
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .join(format!("...jsonl.{index}")),
            _ => return Err(ExplainError(ExplainErrorKind::Value)),
        };
        if exists(&rotated)? {
            files.push(rotated);
        }
        index += 1;
    }
    Ok(files)
}

type ReplayRow = (Zeroizing<String>, Zeroizing<Vec<u8>>);

struct Scan {
    observations: super::diagnostic::Observations,
    events: CircuitValue,
    incomplete: bool,
    read_error: bool,
    ambiguous: bool,
    related_ids: HashSet<String>,
    replay: Option<Vec<ReplayRow>>,
}
impl Drop for Scan {
    fn drop(&mut self) {
        wipe(&mut self.events);
        for mut id in self.related_ids.drain() {
            id.zeroize();
        }
    }
}

fn scan_scoped(files: &[PathBuf], request_id: &str, agent: Option<&str>) -> Result<Scan> {
    scan_requests(
        files,
        &HashSet::from([request_id]),
        agent,
        agent.map(|_| request_id),
        None,
    )
}

fn scan_attempt(
    files: &[PathBuf],
    wanted: &str,
    agent: &str,
    scope: &super::RequestScope,
) -> Result<Scan> {
    let mut lookup = AttemptLookup {
        wanted,
        instance: &scope.instance_id,
        run: json!(scope.sandbox_run),
        key: None,
        seen: [false; 2],
        ambiguous: false,
    };
    let mut found = scan_requests(files, &HashSet::new(), Some(agent), None, Some(&mut lookup))?;
    if lookup.ambiguous {
        found.ambiguous = true;
        wipe(&mut found.events);
        found.events = CircuitValue::Array(Vec::new());
        found.observations = Default::default();
        return Ok(found);
    }
    let Some((id, _, _)) = lookup.key.clone() else {
        return Ok(found);
    };
    // A newer rotated file can contain the final HTTP status. Feed the
    // same scoped observations to Doctor and explain, while disclosing
    // only send events. Reuse the bounded replay of the owner's rows.
    if let Some(rows) = found.replay.take() {
        found.observations = Default::default();
        for (rid, line) in rows {
            if rid.as_str() == id {
                let mut row = serde_json::from_slice::<Value>(&line)
                    .expect("validated retained audit record");
                if lookup.select(&row, &id, true) {
                    found.observations.push(&row);
                }
                super::wipe_json(&mut row);
            }
        }
    } else {
        let mut http = scan_requests(
            files,
            &HashSet::from([id.as_str()]),
            Some(agent),
            None,
            Some(&mut lookup),
        )?;
        found.read_error |= http.read_error;
        found.incomplete |= http.incomplete;
        if http
            .observations
            .facts()
            .iter()
            .any(|f| f["attempt_id"] == wanted)
        {
            found.observations = std::mem::take(&mut http.observations);
        }
    }
    Ok(found)
}

struct AttemptLookup<'a> {
    wanted: &'a str,
    instance: &'a str,
    run: Value,
    key: Option<(String, Value, Value)>,
    seen: [bool; 2],
    ambiguous: bool,
}

impl AttemptLookup<'_> {
    fn select(&mut self, entry: &Value, id: &str, resolved: bool) -> bool {
        let d = &entry["details"];
        if d["instance_id"] != self.instance || d["sandbox_run"] != self.run {
            return false;
        }
        let matches_key = self.key.as_ref().is_some_and(|(request, runtime, client)| {
            request == id && d["runtime_id"] == *runtime && d["client_connection_id"] == *client
        });
        if resolved {
            return matches_key;
        }
        let index = match entry["event"].as_str() {
            Some("coord.send_received") => 0,
            Some("coord.publish_progress") => 1,
            _ => return false,
        };
        if d["attempt_id"] != self.wanted {
            return false;
        }
        if self.key.is_none() {
            self.key = Some((
                id.to_owned(),
                d["runtime_id"].clone(),
                d["client_connection_id"].clone(),
            ));
        } else if !matches_key || self.seen[index] {
            self.ambiguous = true;
        }
        self.seen[index] = true;
        !self.ambiguous
    }
}

fn scan_requests(
    files: &[PathBuf],
    request_ids: &HashSet<&str>,
    agent: Option<&str>,
    find_connect_links: Option<&str>,
    mut attempt: Option<&mut AttemptLookup<'_>>,
) -> Result<Scan> {
    let mut result = Scan {
        observations: Default::default(),
        events: CircuitValue::Array(Vec::new()),
        incomplete: false,
        read_error: false,
        ambiguous: false,
        related_ids: HashSet::new(),
        replay: (find_connect_links.is_some() || (attempt.is_some() && request_ids.is_empty()))
            .then(Vec::new),
    };
    let mut budget = LINK_REPLAY_BYTES;
    for path in files {
        let (lines, incomplete) = match tail_file(path) {
            Ok(tail) => tail,
            Err(ReadError::Io { incomplete }) => {
                result.incomplete |= incomplete;
                result.read_error = true;
                continue;
            }
            Err(ReadError::Unicode) => {
                return Err(ExplainError(ExplainErrorKind::UnicodeDecode));
            }
        };
        result.incomplete |= incomplete;
        for line in lines {
            // tail_file validates every input byte, including discarded lines.
            let text = std::str::from_utf8(&line).expect("validated audit text");
            if text.trim().is_empty() {
                continue;
            }
            let mut entry =
                super::parse_record(text).map_err(|_| ExplainError(ExplainErrorKind::Value))?;
            let owned = agent.is_none_or(|agent| entry["agent"].as_str() == Some(agent));
            let id = entry["request_id"].as_str();
            if owned
                && let Some(query) = find_connect_links
                && entry["event"].as_str() == Some("traffic.connect_request")
                && let Some(parent) = entry["details"]["connect_request_id"].as_str()
                && let Some(child) = id
            {
                let related = if child == query {
                    Some(parent)
                } else if parent == query {
                    Some(child)
                } else {
                    None
                };
                if let Some(related) = related {
                    result.related_ids.insert(related.to_owned());
                }
            }
            if owned && let Some(id) = id {
                if let Some(rows) = &mut result.replay {
                    let bytes = line
                        .capacity()
                        .saturating_add(id.len())
                        .saturating_add(2 * std::mem::size_of::<ReplayRow>());
                    if let Some(left) = budget.checked_sub(bytes) {
                        rows.push((Zeroizing::new(id.to_owned()), line));
                        budget = left;
                    } else {
                        result.replay = None;
                    }
                }
                // An attempt is an untrusted hint. Never expand it to a
                // general request lookup or include linked CONNECT records.
                let selected = if let Some(filter) = attempt.as_deref_mut() {
                    filter.select(&entry, id, !request_ids.is_empty())
                } else {
                    request_ids.contains(id)
                };
                if selected {
                    let CircuitValue::Array(events) = &mut result.events else {
                        unreachable!()
                    };
                    result.observations.push(&entry);
                    if attempt.is_some() && !request_ids.is_empty() {
                        super::wipe_json(&mut entry);
                    } else {
                        events.push(CircuitValue::from(entry));
                    }
                    continue;
                }
            }
            super::wipe_json(&mut entry);
        }
    }
    Ok(result)
}

/// Private lookup for canonical approvals. Agent readers disclose only the
/// fixed projection after checking selected reads and recorded beneficiary ID.
pub(super) fn approval(
    writer: &Writer,
    current: &Path,
    backups: &BigInt,
    request_id: &str,
) -> Result<CircuitValue> {
    if !writer
        .wait_for_drain(DRAIN)
        .map_err(|_| ExplainError(ExplainErrorKind::Io))?
    {
        return Err(ExplainError(ExplainErrorKind::Io));
    }
    let files = retained(current, backups)?;
    let mut result = scan_scoped(&files, request_id, None)?;
    if result.read_error {
        return Err(ExplainError(ExplainErrorKind::Io));
    }
    Ok(std::mem::replace(
        &mut result.events,
        CircuitValue::Array(Vec::new()),
    ))
}

#[cfg(test)]
fn scan(files: &[PathBuf], request_id: &str, agent: &str) -> Result<Scan> {
    scan_scoped(files, request_id, Some(agent))
}

enum ReadError {
    Io { incomplete: bool },
    Unicode,
}
type Lines = VecDeque<Zeroizing<Vec<u8>>>;

fn tail_file(path: &Path) -> std::result::Result<(Lines, bool), ReadError> {
    let mut file = File::open(path).map_err(|_| ReadError::Io { incomplete: false })?;
    let result = tail(&mut file);
    // As with Python's context manager, close failure takes precedence. The
    // shared helper consumes the descriptor once and never retries close.
    close_tail(result, writer::close(file))
}

fn close_tail(
    result: std::result::Result<(Lines, bool), ReadError>,
    closed: super::Result<()>,
) -> std::result::Result<(Lines, bool), ReadError> {
    // Source records retention truncation inside `with open`, before __exit__.
    // A close failure discards this file's events but keeps that reached flag.
    if closed.is_err() {
        return Err(ReadError::Io {
            incomplete: result.as_ref().is_ok_and(|(_, incomplete)| *incomplete),
        });
    }
    result
}

fn tail(input: &mut impl Read) -> std::result::Result<(Lines, bool), ReadError> {
    let mut lines = VecDeque::new();
    let mut incomplete = false;
    let mut line = Zeroizing::new(Vec::new());
    let mut skip_lf = false;
    let mut buffer = Zeroizing::new([0_u8; 8195]);
    let mut prefix = 0;
    loop {
        let count = match input.read(&mut buffer[prefix..prefix + 8192]) {
            Ok(count) => count,
            // CPython FileIO retries an interrupted syscall when no signal
            // handler raises. Closing a descriptor remains a separate once-only
            // operation and must not use this retry rule.
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ReadError::Io { incomplete: false }),
        };
        if count == 0 {
            if prefix != 0 {
                return Err(ReadError::Unicode);
            }
            break;
        }
        let end = prefix + count;
        let valid = match std::str::from_utf8(&buffer[..end]) {
            Ok(_) => end,
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(_) => return Err(ReadError::Unicode),
        };
        for byte in &buffer[..valid] {
            if skip_lf {
                skip_lf = false;
                if *byte == b'\n' {
                    continue;
                }
            }
            if matches!(*byte, b'\r' | b'\n') {
                push_line(&mut lines, std::mem::take(&mut line), &mut incomplete);
                skip_lf = *byte == b'\r';
            } else {
                line.push(*byte);
            }
        }
        prefix = end - valid;
        buffer.copy_within(valid..end, 0);
    }
    if !line.is_empty() {
        push_line(&mut lines, line, &mut incomplete);
    }
    Ok((lines, incomplete))
}

fn push_line(lines: &mut Lines, line: Zeroizing<Vec<u8>>, incomplete: &mut bool) {
    if lines.len() == MAX_LINES {
        lines.pop_front();
        *incomplete = true;
    }
    lines.push_back(line);
}

#[cfg(test)]
#[path = "../../component-tests/audit/explain.rs"]
mod tests;
