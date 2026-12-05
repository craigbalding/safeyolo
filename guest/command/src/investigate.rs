//! Client of the host-owned, per-sandbox troubleshooting channel.
use crate::Error;
use serde_json::Value;
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions, TryLockError},
    io::ErrorKind,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;

const SESSION_PREFIX: &str = ".safeyolo-troubleshoot-";

fn discover(entry: &Path) -> Result<Vec<PathBuf>, Error> {
    let directory = entry.parent().ok_or("missing guest share")?;
    if entry.file_name().is_some_and(|name| name == "query") {
        return Ok(vec![directory.to_owned()]);
    }
    let mut sessions = Vec::new();
    for child in fs::read_dir(directory)? {
        let child = child?;
        if child
            .file_name()
            .to_string_lossy()
            .starts_with(SESSION_PREFIX)
            && child.path().join("query").is_file()
        {
            sessions.push(child.path());
        }
    }
    Ok(sessions)
}

fn exchange(
    mut waiting: Vec<PathBuf>,
    status: &Path,
    query: &str,
) -> Result<(PathBuf, Value), Error> {
    let deadline = Instant::now() + Duration::from_secs(10);
    // Keep each lock through the matching reply, including during discovery.
    let mut pending: Vec<(PathBuf, String, File)> = Vec::new();
    loop {
        let mut busy = Vec::new();
        for session in waiting {
            let path = status.join(session.file_name().ok_or("invalid session path")?);
            let inbox = match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
            {
                Ok(file) => file,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            if !inbox.metadata()?.is_file() {
                return Err("The troubleshooting inbox is not a regular file.".into());
            }
            match inbox.try_lock() {
                Ok(()) => (),
                Err(TryLockError::WouldBlock) => {
                    busy.push(session);
                    continue;
                }
                Err(TryLockError::Error(err)) => return Err(err.into()),
            }
            let id = Uuid::new_v4().to_string();
            let request = format!("{id} {query}\n");
            if request.len() > 256 || query.contains(['\n', '\r']) {
                return Err("Invalid troubleshooting reference for this channel.".into());
            }
            inbox.write_all_at(request.as_bytes(), 0)?;
            pending.push((session, id, inbox));
        }
        waiting = busy;
        pending.retain(|(session, _, _)| session.is_dir());
        for (session, id, _) in &pending {
            let bytes = match fs::read(session.join("reply.json")) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let mut reply: Value = serde_json::from_slice(&bytes)?;
            if reply["id"].as_str() == Some(id) {
                let result = reply
                    .get_mut("result")
                    .ok_or("Missing troubleshooting result.")?;
                return Ok((session.clone(), result.take()));
            }
        }
        if waiting.is_empty() && pending.is_empty() {
            return Err("No troubleshooting session is open for this sandbox.".into());
        }
        if Instant::now() >= deadline {
            return Err("The host did not answer this troubleshooting read.".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn inspect(entry: &Path, status: &Path, args: &[OsString]) -> Result<Value, Error> {
    let read = match args {
        [] => None,
        [action] if action == "list" => None,
        [action, reference] if action == "read" => {
            Some(reference.to_str().ok_or("invalid reference")?)
        }
        _ => return Err("Usage: /safeyolo/investigate [list | read REFERENCE]".into()),
    };
    let sessions = discover(entry)?;
    if let Some(reference) = read
        && sessions.len() == 1
    {
        return Ok(exchange(sessions, status, &format!("read {reference}"))?.1);
    }
    let (session, mut result) = exchange(sessions, status, "list")?;
    let read_one = |reference: &str| {
        exchange(vec![session.clone()], status, &format!("read {reference}"))
            .map(|(_, value)| value)
    };
    if let Some(reference) = read {
        return read_one(reference);
    }
    if args.is_empty()
        && let Some(references) = result["references"].as_array()
    {
        let mut observations = Vec::new();
        if references
            .iter()
            .any(|reference| reference == "proxy/process")
        {
            observations.push(read_one("proxy/process")?);
        }
        if let Some(reference) = result["investigator_reference"].as_str() {
            observations.push(read_one(reference)?);
        }
        result["observations"] = observations.into();
    }
    Ok(result)
}

pub fn run(entry: &Path, args: &[OsString]) -> Result<i32, Error> {
    if matches!(args, [help] if help == "-h" || help == "--help") {
        println!(
            "Usage: /safeyolo/investigate [list | read REFERENCE]\nWith no arguments, show fresh proxy and investigator observations."
        );
        return Ok(0);
    }
    let result = inspect(entry, Path::new("/safeyolo-status"), args)?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(i32::from(result.get("error").is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn discovery_uses_live_responder_for_subsequent_reads_and_detects_close() {
        let share = tempfile::tempdir().unwrap();
        let status = tempfile::tempdir().unwrap();
        let entry = share.path().join("investigate");
        assert!(
            inspect(&entry, status.path(), &[])
                .unwrap_err()
                .to_string()
                .contains("No troubleshooting session")
        );
        let session = |name| {
            let dir = share.path().join(format!("{SESSION_PREFIX}{name}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("query"), "").unwrap();
            let inbox = status.path().join(dir.file_name().unwrap());
            fs::write(&inbox, "").unwrap();
            (dir, inbox)
        };
        let (live, inbox) = session("live");
        let (_, abandoned) = session("abandoned");
        fs::write(live.join("reply.json"), br#"{"id":"stale","result":{}}"#).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut last = String::new();
                for expected in ["list", "read proxy/process", "read agents/adviser", "read approvals"] {
                    let until = Instant::now() + Duration::from_secs(3);
                    loop {
                        let request = fs::read_to_string(&inbox).unwrap();
                        if let Some((id, query)) = request.lines().next().and_then(|line| line.split_once(' '))
                            && Uuid::parse_str(id).is_ok() && id != last {
                            assert_eq!(query, expected);
                            let result = if query == "list" {
                                json!({"references":["proxy/process"], "investigator_reference":"agents/adviser"})
                            } else {json!({"query":query})};
                            last = id.into();
                            fs::write(live.join("tmp"), json!({"id":id,"result":result}).to_string()).unwrap();
                            fs::rename(live.join("tmp"), live.join("reply.json")).unwrap();
                            break;
                        }
                        assert!(Instant::now() < until);
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            });
            let overview = inspect(&entry, status.path(), &[]).unwrap();
            assert_eq!(
                overview["observations"],
                json!([{"query":"read proxy/process"},{"query":"read agents/adviser"}])
            );
            let read = inspect(
                &live.join("query"),
                status.path(),
                &["read".into(), "approvals".into()],
            )
            .unwrap();
            assert_eq!(read["query"], "read approvals");
        });
        assert!(fs::read_to_string(abandoned).unwrap().ends_with(" list\n"));
        fs::remove_dir_all(&live).unwrap();
        assert!(
            inspect(&live.join("query"), status.path(), &["list".into()])
                .unwrap_err()
                .to_string()
                .contains("No troubleshooting session")
        );
    }
}
