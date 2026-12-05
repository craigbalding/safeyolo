//! Offline, bounded observations from the guest-writable status share.
use serde_json::{Value, json};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

// The boot log fd was opened by guest init. It can still describe a failed
// atomic status-file replacement. Treat the guest-controlled log as bytes.
fn recording(status: &Path, generation: Option<&str>) -> &'static str {
    let Some(id) = generation else {
        return "unknown_run";
    };
    let read = || -> std::io::Result<(Vec<u8>, bool)> {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(status.join("boot.log"))?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::other("expected regular boot log"));
        }
        let offset = meta.len().saturating_sub(65536);
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.take(65536).read_to_end(&mut bytes)?;
        Ok((bytes, offset != 0))
    };
    let Ok((bytes, truncated)) = read() else {
        return "unknown";
    };
    let prefix = format!("guest-proxy-recording {id} ");
    let mut state = "unknown";
    for line in bytes
        .split_inclusive(|b| *b == b'\n')
        .skip(usize::from(truncated))
    {
        if let Some(marker) = line.strip_prefix(prefix.as_bytes()) {
            match marker {
                b"ready\n" => state = "ready",
                b"impaired\n" => state = "impaired",
                b"restored\n" => state = "restored",
                _ => {}
            }
        }
    }
    state
}

fn observed_time(record: &Value) -> String {
    record["observed_at"]
        .as_f64()
        .and_then(|seconds| {
            time::OffsetDateTime::from_unix_timestamp_nanos((seconds * 1_000_000_000.0) as i128)
                .ok()
        })
        .and_then(|when| {
            when.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "time unavailable".into())
}

pub(super) fn observe(status: &Path, generation: Option<&str>) -> Value {
    let read = |slot: &str| {
        let Some(generation) = generation else {
            return json!({"state":"unknown_run"});
        };
        let path = status.join(format!("guest-proxy-{slot}.json"));
        let record = match crate::guest_commands::read_state_bounded(&path, 2048) {
            Ok(Some(record)) => record,
            Ok(None) => return json!({"state":"unobserved"}),
            Err(_) => return json!({"state":"unreadable"}),
        };
        if record["generation"].as_str() != Some(generation) {
            return json!({"state":"different_run"});
        }
        project(slot, &record).unwrap_or_else(|| json!({"state":"invalid"}))
    };
    json!({
        "source":"guest relay observations retained on the host",
        "transport":"unix", "hop":"guest loopback TCP listener to per-agent Unix socket",
        "boot_phase":"per-run", "run_id":generation, "recording":recording(status, generation),
        "listener":read("listener"), "last_failure":read("failure"), "last_recovery":read("recovery")
    })
}

pub(super) fn print(relay: &Value, attachment: &Value) {
    println!(
        "  Host socket   {:<14}Host to configured agent Unix socket",
        attachment["state"].as_str().unwrap_or("unknown")
    );
    match relay["recording"].as_str() {
        Some("impaired") => println!(
            "  Recording     impaired      Guest could not persist observations. Retained entries may be incomplete."
        ),
        Some("restored") => println!(
            "  Recording     restored      Guest published pending observations after a storage failure."
        ),
        Some("ready") => {
            println!("  Recording     ready         Guest published the initial relay observation.")
        }
        _ => println!("  Recording     unverified    No retained recording status for this run."),
    }
    let listener = &relay["listener"];
    if listener["state"] == "observed" {
        println!(
            "  Guest relay   {:<14}Per-run TCP 127.0.0.1:{} (PID {}, effective UID {}) at {}",
            if listener["outcome"] == "listening" {
                "bound"
            } else {
                "bind failed"
            },
            listener["port"],
            listener["pid"],
            listener["euid"],
            observed_time(listener)
        );
        if let Some(error) = listener["error"].as_str() {
            println!("    Listen error: {error}");
        }
    } else {
        println!(
            "  Guest relay   {:<14}Guest listener observation",
            listener["state"].as_str().unwrap_or("unknown")
        );
    }
    for (field, label) in [
        ("last_failure", "Last failure"),
        ("last_recovery", "Last recovery"),
    ] {
        let event = &relay[field];
        if event["state"] != "observed" {
            if matches!(event["state"].as_str(), Some("unreadable" | "invalid")) {
                println!(
                    "  {label:<14}{} guest observation",
                    event["state"].as_str().unwrap_or("unknown")
                );
            }
            continue;
        }
        println!(
            "  {label:<14}{:<14}Guest TCP to Unix socket, {}: {} at {}",
            event["outcome"].as_str().unwrap_or("unknown"),
            event["stage"].as_str().unwrap_or("unknown"),
            event["error"].as_str().unwrap_or("unknown"),
            observed_time(event)
        );
        if event["retries"].is_number() {
            println!(
                "    {} retries, {} ms elapsed",
                event["retries"], event["elapsed_ms"]
            );
        }
    }
}

// Do not pass guest-supplied strings, paths, or unknown fields to the operator.
fn project(slot: &str, record: &Value) -> Option<Value> {
    let stage = record["stage"].as_str()?;
    let outcome = record["outcome"].as_str()?;
    if !matches!(
        (slot, stage, outcome),
        ("listener", "listen", "listening" | "failed")
            | ("failure", "connect", "exhausted")
            | (
                "failure",
                "accept" | "start_pump" | "start_worker",
                "failed"
            )
            | ("recovery", "connect", "recovered")
    ) {
        return None;
    }
    let mut observation = json!({
        "state":"observed", "stage":stage, "outcome":outcome,
        "observed_at":record["observed_at"].as_f64()?,
        "pid":record["pid"].as_u64()?, "euid":record["euid"].as_u64()?,
        "port":record["port"].as_u64()?
    });
    if outcome != "listening" {
        let errno = i32::try_from(record["errno"].as_i64()?).ok()?;
        observation["errno"] = json!(errno);
        observation["error"] = json!(std::io::Error::from_raw_os_error(errno).to_string());
    }
    if stage == "connect" || stage == "start_pump" {
        observation["retries"] = json!(record["retries"].as_u64()?);
        observation["elapsed_ms"] = json!(record["elapsed_ms"].as_u64()?);
    }
    if stage == "connect" {
        observation["first_errno"] = json!(record["first_errno"].as_i64()?);
    }
    Some(observation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn recording_marker_selects_the_latest_complete_line_from_the_same_run() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("boot.log");
        fs::write(&log, b"guest-proxy-recording a impaired\nguest-proxy-recording b restored\nguest-proxy-recording a restored").unwrap();
        assert_eq!(recording(dir.path(), Some("a")), "impaired");
        fs::write(
            &log,
            b"guest-proxy-recording a impaired\nguest-proxy-recording a restored\n",
        )
        .unwrap();
        assert_eq!(recording(dir.path(), Some("a")), "restored");
        assert_eq!(recording(dir.path(), Some("b")), "unknown");
        assert_eq!(
            observed_time(&json!({"observed_at":1.25})),
            "1970-01-01T00:00:01.25Z"
        );
    }

    #[test]
    fn only_projects_bounded_current_run_observations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guest-proxy-failure.json");
        let failure = json!({"generation":"run","stage":"connect","outcome":"exhausted",
            "pid":100,"euid":1000,"port":8080,"observed_at":2,"first_errno":13,"errno":13,
            "elapsed_ms":5001,"retries":20,"extra":"private payload"});
        fs::write(&path, failure.to_string()).unwrap();
        let observed = observe(dir.path(), Some("run"));
        assert_eq!(observed["last_failure"]["errno"], 13);
        assert!(!observed.to_string().contains("private payload"));
        assert_eq!(observed["listener"]["state"], "unobserved");
        assert_eq!(
            observe(dir.path(), Some("next"))["last_failure"]["state"],
            "different_run"
        );
        fs::write(&path, vec![b' '; 2049]).unwrap();
        assert_eq!(
            observe(dir.path(), Some("run"))["last_failure"]["state"],
            "unreadable"
        );
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/dev/zero", path).unwrap();
        assert_eq!(
            observe(dir.path(), Some("run"))["last_failure"]["state"],
            "unreadable"
        );
    }
}
