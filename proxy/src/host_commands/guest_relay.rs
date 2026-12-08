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

fn event_time(time: &Value) -> String {
    time.as_f64()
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

fn transfers(status: &Path, generation: Option<&str>) -> Value {
    let history = match crate::guest_commands::read_state_bounded(
        &status.join("guest-proxy-transfers.json"),
        32768,
    ) {
        Ok(Some(v)) => v,
        Ok(None) => return json!({"state":"unobserved"}),
        Err(_) => return json!({"state":"unreadable"}),
    };
    let project = || -> Option<Value> {
        let run = history["generation"].as_str()?;
        if run.len() != 32 || !run.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let rows = history["connections"].as_array()?;
        if rows.len() > 32 {
            return None;
        }
        let mut connections = Vec::new();
        for row in rows {
            let phase = row["phase"].as_str()?;
            if !matches!(phase, "active" | "closed" | "error" | "unknown") {
                return None;
            }
            let mut selected = json!({"id":row["id"].as_u64()?, "phase":phase,
                "client_port":u16::try_from(row["client_port"].as_u64()?).ok()?,
                "opened_at":row["opened_at"].as_f64()?});
            for key in ["to_guest_final", "to_proxy_final"] {
                selected[key] = json!(row[key].as_bool());
            }
            for key in ["to_guest_bytes", "to_proxy_bytes"] {
                selected[key] = json!(row[key].as_u64());
            }
            for key in [
                "guest_read_eof_at",
                "proxy_read_eof_at",
                "closed_at",
                "to_guest_progress_at",
                "to_proxy_progress_at",
            ] {
                selected[key] = json!(row[key].as_f64());
            }
            connections.push(selected);
        }
        Some(
            json!({"state":"retained", "run_id":run, "listener_pid":history["pid"].as_u64()?,
            "matches_current_run":generation.map(|id| id == run),
            "scope":"relay_connection", "request_join":"unavailable", "client_receipt":"unknown",
            "statistics_supported":history["statistics_supported"].as_bool()?,
            "evicted":history["evicted"].as_u64()?, "unobserved":history["unobserved"].as_u64()?,
            "connections":connections}),
        )
    };
    project().unwrap_or_else(|| json!({"state":"invalid"}))
}

fn print_transfers(history: &Value) {
    if history["state"] != "retained" {
        println!(
            "  Guest transfers  {}",
            history["state"].as_str().unwrap_or("unknown")
        );
        return;
    }
    println!(
        "  Guest transfers  run={} listener PID={}  evicted={} unobserved={}",
        history["run_id"].as_str().unwrap_or("unknown"),
        history["listener_pid"],
        history["evicted"],
        history["unobserved"]
    );
    println!(
        "    socat totals cover each TCP connection, including all HTTP/2 streams. Request association and client receipt are unknown."
    );
    if history["matches_current_run"] != true {
        println!(
            "    Retained listener history. Its run is previous or the current run is unknown."
        );
    }
    for row in history["connections"].as_array().into_iter().flatten() {
        let count = |key: &str| {
            row[key]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| "unknown".into())
        };
        println!(
            "    Connection {}  guest port {}  last recorded {} at {}  to guest {} B  to proxy {} B  ({})",
            row["id"],
            row["client_port"],
            row["phase"].as_str().unwrap_or("unknown"),
            event_time(if row["closed_at"].is_null() {
                &row["opened_at"]
            } else {
                &row["closed_at"]
            }),
            count("to_guest_bytes"),
            count("to_proxy_bytes"),
            if row["to_guest_final"] == true && row["to_proxy_final"] == true {
                "exit totals"
            } else {
                "last available sample"
            }
        );
        println!(
            "      Last observed progress to guest / proxy: {} / {}. Read EOF from guest / proxy: {} / {}.",
            event_time(&row["to_guest_progress_at"]),
            event_time(&row["to_proxy_progress_at"]),
            event_time(&row["guest_read_eof_at"]),
            event_time(&row["proxy_read_eof_at"])
        );
    }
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
        "transfers":transfers(status, generation), "listener":read("listener"), "last_failure":read("failure"), "last_recovery":read("recovery")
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
            event_time(&listener["observed_at"])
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
    print_transfers(&relay["transfers"]);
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
            event_time(&event["observed_at"])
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
        assert_eq!(event_time(&json!(1.25)), "1970-01-01T00:00:01.25Z");
    }

    #[test]
    fn transfer_history_projects_only_metadata_and_preserves_a_retained_run() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guest-proxy-transfers.json");
        let run = "0123456789abcdef0123456789abcdef";
        let row = json!({"id":4,"client_port":21000,"phase":"closed","opened_at":1.0,
            "to_guest_bytes":14,"to_proxy_bytes":null,"private":"secret_canary"});
        let mut h = json!({"generation":run,"pid":42,"connections":[row],"evicted":1,
            "unobserved":2,"statistics_supported":true});
        fs::write(&path, h.to_string()).unwrap();
        let read = transfers(dir.path(), Some("replacement"));
        assert_eq!(read["matches_current_run"], false);
        assert_eq!(read["request_join"], "unavailable");
        assert_eq!(read["connections"][0]["to_guest_bytes"], 14);
        assert!(read["connections"][0]["to_proxy_bytes"].is_null());
        assert!(!read.to_string().contains("secret_canary"));
        h["connections"] = json!(vec![row; 33]);
        fs::write(&path, h.to_string()).unwrap();
        assert_eq!(transfers(dir.path(), Some(run))["state"], "invalid");
        fs::write(&path, vec![b' '; 32769]).unwrap();
        assert_eq!(transfers(dir.path(), Some(run))["state"], "unreadable");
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
