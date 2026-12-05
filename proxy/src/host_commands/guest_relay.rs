//! Offline, bounded observations from the guest-writable status share.
use serde_json::{Value, json};
use std::path::Path;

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
        "boot_phase":"per-run", "run_id":generation,
        "listener":read("listener"), "last_failure":read("failure"), "last_recovery":read("recovery")
    })
}

pub(super) fn print(relay: &Value, attachment: &Value) {
    println!(
        "  Host socket   {:<14}Host to configured agent Unix socket",
        attachment["state"].as_str().unwrap_or("unknown")
    );
    let listener = &relay["listener"];
    if listener["state"] == "observed" {
        println!(
            "  Guest relay   {:<14}Per-run TCP 127.0.0.1:{} (PID {}, effective UID {})",
            if listener["outcome"] == "listening" {
                "bound"
            } else {
                "bind failed"
            },
            listener["port"],
            listener["pid"],
            listener["euid"]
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
            "  {label:<14}{:<14}Guest TCP to Unix socket, {}: {}",
            event["outcome"].as_str().unwrap_or("unknown"),
            event["stage"].as_str().unwrap_or("unknown"),
            event["error"].as_str().unwrap_or("unknown")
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
