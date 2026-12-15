use serde_json::{Value, json};

use crate::operator_actions::service_triage::linux::command;

const MAX_RECORDS: usize = 128;

pub(super) async fn observe(
    unit: &str,
    since: i64,
    until: i64,
    byte_limit: usize,
    view: &str,
) -> Result<Value, &'static str> {
    let source = format!("_SYSTEMD_UNIT={unit}");
    let manager = format!("UNIT={unit}");
    let crash = format!("COREDUMP_UNIT={unit}");
    let since_flag = format!("--since=@{since}");
    let until_flag = format!("--until=@{until}");
    let lines = format!("--lines={}", MAX_RECORDS + 1);
    let common = [
        "--no-pager",
        "--output=json",
        &since_flag,
        &until_flag,
        &lines,
    ];
    let mut args = common.to_vec();
    let crash_view = view == "incident_crashes";
    let coredump_handler = std::path::Path::new("/usr/lib/systemd/systemd-coredump").is_file();
    if crash_view && coredump_handler {
        args.extend([
            "--output-fields=COREDUMP_PID,COREDUMP_SIGNAL,COREDUMP_COMM",
            "_EXE=/usr/lib/systemd/systemd-coredump",
            "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1",
            &crash,
        ]);
    } else if crash_view {
        args.extend([
            "--output-fields=EXIT_STATUS",
            "_PID=1",
            "MESSAGE_ID=98e322203f7a4ed290d09fe03c09fe15",
            "EXIT_CODE=dumped",
            &manager,
        ]);
    } else {
        args.extend([
            "--output-fields=MESSAGE,PRIORITY,EXIT_CODE,EXIT_STATUS,MESSAGE_ID",
            &source,
            "+",
            "_PID=1",
            &manager,
        ]);
    }
    let raw = command("/usr/bin/journalctl", &args).await?;
    let mut output = Vec::new();
    let mut counts = [0_u32; 8];
    let mut more_records = false;
    let mut omitted = 0;
    let mut available = byte_limit.saturating_sub(512);
    for (index, line) in raw.lines().rev().enumerate() {
        if index == MAX_RECORDS {
            more_records = true;
            break;
        }
        let entry: Value =
            serde_json::from_str(line).map_err(|_| "Journal returned an invalid record")?;
        if let Some(priority) = entry["PRIORITY"]
            .as_str()
            .and_then(|value| value.parse::<usize>().ok())
            && let Some(count) = counts.get_mut(priority)
        {
            *count += 1;
        }
        let value = match view {
            "incident_counts" => continue,
            "incident_crashes" if !coredump_handler => {
                let signal = entry["EXIT_STATUS"]
                    .as_str()
                    .and_then(|value| value.parse::<u32>().ok());
                json!({"timestamp_usec":entry["__REALTIME_TIMESTAMP"],"signal":signal,
                    "source":"systemd_service_exit"})
            }
            "incident_crashes" => {
                json!({"timestamp_usec":entry["__REALTIME_TIMESTAMP"],"pid":entry["COREDUMP_PID"],
                "signal":entry["COREDUMP_SIGNAL"],"process_name":entry["COREDUMP_COMM"]})
            }
            "incident_exits" => {
                if entry["EXIT_CODE"].is_null() && entry["EXIT_STATUS"].is_null() {
                    continue;
                }
                json!({"timestamp_usec":entry["__REALTIME_TIMESTAMP"],
                    "exit_code":entry["EXIT_CODE"],"exit_status":entry["EXIT_STATUS"]})
            }
            _ => {
                let message = entry["MESSAGE"].as_str();
                json!({"timestamp_usec":entry["__REALTIME_TIMESTAMP"],"priority":entry["PRIORITY"],
                    "message":message.map(|value| value.chars().take(4096).collect::<String>()),
                    "message_truncated":message.is_some_and(|value| value.chars().count()>4096)})
            }
        };
        let size = value.to_string().len() + 1;
        if size > available {
            omitted += 1;
            continue;
        }
        available -= size;
        output.push(value);
    }
    Ok(
        json!({"records":output,"priority_counts":(view=="incident_counts").then_some(counts),
        "record_limit":MAX_RECORDS,"more_records":more_records,"records_omitted_for_byte_limit":omitted,
        "visibility":"Journal entries readable by the SafeYOLO host account"}),
    )
}
