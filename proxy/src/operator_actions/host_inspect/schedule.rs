use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::operator_actions::service_triage::linux::command;

async fn properties(
    unit: &str,
    properties: &str,
) -> Result<BTreeMap<String, String>, &'static str> {
    let properties = format!("--property={properties}");
    let output = command(
        "/usr/bin/systemctl",
        &[
            "--system",
            "--no-pager",
            "--no-ask-password",
            "show",
            &properties,
            "--",
            unit,
        ],
    )
    .await?;
    let fields: BTreeMap<_, _> = output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    if fields.get("Id").map(String::as_str) != Some(unit)
        || fields.get("LoadState").map(String::as_str) != Some("loaded")
    {
        return Err("The approved unit is not available under its exact name");
    }
    Ok(fields)
}

async fn timer_properties(unit: &str) -> Result<BTreeMap<String, String>, &'static str> {
    properties(unit,"Id,LoadState,Unit,UnitFileState,ActiveState,SubState,LastTriggerUSec,NextElapseUSecRealtime,NextElapseUSecMonotonic").await
}

async fn service_properties(unit: &str) -> Result<BTreeMap<String, String>, &'static str> {
    properties(unit,"Id,LoadState,InvocationID,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic").await
}

async fn activation(service: &str) -> Result<Value, &'static str> {
    const BUS: &str = "/usr/bin/busctl";
    const OWNER: &str = "org.freedesktop.systemd1";
    let unit = command(
        BUS,
        &[
            "--system",
            "--json=short",
            "call",
            OWNER,
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "GetUnit",
            "s",
            service,
        ],
    )
    .await?;
    let unit: Value =
        serde_json::from_str(&unit).map_err(|_| "Systemd unit identity unavailable")?;
    let path = unit["data"][0]
        .as_str()
        .filter(|path| path.starts_with("/org/freedesktop/systemd1/unit/"))
        .ok_or("Systemd unit identity unavailable")?;
    let result = command(
        BUS,
        &[
            "--system",
            "--json=short",
            "get-property",
            OWNER,
            path,
            "org.freedesktop.systemd1.Unit",
            "ActivationDetails",
        ],
    )
    .await?;
    serde_json::from_str(&result).map_err(|_| "Systemd activation provenance unavailable")
}

async fn first_manager_start(
    service: &str,
    trigger_at: u64,
    trigger_monotonic: u64,
) -> Result<String, &'static str> {
    let source = format!("UNIT={service}");
    let since = format!("--since=@{}", trigger_at / 1_000_000);
    let output = command(
        "/usr/bin/journalctl",
        &[
            "--boot",
            "--no-pager",
            "--output=json",
            "--output-fields=INVOCATION_ID",
            "--lines=33",
            &since,
            "_PID=1",
            &source,
            "MESSAGE_ID=7d4958e842da4a758f6c1cdc7b36dcc5",
        ],
    )
    .await?;
    if output.lines().count() > 32 {
        return Err("The original timer start is outside the bounded manager evidence");
    }
    for line in output.lines() {
        let row: Value =
            serde_json::from_str(line).map_err(|_| "Systemd manager start evidence unavailable")?;
        let timestamp = row["__MONOTONIC_TIMESTAMP"]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or("Systemd manager start time unavailable")?;
        if timestamp < trigger_monotonic {
            continue;
        }
        // Some systemd releases retain ActivationDetails across manual
        // restarts. Require a contemporaneous first PID 1 start record and
        // match its invocation ID before releasing service evidence.
        if timestamp - trigger_monotonic > 2_000_000 {
            return Err("No contemporaneous systemd manager record for the timer start");
        }
        return row["INVOCATION_ID"]
            .as_str()
            .map(str::to_owned)
            .ok_or("Systemd manager start invocation unavailable");
    }
    Err("Systemd manager start evidence unavailable")
}

pub(super) async fn observe(
    unit: &str,
    service: Option<&str>,
    view: &str,
) -> Result<Value, &'static str> {
    let timer = timer_properties(unit).await?;
    if view == "schedule" {
        return Ok(
            json!({"timer":unit,"enabled_state":timer.get("UnitFileState"),"active_state":timer.get("ActiveState"),
            "sub_state":timer.get("SubState"),"last_trigger":timer.get("LastTriggerUSec"),
            "next_realtime":timer.get("NextElapseUSecRealtime"),"next_monotonic":timer.get("NextElapseUSecMonotonic"),
            "configured_service":timer.get("Unit")}),
        );
    }
    let service = service.ok_or("Run evidence requires an approved timer and service pair")?;
    if timer.get("Unit").map(String::as_str) != Some(service) {
        return Err("Timer is no longer linked to the approved service");
    }
    let before = service_properties(service).await?;
    let invocation = before
        .get("InvocationID")
        .filter(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or("No retained invocation identity for the approved service")?;
    let origin = activation(service).await?;
    let fields = origin["data"]
        .as_array()
        .ok_or("Systemd activation provenance unavailable")?;
    let trigger = fields
        .iter()
        .find(|field| field[0] == "trigger_unit")
        .and_then(|field| field[1].as_str());
    let monotonic = fields
        .iter()
        .find(|field| field[0] == "trigger_timer_monotonic_usec")
        .and_then(|field| field[1].as_str())
        .and_then(|value| value.parse::<u64>().ok());
    let started = before
        .get("ExecMainStartTimestampMonotonic")
        .and_then(|value| value.parse::<u64>().ok());
    if trigger != Some(unit)
        || !matches!((monotonic,started),(Some(trigger),Some(start)) if trigger>0 && start>=trigger)
    {
        return Err("Systemd does not identify this invocation as started by the approved timer");
    }
    let realtime = fields
        .iter()
        .find(|field| field[0] == "trigger_timer_realtime_usec")
        .and_then(|field| field[1].as_str())
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or("Systemd timer trigger time unavailable")?;
    let trigger_stamp = monotonic.ok_or("Systemd timer trigger time unavailable")?;
    if first_manager_start(service, realtime, trigger_stamp).await? != *invocation {
        return Err("Systemd does not identify this invocation as started by the approved timer");
    }
    let observation = if view == "schedule_result" {
        let exited = before
            .get("ExecMainExitTimestampMonotonic")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|timestamp| timestamp > 0);
        json!({"invocation_id":invocation,"service":service,"active_state":before.get("ActiveState"),
            "sub_state":before.get("SubState"),"exited":exited,"result":before.get("Result"),
            "exec_main_code":before.get("ExecMainCode").filter(|_|exited),
            "exec_main_status":before.get("ExecMainStatus").filter(|_|exited)})
    } else {
        let service_match = format!("_SYSTEMD_UNIT={service}");
        let invocation_match = format!("_SYSTEMD_INVOCATION_ID={invocation}");
        let logs = command(
            "/usr/bin/journalctl",
            &[
                "--no-pager",
                "--output=json",
                "--output-fields=MESSAGE,PRIORITY",
                "--lines=32",
                &service_match,
                &invocation_match,
            ],
        )
        .await?;
        let entries=logs.lines().map(|line| {
            let item:Value=serde_json::from_str(line).map_err(|_|"Journal returned an invalid record")?;
            Ok::<_, &'static str>(json!({"timestamp_usec":item["__REALTIME_TIMESTAMP"],"priority":item["PRIORITY"],
                "message":item["MESSAGE"].as_str().map(|message|message.chars().take(1024).collect::<String>())}))
        }).collect::<Result<Vec<_>,_>>()?;
        json!({"invocation_id":invocation,"service":service,"record_limit":32,"entries":entries})
    };
    let after = service_properties(service).await?;
    if after.get("InvocationID") != Some(invocation)
        || after.get("ExecMainStartTimestampMonotonic")
            != before.get("ExecMainStartTimestampMonotonic")
        || activation(service).await? != origin
        || timer_properties(unit)
            .await?
            .get("Unit")
            .map(String::as_str)
            != Some(service)
    {
        return Err("Timer invocation changed during observation");
    }
    Ok(observation)
}
