use crate::operator_actions::{service_triage, service_triage::Parameters};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

async fn message(stream: &mut BufReader<UnixStream>) -> Result<Value, &'static str> {
    let mut line = Vec::new();
    stream
        .take(8193)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| "QEMU monitor read failed")?;
    if line.len() > 8192 || !line.ends_with(b"\n") {
        return Err("QEMU monitor response was incomplete or oversized");
    }
    serde_json::from_slice(&line).map_err(|_| "Invalid QEMU monitor response")
}

async fn reply(stream: &mut BufReader<UnixStream>, id: &str) -> Result<Value, &'static str> {
    for _ in 0..8 {
        let reply = message(stream).await?;
        if reply["id"] == id {
            return reply
                .get("return")
                .cloned()
                .ok_or("QEMU monitor rejected the status query");
        }
        if reply.get("event").is_none() {
            return Err("QEMU monitor returned an unexpected response");
        }
    }
    Err("QEMU monitor returned too many interleaved events")
}

fn qemu_process(pid: u32) -> Option<String> {
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let executable = path.file_name()?.to_str()?;
    if !matches!(executable, "qemu-system-x86_64" | "qemu-system-aarch64") {
        return None;
    }
    crate::host_lifecycle::process_token(pid.into())
}

pub(super) async fn observe(
    unit: String,
    ttl_seconds: u32,
    view: &str,
) -> Result<Value, &'static str> {
    let parameters = Parameters { unit, ttl_seconds };
    let service_view = match view {
        "vm_workload_processes" => "processes",
        "vm_workload_listeners" => "listeners",
        _ => "workload_state",
    };
    let supervisor = service_triage::observe(&parameters, service_view).await?;
    if view != "vm_workload_state" {
        return Ok(supervisor);
    }
    let Some(pid) = supervisor["main_pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
    else {
        return Ok(json!({"supervisor":supervisor,"qemu":null}));
    };
    let stamp =
        qemu_process(pid).ok_or("The approved unit main process is not a verified QEMU process")?;
    let stem = parameters
        .unit
        .strip_suffix(".service")
        .ok_or("Invalid QEMU unit name")?;
    let socket = Path::new("/run").join(stem).join("qmp.sock");
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = UnixStream::connect(&socket)
            .await
            .map_err(|_| "QEMU monitor unavailable")?;
        if stream
            .peer_cred()
            .ok()
            .and_then(|cred| cred.pid())
            .and_then(|peer| u32::try_from(peer).ok())
            != Some(pid)
            || qemu_process(pid).as_ref() != Some(&stamp)
        {
            return Err("QEMU monitor does not belong to the approved unit process");
        }
        let mut stream = BufReader::new(stream);
        if !message(&mut stream)
            .await?
            .get("QMP")
            .is_some_and(Value::is_object)
        {
            return Err("QEMU monitor greeting unavailable");
        }
        stream
            .get_mut()
            .write_all(b"{\"execute\":\"qmp_capabilities\",\"id\":\"hello\"}\r\n")
            .await
            .map_err(|_| "QEMU monitor negotiation failed")?;
        reply(&mut stream, "hello").await?;
        stream
            .get_mut()
            .write_all(b"{\"execute\":\"query-status\",\"id\":\"status\"}\r\n")
            .await
            .map_err(|_| "QEMU status request failed")?;
        let status = reply(&mut stream, "status").await?;
        let state = status["status"]
            .as_str()
            .filter(|state| {
                !state.is_empty()
                    && state.len() <= 64
                    && state
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            })
            .ok_or("Invalid QEMU status")?;
        let running = status["running"]
            .as_bool()
            .ok_or("Invalid QEMU running flag")?;
        Ok(json!({"state":state,"running":running}))
    })
    .await
    .map_err(|_| "QEMU status query timed out")??;
    let current = service_triage::observe(&parameters, service_view).await?;
    if supervisor["invocation"] != current["invocation"]
        || supervisor["main_pid"] != current["main_pid"]
        || qemu_process(pid).as_ref() != Some(&stamp)
    {
        return Err("Approved VM process changed during inspection");
    }
    Ok(json!({"supervisor":current,"qemu":status}))
}
