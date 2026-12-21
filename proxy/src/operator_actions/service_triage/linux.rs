use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
    process::Stdio,
    time::Duration,
};

use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use super::Parameters;

const CAP: usize = 512 * 1024;
const MAX_PROCESSES: usize = 64;

pub(in crate::operator_actions) async fn command(
    program: &str,
    args: &[&str],
) -> Result<String, &'static str> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut child = tokio::process::Command::new(program)
            .args(args)
            .env_clear()
            .env("LANG", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| "Host observation command unavailable")?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let out = child
            .stdout
            .take()
            .ok_or("Host command output unavailable")?;
        let err = child
            .stderr
            .take()
            .ok_or("Host command diagnostics unavailable")?;
        let mut out = out.take((CAP + 1) as u64);
        let mut err = err.take((CAP + 1) as u64);
        tokio::try_join!(out.read_to_end(&mut stdout), err.read_to_end(&mut stderr))
            .map_err(|_| "Host command output unavailable")?;
        if stdout.len() > CAP || stderr.len() > CAP {
            return Err("Host observation exceeded its output limit");
        }
        if !child.wait().await.is_ok_and(|status| status.success()) || !stderr.is_empty() {
            return Err("Host observation unavailable or access incomplete");
        }
        String::from_utf8(stdout).map_err(|_| "Host observation was not UTF-8")
    })
    .await
    .map_err(|_| "Host observation timed out")?
}

pub(super) async fn observe(parameters: &Parameters, view: &str) -> Result<Value, &'static str> {
    let unit = &parameters.unit;
    let status = command("/usr/bin/systemctl", &[
        "--system", "--no-pager", "--no-ask-password", "show",
        "--property=Id,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,MainPID,ControlGroup,NRestarts,InvocationID",
        "--", unit,
    ]).await?;
    let fields: BTreeMap<_, _> = status
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    if fields.get("Id") != Some(&unit.as_str()) || fields.get("LoadState") != Some(&"loaded") {
        return Err("Select the exact loaded systemd service name");
    }
    let field = |key| fields.get(key).copied();
    match view {
        "workload_state" => {
            let code = field("ExecMainCode")
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|code| *code != 0);
            let exit_status = code.and_then(|_| field("ExecMainStatus")?.parse::<u32>().ok());
            Ok(
                json!({"unit":unit,"source":"systemd_supervisor","state":field("ActiveState"),
                "detail":field("SubState"),"result":field("Result"),"invocation":field("InvocationID"),
                "main_pid":field("MainPID").and_then(|pid|pid.parse::<u32>().ok()).filter(|pid|*pid!=0),
                "recorded_main_exit_code":code,"recorded_main_exit_status":exit_status,
                "automatic_restarts":field("NRestarts").and_then(|value|value.parse::<u64>().ok())}),
            )
        }
        "status" => Ok(json!({
            "active_state":field("ActiveState"),"sub_state":field("SubState"),
            "result":field("Result"),"main_pid":field("MainPID").and_then(|v| v.parse::<u32>().ok()).filter(|v| *v != 0),
            "exec_main_code":field("ExecMainCode"),"exec_main_status":field("ExecMainStatus")
        })),
        "logs" => {
            let selector = format!("_SYSTEMD_UNIT={unit}");
            let output = command(
                "/usr/bin/journalctl",
                &[
                    "--no-pager",
                    "--since=-10min",
                    "--lines=50",
                    "--output=json",
                    "--output-fields=MESSAGE",
                    &selector,
                ],
            )
            .await?;
            let entries = output.lines().map(|line| {
                let entry: Value = serde_json::from_str(line).map_err(|_| "Invalid journal entry")?;
                let message = entry["MESSAGE"].as_str().map(|s| s.chars().take(4096).collect::<String>());
                Ok::<_, &'static str>(json!({"timestamp_usec":entry["__REALTIME_TIMESTAMP"],"message":message,
                    "message_truncated":entry["MESSAGE"].as_str().is_some_and(|s| s.chars().count() > 4096)}))
            }).collect::<Result<Vec<_>, _>>()?;
            Ok(
                json!({"entries":entries,"window_minutes":10,"entry_limit":50,
                "visibility":"Journal entries readable by the SafeYOLO host account"}),
            )
        }
        "processes" | "listeners" => {
            let group = field("ControlGroup").unwrap_or_default().to_owned();
            let process_group = group.clone();
            let process_view = view.to_owned();
            let mut observed =
                tokio::task::spawn_blocking(move || inspect(&process_group, &process_view))
                    .await
                    .map_err(|_| "Process observation unavailable")??;
            if view == "listeners" && observed["complete"] == false {
                match cgroup_listeners(&group).await {
                    Ok(entries) => observed["socket_cgroup_entries"] = json!(entries),
                    Err(message) => observed["socket_cgroup_unavailable"] = json!(message),
                }
                observed["visibility"] = json!(
                    "Per-process socket ownership incomplete. Cgroup matches identify where sockets were created."
                );
            }
            Ok(observed)
        }
        _ => Err("Unknown triage view"),
    }
}

pub(in crate::operator_actions) fn read(path: impl AsRef<Path>) -> Option<String> {
    let mut result = String::new();
    fs::File::open(path)
        .ok()?
        .take((CAP + 1) as u64)
        .read_to_string(&mut result)
        .ok()?;
    (result.len() <= CAP).then_some(result)
}

fn pids(path: &Path) -> Result<BTreeSet<u32>, &'static str> {
    let mut pending = vec![path.to_owned()];
    let mut pids = BTreeSet::new();
    let mut groups = 0;
    while let Some(path) = pending.pop() {
        groups += 1;
        if groups > MAX_PROCESSES {
            return Err("Service cgroup exceeds the inspection limit");
        }
        let contents = read(path.join("cgroup.procs")).ok_or("Service cgroup unavailable")?;
        pids.extend(contents.lines().filter_map(|line| line.parse::<u32>().ok()));
        if pending.len() + groups > MAX_PROCESSES || pids.len() > MAX_PROCESSES {
            return Err("Service cgroup exceeds the inspection limit");
        }
        for entry in fs::read_dir(path).map_err(|_| "Service cgroup unavailable")? {
            let entry = entry.map_err(|_| "Service cgroup unavailable")?;
            if entry
                .file_type()
                .map_err(|_| "Service cgroup unavailable")?
                .is_dir()
            {
                if pending.len() + groups >= MAX_PROCESSES {
                    return Err("Service cgroup exceeds the inspection limit");
                }
                pending.push(entry.path());
            }
        }
    }
    Ok(pids)
}

fn member(pid: u32, group: &str) -> Option<(String, Value)> {
    let path = format!("/proc/{pid}");
    let stat = read(format!("{path}/stat"))?;
    let (prefix, columns) = stat.rsplit_once(") ")?;
    let (_, name) = prefix.split_once(" (")?;
    let fields: Vec<_> = columns.split_whitespace().collect();
    let start = fields.get(19)?.to_string();
    let cgroups = read(format!("{path}/cgroup"))?;
    let actual = cgroups.lines().find_map(|line| line.strip_prefix("0::"))?;
    if actual != group
        && !actual
            .strip_prefix(group)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return None;
    }
    let counter = |index: usize| {
        fields
            .get(index)
            .and_then(|value| value.parse::<u64>().ok())
    };
    Some((
        start,
        json!({
            "pid":pid,"name":name,"state":fields.first(),"threads":counter(17),
            "resources":{
                "cpu_user_ticks":counter(11),
                "cpu_system_ticks":counter(12),
                "virtual_memory_bytes":counter(20),
                "resident_memory_pages":counter(21),
            }
        }),
    ))
}

pub(in crate::operator_actions) fn owned_listeners(pid: u32) -> Result<Vec<Value>, &'static str> {
    let root = format!("/proc/{pid}");
    let mut inodes = BTreeSet::new();
    for (count, entry) in fs::read_dir(format!("{root}/fd"))
        .map_err(|_| "Socket ownership unavailable")?
        .enumerate()
    {
        if count >= 4096 {
            return Err("Process file descriptor limit reached");
        }
        let entry = entry.map_err(|_| "Socket ownership unavailable")?;
        let target = fs::read_link(entry.path())
            .map_err(|_| "Socket ownership changed during inspection")?;
        if let Some(inode) = target
            .to_str()
            .and_then(|name| name.strip_prefix("socket:["))
            .and_then(|name| name.strip_suffix(']'))
            .and_then(|n| n.parse::<u64>().ok())
        {
            inodes.insert(inode);
        }
    }
    if inodes.is_empty() {
        return Ok(vec![]);
    }
    let mut results = Vec::new();
    for protocol in ["tcp", "tcp6", "udp", "udp6"] {
        let Some(table) = read(format!("{root}/net/{protocol}")) else {
            if protocol.ends_with('6') && !Path::new("/proc/sys/net/ipv6").exists() {
                continue;
            }
            return Err("Socket table unavailable or too large");
        };
        for line in table.lines().skip(1) {
            let cols: Vec<_> = line.split_whitespace().collect();
            let [_, local, remote, state, _, _, _, _, _, inode, ..] = cols.as_slice() else {
                continue;
            };
            if !inode.parse::<u64>().is_ok_and(|n| inodes.contains(&n))
                || (protocol.starts_with("tcp") && *state != "0A")
                || (protocol.starts_with("udp") && *state != "07")
                || (protocol.starts_with("udp") && !remote.ends_with(":0000"))
            {
                continue;
            }
            if let Some((address, port)) = endpoint(local) {
                results.push(json!({"pid":pid,"protocol":protocol,"address":address,"port":port}));
            }
        }
    }
    Ok(results)
}

async fn cgroup_listeners(group: &str) -> Result<Vec<Value>, &'static str> {
    let output = command(
        "/usr/bin/ss",
        &["--cgroup", "-H", "-O", "-n", "-l", "-t", "-u"],
    )
    .await?;
    let mut entries = Vec::new();
    for line in output.lines() {
        let mut columns = line.split_whitespace();
        let (Some(protocol), Some(state), Some(local)) =
            (columns.next(), columns.next(), columns.nth(2))
        else {
            continue;
        };
        if !matches!((protocol, state), ("tcp", "LISTEN") | ("udp", "UNCONN")) {
            continue;
        }
        let Some(socket_group) = columns
            .skip(1)
            .find_map(|column| column.strip_prefix("cgroup:"))
        else {
            continue;
        };
        if socket_group != group
            && !socket_group
                .strip_prefix(group)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            continue;
        }
        let Some((address, port)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        entries.push(
            json!({"protocol":protocol,"address":address.trim_matches(['[',']']),"port":port}),
        );
    }
    Ok(entries)
}

fn endpoint(value: &str) -> Option<(String, u16)> {
    let (address, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |s| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match address.len() {
        8 => std::net::Ipv4Addr::from(word(address)?).to_string(),
        32 => {
            let mut octets = [0; 16];
            for index in 0..4 {
                let offset = index * 8;
                octets[index * 4..index * 4 + 4]
                    .copy_from_slice(&word(address.get(offset..offset + 8)?)?);
            }
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => return None,
    };
    Some((ip, port))
}

fn inspect(group: &str, view: &str) -> Result<Value, &'static str> {
    if group.is_empty() {
        return Ok(json!({"entries":[],"complete":true}));
    }
    let relative = group
        .strip_prefix('/')
        .filter(|group| !group.is_empty())
        .ok_or("Invalid service cgroup")?;
    if !Path::new(relative)
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return Err("Invalid service cgroup");
    }
    let root = Path::new("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").is_file() {
        return Err("Service process inspection requires cgroup v2");
    }
    let mut entries = Vec::new();
    let mut complete = true;
    for pid in pids(&root.join(relative))? {
        let Some((start, process)) = member(pid, group) else {
            complete = false;
            continue;
        };
        let observed = if view == "processes" {
            Ok(vec![process])
        } else {
            owned_listeners(pid)
        };
        match observed {
            Ok(values) if member(pid, group).is_some_and(|(current, _)| current == start) => {
                entries.extend(values)
            }
            _ => complete = false,
        }
    }
    Ok(json!({"entries":entries,"complete":complete}))
}
