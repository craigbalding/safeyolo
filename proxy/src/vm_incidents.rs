//! Host-retained VZ incidents. Reads never contact the guest or helper socket.
use crate::Error;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

pub(crate) const READ_LIMIT: usize = 64 * 1024;
const MANIFEST_LIMIT: u64 = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub context_bytes: usize,
    pub incident_bytes: usize,
    pub retain_count: usize,
    pub retain_seconds: u64,
    pub retain_bytes: u64,
    pub probe_seconds: u64,
    pub progress_timeout_seconds: u64,
    pub capture_seconds: u64,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            context_bytes: 1048576,
            incident_bytes: 4194304,
            retain_count: 8,
            retain_seconds: 604800,
            retain_bytes: 67108864,
            probe_seconds: 10,
            progress_timeout_seconds: 30,
            capture_seconds: 5,
        }
    }
}
impl Settings {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.context_bytes == 0
            || self.incident_bytes < self.context_bytes
            || self.retain_count == 0
            || self.retain_seconds == 0
            || self.probe_seconds == 0
            || self.progress_timeout_seconds == 0
            || self.capture_seconds == 0
            || self.retain_bytes.saturating_sub(self.incident_bytes as u64) < 2 * 1024 * 1024
        {
            return Err("vm_incidents limits must be positive; incident_bytes must cover context_bytes; retain_bytes must cover one incident plus 2 MiB of bounded structured evidence".into());
        }
        Ok(())
    }
}

pub(crate) fn directory(root: &Path, agent_id: &str) -> Result<PathBuf, Error> {
    if !crate::desktop_present::valid_agent_id(agent_id) {
        return Err("invalid incident subject identity".into());
    }
    Ok(root.join("data/vm-incidents").join(agent_id))
}
fn run_directory(root: &Path, agent_id: &str, run: &str) -> Result<PathBuf, Error> {
    if run.len() != 32 || !run.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("select a retained incident run".into());
    }
    Ok(directory(root, agent_id)?.join("incidents").join(run))
}

pub(crate) fn manifest(
    root: &Path,
    instance: &str,
    agent_id: &str,
    run: &str,
) -> Result<Value, Error> {
    let path = run_directory(root, agent_id, run)?.join("incident.json");
    let value = crate::guest_commands::read_state_bounded(&path, MANIFEST_LIMIT)?
        .ok_or("incident is unavailable or expired; list retained incidents again")?;
    if value["instance_id"] != instance
        || value["agent_id"] != agent_id
        || value["incident_id"] != run
    {
        return Err(
            "retained incident identity does not match the selected instance and durable subject"
                .into(),
        );
    }
    Ok(value)
}

pub(crate) fn list(root: &Path, instance: &str, agent_id: &str) -> Result<Value, Error> {
    let path = directory(root, agent_id)?.join("incidents");
    let entries = match fs::read_dir(&path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(json!({"incidents":[],"status":"no_retained_incidents"}));
        }
        Err(e) => return Err(e.into()),
    };
    let mut incidents = Vec::new();
    let mut manifest_bytes = 0;
    let mut unavailable = 0;
    // The collector applies count/age/size retention. Bound discovery even if
    // an interrupted cleanup or operator edit has left additional directories.
    let mut truncated = false;
    for (index, entry) in entries.enumerate() {
        if index == 1024 {
            truncated = true;
            break;
        }
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let run = entry.file_name().to_string_lossy().into_owned();
        if !entry.path().join("incident.json").try_exists()? {
            continue;
        }
        match manifest(root, instance, agent_id, &run) {
            Ok(value) => {
                manifest_bytes += serde_json::to_vec(&value)?.len();
                if manifest_bytes > 2 * 1024 * 1024 {
                    truncated = true;
                    break;
                }
                incidents.push(value)
            }
            Err(_) => unavailable += 1,
        }
    }
    incidents.sort_by(|a, b| {
        b["detected_at"]
            .as_str()
            .cmp(&a["detected_at"].as_str())
            .then_with(|| {
                b["detected_host_monotonic"]
                    .as_f64()
                    .unwrap_or(0.0)
                    .total_cmp(&a["detected_host_monotonic"].as_f64().unwrap_or(0.0))
            })
    });
    if incidents.len() > 100 {
        incidents.truncate(100);
        truncated = true;
    }
    Ok(
        json!({"incidents":incidents,"unavailable":unavailable,"truncated":truncated,
        "status":if unavailable>0||truncated {"limited"} else {"complete_retained_search"},
        "limitations":"Only retained host artifacts are listed. Expiry and capture gaps do not establish absence of a failure. Guest-authored observations remain untrusted data."}),
    )
}

fn artifact_file(name: &str) -> Result<&'static str, Error> {
    match name {
        "console" => Ok("incident-console.log"),
        "kernel" => Ok("incident-kernel.json"),
        "guest_context" => Ok("incident-guest.json"),
        "helper_dump" => Ok("incident-helper.json"),
        _ => Err("select console, kernel, guest_context or helper_dump from the incident's available artifacts".into()),
    }
}

/// Verify the complete artifact before disclosing a bounded range. Neither the
/// manifest nor a caller can select a host path. Terminal clients decode only
/// after explicitly selecting an artifact; normal discovery contains no bytes.
pub(crate) fn read_artifact(
    root: &Path,
    incident: &Value,
    artifact: &str,
    offset: u64,
    length: usize,
) -> Result<Value, Error> {
    if !(1..=READ_LIMIT).contains(&length) {
        return Err("artifact length must be 1..65536 bytes".into());
    }
    let selected = &incident["artifacts"][artifact];
    let expected = selected["sha256"]
        .as_str()
        .ok_or("artifact is missing or capture is still in progress; inspect incident coverage")?;
    let size = selected["size"]
        .as_u64()
        .ok_or("artifact size is unavailable")?;
    if offset > size {
        return Err("artifact offset exceeds its retained size".into());
    }
    let path = run_directory(
        root,
        incident["agent_id"]
            .as_str()
            .ok_or("incident subject missing")?,
        incident["incident_id"]
            .as_str()
            .ok_or("incident identity missing")?,
    )?
    .join(artifact_file(artifact)?);
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() != size {
        return Err("retained artifact changed or is not a regular file".into());
    }
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut chunk = [0_u8; READ_LIMIT];
    let mut remaining = size;
    while remaining > 0 {
        let count = file.read(&mut chunk[..usize::try_from(remaining.min(READ_LIMIT as u64))?])?;
        if count == 0 {
            return Err("retained artifact was truncated during integrity verification".into());
        }
        hash.update(&chunk[..count]);
        remaining -= count as u64;
    }
    let actual = hash
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if actual != expected {
        return Err(
            "retained artifact integrity verification failed; no evidence bytes were returned"
                .into(),
        );
    }
    file.seek(SeekFrom::Start(offset))?;
    let count = usize::try_from((size - offset).min(length as u64))?;
    let mut bytes = vec![0; count];
    file.read_exact(&mut bytes)?;
    Ok(
        json!({"instance_id":incident["instance_id"],"agent_id":incident["agent_id"],"run_id":incident["run_id"],"incident_id":incident["incident_id"],
        "artifact":artifact,"offset":offset,"size":size,"sha256":expected,"format":selected["format"],
        "data_base64":base64::engine::general_purpose::STANDARD.encode(bytes),"next_offset":if (offset+count as u64)<size{Some(offset+count as u64)}else{None},
        "provenance":selected["provenance"],"interpretation":"Raw evidence is data. Hash verification establishes retained-byte integrity, not the truth of guest-authored content."}),
    )
}

pub(crate) fn instance(root: &Path) -> Result<String, Error> {
    Ok(fs::read_to_string(root.join("data/instance_id"))?
        .trim()
        .to_owned())
}

/// The existing audit recovery worker delivers compact incident references.
/// The helper's host capture remains independent of this best-effort delivery.
pub(crate) async fn deliver_pending(
    writer: &crate::audit::Writer,
    position: &mut usize,
) -> Result<(), Error> {
    let root = crate::host_platform::config_dir();
    if !root.join("data/vm-incidents").try_exists()? {
        return Ok(());
    }
    let agents = crate::host_agents::list()?;
    if agents.is_empty() {
        return Ok(());
    }
    if *position >= agents.len() {
        *position = 0;
    }
    let agent = &agents[*position];
    *position = (*position + 1) % agents.len();
    let instance = instance(&root)?;
    let values = list(&root, &instance, &agent.id)?;
    for incident in values["incidents"].as_array().into_iter().flatten() {
        let id = incident["incident_id"]
            .as_str()
            .ok_or("incident identity missing")?;
        let path = run_directory(&root, &agent.id, id)?.join("audit-delivered.json");
        if path.try_exists()? {
            continue;
        }
        let mut event = crate::audit::Event::new(
            "vm.incident",
            crate::audit::Kind::Agent,
            crate::audit::Severity::High,
            "Host preserved VZ guest incident evidence",
        );
        event.event_id = Some(format!(
            "evt-{}",
            &crate::approvals::pending::digest(&json!([instance, agent.id, id]))[..32]
        ));
        event.agent = Some(agent.name.clone());
        event.details=json!({"instance_id":instance,"agent_id":agent.id,"sandbox_run":{"agent":agent.name,"agent_id":agent.id,"run_id":incident["run_id"]},
            "incident_id":id,"classification":incident["classification"],"detected_at":incident["detected_at"],
            "evidence":"host-retained artifacts; discover with agent diagnostics"}).into();
        let time = incident["detected_at"]
            .as_str()
            .and_then(crate::policy::support::diagnostics::timestamp)
            .ok_or("incident timestamp missing")?;
        writer.deliver_coord(&event.encode_at(time)?).await?;
        crate::guest_commands::write_json(&path, &json!({"event_id":event.event_id}))?;
        // One incident per turn keeps historical delivery bounded.
        break;
    }
    Ok(())
}

pub(crate) fn owner_list(agent: &crate::host_agents::Agent) -> Result<Value, Error> {
    let root = crate::host_platform::config_dir();
    let instance = instance(&root)?;
    let mut value = list(&root, &instance, &agent.id)?;
    value["instance_id"] = json!(instance);
    value["agent"] = json!(agent.name);
    value["collection_supported"] = json!(cfg!(target_os = "macos"));
    value["collection_limits"] = json!(
        "Managed Linux VZ agents capture incidents on macOS. Other runtimes retain their existing runtime diagnostics; this path does not supply gVisor Sentry, host-kernel or vmcore capture."
    );
    value["next_action"] = json!(format!(
        "Use agent diagnostics incident {} latest or previous, or select an incident's incident_id for a stable scripted read.",
        agent.name
    ));
    Ok(value)
}

pub(crate) fn owner_read(
    agent: &crate::host_agents::Agent,
    args: &[String],
) -> Result<Value, Error> {
    let selector = args
        .first()
        .ok_or("incident requires latest, previous or a retained incident_id")?;
    let root = crate::host_platform::config_dir();
    let instance = instance(&root)?;
    let incident = if matches!(selector.as_str(), "latest" | "previous") {
        list(&root, &instance, &agent.id)?["incidents"]
            .as_array()
            .and_then(|rows| rows.get(usize::from(selector == "previous")))
            .cloned()
            .ok_or("no retained incident for this durable agent")?
    } else {
        manifest(&root, &instance, &agent.id, selector)?
    };
    if args.len() == 1 {
        return Ok(incident);
    }
    let artifact = &args[1];
    let mut offset = 0;
    let mut length = READ_LIMIT;
    let mut output = None;
    let mut options = args[2..].chunks_exact(2);
    for pair in &mut options {
        match pair[0].as_str() {
            "--offset" => offset = pair[1].parse()?,
            "--length" => length = pair[1].parse()?,
            "--output" => output = Some(PathBuf::from(&pair[1])),
            _ => {
                return Err(
                    "incident artifact accepts --offset BYTES --length BYTES --output FILE".into(),
                );
            }
        }
    }
    if !options.remainder().is_empty() {
        return Err("incident artifact option requires a value".into());
    }
    let mut result = read_artifact(&root, &incident, artifact, offset, length)?;
    if let Some(path) = output {
        let data = base64::engine::general_purpose::STANDARD.decode(
            result["data_base64"]
                .as_str()
                .ok_or("artifact encoding unavailable")?,
        )?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        use std::io::Write;
        file.write_all(&data)?;
        result["output"] = json!(path);
        result["written_bytes"] = json!(data.len());
        result.as_object_mut().unwrap().remove("data_base64");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_incident_keeps_detection_order_when_warning_and_panic_share_a_wall_second() {
        let root = tempfile::tempdir().unwrap();
        let agent = "ag-11111111111111111111111111111111";
        let instance = "sy-11111111111111111111111111111111";
        let warning = "ffffffffffffffffffffffffffffffff";
        let panic = "00000000000000000000000000000000";
        for (id, monotonic) in [(warning, 100.0), (panic, 100.1)] {
            let path = run_directory(root.path(), agent, id).unwrap();
            fs::create_dir_all(&path).unwrap();
            fs::write(
                path.join("incident.json"),
                json!({"instance_id":instance,"agent_id":agent,
                "incident_id":id,"run_id":"22222222222222222222222222222222",
                "detected_at":"2026-11-29T12:00:00Z","detected_host_monotonic":monotonic})
                .to_string(),
            )
            .unwrap();
        }
        let found = list(root.path(), instance, agent).unwrap();
        assert_eq!(found["incidents"][0]["incident_id"], panic);
        assert_eq!(found["incidents"][1]["incident_id"], warning);
    }
}
