use std::{net::IpAddr, path::PathBuf};

mod connectivity;
#[cfg(target_os = "linux")]
mod docker_workload;
#[cfg(target_os = "linux")]
mod vm_workload;

#[cfg(target_os = "linux")]
mod disk;
mod hardware;
#[cfg(target_os = "linux")]
mod incident;
mod instance;
mod runtime;
#[cfg(target_os = "linux")]
mod schedule;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::approvals::{Result, invalid};

pub(crate) const ACTION: &str = "host.inspect";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Parameters {
    target: Target,
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
enum Target {
    DockerWorkload {
        id: String,
    },
    VmWorkload {
        unit: String,
    },
    SandboxWorkload {
        agent_id: String,
    },
    Workload {
        unit: String,
    },
    Connectivity {
        host: String,
        port: Option<u16>,
        checks: Vec<String>,
        http_path: Option<String>,
        #[serde(default)]
        https: bool,
    },
    PostureService {
        unit: String,
    },
    PostureBinding {
        address: IpAddr,
        port: u16,
        transport: Transport,
    },
    PostureCertificate {
        host: String,
        port: u16,
    },
    Process {
        pid: u32,
    },
    Hardware {
        component: hardware::Component,
    },
    Instance {
        id: String,
    },
    Runtime {
        components: Vec<runtime::Component>,
    },
    Timer {
        unit: String,
        service: Option<String>,
    },
    Incident {
        unit: String,
        since_unix: i64,
        until_unix: i64,
        byte_limit: usize,
    },
    Disk {
        path: PathBuf,
        account: Option<String>,
    },
    Endpoint {
        address: IpAddr,
        port: u16,
        transport: Transport,
        #[serde(default)]
        check_bind: bool,
    },
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

fn default_ttl() -> u32 {
    1800
}

impl Parameters {
    pub fn parse(value: Value) -> Result<Self> {
        let parameters: Self = serde_json::from_value(value)
            .map_err(|_| invalid("supply one process, endpoint, disk or incident target"))?;
        if !(60..=3600).contains(&parameters.ttl_seconds) {
            return Err(invalid("use 60–3600 seconds"));
        }
        match &parameters.target {
            Target::DockerWorkload { id }
                if id.len() != 64
                    || !id
                        .bytes()
                        .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f')) =>
            {
                return Err(invalid("select one full Docker container ID"));
            }
            Target::SandboxWorkload { agent_id }
                if !crate::desktop_present::valid_agent_id(agent_id) =>
            {
                return Err(invalid("select one durable SafeYOLO agent ID"));
            }
            Target::Workload { unit } | Target::VmWorkload { unit }
                if !super::service_triage::valid_unit(unit) =>
            {
                return Err(invalid("select one exact systemd service unit"));
            }
            Target::Connectivity {
                host,
                port,
                checks,
                http_path,
                https,
            } => {
                let http = checks.iter().any(|check| check == "http");
                let uses_port = checks
                    .iter()
                    .any(|check| matches!(check.as_str(), "tcp" | "tls" | "http"));
                if !connectivity::valid_host(host)
                    || checks.len() > 4
                    || checks.iter().enumerate().any(|(i, check)| {
                        !matches!(check.as_str(), "tcp" | "ping" | "tls" | "http")
                            || checks[..i].contains(check)
                    })
                    || port.is_some() != uses_port
                    || *port == Some(0)
                    || http != http_path.is_some()
                    || (*https && !http)
                    || http_path.as_ref().is_some_and(|path| {
                        path.len() > 256
                            || !path.starts_with('/')
                            || path.starts_with("//")
                            || !path
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"/-._~".contains(&c))
                    })
                {
                    return Err(invalid(
                        "select one destination, explicit active checks, the port they use and an exact HTTP path if requested",
                    ));
                }
            }
            Target::PostureService { unit } if !super::service_triage::valid_unit(unit) => {
                return Err(invalid("select one exact systemd service unit"));
            }
            Target::PostureBinding { port: 0, .. } | Target::PostureCertificate { port: 0, .. } => {
                return Err(invalid("supply a nonzero port"));
            }
            Target::PostureCertificate { host, .. } if !connectivity::valid_host(host) => {
                return Err(invalid("select one exact certificate peer"));
            }
            Target::Process { pid: 0 } | Target::Endpoint { port: 0, .. } => {
                return Err(invalid("supply a nonzero PID or port"));
            }
            Target::Hardware { component } if !component.valid() => {
                return Err(invalid(
                    "use a valid hardware class and exact local device selector",
                ));
            }
            Target::Instance { id }
                if !id.strip_prefix("sy-").is_some_and(|suffix| {
                    suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) =>
            {
                return Err(invalid("supply the owning SafeYOLO instance ID"));
            }
            Target::Runtime { components } => {
                if !(1..=8).contains(&components.len())
                    || components.iter().any(|component| !component.valid())
                {
                    return Err(invalid("use one to eight exact runtime component names"));
                }
            }
            Target::Timer { unit, service } => {
                if !super::service_triage::valid_unit_kind(unit, ".timer")
                    || service
                        .as_ref()
                        .is_some_and(|name| !super::service_triage::valid_unit(name))
                {
                    return Err(invalid(
                        "use an exact timer unit and optional linked service unit",
                    ));
                }
            }
            Target::Incident {
                unit,
                since_unix,
                until_unix,
                byte_limit,
            } => {
                if !super::service_triage::valid_unit(unit)
                    || *since_unix <= 0
                    || until_unix
                        .checked_sub(*since_unix)
                        .is_none_or(|span| !(1..=86400).contains(&span))
                    || !(1024..=65536).contains(byte_limit)
                    || time::OffsetDateTime::from_unix_timestamp(*until_unix).is_err()
                {
                    return Err(invalid(
                        "use one exact service unit, a fixed window up to 24 hours and a 1024–65536 byte limit",
                    ));
                }
            }
            Target::Disk { path, account } => {
                let text = path.to_str().ok_or_else(|| invalid("use a UTF-8 path"))?;
                if !path.is_absolute()
                    || text.len() > 4096
                    || text.chars().any(|character| {
                        character.is_control()
                            || matches!(u32::from(character), 0x202a..=0x202e | 0x2066..=0x2069)
                    })
                    || text.split('/').any(|part| matches!(part, "." | ".."))
                {
                    return Err(invalid(
                        "use an absolute path without dot components or control characters",
                    ));
                }
                if account.as_ref().is_some_and(|name| {
                    name.is_empty()
                        || name.len() > 64
                        || !name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                }) {
                    return Err(invalid("use an exact local account name"));
                }
            }
            _ => {}
        }
        Ok(parameters)
    }

    pub async fn unavailable_reason(&self) -> Option<&'static str> {
        #[cfg(target_os = "linux")]
        if matches!(self.target, Target::DockerWorkload { .. })
            && !docker_workload::available().await
        {
            return Some("Local Docker inspection is unavailable to the SafeYOLO host account");
        }
        None
    }

    pub fn subject(&self) -> String {
        match &self.target {
            Target::DockerWorkload { id } => format!(
                "Docker container {id} runtime state, restarts, exit, processes and listeners"
            ),
            Target::VmWorkload { unit } => format!(
                "{unit} QEMU state, supervisor restart and exit metadata, processes and listeners"
            ),
            Target::SandboxWorkload { agent_id } => {
                let name = crate::host_agents::list().ok().and_then(|agents| {
                    crate::host_agents::by_id(&agents, agent_id)
                        .ok()
                        .flatten()
                        .map(|agent| agent.name.clone())
                });
                match name {
                    Some(name) => format!("SafeYOLO sandbox {name} ({agent_id}) runtime state"),
                    None => format!("SafeYOLO sandbox {agent_id} runtime state"),
                }
            }
            Target::Workload { unit } => {
                format!("{unit} workload state, restart and exit metadata, processes and listeners")
            }
            Target::Connectivity {
                host,
                port,
                checks,
                http_path,
                https,
            } => {
                let mut subject = format!("{host} resolution and route from this host");
                for check in checks {
                    match check.as_str() {
                        "ping" => subject.push_str(" · ping"),
                        "tcp" | "tls" => subject.push_str(&format!(
                            " · {} port {}",
                            check.to_uppercase(),
                            port.unwrap_or_default()
                        )),
                        "http" => subject.push_str(&format!(
                            " · {} HEAD port {} {}",
                            if *https { "HTTPS" } else { "HTTP" },
                            port.unwrap_or_default(),
                            http_path.as_deref().unwrap_or("/")
                        )),
                        _ => {}
                    }
                }
                subject
            }
            Target::PostureService { unit } => format!("{unit} configured service account"),
            Target::PostureBinding {
                address,
                port,
                transport,
            } => format!(
                "{} {} binding exposure",
                match transport {
                    Transport::Tcp => "TCP",
                    Transport::Udp => "UDP",
                },
                std::net::SocketAddr::new(*address, *port)
            ),
            Target::PostureCertificate { host, port } => {
                format!("{host} port {port} certificate expiry · TLS handshake")
            }
            Target::Process { pid } => format!("PID {pid} and verified descendants"),
            Target::Hardware { component } => component.subject(),
            Target::Instance { id } => format!(
                "SafeYOLO instance {id} version, listeners, event-feed freshness and backlog counts"
            ),
            Target::Runtime { components } => {
                let names: Vec<_> = components
                    .iter()
                    .map(|component| format!("{} {}", component.kind(), component.name()))
                    .collect();
                format!(
                    "installed runtime metadata and declared dependencies for {}",
                    names.join(", ")
                )
            }
            Target::Timer { unit, service } => {
                if let Some(service) = service {
                    format!(
                        "{unit} schedule, result and logs for latest verified timer-started {service} invocation"
                    )
                } else {
                    format!("{unit} schedule and linked service identity")
                }
            }
            Target::Incident {
                unit,
                since_unix,
                until_unix,
                byte_limit,
            } => {
                let format = time::format_description::well_known::Rfc3339;
                let start = time::OffsetDateTime::from_unix_timestamp(*since_unix)
                    .ok()
                    .and_then(|at| at.format(&format).ok())
                    .unwrap_or_else(|| since_unix.to_string());
                let end = time::OffsetDateTime::from_unix_timestamp(*until_unix)
                    .ok()
                    .and_then(|at| at.format(&format).ok())
                    .unwrap_or_else(|| until_unix.to_string());
                format!(
                    "{unit} journal and crash metadata, {start} to {end}, {byte_limit} bytes per read"
                )
            }
            Target::Disk { path, account } => {
                let path = path.display();
                if let Some(account) = account {
                    format!("{path} disk metadata, usage and access for {account}")
                } else {
                    format!("{path} disk metadata and usage")
                }
            }
            Target::Endpoint {
                address,
                port,
                transport,
                check_bind,
            } => {
                let address = std::net::SocketAddr::new(*address, *port);
                let transport = match transport {
                    Transport::Tcp => "TCP",
                    Transport::Udp => "UDP",
                };
                let effect = if *check_bind {
                    "listener identity and temporary bind check"
                } else {
                    "listener identity"
                };
                format!("{transport} {address} {effect}")
            }
        }
    }

    pub fn permits(&self, view: &str) -> bool {
        if let Target::Connectivity { checks, .. } = &self.target {
            return view.strip_prefix("connectivity_").is_some_and(|check| {
                matches!(check, "resolve" | "route") || checks.iter().any(|item| item == check)
            });
        }
        matches!(
            (&self.target, view),
            (Target::Process { .. }, "process_tree")
                | (
                    Target::DockerWorkload { .. },
                    "docker_workload_state" | "docker_workload_processes"
                )
                | (
                    Target::VmWorkload { .. },
                    "vm_workload_state" | "vm_workload_processes" | "vm_workload_listeners"
                )
                | (Target::SandboxWorkload { .. }, "sandbox_workload_state")
                | (
                    Target::Workload { .. },
                    "workload_state" | "workload_processes" | "workload_listeners"
                )
                | (Target::PostureService { .. }, "posture_account")
                | (Target::PostureBinding { .. }, "posture_binding")
                | (Target::PostureCertificate { .. }, "posture_certificate")
                | (Target::Hardware { .. }, "hardware_status")
                | (
                    Target::Instance { .. },
                    "instance_status" | "instance_events" | "instance_backlog"
                )
                | (Target::Runtime { .. }, "runtime_readiness")
                | (Target::Timer { .. }, "schedule")
                | (
                    Target::Timer {
                        service: Some(_),
                        ..
                    },
                    "schedule_result" | "schedule_logs"
                )
                | (Target::Disk { .. }, "disk_usage" | "disk_access")
                | (
                    Target::Incident { .. },
                    "incident_counts" | "incident_records" | "incident_exits" | "incident_crashes"
                )
                | (Target::Endpoint { .. }, "exposure")
                | (
                    Target::Endpoint {
                        check_bind: true,
                        ..
                    },
                    "bind_check"
                )
        )
    }
}

pub(crate) fn discovery(grant: Value) -> Value {
    let targets = [
        json!({"type":"object","additionalProperties":false,"required":["kind","id"],
            "properties":{"kind":{"const":"docker_workload"},"id":{"type":"string","pattern":"^[a-f0-9]{64}$"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","agent_id"],
            "properties":{"kind":{"const":"sandbox_workload"},"agent_id":{"type":"string"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","unit"],
            "properties":{"kind":{"enum":["workload","vm_workload"]},"unit":{"type":"string"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","host","checks"],
            "properties":{"kind":{"const":"connectivity"},"host":{"type":"string"},
                "checks":{"type":"array","maxItems":4,"uniqueItems":true,"items":{"enum":["tcp","ping","tls","http"]}},
                "port":{"type":"integer","minimum":1,"maximum":65535},"http_path":{"type":"string"},"https":{"type":"boolean"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","unit"],
            "properties":{"kind":{"const":"posture_service"},"unit":{"type":"string"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","address","port","transport"],
            "properties":{"kind":{"const":"posture_binding"},"address":{"type":"string"},
                "port":{"type":"integer","minimum":1,"maximum":65535},"transport":{"enum":["tcp","udp"]}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","host","port"],
            "properties":{"kind":{"const":"posture_certificate"},"host":{"type":"string"},"port":{"type":"integer","minimum":1,"maximum":65535}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","pid"],
            "properties":{"kind":{"const":"process"},"pid":{"type":"integer","minimum":1}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","path"],
            "properties":{"kind":{"const":"disk"},"path":{"type":"string"},"account":{"type":"string"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","unit","since_unix","until_unix","byte_limit"],
            "properties":{"kind":{"const":"incident"},"unit":{"type":"string"},"since_unix":{"type":"integer"},
                "until_unix":{"type":"integer"},"byte_limit":{"type":"integer","minimum":1024,"maximum":65536}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","components"],
            "properties":{"kind":{"const":"runtime"},"components":{"type":"array","minItems":1,"maxItems":8,
                "items":{"type":"object","additionalProperties":false,"required":["kind","name"],
                    "properties":{"kind":{"enum":["package","executable","library","module"]},"name":{"type":"string"}}}}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","unit"],
            "properties":{"kind":{"const":"timer"},"unit":{"type":"string"},"service":{"type":"string"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","address","port","transport"],
            "properties":{"kind":{"const":"endpoint"},"address":{"type":"string"},"port":{"type":"integer","minimum":1,"maximum":65535},
                "transport":{"enum":["tcp","udp"]},"check_bind":{"type":"boolean"}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","component"],
        "properties":{"kind":{"const":"hardware"},"component":{"oneOf":[
            {"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"enum":["cpu","memory"]}}},
            {"type":"object","additionalProperties":false,"required":["kind","slot"],"properties":{"kind":{"const":"gpu"},"slot":{"type":"string"}}},
            {"type":"object","additionalProperties":false,"required":["kind","zone"],"properties":{"kind":{"const":"thermal"},"zone":{"type":"string"}}},
            {"type":"object","additionalProperties":false,"required":["kind","name"],"properties":{"kind":{"enum":["battery","disk","disk_smart"]},"name":{"type":"string"}}}
        ]}}}),
        json!({"type":"object","additionalProperties":false,"required":["kind","id"],
            "properties":{"kind":{"const":"instance"},"id":{"type":"string"}}}),
    ];
    json!({"action_id":ACTION,"name":"Inspect a selected Linux host target","target":"owning_instance",
        "description":"Inspect a process tree, TCP/UDP endpoint, disk path, incident window, runtime components, timers, hardware or the local instance. A temporary bind requires check_bind=true.",
        "available":available(),"approval_required":true,"approval_option":"once",
        "parameters":{"type":"object","additionalProperties":false,"required":["target"],"properties":{
            "grant":grant,"ttl_seconds":{"type":"integer","minimum":60,"maximum":3600,"default":1800},
            "target":{"oneOf":targets}}},
        "views":["process_tree","exposure","bind_check","disk_usage","disk_access","incident_counts","incident_records","incident_exits","incident_crashes",
            "runtime_readiness","schedule","schedule_result","schedule_logs","hardware_status","instance_status","instance_events","instance_backlog",
            "connectivity_resolve","connectivity_route","connectivity_tcp","connectivity_ping","connectivity_tls","connectivity_http",
            "posture_account","posture_binding","posture_certificate","workload_state","workload_processes","workload_listeners","sandbox_workload_state","vm_workload_state","vm_workload_processes","vm_workload_listeners","docker_workload_state","docker_workload_processes"]})
}

pub(crate) fn available() -> bool {
    cfg!(target_os = "linux") && std::path::Path::new("/proc/stat").is_file()
}

pub(crate) fn deferred_target(parameters: &Value) -> bool {
    matches!(
        parameters["target"]["kind"].as_str(),
        Some("disk" | "hardware")
    )
}

pub(crate) fn instance_id(state: &crate::RuntimeState) -> Option<String> {
    instance::current_id(state)
}

pub(crate) fn check_instance(parameters: &Parameters, state: &crate::RuntimeState) -> Result<()> {
    if let Target::Instance { id } = &parameters.target
        && instance_id(state).as_deref() != Some(id)
    {
        return Err(invalid("select the owning SafeYOLO instance"));
    }
    Ok(())
}

pub(crate) fn request_pin(parameters: &Parameters) -> Result<Value> {
    if matches!(
        parameters.target,
        Target::Disk { .. } | Target::Hardware { .. }
    ) {
        return Ok(Value::Null);
    }
    pin(parameters)
}

pub(crate) fn pin(parameters: &Parameters) -> Result<Value> {
    #[cfg(target_os = "linux")]
    if let Target::Process { pid } = parameters.target {
        return linux::pin(pid).ok_or_else(|| invalid("selected process identity unavailable"));
    }
    #[cfg(target_os = "linux")]
    if let Target::Disk { path, account } = &parameters.target {
        return disk::pin(path, account.as_deref())
            .ok_or_else(|| invalid("disk target or account unavailable; select a file or directory without symlink components"));
    }
    #[cfg(target_os = "linux")]
    if let Target::Hardware { component } = &parameters.target {
        return hardware::pin(component)
            .ok_or_else(|| invalid("selected hardware device unavailable"));
    }
    let _ = parameters;
    Ok(Value::Null)
}

pub(crate) fn validate_pin(parameters: &Parameters, pin: &Value) -> bool {
    match parameters.target {
        Target::Process { .. } => {
            pin["start_ticks"].as_u64().is_some()
                && pin["boot_id"]
                    .as_str()
                    .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
        }
        Target::Disk { ref account, .. } => {
            pin["inode"].as_u64().is_some()
                && pin["device"].as_u64().is_some()
                && pin["mount_id"].as_u64().is_some()
                && pin["boot_id"]
                    .as_str()
                    .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
                && (pin["account_uid"].as_u64().is_some() == account.is_some())
        }
        Target::Hardware { ref component } => {
            if !component.selected_device() {
                pin.is_null()
            } else {
                pin["device"].as_u64().is_some()
                    && pin["inode"].as_u64().is_some()
                    && pin["boot_id"]
                        .as_str()
                        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
                    && pin["path"]
                        .as_str()
                        .is_some_and(|path| std::path::Path::new(path).starts_with("/sys/devices"))
            }
        }
        Target::Workload { .. }
        | Target::DockerWorkload { .. }
        | Target::VmWorkload { .. }
        | Target::SandboxWorkload { .. }
        | Target::Instance { .. }
        | Target::Connectivity { .. }
        | Target::PostureService { .. }
        | Target::PostureBinding { .. }
        | Target::PostureCertificate { .. } => pin.is_null(),
        Target::Endpoint { .. }
        | Target::Incident { .. }
        | Target::Runtime { .. }
        | Target::Timer { .. } => pin.is_null(),
    }
}

pub(crate) async fn observe(
    parameters: Parameters,
    pin: Value,
    view: &str,
    state: &crate::RuntimeState,
) -> std::result::Result<Value, &'static str> {
    if !parameters.permits(view) {
        return Err("Host inspection view unavailable");
    }
    if let Target::Instance { id } = &parameters.target {
        return instance::observe(state, id, view).await;
    }
    #[cfg(target_os = "linux")]
    {
        if let Target::VmWorkload { unit } = parameters.target {
            return vm_workload::observe(unit, parameters.ttl_seconds, view).await;
        }
        if let Target::SandboxWorkload { agent_id } = parameters.target {
            let config =
                super::config_path(state).map_err(|_| "Instance configuration unavailable")?;
            return crate::host_platform::in_config(config, async move {
                let agents =
                    crate::host_agents::list().map_err(|_| "Agent registry unavailable")?;
                let agent = crate::host_agents::by_id(&agents, &agent_id)
                    .ok()
                    .flatten()
                    .ok_or("Approved sandbox identity unavailable")?;
                let observed = crate::host_runs::observe(&agent.name).await;
                let registered =
                    crate::host_agents::list().map_err(|_| "Agent registry unavailable")?;
                let current = crate::host_agents::by_id(&registered, &agent_id)
                    .ok()
                    .flatten();
                if current.is_none_or(|current| current.name != agent.name) {
                    return Err("Approved sandbox identity changed during inspection");
                }
                Ok(
                    json!({"agent_id":agent_id,"agent":agent.name,"backend":"gvisor",
                    "state":observed["runtime_state"],"control_state":observed["control_state"],
                    "backend_state":observed["backend"]["status"]}),
                )
            })
            .await;
        }
        if let Target::Hardware { component } = parameters.target {
            if matches!(component, hardware::Component::DiskSmart { .. }) {
                return hardware::observe_smart(&component, &pin).await;
            }
            return tokio::task::spawn_blocking(move || hardware::observe(&component, &pin))
                .await
                .map_err(|_| "Hardware inspection unavailable")?;
        }
        if let Target::Disk { path, account } = parameters.target {
            let view = view.to_owned();
            return tokio::task::spawn_blocking(move || {
                disk::observe(&path, account.as_deref(), &pin, &view)
            })
            .await
            .map_err(|_| "Disk inspection unavailable")?;
        }
        if let Target::Incident {
            unit,
            since_unix,
            until_unix,
            byte_limit,
        } = parameters.target
        {
            return incident::observe(&unit, since_unix, until_unix, byte_limit, view).await;
        }
        if let Target::Runtime { components } = parameters.target {
            return runtime::observe(components).await;
        }
        if let Target::Timer { unit, service } = parameters.target {
            return schedule::observe(&unit, service.as_deref(), view).await;
        }
        return linux::observe(parameters.target, pin, view).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (parameters, pin, view);
        Err("Host inspection requires Linux")
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::operator_actions::service_triage::linux::{command, owned_listeners, read};
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        net::SocketAddr,
    };

    #[derive(Clone, PartialEq, Eq)]
    struct Identity {
        parent: u32,
        start: u64,
    }

    fn process(pid: u32) -> Option<(Identity, Value)> {
        let stat = read(format!("/proc/{pid}/stat"))?;
        let (prefix, columns) = stat.rsplit_once(") ")?;
        let (_, name) = prefix.split_once(" (")?;
        let columns: Vec<_> = columns.split_whitespace().collect();
        let number = |i: usize| columns.get(i)?.parse::<u64>().ok();
        Some((
            Identity {
                parent: number(1)?.try_into().ok()?,
                start: number(19)?,
            },
            json!({"pid":pid,"name":name,"state":columns.first(),"threads":number(17),
                "cpu_user_ticks":number(11),"cpu_system_ticks":number(12),
                "virtual_memory_bytes":number(20),"resident_memory_pages":number(21)}),
        ))
    }

    pub(super) fn pin(pid: u32) -> Option<Value> {
        let boot_id = read("/proc/sys/kernel/random/boot_id")?;
        let (identity, _) = process(pid)?;
        Some(json!({"boot_id":boot_id.trim(),"start_ticks":identity.start}))
    }

    fn tree(pid: u32, approved: Value) -> std::result::Result<Value, &'static str> {
        if pin(pid).as_ref() != Some(&approved) {
            return Err("The approved process exited or its identity changed");
        }
        let mut children = BTreeMap::<u32, Vec<u32>>::new();
        let mut snapshot = BTreeMap::new();
        let mut complete = true;
        for entry in fs::read_dir("/proc").map_err(|_| "Process table unavailable")? {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let Ok(id) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if snapshot.len() == 4096 {
                complete = false;
                break;
            }
            if let Some((identity, data)) = process(id) {
                children.entry(identity.parent).or_default().push(id);
                snapshot.insert(id, (identity, data));
            } else {
                complete = false;
            }
        }
        if snapshot.get(&pid).map(|p| p.0.start) != approved["start_ticks"].as_u64() {
            return Err("The approved process was unavailable in the bounded snapshot");
        }
        let mut pending = vec![pid];
        let mut visited = BTreeSet::new();
        let mut output = Vec::new();
        while let Some(id) = pending.pop() {
            if visited.len() == 64 {
                complete = false;
                break;
            }
            if !visited.insert(id) {
                continue;
            }
            let (identity, data) = snapshot.get(&id).ok_or("Process snapshot changed")?;
            let mut data = data.clone();
            let count = fs::read_dir(format!("/proc/{id}/fd"))
                .ok()
                .and_then(|entries| {
                    entries
                        .take(4097)
                        .try_fold(0_u32, |count, entry| entry.ok().map(|_| count + 1))
                });
            data["descriptor_count"] = json!(count.filter(|count| *count <= 4096));
            let listeners = owned_listeners(id);
            data["listeners_complete"] = json!(listeners.is_ok());
            data["listeners"] = json!(listeners.ok());
            output.push((id, data));
            if let Some(child_list) = children.get(&id) {
                pending.extend(
                    child_list
                        .iter()
                        .filter(|child| snapshot[child].0.start >= identity.start),
                );
            }
        }
        for id in visited {
            if process(id).as_ref().map(|p| &p.0) != snapshot.get(&id).map(|p| &p.0) {
                return Err("A process or parent edge changed during inspection");
            }
        }
        Ok(
            json!({"processes":output.into_iter().map(|(_,data)| data).collect::<Vec<_>>(),"complete":complete}),
        )
    }

    pub(super) async fn observe(
        target: Target,
        pin: Value,
        view: &str,
    ) -> std::result::Result<Value, &'static str> {
        match target {
            Target::DockerWorkload { id } if view == "docker_workload_state" => {
                docker_workload::state(&id).await
            }
            Target::DockerWorkload { id } => {
                let container = docker_workload::inspect(&id).await?;
                let pid = container.pid;
                if pid == 0 || !matches!(container.status.as_str(), "running" | "paused") {
                    return Err("The approved container has no inspectable main process");
                }
                let identity = self::pin(pid).ok_or("Container process identity unavailable")?;
                let observed_identity = identity.clone();
                let result = tokio::task::spawn_blocking(move || tree(pid, observed_identity))
                    .await
                    .map_err(|_| "Container process inspection unavailable")??;
                if docker_workload::inspect(&id).await? != container
                    || self::pin(pid).as_ref() != Some(&identity)
                {
                    return Err("The approved container process changed during inspection");
                }
                Ok(result)
            }
            Target::Workload { unit } => {
                let parameters = super::super::service_triage::Parameters {
                    unit,
                    ttl_seconds: 1800,
                };
                let service_view = match view {
                    "workload_state" => "workload_state",
                    "workload_processes" => "processes",
                    "workload_listeners" => "listeners",
                    _ => return Err("Invalid workload view"),
                };
                super::super::service_triage::observe(&parameters, service_view).await
            }
            Target::Connectivity {
                host,
                port,
                http_path,
                https,
                ..
            } => connectivity::observe(&host, port, http_path.as_deref(), https, view).await,
            Target::PostureService { unit } => connectivity::service_account(&unit).await,
            Target::PostureBinding {
                address,
                port,
                transport,
            } => exposure(address, port, transport).await,
            Target::PostureCertificate { host, port } => {
                connectivity::observe(&host, Some(port), None, false, view).await
            }
            Target::SandboxWorkload { .. }
            | Target::VmWorkload { .. }
            | Target::Disk { .. }
            | Target::Incident { .. }
            | Target::Runtime { .. }
            | Target::Timer { .. }
            | Target::Hardware { .. }
            | Target::Instance { .. } => Err("Invalid process or endpoint view"),
            Target::Process { pid } => tokio::task::spawn_blocking(move || tree(pid, pin))
                .await
                .map_err(|_| "Process inspection unavailable")?,
            Target::Endpoint {
                address,
                port,
                transport,
                ..
            } if view == "bind_check" => {
                let local = SocketAddr::new(address, port);
                let result = bind(local, transport);
                Ok(json!({"endpoint":local,"available":result.is_ok(),
                    "error_kind":result.err().map(|error| format!("{:?}", error.kind()))}))
            }
            Target::Endpoint {
                address,
                port,
                transport,
                ..
            } => exposure(address, port, transport).await,
        }
    }

    fn bind(local: SocketAddr, transport: Transport) -> std::io::Result<()> {
        use socket2::{Domain, Protocol, Socket, Type};
        let (kind, protocol) = match transport {
            Transport::Tcp => (Type::STREAM, Protocol::TCP),
            Transport::Udp => (Type::DGRAM, Protocol::UDP),
        };
        let socket = Socket::new(Domain::for_address(local), kind, Some(protocol))?;
        if local.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&local.into())
    }

    async fn exposure(
        address: IpAddr,
        port: u16,
        transport: Transport,
    ) -> std::result::Result<Value, &'static str> {
        let filter = format!("sport = :{port}");
        let family = if address.is_ipv4() { "-4" } else { "-6" };
        let protocol = match transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        let sockets = command(
            "/usr/bin/ss",
            &[
                "--cgroup", "-H", "-O", "-n", "-l", family, "-t", "-u", &filter,
            ],
        )
        .await?;
        let mut rows = Vec::new();
        for line in sockets.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() != Some(protocol) {
                continue;
            }
            let Some(local) = fields.nth(3) else { continue };
            let Some((bound, number)) = local.rsplit_once(':') else {
                continue;
            };
            if number.parse::<u16>().ok() != Some(port) {
                continue;
            }
            let bound = bound.trim_matches(['[', ']']);
            let bound = if bound == "*" {
                if address.is_ipv4() { "0.0.0.0" } else { "::" }
            } else {
                bound
            };
            let Ok(bound) = bound.parse::<IpAddr>() else {
                continue;
            };
            if !address.is_unspecified() && bound != address && !bound.is_unspecified() {
                continue;
            }
            let service = fields
                .skip(1)
                .find_map(|field| field.strip_prefix("cgroup:"))
                .and_then(|group| group.rsplit('/').find(|name| name.ends_with(".service")));
            rows.push(json!({"address":bound,"port":port,"loopback":bound.is_loopback(),"socket_creation_service":service}));
        }
        Ok(
            json!({"listeners":rows,"coverage":"selected address family and transport in the proxy network namespace"}),
        )
    }
}
