//! Selected endpoint observations and retained job listeners. Trusted native
//! code filters host facts before output and binds only adopted alternatives.
use crate::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

pub const INSPECT_COMMAND: &str = "inspect-endpoint";
pub(crate) const INSPECTION_LIMITATION: &str = "A successful check is not a reservation. Application readiness, forwarding, authentication/TLS and audience reach remain unobserved.";

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointCandidate {
    pub transport: NetworkTransport,
    pub family: AddressFamily,
    /// None resolves an address on the explicitly selected interface.
    pub address: Option<IpAddr>,
    pub interface: Option<String>,
    pub port: u16,
    pub ipv6_only: bool,
    pub reuse_address: bool,
    pub reuse_port: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointSelection {
    /// Ordered, explicitly authorised alternatives. No fallback is invented.
    pub candidates: Vec<EndpointCandidate>,
}

impl EndpointSelection {
    pub fn validate(&self) -> bool {
        !self.candidates.is_empty()
            && self.candidates.iter().all(|c| {
                (c.address.is_some() || c.interface.is_some())
                    && c.interface
                        .as_ref()
                        .is_none_or(|name| !name.is_empty() && !name.contains('\0'))
                    && c.address.is_none_or(|address| {
                        matches!(
                            (&c.family, address),
                            (AddressFamily::Ipv4, IpAddr::V4(_))
                                | (AddressFamily::Ipv6, IpAddr::V6(_))
                        ) && !(address.is_unspecified() && c.interface.is_some())
                    })
                    && (!matches!(c.family, AddressFamily::Ipv4) || !c.ipv6_only)
            })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndpointStatus {
    AvailableAtObservation,
    BoundForHandoff,
    Conflict,
    Denied,
    Unavailable,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectedInterface {
    pub name: String,
    pub index: u32,
    pub up: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointObservation {
    pub status: EndpointStatus,
    pub observed_at: u64,
    pub selected: EndpointCandidate,
    pub binding: Option<SocketAddr>,
    pub interface: Option<SelectedInterface>,
    pub reason: String,
    pub os_error: Option<i32>,
    pub reservation: bool,
    pub application_ready: Option<bool>,
    pub reachable_audience: Option<String>,
}

/// Build the fixed inspection recipe from an already selected native helper.
/// It discloses only the exact authorised selector, with no workload scope.
pub(crate) fn inspection_operation(
    mut operation: Operation,
    selection: EndpointSelection,
) -> Operation {
    operation.description = "Resolve and check only the selected endpoint alternatives on this target. Probe sockets are released; this grants no service start, replacement or publication authority.".into();
    operation.resources = ["endpoint:selected".into()].into();
    operation.arguments = std::collections::BTreeMap::from([(
        "endpoint".into(),
        Argument {
            kind: ArgumentType::Enum,
            required: true,
            default: None,
            options: vec![serde_json::to_value(selection).expect("typed endpoint selection")],
        },
    )]);
    let e = &mut operation.execution;
    e.argv = vec![
        Word::Literal {
            value: INSPECT_COMMAND.into(),
        },
        Word::Argument {
            name: "endpoint".into(),
        },
    ];
    e.environment.clear();
    e.dependencies.clear();
    e.filesystem = Filesystem {
        read: Vec::new(),
        write: Vec::new(),
    };
    e.working_directory = "/".into();
    e.network = Network {
        destinations: Vec::new(),
        listeners: Vec::new(),
        listener_handoff: None,
        enforce_tcp_bind_ports: false,
        ipc: Vec::new(),
    };
    e.delegated_services.clear();
    e.broader
        .retain(|bound| matches!(bound, BroaderBound::Memory | BroaderBound::ExecutorRestart));
    operation.effects = std::collections::BTreeMap::from([("endpoint_observation".into(), NamedEffect {
        description: "Disclose the selected target address/interface and bind observation; unrelated host inventory is not returned.".into(),
        persists_after_access: true, evidence: vec!["package".into()],
    })]);
    operation.enforcement.enforced = disclosure();
    operation.enforcement.adopted = vec!["The exact native helper and complete typed selector choices, intersected with current issuer and target authority.".into()];
    operation
        .enforcement
        .adopted
        .push(INSPECTION_LIMITATION.into());
    operation.enforcement.unresolved.clear();
    operation.semantics = None;
    operation
}

pub fn disclosure() -> Vec<String> {
    vec![
        "Selected endpoint inspection runs the pinned native executor helper with a typed, authorised selector. Only that selector's address/interface, bind result and observation time leave the trusted helper; unrelated listeners, ports, processes, routes and interfaces are not returned.".into(),
        "The helper observes the target executor's network context and briefly binds each authorised candidate until one works. TCP also tests listen; UDP tests bind. Selected address family, IPv6-only and reuse options are applied. An interface selects the source of a concrete address; it does not enforce an ingress device restriction. Probe sockets close before the result is returned. This is an observation, never a reservation or permission to start, replace or stop a service.".into(),
        "Configured binding is separate from application readiness, publication and reachable audience. Firewall, forwarding, application authentication/TLS and VPN/tunnel protection are unobserved. The eventual service must revalidate its binding; a competing bind can win. Only explicit alternatives are tried, in their supplied order.".into(),
    ]
}

pub(crate) fn handoff_disclosure(operation: &Operation) -> Vec<String> {
    let Some(selection) = &operation.execution.network.listener_handoff else {
        return Vec::new();
    };
    vec![
        format!("Job-owned TCP listener handoff, authorised alternatives in order: {selection:?}. At launch the trusted executor resolves the selected interface/address and performs the real bind/listen. It tries only these alternatives and passes the retained socket as descriptor 3; there is no probe-to-bind gap."),
        "The workload must support descriptor 3. The running job receipt records the actual binding, including a kernel-selected port, and observation time before workload launch. Binding is not process-start, application-readiness, publication or audience-reach evidence. A recorded reservation describes that observation, not current ownership after completion or restart. Application authentication/TLS, VPN/tunnel protection, forwarding and arbitrary program behaviour remain unobserved. Ordinary socket authority is reported separately. The listener follows the native job/descendant lifetime; no detached service or new service-stop authority is conferred.".into(),
    ]
}

#[cfg(unix)]
pub(crate) fn runtime_reads() -> Vec<String> {
    #[cfg(target_os = "linux")]
    let paths = ["/usr/lib", "/lib", "/lib64"];
    #[cfg(target_os = "macos")]
    let paths = [
        "/usr/lib",
        "/System/Library",
        "/Library/Apple/System/Library",
    ];
    paths
        .into_iter()
        .filter(|path| std::path::Path::new(path).exists())
        .map(String::from)
        .collect()
}

#[cfg(unix)]
pub(crate) fn validate(operation: &Operation) -> Result<bool, Refusal> {
    use std::{fs, path::Path};
    let e = &operation.execution;
    if !matches!(e.argv.first(), Some(Word::Literal {value}) if value == INSPECT_COMMAND) {
        return Ok(false);
    }
    let refuse = || {
        crate::native::unavailable(
            "endpoint inspection requires the current pinned native executor, one typed endpoint argument, an empty environment and no file, network or delegated-service workload scope",
        )
    };
    let current = std::env::current_exe().map_err(crate::native::unavailable)?;
    let source = Path::new(&e.executable)
        .canonicalize()
        .map_err(crate::native::unavailable)?;
    if source != current.canonicalize().map_err(crate::native::unavailable)? {
        return Ok(false);
    }
    let own_hash = ring::digest::digest(
        &ring::digest::SHA256,
        &fs::read(&current).map_err(crate::native::unavailable)?,
    )
    .as_ref()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect::<String>();
    let [Word::Literal { .. }, Word::Argument { name }] = e.argv.as_slice() else {
        return Err(refuse());
    };
    require(
        own_hash == e.executable_sha256
            && operation.arguments.len() == 1
            && operation.arguments.get(name).is_some_and(|a| {
                matches!(a.kind, ArgumentType::Enum)
                    && a.required
                    && a.options.iter().all(|value| {
                        serde_json::from_value::<EndpointSelection>(value.clone())
                            .is_ok_and(|selection| selection.validate())
                    })
            })
            && e.environment.is_empty()
            && e.filesystem.read.is_empty()
            && e.filesystem.write.is_empty()
            && e.dependencies.is_empty()
            && e.network.destinations.is_empty()
            && e.network.listeners.is_empty()
            && e.network.listener_handoff.is_none()
            && e.network.ipc.is_empty()
            && e.delegated_services.is_empty()
            && e.working_directory == "/",
        RefusalCode::Unavailable,
        &refuse().message,
    )?;
    Ok(true)
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::bind;
#[cfg(unix)]
pub use unix::command;

#[cfg(unix)]
pub(crate) fn bind_for_job(
    selection: Option<&EndpointSelection>,
    ledger: &std::sync::Arc<std::sync::Mutex<Ledger>>,
    job_id: &str,
) -> Result<Option<std::os::fd::OwnedFd>, Refusal> {
    let Some(selection) = selection else {
        return Ok(None);
    };
    let (socket, observation) = match bind(selection) {
        Ok((socket, observation)) => (Some(socket), observation),
        Err(observation) => (None, *observation),
    };
    ledger
        .lock()
        .map_err(crate::native::unavailable)?
        .attach_listener(job_id, observation.clone())?;
    require(
        socket.is_some(),
        RefusalCode::Unavailable,
        &format!(
            "listener handoff refused before workload launch: {}",
            serde_json::to_string(&observation).map_err(crate::native::unavailable)?
        ),
    )?;
    Ok(socket)
}
