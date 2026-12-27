//! Native bridge to the retained coordination substrate.
//!
//! Room membership and instance identity remain authoritative in the
//! versioned SQLite store owned by the CLI.  Message history remains in the
//! per-room JetStream stream.  This module is deliberately a client of those
//! stores: it does not maintain a second room database.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_nats::jetstream::{
    self,
    consumer::{AckPolicy, DeliverPolicy, pull},
};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use ring::digest::{Context, SHA256};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{AuditIntent, AuditKind, Outcome, Request, RequestBody, agent, response};

const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_COORD_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_DECLARATION_REQUEST_BYTES: usize = 32 * 1024;
const MAX_PAGE: usize = 200;
const ROOM_MAX_BYTES: usize = 4 * 1024 * 1024;
const NATS_USER: &str = "safeyolo";
const CURRENT_SCHEMA_VERSION: i64 = crate::coord_rooms::SCHEMA_VERSION as i64;
const MAX_DECLARATIONS_PER_AGENT: usize = 32;
const MAX_DECLARATION_TTL_SECONDS: i64 = 3600;
const PROJECTION_PAGE: u64 = 200;
const RECOVERY_INTERVAL: Duration = Duration::from_millis(250);
mod approval_results;
mod diagnostics;
pub(crate) mod federation;
pub(crate) mod inventory;
mod operational;
pub(crate) mod outbox;
mod publication;
mod records;
pub(crate) mod signals;
mod work;

#[derive(Debug)]
enum CoordError {
    NotFound,
    Forbidden,
    ObservationRequired,
    Invalid,
    Unavailable,
    Data,
    Cancelled,
}

#[derive(Clone, Copy)]
enum ProjectionOutcome {
    Projected,
    Lost,
}

/// Process-owned coordination state. Runtime reloads replace only the
/// policy-facing facade, retaining this NATS connection, namespace, and
/// cleanup owner across accepted Runtime publications.
struct CoordCleanup {
    pending: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl CoordCleanup {
    fn new() -> Self {
        Self {
            pending: StdMutex::new(Vec::new()),
        }
    }

    fn enqueue(
        &self,
        handle: &tokio::runtime::Handle,
        stream: jetstream::stream::Stream,
        name: String,
    ) {
        let task = handle.spawn(async move {
            let _ = stream.delete_consumer(&name).await;
        });
        self.track(task);
    }

    fn track(&self, task: tokio::task::JoinHandle<()>) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.retain(|task| !task.is_finished());
            pending.push(task);
        } else {
            task.abort();
        }
    }

    async fn drain(&self) {
        loop {
            let pending = match self.pending.lock() {
                Ok(mut pending) => std::mem::take(&mut *pending),
                Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
            };
            if pending.is_empty() {
                return;
            }
            for task in pending {
                let _ = task.await;
            }
        }
    }
}

pub struct CoordOwner {
    data_dir: PathBuf,
    explicit_directory: bool,
    nats: tokio::sync::Mutex<Option<async_nats::Client>>,
    federation_nats: tokio::sync::Mutex<Option<async_nats::Client>>,
    local_endpoint: StdMutex<Option<crate::coord_rooms::federation::endpoint::Endpoint>>,
    owner_federation_endpoint: StdMutex<Option<crate::coord_rooms::federation::endpoint::Endpoint>>,
    federation: federation::Connections,
    cleanup: Arc<CoordCleanup>,
    snapshot_reads: Arc<inventory::SnapshotReads>,
    collaboration_scanner: Option<crate::inspection::Scanner>,
}

impl CoordOwner {
    fn new(directory: Option<PathBuf>) -> Self {
        let directory =
            directory.or_else(|| std::env::var_os("SAFEYOLO_COORD_DATA_DIR").map(PathBuf::from));
        let explicit_directory = directory.is_some();
        let data_dir = directory
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|home| home.join(".safeyolo/data/coord"))
            })
            .unwrap_or_else(|| PathBuf::from(".safeyolo/data/coord"));
        let scanner = crate::inspection::Scanner::default();
        let collaboration_scanner = scanner
            .load_policy_config(&json!({"addons":{"pattern_scanner":{"builtin_sets":["secrets"]}}}))
            .ok()
            .map(|_| scanner);
        Self {
            data_dir,
            explicit_directory,
            nats: tokio::sync::Mutex::new(None),
            federation_nats: tokio::sync::Mutex::new(None),
            local_endpoint: StdMutex::new(None),
            owner_federation_endpoint: StdMutex::new(None),
            federation: federation::Connections::default(),
            cleanup: Arc::new(CoordCleanup::new()),
            snapshot_reads: Arc::new(inventory::SnapshotReads::default()),
            collaboration_scanner,
        }
    }
}

enum SourceRun {
    Local {
        run: crate::host_runs::AgentRun,
        root: PathBuf,
    },
    Remote {
        run: crate::host_runs::AgentRun,
    },
}

/// Runtime-scoped policy facade over process-owned coordination state.
/// Rejected reload candidates leave the active policy path untouched.
#[derive(Clone)]
pub struct CoordClient {
    owner: Arc<CoordOwner>,
    policy_file: Option<PathBuf>,
    provider_directory: Option<PathBuf>,
    instance_root: Option<PathBuf>,
    remote: Option<crate::coord_rooms::federation::RemoteAgent>,
    relay_config: Option<PathBuf>,
    request_run: Option<Arc<SourceRun>>,
    collaboration_config: crate::config::CollaborationConfig,
    // Request and background clients retain the runtime. The runtime-owned facade
    // has no back-reference, so it cannot form an Arc cycle.
    runtime: Option<crate::RuntimeState>,
}

impl CoordClient {
    pub fn new(policy_file: Option<PathBuf>, directory: Option<PathBuf>) -> Self {
        Self::with_owner(Arc::new(CoordOwner::new(directory)), policy_file)
    }

    pub fn with_owner(owner: Arc<CoordOwner>, policy_file: Option<PathBuf>) -> Self {
        let provider_directory = policy_file
            .as_ref()
            .and_then(|p| p.parent())
            .map(|p| p.join("coord-providers"));
        Self {
            owner,
            policy_file,
            provider_directory,
            instance_root: None,
            remote: None,
            relay_config: None,
            request_run: None,
            collaboration_config: Default::default(),
            runtime: None,
        }
    }

    pub(crate) fn with_runtime(&self, runtime: Option<&crate::RuntimeState>) -> Self {
        let mut client = self.clone();
        if let Some(runtime) = runtime {
            client.runtime = Some(runtime.clone());
        }
        client
    }

    fn current_policy(&self) -> Result<Option<Arc<crate::policy::Policy>>, CoordError> {
        if let Some(runtime) = &self.runtime {
            // DOC: docs/operator-guide.md
            return crate::active_policy(runtime)
                .map(Some)
                .map_err(|_| CoordError::Unavailable);
        }
        // Explicit offline clients (OperatorCoord::open and store tools) have
        // no running generation. Runtime requests never take this path.
        self.policy_file
            .as_deref()
            .map(|path| {
                let mut policy = crate::policy::Policy::from_native_path(path)
                    .map_err(|_| CoordError::Unavailable)?;
                if let Some(root) = &self.instance_root {
                    policy.set_identity_root(root.clone());
                }
                Ok(Arc::new(policy))
            })
            .transpose()
    }

    pub fn owner(&self) -> Arc<CoordOwner> {
        self.owner.clone()
    }

    pub fn with_collaboration_config(mut self, config: crate::config::CollaborationConfig) -> Self {
        self.collaboration_config = config;
        self
    }

    pub fn work_caller_current(&self, policy: &crate::policy::Policy) -> bool {
        match self.request_run.as_deref() {
            None => true,
            Some(SourceRun::Local { run, root }) => {
                policy.identity_root() == Some(root.as_path()) && run.current(policy)
            }
            Some(SourceRun::Remote { .. }) => self.bound_current().is_ok(),
        }
    }

    fn bound_current(&self) -> Result<(), CoordError> {
        let Some(source) = self.request_run.as_deref() else {
            return Ok(());
        };
        let (run, root) = match source {
            SourceRun::Local { run, root } => (run, root),
            SourceRun::Remote { run } => {
                // The source authenticated admission. Already-admitted input
                // retains that run through a source restart or partition;
                // this owner rechecks current peer and destination grants.
                let remote = self
                    .remote
                    .as_ref()
                    .filter(|remote| remote.agent_id == run.agent_id)
                    .ok_or(CoordError::Forbidden)?;
                return crate::coord_rooms::federation::authorize(
                    &open_db(&self.owner.data_dir.join("v0.db"), false)?,
                    remote,
                )
                .map_err(|_| CoordError::Forbidden);
            }
        };
        let policy = self.current_policy()?.ok_or(CoordError::Unavailable)?;
        if policy.identity_root() != Some(root.as_path()) || !run.current(&policy) {
            return Err(CoordError::Forbidden);
        }
        Ok(())
    }

    pub fn with_instance_root(mut self, root: Option<&Path>) -> Self {
        if let Some(root) = root {
            self.instance_root = Some(root.to_path_buf());
            self.provider_directory = Some(root.join("coord-providers"));
        }
        self
    }

    pub(crate) async fn send_factory_direction(
        &self,
        caller: &crate::peer_support::Caller,
        input: &crate::peer_support::Request,
        revision: &str,
    ) -> Result<Value, OperatorCoordError> {
        let crate::peer_support::operations::Action::FactoryDirection {
            factory,
            snapshot_id,
            kind,
            text,
        } = &input.operation
        else {
            return Err(OperatorCoordError::display_error(
                "typed factory direction required".into(),
            ));
        };
        let root = self.instance_root.as_ref().ok_or_else(|| {
            OperatorCoordError::display_error("owning instance unavailable".into())
        })?;
        let snapshot = crate::factory::direction_binding(root, factory, snapshot_id, Some(kind))
            .map_err(|_| {
                OperatorCoordError::display_error("approved factory direction changed".into())
            })?;
        let room = &snapshot.room;
        let recipient = snapshot.operator_agent();
        let body = format!("{kind}\n\n{text}");
        let mut scoped = self.clone();
        scoped.remote = caller.remote.clone();
        scoped.request_run = Some(Arc::new(if caller.remote.is_some() {
            SourceRun::Remote {
                run: caller.run.clone(),
            }
        } else {
            SourceRun::Local {
                run: caller.run.clone(),
                root: self.instance_root.clone().ok_or_else(|| {
                    OperatorCoordError::display_error("owning instance unavailable".into())
                })?,
            }
        }));
        let name = caller
            .remote
            .as_ref()
            .map_or(caller.run.agent.as_str(), |remote| {
                remote.display_name.as_str()
            });
        let sender = Sender::Direction {
            id: caller.principal(),
            name,
            caller,
            input,
            revision,
        };
        let payload =
            json!({"body":body,"notify":[recipient],"declared_content_type":"text/plain"})
                .to_string();
        let value = operator_result(prepare_send(&scoped, room, sender, payload.as_bytes()).await)?;
        let mut prepared: PreparedMessage = serde_json::from_value(value["prepared"].clone())
            .map_err(|_| {
                OperatorCoordError::display_error("direction preparation unavailable".into())
            })?;
        prepared.envelope["factory_direction"] = json!({"factory":factory,"snapshot_id":snapshot_id,"type":kind,
            "grant":input.grant,"grant_revision":revision,"operation_id":input.operation_id,"initiator":caller});
        operator_result(
            publish_prepared(
                &scoped,
                local_operator_request(),
                room,
                sender,
                &prepared,
                &mut publication::Progress::unobserved(),
            )
            .await,
        )
    }

    /// Only the host approval path calls this operation. Use the existing
    /// private agent room, membership checks and transport-owned attribution.
    pub async fn send_approval_notice(
        &self,
        agent: &str,
        agent_id: &str,
        body: &str,
    ) -> Result<Value, OperatorCoordError> {
        if self.principal_id(agent).await.ok().as_deref() != Some(agent_id) {
            return Err(OperatorCoordError::display_error(
                "requesting agent identity changed".into(),
            ));
        }
        let payload =
            json!({"body":body,"notify":[agent],"declared_content_type":"text/plain"}).to_string();
        let room = format!("{agent}-agent");
        let value =
            operator_result(prepare_send(self, &room, Sender::Operator, payload.as_bytes()).await)?;
        let prepared: PreparedMessage =
            serde_json::from_value(value["prepared"].clone()).map_err(|_| {
                OperatorCoordError::display_error("context delivery preparation failed".into())
            })?;
        let recipients = prepared.attention_manifest["recipients"].as_array();
        if recipients
            .is_none_or(|recipients| recipients.len() != 1 || recipients[0]["agent_id"] != agent_id)
        {
            return Err(OperatorCoordError::display_error(
                "requesting agent identity changed".into(),
            ));
        }
        operator_result(
            publish_prepared(
                self,
                local_operator_request(),
                &room,
                Sender::Operator,
                &prepared,
                &mut publication::Progress::unobserved(),
            )
            .await,
        )
    }

    pub async fn diagnostics(&self) -> Result<Value, crate::Error> {
        let mut diagnostics = outbox::diagnostics(&self.owner.data_dir.join("v0.db"))?;
        diagnostics["federation"] = self.owner.federation.diagnostics().await;
        // A connected TCP session can survive a suspended broker. Query JetStream
        // without publishing a room message or holding the client lock over I/O.
        let local = self.owner.nats.try_lock().ok().and_then(|c| c.clone());
        let state = local.as_ref().map(async_nats::Client::connection_state);
        diagnostics["local_connection"] = json!(state.as_ref().map(|s| format!("{s:?}")));
        let response = match local {
            Some(client) if state == Some(async_nats::connection::State::Connected) => {
                match tokio::time::timeout(
                    Duration::from_secs(1),
                    jetstream::new(client).query_account(),
                )
                .await
                {
                    Ok(Ok(_)) => "responded",
                    Ok(Err(_)) => "unavailable",
                    Err(_) => "timeout",
                }
            }
            _ => "unverified",
        };
        diagnostics["broker_response"] = json!(response);
        diagnostics["owner_federation_connection"] = json!(
            self.owner
                .federation_nats
                .lock()
                .await
                .as_ref()
                .map(|client| format!("{:?}", client.connection_state()))
        );
        diagnostics["local_endpoint"] = self
            .owner
            .local_endpoint
            .lock()
            .map(|endpoint| json!(*endpoint))
            .unwrap_or(Value::Null);
        diagnostics["owner_federation_endpoint"] = self
            .owner
            .owner_federation_endpoint
            .lock()
            .map(|endpoint| json!(*endpoint))
            .unwrap_or(Value::Null);
        Ok(diagnostics)
    }

    pub fn resource_queues(&self) -> Value {
        let mut value = outbox::resource_queue(&self.owner.data_dir.join("v0.db"));
        let client = self.owner.nats.try_lock();
        if let Ok(client) = client
            && let Some(client) = client.as_ref()
        {
            let stats = client.statistics();
            value["local_broker_client_id"] = json!(client.server_info().client_id);
            value["local_broker_client_owner"] =
                json!("proxy Coord client; match this ID with the owned broker connection page");
            value["local_client"] = json!({"in_bytes":stats.in_bytes.load(Ordering::Relaxed),"out_bytes":stats.out_bytes.load(Ordering::Relaxed),"in_messages":stats.in_messages.load(Ordering::Relaxed),"out_messages":stats.out_messages.load(Ordering::Relaxed),"connects":stats.connects.load(Ordering::Relaxed),"queue_occupancy":"unavailable from pinned async-nats client API"});
        }
        value
    }

    pub async fn shutdown(&self) {
        self.owner.cleanup.drain().await;
    }

    async fn client(&self) -> Result<async_nats::Client, CoordError> {
        let mut current = self.owner.nats.lock().await;
        if let Some(client) = current.as_ref() {
            if client.connection_state() == async_nats::connection::State::Connected {
                return Ok(client.clone());
            }
            // Let async-nats handle ordinary same-endpoint reconnects. A managed
            // restart may instead have published a different endpoint.
            if !self
                .owner
                .data_dir
                .join("nats/local-endpoint.json")
                .is_file()
                || !self.owner.data_dir.join("nats/process.json").is_file()
            {
                return Err(CoordError::Unavailable);
            }
        }
        let endpoint = crate::coord_rooms::federation::nats::local_endpoint(
            &self.owner.data_dir,
            self.nats_url(),
        )
        .map_err(|_| CoordError::Unavailable)?;
        if current.is_some()
            && self
                .owner
                .local_endpoint
                .lock()
                .map_err(|_| CoordError::Unavailable)?
                .as_ref()
                == Some(&endpoint)
        {
            return Err(CoordError::Unavailable);
        }
        let client = self
            .connect_nats(endpoint)
            .await
            .map_err(|_| CoordError::Unavailable)?;
        *current = Some(client.clone());
        Ok(client)
    }

    async fn connect_nats(
        &self,
        endpoint: crate::coord_rooms::federation::endpoint::Endpoint,
    ) -> Result<async_nats::Client, crate::Error> {
        let options = endpoint
            .options(NATS_USER.to_owned(), self.owner.data_dir.join("nats/creds"))
            .await?;
        let url = endpoint.url.clone();
        let client = self
            .owner
            .federation
            .options("local".into(), options)
            .request_timeout(Some(Duration::from_secs(2)))
            .connect(url)
            .await
            .map_err(|_| "NATS connection unavailable")?;
        *self
            .owner
            .local_endpoint
            .lock()
            .map_err(|_| "local NATS state unavailable")? = Some(endpoint);
        Ok(client)
    }

    fn nats_url(&self) -> String {
        if let Some(url) = std::env::var_os("SAFEYOLO_COORD_NATS_URL") {
            return url.to_string_lossy().into_owned();
        }
        // Native startup records observed endpoints here. Owned source fixtures
        // can instead supply their isolated test endpoint.
        for name in ["process.json", "test-endpoints.json"] {
            let endpoint = self.owner.data_dir.join("nats").join(name);
            if let Ok(bytes) = std::fs::read(endpoint)
                && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
                && let Some(port) = value.get("client_port").and_then(Value::as_u64)
                && (1..=u16::MAX as u64).contains(&port)
            {
                return format!("nats://127.0.0.1:{port}");
            }
        }
        "nats://127.0.0.1:4222".to_owned()
    }

    async fn principal_id(&self, listener_name: &str) -> Result<String, CoordError> {
        let policy = self.current_policy()?.ok_or(CoordError::Unavailable)?;
        policy
            .evidence_agent_id(listener_name)
            .filter(|id| valid_agent_id(id))
            .map(str::to_owned)
            .ok_or(CoordError::Unavailable)
    }

    async fn access(&self, room: &str, principal: &str) -> Result<RoomAccess, CoordError> {
        self.bound_current()?;
        let db = self.owner.data_dir.join("v0.db");
        let room = room.to_owned();
        let principal = principal.to_owned();
        let policy = self.current_policy()?;
        let access = tokio::task::spawn_blocking(move || {
            read_access_as(&db, &room, "agent", &principal, policy.as_deref())
        })
        .await
        .map_err(|_| CoordError::Unavailable)??;
        self.bound_current()?;
        Ok(access)
    }

    async fn sender_access(
        &self,
        room: &str,
        sender: Sender<'_>,
    ) -> Result<RoomAccess, CoordError> {
        self.check_remote().await?;
        match sender {
            Sender::Direction {
                caller,
                input,
                revision,
                ..
            } => {
                self.bound_current()?;
                let root = self.instance_root.as_ref().ok_or(CoordError::Unavailable)?;
                let policy = self.current_policy()?.ok_or(CoordError::Unavailable)?;
                let (grant, _) = crate::peer_support::operations::authorize(&policy, caller, input)
                    .map_err(|_| CoordError::Forbidden)?;
                let crate::peer_support::operations::Action::FactoryDirection {
                    factory,
                    snapshot_id,
                    kind,
                    ..
                } = &input.operation
                else {
                    return Err(CoordError::Forbidden);
                };
                let snapshot =
                    crate::factory::direction_binding(root, factory, snapshot_id, Some(kind))
                        .map_err(|_| CoordError::Forbidden)?;
                if snapshot.room != room || grant.revision() != revision {
                    return Err(CoordError::Forbidden);
                }
                let db = self.owner.data_dir.join("v0.db");
                let room = room.to_owned();
                let mut access = tokio::task::spawn_blocking(move || {
                    read_access_as(&db, &room, "operator", "operator", Some(&policy))
                })
                .await
                .map_err(|_| CoordError::Unavailable)??;
                // This path exposes only the selected direction publication.
                // It does not grant the caller room or native-work privileges.
                access.permissions = vec!["send".into()];
                if let Some(remote) = &caller.remote {
                    access.instance_id = remote.instance_id.clone();
                }
                Ok(access)
            }
            Sender::Agent { id, .. } => {
                let mut access = self.access(room, id).await?;
                if let Some(remote) = &self.remote {
                    access.instance_id = remote.instance_id.clone();
                }
                Ok(access)
            }
            Sender::Operator | Sender::Job { .. } => {
                let db = self.owner.data_dir.join("v0.db");
                let room = room.to_owned();
                let policy = self
                    .runtime
                    .as_ref()
                    .map(crate::active_policy)
                    .transpose()
                    .map_err(|_| CoordError::Unavailable)?;
                tokio::task::spawn_blocking(move || {
                    read_access_as(&db, &room, "operator", "operator", policy.as_deref())
                })
                .await
                .map_err(|_| CoordError::Unavailable)?
            }
        }
    }

    async fn display_names(&self, principal_ids: &[String]) -> HashMap<String, String> {
        let principal_ids = principal_ids.to_vec();
        let policy = match self.current_policy() {
            Ok(policy) => policy,
            Err(_) => return HashMap::new(),
        };
        let db = self.owner.data_dir.join("v0.db");
        tokio::task::spawn_blocking(move || {
            let mut names: HashMap<_, _> =
                inventory::configured_agents(policy.as_deref(), &principal_ids)
                    .into_iter()
                    .map(|(id, agent)| (id, agent.name))
                    .collect();
            if let Ok(conn) = open_db(&db, false)
                && let Ok(remote) = crate::coord_rooms::federation::names(&conn)
            {
                names.extend(
                    remote
                        .into_iter()
                        .filter(|(id, _, _, _)| principal_ids.contains(id))
                        .map(|(id, name, _, _)| (id, name)),
                );
            }
            names
        })
        .await
        .unwrap_or_default()
    }

    async fn resolve_agent_names(
        &self,
        requested_names: &[String],
    ) -> Result<HashMap<String, String>, CoordError> {
        let requested_names = requested_names.to_vec();
        let policy = self.current_policy()?.ok_or(CoordError::Unavailable)?;
        let db = self.owner.data_dir.join("v0.db");
        tokio::task::spawn_blocking(move || {
            let mut by_name = HashMap::new();
            let mut duplicate_ids = HashSet::new();
            for (name, id) in policy.agent_identities() {
                if !valid_agent_id(id) {
                    continue;
                }
                by_name.insert(name.to_owned(), id.to_owned());
            }
            let conn = open_db(&db, false)?;
            for (id, name, _, _) in
                crate::coord_rooms::federation::names(&conn).map_err(|_| CoordError::Data)?
            {
                let local_name = policy.declared_agent_id(&name).is_some_and(valid_agent_id);
                if by_name.insert(name, id.clone()).is_some() || local_name {
                    duplicate_ids.insert(id);
                }
            }
            let mut resolved = HashMap::new();
            for name in requested_names {
                let id = by_name.get(&name).ok_or(CoordError::Invalid)?;
                if duplicate_ids.contains(id) {
                    return Err(CoordError::Invalid);
                }
                resolved.insert(name, id.clone());
            }
            Ok(resolved)
        })
        .await
        .map_err(|_| CoordError::Unavailable)?
    }

    async fn room_state(
        &self,
        room_name: &str,
        principal: &str,
        _access: &RoomAccess,
        runtime: Option<&crate::RuntimeState>,
    ) -> Result<Value, CoordError> {
        if let Some(config) = &self.relay_config {
            // Reuse the running home's view, including its live service-grant
            // checks. The relay's disk policy is not a substitute for it.
            let value = crate::native_client::admin(
                config,
                &format!(
                    "/admin/coord/rooms/{}/state",
                    crate::coord_tools::segment(room_name)
                ),
                hyper::Method::GET,
                Value::Null,
                Duration::from_secs(5),
            )
            .await
            .map_err(|_| CoordError::Unavailable)?;
            let access = self.access(room_name, principal).await?;
            if !access.permissions.iter().any(|p| p == "receive") {
                return Err(CoordError::Forbidden);
            }
            self.check_remote().await?;
            return Ok(value);
        }
        inventory::room_state(self, room_name, "agent", principal, runtime).await
    }

    async fn write_declarations(
        &self,
        room_name: &str,
        principal: &str,
        capabilities: &[String],
        ttl_seconds: i64,
    ) -> Result<Value, CoordError> {
        let db = self.owner.data_dir.join("v0.db");
        let room = room_name.to_owned();
        let principal = principal.to_owned();
        let capabilities = capabilities.to_vec();
        let remote = self.remote.clone();
        let policy = self.current_policy()?;
        tokio::task::spawn_blocking(move || {
            write_declarations(
                &db,
                &room,
                &principal,
                &capabilities,
                ttl_seconds,
                remote.as_ref(),
                policy.as_deref(),
            )
        })
        .await
        .map_err(|_| CoordError::Unavailable)?
    }

    async fn attention_feed(
        &self,
        principal: &str,
        since: u64,
        limit: usize,
        runtime: Option<&crate::RuntimeState>,
    ) -> Result<FeedPage, CoordError> {
        self.bound_current()?;
        let db = self.owner.data_dir.join("v0.db");
        let principal = principal.to_owned();
        let principal_for_results = principal.clone();
        let policy = self.current_policy()?;
        let mut page = tokio::task::spawn_blocking(move || {
            read_attention_feed(&db, &principal, since, limit, policy.as_deref())
        })
        .await
        .map_err(|_| CoordError::Unavailable)??;
        let mut visible = Vec::new();
        for edge in page.edges {
            let authorized = match edge.kind.as_str() {
                "approval_result" | "approval_review" => {
                    approval_results::authorized(runtime, &edge, &principal_for_results).await?
                }
                "operational_event" => {
                    operational::authorized(runtime, &edge, &principal_for_results).await?
                }
                _ => true,
            };
            if authorized {
                visible.push(edge);
            }
        }
        page.edges = visible;
        self.bound_current()?;
        Ok(page)
    }

    async fn verify_attention_access(
        &self,
        principal: &str,
        edge: &AttentionEdge,
    ) -> Result<(), CoordError> {
        let db = self.owner.data_dir.join("v0.db");
        let principal = principal.to_owned();
        let attention_id = edge.attention_id.clone();
        let expected = edge.clone();
        let policy = self.current_policy()?;
        tokio::task::spawn_blocking(move || {
            verify_attention_edge(&db, &principal, &attention_id, &expected, policy.as_deref())
        })
        .await
        .map_err(|_| CoordError::Unavailable)?
    }

    async fn wait_attention(
        &self,
        principal: &str,
        since: u64,
        limit: usize,
        timeout_seconds: f64,
        mut cancellation: tokio::sync::watch::Receiver<bool>,
        runtime: Option<&crate::RuntimeState>,
    ) -> Result<FeedPage, CoordError> {
        if *cancellation.borrow() {
            return Err(CoordError::Cancelled);
        }
        let page = self
            .attention_feed(principal, since, limit, runtime)
            .await?;
        if !page.edges.is_empty() || page.next_cursor != since {
            return Ok(page);
        }
        // A definite JetStream acknowledgement can precede a process crash
        // before the SQLite attention projection. Recover accepted manifests
        // from retained messages before entering the long poll, and close
        // every provider failure with one more authoritative ledger read.
        if let Err(error) = self.recover_attention(principal).await {
            let ledger = self.attention_feed(principal, since, limit, runtime).await;
            return match ledger {
                Ok(page) if !page.edges.is_empty() || page.next_cursor != since => Ok(page),
                _ => Err(error),
            };
        }
        let page = self
            .attention_feed(principal, since, limit, runtime)
            .await?;
        if !page.edges.is_empty() || page.next_cursor != since {
            return Ok(page);
        }
        let connection = match self.client().await {
            Ok(connection) => connection,
            Err(error) => {
                // Reconnect failure is not authoritative: another projector
                // may have committed the edge after the previous ledger read.
                // Close this provider path with one final SQLite ledger read.
                let ledger = self.attention_feed(principal, since, limit, runtime).await;
                return match ledger {
                    Ok(page) if !page.edges.is_empty() || page.next_cursor != since => Ok(page),
                    _ => Err(error),
                };
            }
        };
        let subject = format!("coord.attention.{principal}");
        let mut subscription = match connection.subscribe(subject).await {
            Ok(subscription) => subscription,
            Err(_) => {
                let ledger = self.attention_feed(principal, since, limit, runtime).await;
                return match ledger {
                    Ok(page) if !page.edges.is_empty() || page.next_cursor != since => Ok(page),
                    _ => Err(CoordError::Unavailable),
                };
            }
        };
        if connection.flush().await.is_err() {
            let _ = subscription.unsubscribe().await;
            let ledger = self.attention_feed(principal, since, limit, runtime).await;
            return match ledger {
                Ok(page) if !page.edges.is_empty() || page.next_cursor != since => Ok(page),
                _ => Err(CoordError::Unavailable),
            };
        }
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs_f64(timeout_seconds.max(0.0));
        let mut next_recovery = tokio::time::Instant::now();
        loop {
            if *cancellation.borrow() {
                let _ = subscription.unsubscribe().await;
                return Err(CoordError::Cancelled);
            }
            let page = self
                .attention_feed(principal, since, limit, runtime)
                .await?;
            if !page.edges.is_empty() || page.next_cursor != since {
                let _ = subscription.unsubscribe().await;
                return Ok(page);
            }
            // A publisher can have a confirmed JetStream publish while its
            // SQLite projection is still missing, so no attention hint is
            // guaranteed. Re-scan the retained stream at each recovery
            // interval for the entire long-poll deadline.
            let now = tokio::time::Instant::now();
            if now >= next_recovery {
                if let Err(error) = self.recover_attention(principal).await {
                    let ledger = self.attention_feed(principal, since, limit, runtime).await;
                    return match ledger {
                        Ok(page) if !page.edges.is_empty() || page.next_cursor != since => {
                            let _ = subscription.unsubscribe().await;
                            Ok(page)
                        }
                        _ => {
                            let _ = subscription.unsubscribe().await;
                            Err(error)
                        }
                    };
                }
                next_recovery = now + RECOVERY_INTERVAL;
                let recovered = self
                    .attention_feed(principal, since, limit, runtime)
                    .await?;
                if !recovered.edges.is_empty() || recovered.next_cursor != since {
                    let _ = subscription.unsubscribe().await;
                    return Ok(recovered);
                }
            }
            let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now())
            else {
                let _ = subscription.unsubscribe().await;
                return Ok(page);
            };
            if remaining.is_zero() {
                let _ = subscription.unsubscribe().await;
                return Ok(page);
            }
            let until_recovery = next_recovery
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or_default();
            let wait_for = remaining.min(until_recovery.max(Duration::from_millis(1)));
            tokio::select! {
                biased;
                cancelled = wait_cancelled(&mut cancellation) => {
                    if cancelled {
                        let _ = subscription.unsubscribe().await;
                        return Err(CoordError::Cancelled);
                    }
                }
                received = tokio::time::timeout(wait_for, subscription.next()) => {
                    if matches!(received, Ok(None)) {
                        let ledger = self.attention_feed(principal, since, limit, runtime).await;
                        let _ = subscription.unsubscribe().await;
                        return match ledger {
                            Ok(page) if !page.edges.is_empty() || page.next_cursor != since => Ok(page),
                            _ => Err(CoordError::Unavailable),
                        };
                    }
                }
            }
        }
    }

    // The owner repairs each room independently. Remote waiters need no
    // periodic network reads to discover an accepted, unprojected manifest.
    async fn repair_projections(&self, after: &mut String) -> Result<(), CoordError> {
        let db = self.owner.data_dir.join("v0.db");
        let rooms = {
            let conn = open_db(&db, false)?;
            conn.prepare("SELECT room_id FROM rooms WHERE room_id>?1 ORDER BY room_id LIMIT 8")
                .map_err(|_| CoordError::Data)?
                .query_map([after.as_str()], |row| row.get::<_, String>(0))
                .map_err(|_| CoordError::Data)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| CoordError::Data)?
        };
        if rooms.is_empty() {
            after.clear();
            return Ok(());
        }
        *after = rooms.last().expect("nonempty rooms").clone();
        let connection = self.client().await?;
        let jetstream = jetstream::new(connection);
        use futures_util::stream;
        stream::iter(rooms)
            .map(|room| {
                let jetstream = jetstream.clone();
                async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        self.recover_room(&jetstream, &room),
                    )
                    .await;
                }
            })
            .buffer_unordered(4)
            .collect::<Vec<_>>()
            .await;
        Ok(())
    }

    async fn recover_attention(&self, principal: &str) -> Result<(), CoordError> {
        let db = self.owner.data_dir.join("v0.db");
        let principal_owned = principal.to_owned();
        let policy = self.current_policy()?;
        let rooms = tokio::task::spawn_blocking(move || {
            receive_room_generations(&db, &principal_owned, policy.as_deref())
        })
        .await
        .map_err(|_| CoordError::Unavailable)??;
        if rooms.is_empty() {
            return Ok(());
        }
        let connection = self.client().await?;
        let jetstream = jetstream::new(connection);
        for room_id in rooms {
            self.recover_room(&jetstream, &room_id).await?;
        }
        Ok(())
    }

    async fn recover_room(
        &self,
        jetstream: &jetstream::Context,
        room_id: &str,
    ) -> Result<(), CoordError> {
        // get_stream already requested this room's current stream info. Use its
        // high-water mark for this pass. Later publications have the next pass.
        let mut stream = jetstream
            .get_stream(room_stream(room_id))
            .await
            .map_err(|_| CoordError::Unavailable)?;
        let through = stream.cached_info().state.last_sequence;
        // An uninitialized frontier starts here, excluding pre-baseline history.
        self.ensure_room_projection(room_id, through).await?;
        self.project_room_through(room_id, &mut stream, through)
            .await?;
        Ok(())
    }

    async fn ensure_room_projection(
        &self,
        room_id: &str,
        last_sequence: u64,
    ) -> Result<(), CoordError> {
        let db = self.owner.data_dir.join("v0.db");
        let room_id = room_id.to_owned();
        tokio::task::spawn_blocking(move || {
            ensure_projection_baseline(&db, &room_id, last_sequence)
        })
        .await
        .map_err(|_| CoordError::Unavailable)??;
        Ok(())
    }

    async fn project_room_through(
        &self,
        room_id: &str,
        stream: &mut jetstream::stream::Stream,
        through_sequence: u64,
    ) -> Result<ProjectionOutcome, CoordError> {
        let db = self.owner.data_dir.join("v0.db");
        let room_for_frontier = room_id.to_owned();
        let mut frontier =
            tokio::task::spawn_blocking(move || read_projection_frontier(&db, &room_for_frontier))
                .await
                .map_err(|_| CoordError::Unavailable)??;
        loop {
            if frontier >= through_sequence {
                let db = self.owner.data_dir.join("v0.db");
                let room_for_loss = room_id.to_owned();
                let lost = tokio::task::spawn_blocking(move || {
                    projection_sequence_was_lost(&db, &room_for_loss, through_sequence)
                })
                .await
                .map_err(|_| CoordError::Unavailable)??;
                return Ok(if lost {
                    ProjectionOutcome::Lost
                } else {
                    ProjectionOutcome::Projected
                });
            }
            let state = stream
                .info()
                .await
                .map(|info| (info.state.first_sequence, info.state.last_sequence))
                .map_err(|_| CoordError::Unavailable)?;
            let next_sequence = frontier.saturating_add(1);
            if state.0 > next_sequence {
                let db = self.owner.data_dir.join("v0.db");
                let room_for_gap = room_id.to_owned();
                let gap = tokio::task::spawn_blocking(move || {
                    advance_over_retention_gap(&db, &room_for_gap, frontier, state.0)
                })
                .await
                .map_err(|_| CoordError::Unavailable)??;
                match gap {
                    GapAdvance::Advanced {
                        frontier: advanced,
                        lost_last,
                    } => {
                        frontier = advanced;
                        if through_sequence <= lost_last {
                            return Ok(ProjectionOutcome::Lost);
                        }
                    }
                    GapAdvance::Conflict(current) => frontier = current,
                }
                continue;
            }
            if next_sequence > state.1 {
                return Err(CoordError::Unavailable);
            }
            let end_sequence =
                through_sequence.min(frontier.saturating_add(PROJECTION_PAGE).min(state.1));
            let mut messages = Vec::new();
            for sequence in next_sequence..=end_sequence {
                let raw = stream
                    .get_raw_message(sequence)
                    .await
                    .map_err(|_| CoordError::Unavailable)?;
                let envelope: Value =
                    serde_json::from_slice(&raw.payload).map_err(|_| CoordError::Data)?;
                let header = raw
                    .headers
                    .get_last("SafeYolo-Coord-Attention")
                    .map(|value| value.as_str());
                let (recipients, has_attention_manifest) = match header {
                    // Existing room messages without a Stage-1 header are
                    // still valid stream entries. Advance the projection
                    // frontier across them without requiring native fields.
                    None => (Vec::new(), false),
                    Some(header) => {
                        let msg_id = envelope
                            .get("msg_id")
                            .and_then(Value::as_str)
                            .ok_or(CoordError::Data)?;
                        let recipients = parse_attention_manifest(Some(header), msg_id)?
                            .map(|manifest| manifest.recipients)
                            .ok_or(CoordError::Data)?;
                        (recipients, true)
                    }
                };
                messages.push(ProjectedMessage {
                    sequence,
                    envelope,
                    recipients,
                    has_attention_manifest,
                });
            }
            let db = self.owner.data_dir.join("v0.db");
            let room_for_projection = room_id.to_owned();
            match tokio::task::spawn_blocking(move || {
                project_attention_prefix(&db, &room_for_projection, frontier, messages)
            })
            .await
            .map_err(|_| CoordError::Unavailable)??
            {
                ProjectionCommit::Advanced(sequence) => frontier = sequence,
                ProjectionCommit::Conflict(sequence) => frontier = sequence,
            }
        }
    }

    async fn attention_object(
        &self,
        principal: &str,
        attention_id: &str,
        runtime: Option<&crate::RuntimeState>,
    ) -> Result<Value, CoordError> {
        let db = self.owner.data_dir.join("v0.db");
        let principal_owned = principal.to_owned();
        let attention_owned = attention_id.to_owned();
        let policy = self.current_policy()?;
        let edge = tokio::task::spawn_blocking(move || {
            read_attention_edge(&db, &principal_owned, &attention_owned, policy.as_deref())
        })
        .await
        .map_err(|_| CoordError::Unavailable)??;
        if matches!(edge.kind.as_str(), "approval_result" | "approval_review") {
            return approval_results::read(self, runtime, principal, &edge).await;
        }
        if edge.kind == "operational_event" {
            return operational::read(self, runtime, principal, &edge).await;
        }
        if edge.kind == "work_changed" {
            let db = self.owner.data_dir.join("v0.db");
            let edge_for_read = edge.clone();
            let object = tokio::task::spawn_blocking(move || {
                let conn = open_db(&db, false)?;
                crate::coord_rooms::work::revision(
                    &conn,
                    edge_for_read.room_id.as_deref().ok_or(CoordError::Data)?,
                    &edge_for_read.object_id,
                    edge_for_read.revision_or_sequence as i64,
                )
                .map_err(|_| CoordError::Data)
            })
            .await
            .map_err(|_| CoordError::Unavailable)??;
            self.verify_attention_access(principal, &edge).await?;
            return Ok(json!({"edge":edge.public_json(),"object":object}));
        }
        if edge.kind == "brief_changed" {
            let expected_object_id = format!(
                "brief-{}",
                edge.room_id
                    .as_deref()
                    .ok_or(CoordError::Data)?
                    .trim_start_matches("rm-")
            );
            if edge.object_id != expected_object_id {
                return Err(CoordError::Data);
            }
            let db = self.owner.data_dir.join("v0.db");
            let edge_for_read = edge.clone();
            let object =
                tokio::task::spawn_blocking(move || read_brief_revision(&db, &edge_for_read))
                    .await
                    .map_err(|_| CoordError::Unavailable)??;
            self.verify_attention_access(principal, &edge).await?;
            return Ok(json!({"edge": edge.public_json(), "object": object}));
        }
        if edge.kind != "message" {
            return Err(CoordError::Data);
        }
        let connection = self.client().await?;
        let stream = jetstream::new(connection);
        let stream = stream
            .get_stream(room_stream(
                edge.room_id.as_deref().ok_or(CoordError::Data)?,
            ))
            .await
            .map_err(|_| CoordError::Unavailable)?;
        let raw = stream
            .get_raw_message(edge.revision_or_sequence)
            .await
            .map_err(|_| CoordError::Unavailable)?;
        let mut envelope: Value =
            serde_json::from_slice(&raw.payload).map_err(|_| CoordError::Data)?;
        let object = envelope.as_object_mut().ok_or(CoordError::Data)?;
        if object.get("msg_id").and_then(Value::as_str) != Some(edge.object_id.as_str()) {
            return Err(CoordError::Data);
        }
        let manifest = parse_attention_manifest(
            raw.headers
                .get_last("SafeYolo-Coord-Attention")
                .map(|value| value.as_str()),
            edge.object_id.as_str(),
        )?
        .ok_or(CoordError::Data)?;
        let recipient = manifest
            .recipients
            .iter()
            .find(|recipient| recipient.attention_id == edge.attention_id)
            .ok_or(CoordError::Data)?;
        if recipient.agent_id != principal
            || recipient.membership_granted_at != edge.membership_granted_at
            || matches!(manifest.mode.as_str(), "none")
        {
            return Err(CoordError::Data);
        }
        object.insert(
            "sequence".to_owned(),
            Value::from(edge.revision_or_sequence),
        );
        let object_value = Value::Object(object.clone());
        self.verify_attention_access(principal, &edge).await?;
        Ok(json!({"edge": edge.public_json(), "object": object_value}))
    }
}

pub struct CoordContext<'a> {
    pub(crate) attempt_id: Option<&'a str>,
    pub(crate) source: Option<(&'a crate::Runtime, &'a crate::ConnectionIdentity)>,
    pub(crate) client: &'a CoordClient,
    pub(crate) cancellation: tokio::sync::watch::Receiver<bool>,
    pub(crate) runtime: Option<&'a crate::RuntimeState>,
}

struct Membership {
    principal_kind: String,
    principal_id: String,
    receive_generations: Vec<i64>,
    permissions: Vec<String>,
}

struct RoomAccess {
    room_id: String,
    room_name: String,
    permissions: Vec<String>,
    members: Vec<Membership>,
    instance_id: String,
    brief: Value,
    collaboration: bool,
}

#[derive(Clone)]
struct AttentionEdge {
    attention_id: String,
    room_id: Option<String>,
    kind: String,
    object_id: String,
    revision_or_sequence: u64,
    membership_granted_at: i64,
}

struct FeedEdge {
    attention_id: String,
    room_id: Option<String>,
    kind: String,
    object_id: String,
    revision_or_sequence: u64,
}

struct FeedPage {
    edges: Vec<FeedEdge>,
    next_cursor: u64,
}

struct AttentionManifest {
    mode: String,
    recipients: Vec<Recipient>,
}

fn valid_attention_id(value: &str) -> bool {
    value.len() == 37
        && value.starts_with("attn-")
        && value[5..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn valid_agent_id(value: &str) -> bool {
    safeyolo_host_executor::valid_agent_id(value)
}

fn parse_attention_manifest(
    header: Option<&str>,
    expected_msg_id: &str,
) -> Result<Option<AttentionManifest>, CoordError> {
    let Some(header) = header else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(header).map_err(|_| CoordError::Data)?;
    let object = value.as_object().ok_or(CoordError::Data)?;
    if object.len() != 4
        || !object.contains_key("version")
        || !object.contains_key("msg_id")
        || !object.contains_key("mode")
        || !object.contains_key("recipients")
        || object.get("version").and_then(Value::as_u64) != Some(1)
        || object.get("msg_id").and_then(Value::as_str) != Some(expected_msg_id)
    {
        return Err(CoordError::Data);
    }
    let mode = object
        .get("mode")
        .and_then(Value::as_str)
        .filter(|mode| matches!(*mode, "none" | "room" | "agents" | "legacy_room"))
        .ok_or(CoordError::Data)?
        .to_owned();
    let raw_recipients = object
        .get("recipients")
        .and_then(Value::as_array)
        .ok_or(CoordError::Data)?;
    let mut recipients = Vec::with_capacity(raw_recipients.len());
    let mut attention_ids = HashSet::new();
    let mut generations = HashSet::new();
    for raw in raw_recipients {
        let raw = raw.as_object().ok_or(CoordError::Data)?;
        if raw.len() != 3
            || !raw.contains_key("attention_id")
            || !raw.contains_key("agent_id")
            || !raw.contains_key("membership_granted_at")
        {
            return Err(CoordError::Data);
        }
        let attention_id = raw
            .get("attention_id")
            .and_then(Value::as_str)
            .filter(|id| valid_attention_id(id))
            .ok_or(CoordError::Data)?
            .to_owned();
        let agent_id = raw
            .get("agent_id")
            .and_then(Value::as_str)
            .filter(|id| valid_agent_id(id))
            .ok_or(CoordError::Data)?
            .to_owned();
        let granted_at = raw
            .get("membership_granted_at")
            .and_then(Value::as_i64)
            .filter(|value| *value >= 0)
            .ok_or(CoordError::Data)?;
        if !attention_ids.insert(attention_id.clone())
            || !generations.insert((agent_id.clone(), granted_at))
        {
            return Err(CoordError::Data);
        }
        recipients.push(Recipient {
            attention_id,
            agent_id,
            membership_granted_at: granted_at,
        });
    }
    if (mode == "none" && !recipients.is_empty()) || (mode == "agents" && recipients.is_empty()) {
        return Err(CoordError::Data);
    }
    Ok(Some(AttentionManifest { mode, recipients }))
}

fn recipient_generation(access: &RoomAccess, agent_id: &str) -> Option<i64> {
    access
        .members
        .iter()
        .find(|member| {
            member.principal_kind == "agent"
                && member.principal_id == agent_id
                && member
                    .permissions
                    .iter()
                    .any(|permission| permission == "receive")
        })
        .and_then(|member| member.receive_generations.first().copied())
}

fn recipient_receives(access: &RoomAccess, agent_id: &str, generation: i64) -> bool {
    access.members.iter().any(|member| {
        member.principal_kind == "agent"
            && member.principal_id == agent_id
            && member.permissions.iter().any(|p| p == "receive")
            && member.receive_generations.contains(&generation)
    })
}

fn message_wakes_waiter(
    headers: Option<&async_nats::HeaderMap>,
    value: &Value,
    principal: &str,
    access: &RoomAccess,
    exclude_self: bool,
) -> Result<bool, CoordError> {
    let sender_is_self = value.get("sender_agent_id").and_then(Value::as_str) == Some(principal);
    let header = headers
        .and_then(|headers| headers.get_last("SafeYolo-Coord-Attention"))
        .map(|value| value.as_str());
    // Legacy room messages have no Stage-1 header. Do not require native
    // envelope fields while scanning them, but still require the current
    // receive grant before exposing a message.
    let Some(header) = header else {
        // Unannotated messages predate Stage 1 and have no published grant
        // generation to compare. They still require the waiter's current
        // receive grant, which is re-read after each pull wakes.
        return Ok(
            (!exclude_self || !sender_is_self) && recipient_generation(access, principal).is_some()
        );
    };
    let msg_id = value
        .get("msg_id")
        .and_then(Value::as_str)
        .ok_or(CoordError::Data)?;
    let manifest = parse_attention_manifest(Some(header), msg_id)?;
    let manifest = manifest.ok_or(CoordError::Data)?;
    match manifest.mode.as_str() {
        "none" => Ok(false),
        "agents" => Ok(manifest.recipients.iter().any(|recipient| {
            recipient.agent_id == principal
                && recipient_receives(access, principal, recipient.membership_granted_at)
        })),
        "room" => Ok((!exclude_self || !sender_is_self)
            && manifest.recipients.iter().any(|recipient| {
                recipient.agent_id == principal
                    && recipient_receives(access, principal, recipient.membership_granted_at)
            })),
        "legacy_room" => {
            Ok((!exclude_self || !sender_is_self)
                && recipient_generation(access, principal).is_some())
        }
        _ => Err(CoordError::Data),
    }
}

fn message_attention_intent(
    headers: Option<&async_nats::HeaderMap>,
    value: &Value,
) -> Result<Value, CoordError> {
    let header = headers
        .and_then(|headers| headers.get_last("SafeYolo-Coord-Attention"))
        .map(|value| value.as_str());
    let Some(header) = header else {
        return Ok(Value::Null);
    };
    let msg_id = value["msg_id"].as_str().ok_or(CoordError::Data)?;
    let manifest = parse_attention_manifest(Some(header), msg_id)?.ok_or(CoordError::Data)?;
    let mode = match manifest.mode.as_str() {
        "agents" => "targeted",
        "room" | "legacy_room" => "room",
        _ => "none",
    };
    Ok(json!({
        "mode": mode,
        "agent_ids": manifest.recipients.iter().map(|recipient| &recipient.agent_id).collect::<Vec<_>>(),
    }))
}

impl AttentionEdge {
    fn public_json(&self) -> Value {
        json!({
            "attention_id": self.attention_id,
            "room_id": self.room_id,
            "kind": self.kind,
            "object_id": self.object_id,
            "revision_or_sequence": self.revision_or_sequence,
        })
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn open_db(db: &Path, writable: bool) -> Result<Connection, CoordError> {
    if !db.is_file() {
        return Err(CoordError::Unavailable);
    }
    let flags = if writable {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let conn = Connection::open_with_flags(db, flags).map_err(|_| CoordError::Unavailable)?;
    conn.busy_timeout(Duration::from_millis(500))
        .map_err(|_| CoordError::Unavailable)?;
    conn.execute_batch("PRAGMA foreign_keys=ON;")
        .map_err(|_| CoordError::Unavailable)?;
    let version = conn
        .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
        .map_err(|_| CoordError::Unavailable)?;
    if version != CURRENT_SCHEMA_VERSION {
        return Err(CoordError::Unavailable);
    }
    Ok(conn)
}

fn room_id_for(conn: &Connection, room_name: &str) -> Result<String, CoordError> {
    conn.query_row(
        "SELECT room_id FROM rooms WHERE name = ?1",
        params![room_name],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| CoordError::Data)?
    .ok_or(CoordError::NotFound)
}

fn room_members(
    conn: &Connection,
    room: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Vec<crate::coord_rooms::membership::EffectiveMember>, crate::Error> {
    match policy {
        Some(policy) => crate::coord_rooms::membership::effective_with_policy(conn, room, policy),
        None => crate::coord_rooms::membership::effective(conn, room),
    }
}

fn current_agent_permissions(
    conn: &Connection,
    room_id: &str,
    principal: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Vec<String>, CoordError> {
    room_members(conn, room_id, policy)
        .map_err(|_| CoordError::Data)?
        .into_iter()
        .find(|m| {
            m.participant.principal_kind == "agent" && m.participant.principal_id == principal
        })
        .map(|m| m.participant.permissions)
        .ok_or(CoordError::NotFound)
}

fn attention_member(
    conn: &Connection,
    room: &str,
    principal: &str,
    generation: i64,
    policy: Option<&crate::policy::Policy>,
) -> Result<bool, CoordError> {
    Ok(receive_generations(conn, room, principal, policy)?.contains(&generation))
}

fn receive_generations(
    conn: &Connection,
    room: &str,
    principal: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Vec<i64>, CoordError> {
    Ok(room_members(conn, room, policy)
        .map_err(|_| CoordError::Data)?
        .into_iter()
        .filter(|member| {
            member.participant.principal_kind == "agent"
                && member.participant.principal_id == principal
                && member
                    .participant
                    .permissions
                    .iter()
                    .any(|p| p == "receive")
        })
        .flat_map(|member| member.receive_generations)
        .collect())
}

fn read_attention_feed(
    db: &Path,
    principal: &str,
    since: u64,
    limit: usize,
    policy: Option<&crate::policy::Policy>,
) -> Result<FeedPage, CoordError> {
    let conn = open_db(db, false)?;
    // Keep the allocator high-water mark, visible edges, and final cursor
    // lookup on one SQLite snapshot. A revoke or concurrent projection cannot
    // make the returned page and cursor describe different states.
    conn.execute("BEGIN", [])
        .map_err(|_| CoordError::Unavailable)?;
    let highwater = conn
        .query_row(
            "SELECT last_sequence FROM coord_attention_feeds
             WHERE recipient_agent_id = ?1",
            params![principal],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|_| CoordError::Data)?
        .unwrap_or(0)
        .max(0) as u64;
    let since_i64 = i64::try_from(since).map_err(|_| CoordError::Data)?;
    let mut statement = conn.prepare("SELECT attention_id,room_id,kind,object_id,revision_or_sequence,membership_granted_at FROM coord_attention_edges
        WHERE recipient_agent_id=?1 AND feed_sequence>?2 ORDER BY feed_sequence").map_err(|_|CoordError::Data)?;
    let rows = statement
        .query_map(params![principal, since_i64], |row| {
            Ok((
                FeedEdge {
                    attention_id: row.get(0)?,
                    room_id: row.get(1)?,
                    kind: row.get(2)?,
                    object_id: row.get(3)?,
                    revision_or_sequence: row.get::<_, i64>(4)?.max(0) as u64,
                },
                row.get::<_, i64>(5)?,
            ))
        })
        .map_err(|_| CoordError::Data)?;
    let mut edges = Vec::new();
    let mut rooms = HashMap::new();
    for row in rows {
        let (edge, generation) = row.map_err(|_| CoordError::Data)?;
        let permitted = match edge.room_id.as_deref() {
            Some(room) => {
                let generations = match rooms.entry(room.to_owned()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(receive_generations(&conn, room, principal, policy)?)
                    }
                };
                generations.contains(&generation)
            }
            None => matches!(
                edge.kind.as_str(),
                "approval_result" | "approval_review" | "operational_event"
            ),
        };
        if permitted {
            edges.push(edge);
        }
        if edges.len() == limit {
            break;
        }
    }
    let next_cursor = if edges.len() == limit && !edges.is_empty() {
        // The query's feed sequence is intentionally not returned in the
        // public edge. Re-read the last sequence by its stable attention ID.
        conn.query_row(
            "SELECT feed_sequence FROM coord_attention_edges WHERE attention_id = ?1",
            params![
                edges
                    .last()
                    .map(|edge| edge.attention_id.as_str())
                    .unwrap_or_default()
            ],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|_| CoordError::Data)?
        .max(0) as u64
    } else {
        since.max(highwater)
    };
    let page = FeedPage { edges, next_cursor };
    conn.execute("COMMIT", [])
        .map_err(|_| CoordError::Unavailable)?;
    Ok(page)
}

fn read_attention_edge(
    db: &Path,
    principal: &str,
    attention_id: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<AttentionEdge, CoordError> {
    let conn = open_db(db, false)?;
    let edge = conn
        .query_row(
            "SELECT attention_id,room_id,kind,object_id,revision_or_sequence,membership_granted_at
        FROM coord_attention_edges WHERE recipient_agent_id=?1 AND attention_id=?2",
            params![principal, attention_id],
            |row| {
                Ok(AttentionEdge {
                    attention_id: row.get(0)?,
                    room_id: row.get(1)?,
                    kind: row.get(2)?,
                    object_id: row.get(3)?,
                    revision_or_sequence: row.get::<_, i64>(4)?.max(0) as u64,
                    membership_granted_at: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(|_| CoordError::Data)?
        .ok_or(CoordError::NotFound)?;
    if !(matches!(
        edge.kind.as_str(),
        "approval_result" | "approval_review" | "operational_event"
    ) && edge.room_id.is_none()
        || attention_member(
            &conn,
            edge.room_id.as_deref().ok_or(CoordError::Data)?,
            principal,
            edge.membership_granted_at,
            policy,
        )?)
    {
        return Err(CoordError::NotFound);
    }
    Ok(edge)
}

fn verify_attention_edge(
    db: &Path,
    principal: &str,
    attention_id: &str,
    expected: &AttentionEdge,
    policy: Option<&crate::policy::Policy>,
) -> Result<(), CoordError> {
    let current = read_attention_edge(db, principal, attention_id, policy)?;
    if current.attention_id != expected.attention_id
        || current.room_id != expected.room_id
        || current.kind != expected.kind
        || current.object_id != expected.object_id
        || current.revision_or_sequence != expected.revision_or_sequence
        || current.membership_granted_at != expected.membership_granted_at
    {
        return Err(CoordError::Data);
    }
    Ok(())
}

fn read_brief_revision(db: &Path, edge: &AttentionEdge) -> Result<Value, CoordError> {
    let room = edge.room_id.as_deref().ok_or(CoordError::Data)?;
    let conn = open_db(db, false)?;
    conn.query_row(
        "SELECT room_id, revision, markdown, content_hash, created_at
         FROM coord_brief_revisions
         WHERE room_id = ?1 AND revision = ?2",
        params![
            edge.room_id,
            i64::try_from(edge.revision_or_sequence).map_err(|_| CoordError::Data)?
        ],
        |row| {
            Ok(json!({
                "room_id": row.get::<_, String>(0)?,
                "object_id": format!("brief-{}", room.trim_start_matches("rm-")),
                "revision": row.get::<_, i64>(1)?,
                "markdown": row.get::<_, String>(2)?,
                "content_hash": row.get::<_, String>(3)?,
                "updated_at": row.get::<_, i64>(4)?,
            }))
        },
    )
    .optional()
    .map_err(|_| CoordError::Data)?
    .ok_or(CoordError::Data)
}

pub fn public_name_part(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
}

pub fn valid_capability(value: &str) -> bool {
    let Some((provider, name)) = value.split_once(':') else {
        return false;
    };
    value.matches(':').count() == 1
        && public_name_part(provider)
        && public_name_part(name)
        && ![provider, name].iter().any(|part| {
            part.split(['.', '_', '-']).any(|term| {
                matches!(
                    term,
                    "account"
                        | "binding"
                        | "credential"
                        | "credentials"
                        | "host"
                        | "key"
                        | "password"
                        | "path"
                        | "persona"
                        | "route"
                        | "secret"
                        | "token"
                        | "url"
                )
            })
        })
}

fn write_declarations(
    db: &Path,
    room_name: &str,
    principal: &str,
    capabilities: &[String],
    ttl_seconds: i64,
    remote: Option<&crate::coord_rooms::federation::RemoteAgent>,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, CoordError> {
    let conn = open_db(db, true)?;
    conn.execute("BEGIN IMMEDIATE", [])
        .map_err(|_| CoordError::Unavailable)?;
    let result = (|| {
        if let Some(remote) = remote {
            crate::coord_rooms::federation::authorize(&conn, remote)
                .map_err(|_| CoordError::Forbidden)?;
        }
        let room_id = room_id_for(&conn, room_name)?;
        let permissions = current_agent_permissions(&conn, &room_id, principal, policy)?;
        if !permissions.iter().any(|permission| permission == "receive") {
            return Err(CoordError::Forbidden);
        }
        // Check the grant before validating caller-controlled declarations.
        // Both authorization and replacement now share this transaction, so
        // validation cannot become an unauthorized oracle or race a revoke.
        if capabilities.len() > MAX_DECLARATIONS_PER_AGENT
            || !(1..=MAX_DECLARATION_TTL_SECONDS).contains(&ttl_seconds)
            || capabilities
                .iter()
                .any(|capability| !valid_capability(capability))
        {
            return Err(CoordError::Invalid);
        }
        let mut labels = capabilities.to_vec();
        labels.sort();
        labels.dedup();
        let asserted_at = now_ms();
        let valid_until = asserted_at + ttl_seconds * 1000;
        conn.execute(
            "DELETE FROM coord_capability_declarations
             WHERE room_id = ?1 AND agent_id = ?2",
            params![room_id, principal],
        )
        .map_err(|_| CoordError::Data)?;
        for capability in &labels {
            conn.execute(
                "INSERT INTO coord_capability_declarations
                 (room_id, agent_id, capability, asserted_at, valid_until)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![room_id, principal, capability, asserted_at, valid_until],
            )
            .map_err(|_| CoordError::Data)?;
        }
        Ok::<_, CoordError>(json!({
            "agent_id": principal,
            "count": labels.len(),
            "asserted_at": asserted_at,
            "valid_until": valid_until,
        }))
    })();
    match result {
        Ok(value) => {
            conn.execute("COMMIT", [])
                .map_err(|_| CoordError::Unavailable)?;
            Ok(value)
        }
        Err(error) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(error)
        }
    }
}

fn attention_event_id(attention_id: &str) -> String {
    // The event is an idempotent projection of one attention edge.  A stable
    // key lets a retry after a process interruption use INSERT OR IGNORE
    // without creating duplicate outbox work.
    let suffix = attention_id.strip_prefix("attn-").unwrap_or(attention_id);
    format!("evt-{suffix}")
}

struct ProjectedMessage {
    sequence: u64,
    envelope: Value,
    recipients: Vec<Recipient>,
    has_attention_manifest: bool,
}

enum ProjectionCommit {
    Advanced(u64),
    Conflict(u64),
}

enum GapAdvance {
    Advanced { frontier: u64, lost_last: u64 },
    Conflict(u64),
}

fn ensure_projection_baseline(db: &Path, room_id: &str, baseline: u64) -> Result<(), CoordError> {
    let baseline = i64::try_from(baseline).map_err(|_| CoordError::Data)?;
    let conn = open_db(db, true)?;
    conn.execute("BEGIN IMMEDIATE", [])
        .map_err(|_| CoordError::Unavailable)?;
    let result = conn
        .execute(
            "INSERT OR IGNORE INTO coord_message_attention_projection
             (room_id, last_sequence, updated_at) VALUES (?1, ?2, ?3)",
            params![room_id, baseline, now_ms()],
        )
        .map(|_| ());
    match result {
        Ok(()) => {
            conn.execute("COMMIT", [])
                .map_err(|_| CoordError::Unavailable)?;
            Ok(())
        }
        Err(_) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(CoordError::Data)
        }
    }
}

fn read_projection_frontier(db: &Path, room_id: &str) -> Result<u64, CoordError> {
    let conn = open_db(db, false)?;
    conn.query_row(
        "SELECT last_sequence FROM coord_message_attention_projection
         WHERE room_id = ?1",
        params![room_id],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map_err(|_| CoordError::Data)?
    .map(|sequence| sequence.max(0) as u64)
    .ok_or(CoordError::Data)
}

fn projection_sequence_was_lost(
    db: &Path,
    room_id: &str,
    sequence: u64,
) -> Result<bool, CoordError> {
    let conn = open_db(db, false)?;
    let mut statement = conn
        .prepare(
            "SELECT payload_json FROM coord_outbox
             WHERE event_type = 'coord.attention_projection_lost'",
        )
        .map_err(|_| CoordError::Data)?;
    let mut rows = statement.query([]).map_err(|_| CoordError::Data)?;
    while let Some(row) = rows.next().map_err(|_| CoordError::Data)? {
        let payload = row.get::<_, String>(0).map_err(|_| CoordError::Data)?;
        let payload: Value = serde_json::from_str(&payload).map_err(|_| CoordError::Data)?;
        let details = payload
            .get("details")
            .and_then(Value::as_object)
            .ok_or(CoordError::Data)?;
        let same_room = details.get("room_id").and_then(Value::as_str) == Some(room_id);
        let first = details
            .get("from_sequence")
            .and_then(Value::as_u64)
            .ok_or(CoordError::Data)?;
        let last = details
            .get("to_sequence")
            .and_then(Value::as_u64)
            .ok_or(CoordError::Data)?;
        if same_room && first <= sequence && sequence <= last {
            return Ok(true);
        }
    }
    Ok(false)
}

fn projection_loss_event_id(room_id: &str, first: u64, last: u64) -> String {
    let mut context = Context::new(&SHA256);
    context
        .update(format!("coord.attention_projection_lost\0{room_id}\0{first}\0{last}").as_bytes());
    let digest = context.finish();
    let suffix = digest
        .as_ref()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("evt-{suffix}")
}

fn advance_over_retention_gap(
    db: &Path,
    room_id: &str,
    expected_frontier: u64,
    retained_floor: u64,
) -> Result<GapAdvance, CoordError> {
    if retained_floor <= expected_frontier.saturating_add(1) {
        return Ok(GapAdvance::Conflict(expected_frontier));
    }
    let lost_first = expected_frontier.saturating_add(1);
    let lost_last = retained_floor.saturating_sub(1);
    let expected_i64 = i64::try_from(expected_frontier).map_err(|_| CoordError::Data)?;
    let lost_last_i64 = i64::try_from(lost_last).map_err(|_| CoordError::Data)?;
    let conn = open_db(db, true)?;
    conn.execute("BEGIN IMMEDIATE", [])
        .map_err(|_| CoordError::Unavailable)?;
    let result = (|| {
        let current = conn
            .query_row(
                "SELECT last_sequence
                 FROM coord_message_attention_projection WHERE room_id = ?1",
                params![room_id],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|_| CoordError::Data)?;
        if current != expected_i64 {
            return Ok(ProjectionCommit::Conflict(current.max(0) as u64));
        }
        let event_id = projection_loss_event_id(room_id, lost_first, lost_last);
        let timestamp = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| CoordError::Data)?;
        let payload = json!({
            "schema_version": crate::audit::SCHEMA_VERSION,
            "event_id": event_id.clone(),
            "ts": timestamp,
            "event": "coord.attention_projection_lost",
            "kind": "coord",
            "severity": "medium",
            "summary": "Coord attention projection lost to retention",
            "addon": "coord",
            "details": {
                "room_id": room_id,
                "from_sequence": lost_first,
                "to_sequence": lost_last,
            },
        });
        conn.execute(
            "INSERT OR IGNORE INTO coord_outbox
             (event_id, destination, event_type, payload_json, created_at)
             VALUES (?1, 'audit-jsonl', 'coord.attention_projection_lost', ?2, ?3)",
            params![
                event_id,
                serde_json::to_string(&payload).map_err(|_| CoordError::Data)?,
                now_ms(),
            ],
        )
        .map_err(|_| CoordError::Data)?;
        let changed = conn
            .execute(
                "UPDATE coord_message_attention_projection
                 SET last_sequence = ?1, updated_at = ?2
                 WHERE room_id = ?3 AND last_sequence = ?4",
                params![lost_last_i64, now_ms(), room_id, expected_i64],
            )
            .map_err(|_| CoordError::Data)?;
        if changed != 1 {
            return Err(CoordError::Data);
        }
        Ok(ProjectionCommit::Advanced(lost_last))
    })();
    match result {
        Ok(ProjectionCommit::Advanced(frontier)) => {
            conn.execute("COMMIT", [])
                .map_err(|_| CoordError::Unavailable)?;
            Ok(GapAdvance::Advanced {
                frontier,
                lost_last,
            })
        }
        Ok(ProjectionCommit::Conflict(frontier)) => {
            let _ = conn.execute("ROLLBACK", []);
            Ok(GapAdvance::Conflict(frontier))
        }
        Err(error) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(error)
        }
    }
}

fn project_attention_prefix(
    db: &Path,
    room_id: &str,
    expected_frontier: u64,
    messages: Vec<ProjectedMessage>,
) -> Result<ProjectionCommit, CoordError> {
    let Some(last_message) = messages.last() else {
        return Ok(ProjectionCommit::Advanced(expected_frontier));
    };
    let expected_i64 = i64::try_from(expected_frontier).map_err(|_| CoordError::Data)?;
    let last_sequence = last_message.sequence;
    let last_sequence_i64 = i64::try_from(last_sequence).map_err(|_| CoordError::Data)?;
    let conn = open_db(db, true)?;
    conn.execute("BEGIN IMMEDIATE", [])
        .map_err(|_| CoordError::Unavailable)?;
    let result = (|| {
        let current = conn
            .query_row(
                "SELECT last_sequence
                 FROM coord_message_attention_projection WHERE room_id = ?1",
                params![room_id],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|_| CoordError::Data)?;
        if current != expected_i64 {
            return Ok(ProjectionCommit::Conflict(current.max(0) as u64));
        }
        let mut expected = expected_frontier.saturating_add(1);
        for message in &messages {
            if message.sequence != expected {
                return Err(CoordError::Data);
            }
            let sequence_i64 = i64::try_from(message.sequence).map_err(|_| CoordError::Data)?;
            let msg_id = message.envelope.get("msg_id").and_then(Value::as_str);
            if message.has_attention_manifest && msg_id.is_none() {
                return Err(CoordError::Data);
            }
            let sent_at = message.envelope.get("sent_at").and_then(Value::as_i64);
            for recipient in &message.recipients {
                let msg_id = msg_id.ok_or(CoordError::Data)?;
                let sent_at = sent_at.ok_or(CoordError::Data)?;
                let existing = conn
                    .query_row(
                        "SELECT attention_id, room_id, revision_or_sequence,
                                membership_granted_at
                         FROM coord_attention_edges
                         WHERE recipient_agent_id = ?1 AND kind = 'message'
                           AND object_id = ?2 AND membership_granted_at = ?3",
                        params![recipient.agent_id, msg_id, recipient.membership_granted_at],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, i64>(2)?,
                                row.get::<_, i64>(3)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|_| CoordError::Data)?;
                if let Some((
                    existing_attention_id,
                    existing_room_id,
                    existing_sequence,
                    existing_generation,
                )) = existing
                {
                    if existing_attention_id != recipient.attention_id
                        || existing_room_id != room_id
                        || existing_sequence != sequence_i64
                        || existing_generation != recipient.membership_granted_at
                    {
                        return Err(CoordError::Data);
                    }
                    continue;
                }
                let attention_conflict = conn
                    .query_row(
                        "SELECT recipient_agent_id, room_id, object_id,
                                revision_or_sequence, membership_granted_at
                         FROM coord_attention_edges WHERE attention_id = ?1",
                        params![recipient.attention_id],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, i64>(3)?,
                                row.get::<_, i64>(4)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|_| CoordError::Data)?;
                if let Some((
                    existing_recipient,
                    existing_room,
                    existing_object,
                    existing_sequence,
                    existing_generation,
                )) = attention_conflict
                {
                    if existing_recipient != recipient.agent_id
                        || existing_room != room_id
                        || existing_object != msg_id
                        || existing_sequence != sequence_i64
                        || existing_generation != recipient.membership_granted_at
                    {
                        return Err(CoordError::Data);
                    }
                    continue;
                }
                conn.execute(
                    "INSERT OR IGNORE INTO coord_attention_feeds
                     (recipient_agent_id, last_sequence) VALUES (?1, 0)",
                    params![recipient.agent_id],
                )
                .map_err(|_| CoordError::Data)?;
                let feed_sequence = conn
                    .query_row(
                        "SELECT last_sequence + 1 FROM coord_attention_feeds
                         WHERE recipient_agent_id = ?1",
                        params![recipient.agent_id],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|_| CoordError::Data)?;
                conn.execute(
                    "UPDATE coord_attention_feeds SET last_sequence = ?1
                     WHERE recipient_agent_id = ?2",
                    params![feed_sequence, recipient.agent_id],
                )
                .map_err(|_| CoordError::Data)?;
                conn.execute(
                    "INSERT INTO coord_attention_edges
                     (recipient_agent_id, feed_sequence, attention_id, room_id, kind,
                      object_id, revision_or_sequence, membership_granted_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, 'message', ?5, ?6, ?7, ?8)",
                    params![
                        recipient.agent_id,
                        feed_sequence,
                        recipient.attention_id,
                        room_id,
                        msg_id,
                        sequence_i64,
                        recipient.membership_granted_at,
                        sent_at,
                    ],
                )
                .map_err(|_| CoordError::Data)?;
                let payload = json!({
                    "attention_id": recipient.attention_id,
                    "recipient_agent_id": recipient.agent_id,
                    "feed_sequence": feed_sequence,
                });
                conn.execute(
                    "INSERT OR IGNORE INTO coord_outbox
                     (event_id, destination, event_type, payload_json, created_at)
                     VALUES (?1, 'attention-nats', 'coord.attention_hint', ?2, ?3)",
                    params![
                        attention_event_id(&recipient.attention_id),
                        serde_json::to_string(&payload).map_err(|_| CoordError::Data)?,
                        now_ms(),
                    ],
                )
                .map_err(|_| CoordError::Data)?;
            }
            expected = expected.saturating_add(1);
        }
        let changed = conn
            .execute(
                "UPDATE coord_message_attention_projection
                 SET last_sequence = ?1, updated_at = ?2
                 WHERE room_id = ?3 AND last_sequence = ?4",
                params![last_sequence_i64, now_ms(), room_id, expected_i64],
            )
            .map_err(|_| CoordError::Data)?;
        if changed != 1 {
            return Err(CoordError::Data);
        }
        Ok(ProjectionCommit::Advanced(last_sequence))
    })();
    match result {
        Ok(ProjectionCommit::Advanced(sequence)) => {
            conn.execute("COMMIT", [])
                .map_err(|_| CoordError::Unavailable)?;
            Ok(ProjectionCommit::Advanced(sequence))
        }
        Ok(ProjectionCommit::Conflict(sequence)) => {
            let _ = conn.execute("ROLLBACK", []);
            Ok(ProjectionCommit::Conflict(sequence))
        }
        Err(error) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(error)
        }
    }
}

fn receive_room_generations(
    db: &Path,
    principal: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Vec<String>, CoordError> {
    let conn = open_db(db, false)?;
    let rooms = conn
        .prepare(
            "SELECT room_id FROM rooms WHERE room_id IN (
                SELECT room_id FROM memberships
                WHERE principal_kind='agent' AND principal_id=?1 AND revoked_at IS NULL
                UNION ALL SELECT room_id FROM coord_collaboration_grants
                WHERE agent_id=?1 AND revoked_at IS NULL
                UNION ALL SELECT room_id FROM coord_membership_grants
                WHERE agent_id=?1 AND revoked_at IS NULL
            ) ORDER BY room_id",
        )
        .map_err(|_| CoordError::Data)?
        .query_map([principal], |row| row.get::<_, String>(0))
        .map_err(|_| CoordError::Data)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CoordError::Data)?;
    let mut allowed = Vec::new();
    for room in rooms {
        if current_agent_permissions(&conn, &room, principal, policy)
            .is_ok_and(|p| p.iter().any(|p| p == "receive"))
        {
            allowed.push(room);
        }
    }
    Ok(allowed)
}

#[derive(Clone)]
struct Recipient {
    attention_id: String,
    agent_id: String,
    membership_granted_at: i64,
}

struct WaitCandidate {
    value: Value,
    headers: Option<async_nats::HeaderMap>,
}

fn filter_wait_candidates(
    candidates: Vec<WaitCandidate>,
    principal: &str,
    access: &RoomAccess,
    exclude_self: bool,
) -> Result<Vec<WaitCandidate>, CoordError> {
    let mut filtered = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if message_wakes_waiter(
            candidate.headers.as_ref(),
            &candidate.value,
            principal,
            access,
            exclude_self,
        )? {
            filtered.push(candidate);
        }
    }
    Ok(filtered)
}

async fn wait_cancelled(receiver: &mut tokio::sync::watch::Receiver<bool>) -> bool {
    if *receiver.borrow() {
        return true;
    }
    receiver.changed().await.is_err() || *receiver.borrow()
}

#[cfg(test)]
fn read_access(db: &Path, room_name: &str, principal: &str) -> Result<RoomAccess, CoordError> {
    read_access_as(db, room_name, "agent", principal, None)
}

fn read_access_as(
    db: &Path,
    room_name: &str,
    kind: &str,
    principal: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<RoomAccess, CoordError> {
    let conn = open_db(db, false)?;
    read_access_from(&conn, room_name, kind, principal, policy)
}

fn read_access_from(
    conn: &Connection,
    room_name: &str,
    kind: &str,
    principal: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<RoomAccess, CoordError> {
    let room = conn
        .query_row(
            "SELECT room_id, name FROM rooms WHERE name = ?1",
            params![room_name],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|_| CoordError::Data)?
        .ok_or(CoordError::NotFound)?;
    let room_id = room.0;
    let room_name = room.1;
    let members = room_members(conn, &room_id, policy)
        .map_err(|_| CoordError::Data)?
        .into_iter()
        .map(|member| Membership {
            principal_kind: member.participant.principal_kind,
            principal_id: member.participant.principal_id,
            receive_generations: member.receive_generations,
            permissions: member.participant.permissions,
        })
        .collect::<Vec<_>>();
    let member = members
        .iter()
        .find(|member| member.principal_kind == kind && member.principal_id == principal)
        .ok_or(CoordError::NotFound)?;
    let instance_id = conn
        .query_row("SELECT id FROM instance LIMIT 1", [], |row| row.get(0))
        .optional()
        .map_err(|_| CoordError::Data)?
        .ok_or(CoordError::Unavailable)?;
    let brief = crate::coord_rooms::brief::current(conn, &room_id).map_err(|_| CoordError::Data)?;
    Ok(RoomAccess {
        collaboration: crate::coord_rooms::collaboration::is_collaboration(conn, &room_id)
            .map_err(|_| CoordError::Data)?,
        room_id,
        room_name,
        permissions: member.permissions.clone(),
        members,
        instance_id,
        brief,
    })
}

fn room_stream(room_id: &str) -> String {
    format!("ROOM_{room_id}")
}

fn room_subject(room_id: &str) -> String {
    format!("rooms.{room_id}")
}

fn route_parts(request: Request<'_>) -> Option<(String, &'static str)> {
    let path = super::route(request);
    let mut parts = path.split('/');
    if parts.next() != Some("")
        || parts.next() != Some("api")
        || parts.next() != Some("coord")
        || parts.next() != Some("rooms")
    {
        return None;
    }
    let room = parts.next()?;
    let op = match parts.next()? {
        "join" => "join",
        "send" => "send",
        "messages" => "messages",
        "wait" => "wait",
        "members" => "members",
        "brief" => "brief",
        "state" => "state",
        "declarations" => "declarations",
        "work" => "work",
        "records" => "records",
        "signals" => "signals",
        _ => return None,
    };
    if parts.next().is_some() || room.is_empty() {
        return None;
    }
    let room = percent_encoding::percent_decode_str(room)
        .decode_utf8()
        .ok()?;
    Some((room.into_owned(), op))
}

fn attention_wait_route(request: Request<'_>) -> bool {
    super::route(request) == "/api/coord/attention/wait"
}

fn attention_object_route(request: Request<'_>) -> Option<String> {
    let mut parts = super::route(request).split('/');
    if parts.next() != Some("")
        || parts.next() != Some("api")
        || parts.next() != Some("coord")
        || parts.next() != Some("attention")
    {
        return None;
    }
    let attention_id = parts.next()?;
    if parts.next()? != "object" || parts.next().is_some() {
        return None;
    }
    let decoded = percent_encoding::percent_decode_str(attention_id)
        .decode_utf8()
        .ok()?
        .into_owned();
    valid_attention_id(&decoded).then_some(decoded)
}

pub(super) fn is_route(request: Request<'_>) -> bool {
    super::route(request).starts_with("/api/coord/")
}

pub(super) async fn respond(
    request: Request<'_>,
    context: Option<CoordContext<'_>>,
) -> Outcome<'static> {
    respond_payload(request, context, None).await
}

pub(super) async fn respond_with_body<B>(
    request: Request<'_>,
    context: Option<CoordContext<'_>>,
    body: RequestBody<'_, B>,
) -> Result<Outcome<'static>, B::Error>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    // Authentication has succeeded. Observe access checks and the body read
    // too, since the connection can close before publication starts.
    let mut progress = publication::Progress::start(request, context.as_ref());
    let outcome = read_and_respond(request, context, body, &mut progress).await;
    if outcome.is_ok() {
        progress.finish();
    }
    outcome
}

async fn read_and_respond<B>(
    request: Request<'_>,
    context: Option<CoordContext<'_>>,
    body: RequestBody<'_, B>,
    progress: &mut publication::Progress<'_>,
) -> Result<Outcome<'static>, B::Error>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let payload = if route_parts(request).is_some_and(|(_, op)| op == "send") {
        // Select the collaboration reader only for a currently authorized
        // member. Unrelated rooms retain their existing HTTP bound, and an
        // unknown caller cannot infer a room's type from a larger allowance.
        let collaboration = if let (Some(context), Some((room, _)), Some(name)) = (
            context.as_ref(),
            route_parts(request),
            agent(request.identity),
        ) {
            let client = context.client.with_runtime(context.runtime);
            match client.principal_id(name).await {
                Ok(id) => client
                    .access(&room, &id)
                    .await
                    .is_ok_and(|access| access.collaboration),
                Err(_) => false,
            }
        } else {
            false
        };
        let max_bytes = if collaboration {
            let limit = context
                .as_ref()
                .expect("authorized context")
                .client
                .collaboration_config
                .max_message_bytes;
            MAX_COORD_REQUEST_BYTES.max(if limit == 0 {
                crate::coord_rooms::COLLABORATION_MAX_ENVELOPE_BYTES
            } else {
                limit.saturating_mul(6).saturating_add(32 * 1024)
            })
        } else {
            MAX_COORD_REQUEST_BYTES
        };
        progress.reading();
        match read_capped_content(body, max_bytes).await? {
            CappedContent::TooLarge => {
                return Ok(response(
                    413,
                    json!({
                        "error":"request body too large",
                        "max_bytes":max_bytes,
                    }),
                ));
            }
            CappedContent::Decoded(content) => {
                let content = match content {
                    Ok(content) => content,
                    Err(error) => return Ok(super::declarations::content_error(error)),
                };
                Some(content)
            }
        }
    } else if matches!(
        super::route(request),
        "/api/coord/request-access" | "/api/coord/request-collaboration"
    ) || route_parts(request)
        .is_some_and(|(_, op)| matches!(op, "declarations" | "work" | "signals" | "records"))
    {
        let max_bytes = if route_parts(request).is_some_and(|(_, op)| op == "records") {
            crate::coord_rooms::records::MAX_REQUEST_BYTES
        } else if route_parts(request).is_some_and(|(_, op)| op == "signals") {
            crate::coord_rooms::signals::MAX_REQUEST_BYTES
        } else if route_parts(request).is_some_and(|(_, op)| op == "work") {
            crate::coord_rooms::work::MAX_REQUEST_BYTES
        } else {
            MAX_DECLARATION_REQUEST_BYTES
        };
        match read_capped_content(body, max_bytes).await? {
            CappedContent::TooLarge => {
                return Ok(response(
                    413,
                    json!({
                        "error":"request body too large",
                        "max_bytes":max_bytes,
                    }),
                ));
            }
            CappedContent::Decoded(content) => {
                let content = match content {
                    Ok(content) => content,
                    Err(error) => return Ok(super::declarations::content_error(error)),
                };
                Some(content)
            }
        }
    } else {
        None
    };
    progress.authorizing();
    Ok(respond_scoped(
        request,
        context,
        payload.as_deref().map(|value| value.as_slice()),
        progress,
    )
    .await)
}

enum CappedContent {
    TooLarge,
    Decoded(Result<zeroize::Zeroizing<Vec<u8>>, crate::http_content::ContentError>),
}

async fn read_capped_content<B>(
    body: RequestBody<'_, B>,
    max_bytes: usize,
) -> Result<CappedContent, B::Error>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let mut too_large = body
        .content_length
        .is_some_and(|length| length > max_bytes as u64);
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    while let Some(frame) = body.body.frame().await {
        let frame = frame?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if too_large {
            continue;
        }
        if raw.len().saturating_add(data.len()) > max_bytes {
            too_large = true;
            continue;
        }
        raw.extend_from_slice(&data);
    }
    if too_large {
        return Ok(CappedContent::TooLarge);
    }
    let decoded = crate::http_content::decode_prefix_with_size(
        &raw,
        body.content_encoding,
        max_bytes.saturating_add(1),
    );
    match decoded {
        Ok(decoded) if decoded.total_bytes > max_bytes => Ok(CappedContent::TooLarge),
        Ok(decoded) => Ok(CappedContent::Decoded(Ok(decoded.content))),
        Err(error) => Ok(CappedContent::Decoded(Err(error))),
    }
}

async fn respond_payload(
    request: Request<'_>,
    context: Option<CoordContext<'_>>,
    payload: Option<&[u8]>,
) -> Outcome<'static> {
    let mut progress = publication::Progress::start(request, context.as_ref());
    let outcome = respond_scoped(request, context, payload, &mut progress).await;
    progress.finish();
    outcome
}

async fn respond_scoped(
    request: Request<'_>,
    context: Option<CoordContext<'_>>,
    payload: Option<&[u8]>,
    progress: &mut publication::Progress<'_>,
) -> Outcome<'static> {
    let Some(context) = context else {
        return error_response(CoordError::Unavailable);
    };
    let Some(agent_name) = agent(request.identity) else {
        return response(403, json!({"error":"Could not identify agent"}));
    };
    let mut scoped = context.client.with_runtime(context.runtime);
    if let Some(run) = request.identity.run() {
        let root = context.runtime.and_then(|state| {
            state.read().ok().and_then(|runtime| {
                runtime
                    .policy
                    .as_ref()
                    .and_then(|policy| policy.identity_root().map(Path::to_path_buf))
            })
        });
        let Some(root) = root else {
            return error_response(CoordError::Unavailable);
        };
        scoped.request_run = Some(Arc::new(SourceRun::Local {
            run: run.clone(),
            root,
        }));
    }
    if let Err(error) = scoped.bound_current() {
        return error_response(error);
    }
    let context = CoordContext {
        source: context.source,
        attempt_id: context.attempt_id,
        client: &scoped,
        cancellation: context.cancellation,
        runtime: context.runtime,
    };
    if matches!(
        super::route(request),
        "/api/coord/request-access" | "/api/coord/request-collaboration"
    ) {
        let collaboration = super::route(request) == "/api/coord/request-collaboration";
        if request.method != "POST" {
            return response(
                405,
                json!({"error":"Method Not Allowed","allowed":["POST"]}),
            );
        }
        if query_parameter(request.path_and_query, "home") != Ok(None) {
            return response(
                400,
                json!({"error":"delegated room requests are local to this SafeYolo"}),
            );
        }
        let (Some(state), Some(run), Some(payload)) =
            (context.runtime, request.identity.run(), payload)
        else {
            return response(
                403,
                json!({"error":"trusted current-run ingress and a request body required"}),
            );
        };
        let outcome = match crate::approvals::pending::coord::request(
            state,
            run,
            payload,
            collaboration,
        )
        .await
        {
            Ok(view) => {
                let mut outcome = response(
                    200,
                    json!({
                        "approval_id":view["approval_id"], "request_id":view["request_id"],
                        "status":view["status"], "retry":view["retry"],
                        "room_name":view["action"]["room_name"],
                    }),
                );
                outcome.audit = Some(AuditIntent {
                    kind: AuditKind::CoordAccessRequested,
                    event: "coord.access_requested",
                    severity: "high",
                    addon: "agent-api",
                    summary: if collaboration {
                        "Worker requested a new collaboration room"
                    } else {
                        "Worker requested access to an existing Coord room"
                    }
                    .into(),
                    agent: Some(run.agent.clone()),
                    request_id: Some(request.request_id.into()),
                    host: None,
                    details: json!({"approval_id":view["approval_id"],"authority_digest":view["authority_digest"]}),
                    approval: Some(super::AuditApproval {
                        required: view["status"] == "pending",
                        approval_type: crate::audit::ApprovalType::CoordRoom,
                        key: view["approval_id"].as_str().unwrap_or("").into(),
                        target: view["action"]["room_name"].as_str().unwrap_or("").into(),
                        scope_hint: json!({"room_id":view["action"]["room_id"],"permissions":view["action"]["permissions"],"run":run}),
                    }),
                });
                outcome
            }
            Err(error) => response(400, json!({"error":error.to_string()})),
        };
        return match scoped.bound_current() {
            Ok(()) => outcome,
            Err(error) => error_response(error),
        };
    }
    let principal = match context.client.principal_id(agent_name).await {
        Ok(principal) => principal,
        Err(_) => return response(403, json!({"error":"Could not identify registered agent"})),
    };
    match query_parameter(request.path_and_query, "home") {
        Ok(Some(home)) => {
            return federation::forward(request, &context, payload, agent_name, &principal, &home)
                .await;
        }
        Err(()) => return response(400, json!({"error":"invalid home"})),
        Ok(None) => {}
    }
    let outcome = respond_as(request, context, payload, &principal, agent_name, progress).await;
    match scoped.bound_current() {
        Ok(()) => outcome,
        Err(error) => error_response(error),
    }
}

async fn respond_as(
    request: Request<'_>,
    context: CoordContext<'_>,
    payload: Option<&[u8]>,
    principal: &str,
    agent_name: &str,
    progress: &mut publication::Progress<'_>,
) -> Outcome<'static> {
    if let Ok(Some(selected)) = query_parameter(request.path_and_query, "instance_id") {
        let actual = std::fs::read_to_string(context.client.owner.data_dir.join("instance_id"));
        if actual
            .as_ref()
            .map(|actual| actual.trim() != selected)
            .unwrap_or(true)
        {
            return response(
                409,
                json!({"error":"attention position belongs to another owning instance"}),
            );
        }
    }
    if attention_wait_route(request) {
        if request.method != "GET" {
            return response(
                405,
                json!({"error":"Method Not Allowed", "allowed":["GET"]}),
            );
        }
        let since = match query_u64(request.path_and_query, "since", 0, 0, i64::MAX as u64) {
            Ok(value) => value,
            Err(()) => return response(400, json!({"error":"invalid since"})),
        };
        let limit = match query_u64(request.path_and_query, "limit", 1, 1, i64::MAX as u64) {
            Ok(value) => value.min(MAX_PAGE as u64) as usize,
            Err(()) => return response(400, json!({"error":"invalid limit"})),
        };
        let timeout = match query_f64(request.path_and_query, "timeout", 30.0) {
            Ok(value) => bounded_timeout_seconds(value),
            Err(()) => return response(400, json!({"error":"invalid timeout"})),
        };
        return match context
            .client
            .wait_attention(
                principal,
                since,
                limit,
                timeout,
                context.cancellation.clone(),
                context.runtime,
            )
            .await
        {
            Ok(page) => response(
                200,
                json!({
                    "edges": page.edges.into_iter().map(|edge| json!({
                        "attention_id": edge.attention_id,
                        "room_id": edge.room_id,
                        "kind": edge.kind,
                        "object_id": edge.object_id,
                        "revision_or_sequence": edge.revision_or_sequence,
                    })).collect::<Vec<_>>(),
                    "next_cursor": page.next_cursor,
                    "instance_id":std::fs::read_to_string(context.client.owner.data_dir.join("instance_id")).ok().map(|id|id.trim().to_owned()),
                }),
            ),
            Err(error) => error_response(error),
        };
    }
    if let Some(attention_id) = attention_object_route(request) {
        if request.method != "GET" {
            return response(
                405,
                json!({"error":"Method Not Allowed", "allowed":["GET"]}),
            );
        }
        return match context
            .client
            .attention_object(principal, &attention_id, context.runtime)
            .await
        {
            Ok(value) => response(200, value),
            Err(error) => error_response(error),
        };
    }
    let Some((room_name, operation)) = route_parts(request) else {
        return response(
            404,
            json!({"error":"coord resource not found or not accessible"}),
        );
    };
    let access = match context.client.access(&room_name, principal).await {
        Ok(access) => access,
        Err(error) => return error_response(error),
    };
    match operation {
        "work" => {
            work::respond(
                request,
                context.client,
                &room_name,
                principal,
                payload,
                context.runtime,
            )
            .await
        }
        "signals" => {
            signals::respond(request, context.client, &room_name, principal, payload).await
        }
        "records" => {
            records::respond(request, context.client, &room_name, principal, payload).await
        }
        "join" => {
            if request.method != "POST" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["POST"]}),
                );
            }
            let state = if access.permissions.iter().any(|p| p == "receive") {
                match context
                    .client
                    .room_state(&room_name, principal, &access, context.runtime)
                    .await
                {
                    Ok(state) => state,
                    Err(error) => return error_response(error),
                }
            } else {
                Value::Null
            };
            response(
                200,
                json!({
                    "room_id": access.room_id,
                    "room_name": access.room_name,
                    "permissions": access.permissions,
                    "history_visibility":"retained",
                    "brief": if access.permissions.iter().any(|p| p == "receive") { access.brief.clone() } else { Value::Null },
                    "state": state,
                }),
            )
        }
        "send" => {
            if request.method != "POST" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["POST"]}),
                );
            }
            if !access
                .permissions
                .iter()
                .any(|permission| permission == "send")
            {
                return response(403, json!({"error":"permission 'send' denied"}));
            }
            let Some(payload) = payload else {
                return response(400, json!({"error":"body required (non-empty string)"}));
            };
            send(
                context.client,
                request,
                progress,
                &room_name,
                Sender::Agent {
                    id: principal,
                    name: agent_name,
                },
                payload,
            )
            .await
        }
        "messages" => {
            if request.method != "GET" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["GET"]}),
                );
            }
            if !access
                .permissions
                .iter()
                .any(|permission| permission == "receive")
            {
                return response(403, json!({"error":"permission 'receive' denied"}));
            }
            let since = match query_u64(request.path_and_query, "since", 0, 0, i64::MAX as u64) {
                Ok(value) => value,
                Err(()) => return response(400, json!({"error":"invalid since"})),
            };
            let limit = match query_u64(request.path_and_query, "limit", 50, 1, i64::MAX as u64) {
                Ok(value) => value.min(MAX_PAGE as u64) as usize,
                Err(()) => return response(400, json!({"error":"invalid limit"})),
            };
            read_messages(
                context.client,
                &room_name,
                access,
                Sender::Agent {
                    id: principal,
                    name: agent_name,
                },
                since,
                limit,
            )
            .await
        }
        "wait" => {
            if request.method != "GET" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["GET"]}),
                );
            }
            if !access
                .permissions
                .iter()
                .any(|permission| permission == "receive")
            {
                return response(403, json!({"error":"permission 'receive' denied"}));
            }
            let since = match query_u64(request.path_and_query, "since", 0, 0, i64::MAX as u64) {
                Ok(value) => value,
                Err(()) => return response(400, json!({"error":"invalid since"})),
            };
            let limit = match query_u64(request.path_and_query, "limit", 1, 1, i64::MAX as u64) {
                Ok(value) => value.min(MAX_PAGE as u64) as usize,
                Err(()) => return response(400, json!({"error":"invalid limit"})),
            };
            let timeout = match query_f64(request.path_and_query, "timeout", 30.0) {
                Ok(value) => bounded_timeout_seconds(value),
                Err(()) => return response(400, json!({"error":"invalid timeout"})),
            };
            let include_self = match query_bool(request.path_and_query, "include_self", false) {
                Ok(value) => value,
                Err(()) => return response(400, json!({"error":"invalid include_self"})),
            };
            wait_room(
                &context,
                &room_name,
                principal,
                since,
                limit,
                timeout,
                !include_self,
            )
            .await
        }
        "brief" => {
            if request.method != "GET" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["GET"]}),
                );
            }
            if !access
                .permissions
                .iter()
                .any(|permission| permission == "receive")
            {
                return response(403, json!({"error":"permission 'receive' denied"}));
            }
            response(200, access.brief.clone())
        }
        "state" => {
            if request.method != "GET" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["GET"]}),
                );
            }
            if !access
                .permissions
                .iter()
                .any(|permission| permission == "receive")
            {
                return response(403, json!({"error":"permission 'receive' denied"}));
            }
            match context
                .client
                .room_state(&room_name, principal, &access, context.runtime)
                .await
            {
                Ok(state) => response(200, state),
                Err(error) => error_response(error),
            }
        }
        "declarations" => {
            if request.method != "POST" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["POST"]}),
                );
            }
            let Some(payload) = payload else {
                return response(400, json!({"error":"body required"}));
            };
            let Ok(document) = serde_json::from_slice::<Value>(payload) else {
                return response(400, json!({"error":"invalid JSON body"}));
            };
            let Some(object) = document.as_object() else {
                return response(400, json!({"error":"JSON body must be an object"}));
            };
            let Some(capabilities) = object.get("capabilities").and_then(Value::as_array) else {
                return response(400, json!({"error":"capabilities must be a list"}));
            };
            let capabilities = capabilities
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if capabilities.len() != object["capabilities"].as_array().map_or(0, Vec::len) {
                return response(400, json!({"error":"capabilities must contain strings"}));
            }
            let Some(ttl) = object.get("ttl_seconds").and_then(Value::as_i64) else {
                return response(400, json!({"error":"ttl_seconds must be an integer"}));
            };
            match context
                .client
                .write_declarations(&room_name, principal, &capabilities, ttl)
                .await
            {
                Ok(result) => response(200, result),
                Err(error) => error_response(error),
            }
        }
        "members" => {
            if request.method != "GET" {
                return response(
                    405,
                    json!({"error":"Method Not Allowed", "allowed":["GET"]}),
                );
            }
            // `access` has already enforced active membership, so the roster
            // cannot become a room-existence oracle. Deduplicate generations
            // exactly as the retained coord API does.
            let mut unique = Vec::new();
            for member in access.members {
                if !unique.iter().any(|existing: &Membership| {
                    existing.principal_kind == member.principal_kind
                        && existing.principal_id == member.principal_id
                }) {
                    unique.push(member);
                }
            }
            let agent_ids = unique
                .iter()
                .filter(|member| member.principal_kind == "agent")
                .map(|member| member.principal_id.clone())
                .collect::<Vec<_>>();
            let display_names = context.client.display_names(&agent_ids).await;
            let origin_instance_id = access.instance_id.clone();
            let members = unique
                .into_iter()
                .map(|member| {
                    if member.principal_kind == "agent" {
                        let agent_name = display_names.get(&member.principal_id);
                        json!({
                            "principal_kind":"agent",
                            "agent_id":member.principal_id,
                            "agent_name":agent_name,
                            "origin_instance_id":origin_instance_id,
                        })
                    } else {
                        json!({"principal_kind":member.principal_kind})
                    }
                })
                .collect::<Vec<_>>();
            response(200, json!({"members":members}))
        }
        _ => unreachable!(),
    }
}

fn error_response(error: CoordError) -> Outcome<'static> {
    match error {
        CoordError::NotFound => response(404, json!({"error":"room not found or not accessible"})),
        CoordError::Forbidden => response(403, json!({"error":"coordination permission denied"})),
        CoordError::ObservationRequired => response(
            403,
            json!({"error":"operational reference requires a current support observation grant for this instance and durable target; material signals also require the selected signal_rooms disclosure. Ask the operator to inspect or preview the grant."}),
        ),
        CoordError::Invalid => response(400, json!({"error":"invalid coordination request"})),
        CoordError::Unavailable => {
            let mut outcome = response(503, json!({"error":"coordination substrate unavailable"}));
            outcome.failure = Some(super::Failure::CoordUnavailable);
            outcome
        }
        CoordError::Data => response(500, json!({"error":"coordination state unavailable"})),
        CoordError::Cancelled => response(503, json!({"error":"coordination wait cancelled"})),
    }
}

async fn publish_unknown_response(client: &CoordClient, request: Request<'_>) -> Outcome<'static> {
    let mut outcome = response(
        503,
        json!({
            "error":"message acceptance outcome unknown; inspect retained room history before retrying",
            "send_outcome":"unknown",
        }),
    );
    outcome.audit = Some(AuditIntent {
        kind: AuditKind::CoordPublishOutcomeUnknown,
        event: "coord.publish_outcome_unknown",
        severity: "high",
        addon: "agent-api",
        summary: "Coordination publish acceptance outcome is unknown".to_owned(),
        agent: agent(request.identity).map(str::to_owned),
        request_id: Some(request.request_id.to_owned()),
        host: Some(super::API_HOST.to_owned()),
        details: json!({
            "method": request.method,
            "path": super::path_no_query(request),
            "send_outcome": "unknown",
        }),
        approval: None,
    });
    // An ambiguous publish has no cross-store completion claim. Retain its
    // metadata through the same outbox, never through a direct JSONL fallback.
    let event_id = format!("evt-{}", uuid::Uuid::new_v4().simple());
    let mut event = outcome
        .audit
        .as_ref()
        .expect("publish audit intent")
        .to_event();
    event.event_id = Some(event_id.clone());
    let db = client.owner.data_dir.join("v0.db");
    let staged =
        tokio::task::spawn_blocking(move || {
            let payload = event
                .encode_at(OffsetDateTime::now_utc())
                .map_err(|_| CoordError::Data)?;
            open_db(&db, true)?.execute(
            "INSERT INTO coord_outbox(event_id,destination,event_type,payload_json,created_at)
             VALUES(?1,'audit-jsonl','coord.publish_outcome_unknown',?2,?3)",
            params![event_id,payload,now_ms()],
        ).map_err(|_| CoordError::Data)?;
            Ok::<_, CoordError>(())
        })
        .await;
    if !matches!(staged, Ok(Ok(()))) {
        eprintln!(
            "Coord unknown publish audit could not be staged; message acceptance remains unknown"
        );
    }
    outcome.audit_owned = true;
    outcome
}

pub(super) fn query_parameter(path_and_query: &str, wanted: &str) -> Result<Option<String>, ()> {
    let Some(query) = path_and_query.split_once('?').map(|(_, query)| query) else {
        return Ok(None);
    };
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = part.split_once('=').unwrap_or((part, ""));
        let key = percent_encoding::percent_decode_str(raw_key)
            .decode_utf8()
            .map_err(|_| ())?;
        if key == wanted {
            let value = percent_encoding::percent_decode_str(raw_value)
                .decode_utf8()
                .map_err(|_| ())?;
            return Ok(Some(value.into_owned()));
        }
    }
    Ok(None)
}

fn query_u64(
    path_and_query: &str,
    wanted: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, ()> {
    let Some(raw) = query_parameter(path_and_query, wanted)? else {
        return Ok(default);
    };
    if raw.is_empty() {
        return Ok(default);
    }
    let value = raw.parse::<u64>().map_err(|_| ())?;
    (minimum..=maximum)
        .contains(&value)
        .then_some(value)
        .ok_or(())
}

fn query_f64(path_and_query: &str, wanted: &str, default: f64) -> Result<f64, ()> {
    let Some(raw) = query_parameter(path_and_query, wanted)? else {
        return Ok(default);
    };
    if raw.is_empty() {
        return Ok(default);
    }
    raw.parse::<f64>().map_err(|_| ())
}

// `query_f64` accepts NaN. This max/min order normalizes it to 0.1, while
// `f64::clamp` would preserve it until `Duration::from_secs_f64` panics.
#[allow(clippy::manual_clamp)]
fn bounded_timeout_seconds(value: f64) -> f64 {
    value.max(0.1).min(300.0)
}

fn query_bool(path_and_query: &str, wanted: &str, default: bool) -> Result<bool, ()> {
    let Some(raw) = query_parameter(path_and_query, wanted)? else {
        return Ok(default);
    };
    if raw.is_empty() {
        return Ok(default);
    }
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Ok(false),
    }
}

// Only the local operator CLI can select Operator. Agent API dispatch always
// constructs Agent from its reconciled listener; payload fields cannot select it.
#[derive(Clone, Copy)]
enum Sender<'a> {
    /// Host-scheduled output is data, never a human operator direction.
    Job {
        name: &'a str,
    },
    Agent {
        id: &'a str,
        name: &'a str,
    },
    Direction {
        id: &'a str,
        name: &'a str,
        caller: &'a crate::peer_support::Caller,
        input: &'a crate::peer_support::Request,
        revision: &'a str,
    },
    Operator,
}

/// Host-local access to the existing room store and publication owner. This
/// client is never constructed by the agent routes or exposed as an API route.
pub struct OperatorCoord {
    client: CoordClient,
}

/// A stable publication identity from the existing Coord owner. Only the
/// local operator can prepare or reconcile it; no agent API accepts this type.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedMessage {
    pub room_id: String,
    pub since_sequence: u64,
    pub envelope: Value,
    pub attention_manifest: Value,
}

#[derive(Debug)]
pub struct OperatorCoordError {
    pub unavailable: bool,
    pub unknown: bool,
    detail: String,
}

impl OperatorCoordError {
    pub fn display_error(detail: String) -> Self {
        Self {
            unavailable: false,
            unknown: false,
            detail,
        }
    }
}
impl std::fmt::Display for OperatorCoordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}
impl std::error::Error for OperatorCoordError {}

fn operator_result(outcome: Outcome<'_>) -> Result<Value, OperatorCoordError> {
    let super::ResponseBody::Json(value) = &outcome.response.body else {
        return Err(OperatorCoordError {
            unavailable: false,
            unknown: false,
            detail: "Coord returned no JSON".into(),
        });
    };
    if outcome.response.status == 200 {
        return Ok(value.clone());
    }
    let unknown = value["send_outcome"] == "unknown";
    Err(OperatorCoordError {
        unavailable: outcome.response.status == 503 && !unknown,
        unknown,
        detail: if unknown {
            "message acceptance is UNKNOWN: JetStream may have accepted it. No automatic resend was made. Inspect retained room history before deciding whether to send again.".into()
        } else {
            value["error"]
                .as_str()
                .unwrap_or("Coord operation failed")
                .into()
        },
    })
}

pub(crate) async fn operator_state(
    state: &crate::RuntimeState,
    room: &str,
) -> Result<Value, OperatorCoordError> {
    let client = state
        .read()
        .map_err(|_| OperatorCoordError::display_error("runtime is unavailable".into()))?
        .coord
        .clone();
    match inventory::room_state(&client, room, "operator", "operator", Some(state)).await {
        Ok(value) => Ok(value),
        Err(error) => operator_result(error_response(error)),
    }
}

pub(crate) async fn operator_task_members(
    state: &crate::RuntimeState,
    room: &str,
) -> Result<Vec<(String, String)>, crate::Error> {
    let operator = OperatorCoord::from_runtime(state)?;
    let client = operator.client.with_runtime(Some(state));
    let access = client
        .sender_access(room, Sender::Operator)
        .await
        .map_err(|_| "Coord room is unavailable")?;
    if !access
        .permissions
        .iter()
        .any(|permission| permission == "receive")
    {
        return Err("Coord room receive permission is required".into());
    }
    let ids = access
        .members
        .into_iter()
        .filter(|member| {
            member.principal_kind == "agent"
                && ["send", "receive"].iter().all(|required| {
                    member
                        .permissions
                        .iter()
                        .any(|permission| permission == required)
                })
        })
        .map(|member| member.principal_id)
        .collect::<Vec<_>>();
    let policy = client
        .current_policy()
        .map_err(|_| "Coord policy is unavailable")?;
    let mut members = inventory::configured_agents(policy.as_deref(), &ids)
        .into_iter()
        .map(|(id, configured)| (id, configured.name))
        .collect::<Vec<_>>();
    members.sort_by(|(left_id, left_name), (right_id, right_name)| {
        left_name
            .cmp(right_name)
            .then_with(|| left_id.cmp(right_id))
    });
    Ok(members)
}

impl OperatorCoord {
    pub(crate) fn from_runtime(state: &crate::RuntimeState) -> Result<Self, crate::Error> {
        let client = state
            .read()
            .map_err(|_| "Coord is unavailable.")?
            .coord
            .as_ref()
            .clone();
        Ok(Self { client })
    }

    pub async fn send_job_result(
        &self,
        room: &str,
        name: &str,
        body: &str,
    ) -> Result<Value, OperatorCoordError> {
        let payload = json!({"body":body,"notify":"room","declared_content_type":"text/plain"});
        operator_result(
            send(
                &self.client,
                local_operator_request(),
                &mut publication::Progress::unobserved(),
                room,
                Sender::Job { name },
                payload.to_string().as_bytes(),
            )
            .await,
        )
    }
    pub fn open(config: &Path) -> Result<Self, crate::Error> {
        let config = crate::native_config::read(config)?;
        Ok(Self {
            client: CoordClient::new(
                config.policy_file.clone(),
                config.data_dir.map(|dir| dir.join("coord")),
            )
            .with_instance_root(config.native_config_dir.as_deref())
            .with_collaboration_config(config.collaboration.clone()),
        })
    }

    /// Select a bounded retained tail without replaying the room transcript.
    /// The subsequent message read checks the current room grant again.
    pub async fn history_end(&self, room: &str) -> Result<u64, crate::Error> {
        Ok(self.history_bounds(room).await?.1)
    }

    pub(crate) async fn history_bounds(&self, room: &str) -> Result<(u64, u64), crate::Error> {
        let access = self
            .client
            .sender_access(room, Sender::Operator)
            .await
            .map_err(|_| "room not found or current receive authorization unavailable")?;
        if !access.permissions.iter().any(|p| p == "receive") {
            return Err("coordination receive permission denied".into());
        }
        let connection = self
            .client
            .client()
            .await
            .map_err(|_| "coordination substrate unavailable")?;
        let mut stream = jetstream::new(connection)
            .get_stream(room_stream(&access.room_id))
            .await?;
        let state = &stream.info().await?.state;
        Ok((state.first_sequence, state.last_sequence))
    }

    pub async fn send(
        &self,
        room: &str,
        body: &str,
        content_type: &str,
        notify: Value,
    ) -> Result<Value, OperatorCoordError> {
        let payload =
            json!({"body":body,"notify":notify,"declared_content_type":content_type}).to_string();
        operator_result(
            send(
                &self.client,
                Request {
                    method: "POST",
                    path_and_query: "/local/operator/coord/send",
                    authorization: None,
                    identity: crate::network_guard::Identity::Unavailable,
                    client_ip: None,
                    request_id: "local-operator",
                },
                &mut publication::Progress::unobserved(),
                room,
                Sender::Operator,
                payload.as_bytes(),
            )
            .await,
        )
    }

    pub async fn prepare(
        &self,
        room: &str,
        body: &str,
        content_type: &str,
        notify: Value,
    ) -> Result<PreparedMessage, crate::Error> {
        let payload =
            json!({"body":body,"notify":notify,"declared_content_type":content_type}).to_string();
        let result = operator_result(
            prepare_send(&self.client, room, Sender::Operator, payload.as_bytes()).await,
        )?;
        Ok(serde_json::from_value(result["prepared"].clone())?)
    }

    /// Adopted host rules retain durable recipients. Resolve their current names
    /// for the ordinary send API, then verify that preparation selected those IDs.
    pub async fn prepare_for_agent_ids(
        &self,
        room: &str,
        body: &str,
        content_type: &str,
        agent_ids: &[String],
    ) -> Result<PreparedMessage, crate::Error> {
        let names = self.client.display_names(agent_ids).await;
        let names = agent_ids
            .iter()
            .map(|id| {
                names
                    .get(id)
                    .cloned()
                    .ok_or("notification recipient is unavailable")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let prepared = self.prepare(room, body, content_type, json!(names)).await?;
        let manifest = parse_attention_manifest(
            Some(&prepared.attention_manifest.to_string()),
            prepared.envelope["msg_id"]
                .as_str()
                .ok_or("prepared message identity missing")?,
        )
        .map_err(|_| "invalid prepared notification recipients")?
        .ok_or("prepared notification recipients missing")?;
        let selected = manifest
            .recipients
            .iter()
            .map(|r| r.agent_id.as_str())
            .collect::<HashSet<_>>();
        let requested = agent_ids.iter().map(String::as_str).collect::<HashSet<_>>();
        if selected != requested {
            return Err("notification recipient identity changed during preparation".into());
        }
        Ok(prepared)
    }

    pub async fn publish_prepared(
        &self,
        room: &str,
        prepared: &PreparedMessage,
    ) -> Result<Value, OperatorCoordError> {
        operator_result(
            publish_prepared(
                &self.client,
                local_operator_request(),
                room,
                Sender::Operator,
                prepared,
                &mut publication::Progress::unobserved(),
            )
            .await,
        )
    }

    pub async fn find_prepared(
        &self,
        room: &str,
        prepared: &PreparedMessage,
    ) -> Result<Option<u64>, crate::Error> {
        let access = self
            .client
            .sender_access(room, Sender::Operator)
            .await
            .map_err(|_| "cannot authorize Dispatch reconciliation")?;
        validate_prepared(&access, Sender::Operator, prepared)
            .map_err(|_| "prepared Dispatch message is not a canonical local operator message")?;
        if !access.permissions.iter().any(|p| p == "receive") {
            return Err("permission 'receive' denied for Dispatch reconciliation".into());
        }
        let connection = self
            .client
            .client()
            .await
            .map_err(|_| "coordination substrate unavailable")?;
        let mut stream = jetstream::new(connection)
            .get_stream(room_stream(&access.room_id))
            .await?;
        let info = stream.cached_info();
        let first = info.state.first_sequence;
        let last = info.state.last_sequence;
        let Some(next) = prepared.since_sequence.checked_add(1) else {
            return Err("prepared Dispatch sequence cannot advance".into());
        };
        // A missing retained message is unknown, never permission to resend.
        let mut sequences = next.max(first)..=last;
        let found = {
            let stream = &stream;
            let fetch = |sequence| async move {
                stream.get_raw_message(sequence).await
                    .map(|raw| (sequence, raw))
                    .map_err(|_| "Dispatch reconciliation is unavailable; delivery remains unknown and was not resent")
            };
            // Only a gap needs overlapping reads. Inspect the first sequence
            // alone; retain ascending order for errors, conflicts and matches.
            let first = futures_util::stream::iter(sequences.next()).then(fetch);
            let remaining = futures_util::stream::iter(sequences).map(fetch).buffered(8);
            let reads = first.chain(remaining);
            futures_util::pin_mut!(reads);
            let mut found = None;
            while let Some(read) = reads.next().await {
                let (sequence, raw) = read?;
                let envelope: Value = serde_json::from_slice(&raw.payload)?;
                if envelope["msg_id"] == prepared.envelope["msg_id"] {
                    if envelope != prepared.envelope
                        || raw
                            .headers
                            .get_last("SafeYolo-Coord-Attention")
                            .is_none_or(|header| {
                                serde_json::from_str::<Value>(header.as_str()).ok().as_ref()
                                    != Some(&prepared.attention_manifest)
                            })
                    {
                        return Err(
                            "prepared Dispatch message conflicts with retained history".into()
                        );
                    }
                    found = Some(sequence);
                    break;
                }
            }
            found
        };
        if let Some(sequence) = found {
            self.client.project_room_through(&access.room_id, &mut stream, sequence).await.map_err(|_| "Dispatch publication is retained but attention reconciliation is unavailable")?;
        }
        Ok(found)
    }

    pub async fn authorize_prepared(
        &self,
        room: &str,
        prepared: &PreparedMessage,
    ) -> Result<(), crate::Error> {
        let access = self
            .client
            .sender_access(room, Sender::Operator)
            .await
            .map_err(|_| "cannot authorize Dispatch request")?;
        validate_prepared(&access, Sender::Operator, prepared)
            .map_err(|_| "prepared Dispatch message is not a canonical local operator message")?;
        if !access.permissions.iter().any(|p| p == "send") {
            return Err("permission 'send' denied for Dispatch request".into());
        }
        Ok(())
    }

    pub async fn require_send_receive(&self, room: &str) -> Result<(), OperatorCoordError> {
        let access = self.client.sender_access(room, Sender::Operator).await
            .map_err(|error| OperatorCoordError {
                unavailable: matches!(error, CoordError::Unavailable),
                unknown: false,
                detail: "configured Coord room is unavailable; create it and grant operator send+receive".into(),
            })?;
        if !["send", "receive"]
            .iter()
            .all(|p| access.permissions.iter().any(|v| v == *p))
        {
            return Err(OperatorCoordError::display_error(
                "local Coord operator requires send+receive".into(),
            ));
        }
        Ok(())
    }

    pub async fn read(
        &self,
        room: &str,
        since: u64,
        limit: usize,
        wait: bool,
        cancellation: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Value, OperatorCoordError> {
        let access = self
            .client
            .sender_access(room, Sender::Operator)
            .await
            .map_err(|error| OperatorCoordError {
                unavailable: matches!(error, CoordError::Unavailable),
                unknown: false,
                detail: match error {
                    CoordError::NotFound => "room not found or not accessible",
                    CoordError::Forbidden => "coordination permission denied",
                    CoordError::Unavailable => "coordination substrate unavailable",
                    _ => "coordination state unavailable",
                }
                .into(),
            })?;
        if !access.permissions.iter().any(|p| p == "receive") {
            return operator_result(error_response(CoordError::Forbidden));
        }
        operator_result(
            read_messages_with_timeout(
                &self.client,
                room,
                access,
                Sender::Operator,
                since,
                limit,
                if wait {
                    Duration::from_secs(30)
                } else {
                    Duration::from_millis(500)
                },
                false,
                wait,
                cancellation,
            )
            .await,
        )
    }

    pub async fn shutdown(&self) {
        self.client.shutdown().await;
    }
}

fn local_operator_request() -> Request<'static> {
    Request {
        method: "POST",
        path_and_query: "/local/operator/coord/send",
        authorization: None,
        identity: crate::network_guard::Identity::Unavailable,
        client_ip: None,
        request_id: "local-operator",
    }
}

async fn send(
    client: &CoordClient,
    request: Request<'_>,
    progress: &mut publication::Progress<'_>,
    room_name: &str,
    sender: Sender<'_>,
    payload: &[u8],
) -> Outcome<'static> {
    progress.preparing();
    let outcome = prepare_send(client, room_name, sender, payload).await;
    if outcome.response.status != 200 {
        return outcome;
    }
    let super::ResponseBody::Json(value) = &outcome.response.body else {
        return error_response(CoordError::Data);
    };
    let Ok(prepared) = serde_json::from_value::<PreparedMessage>(value["prepared"].clone()) else {
        return error_response(CoordError::Data);
    };
    progress.prepared(&prepared);
    publish_prepared(client, request, room_name, sender, &prepared, progress).await
}

fn inspect_collaboration(
    client: &CoordClient,
    access: &RoomAccess,
    sender: Sender<'_>,
    body: &str,
) -> Result<Option<Value>, Box<Outcome<'static>>> {
    let max_bytes = if access.collaboration {
        client.collaboration_config.max_message_bytes
    } else {
        MAX_BODY_BYTES
    };
    if max_bytes != 0 && body.len() > max_bytes {
        return Err(Box::new(response(
            413,
            json!({"error":"body too large","max_bytes":max_bytes}),
        )));
    }
    if !access.collaboration {
        return Ok(None);
    }
    let findings = client
        .owner
        .collaboration_scanner
        .as_ref()
        .ok_or(())
        .and_then(|scanner| scanner.scan_request_body_rules(body).map_err(|_| ()));
    let (status, kind, event, error, detected) = match findings {
        Err(()) => (
            503,
            AuditKind::CoordMessageScanFailed,
            "coord.message_scan_failed",
            "collaboration message scanning unavailable",
            vec![],
        ),
        Ok(findings) => {
            let blocked = findings.iter().any(|f| f.pattern_action == "block");
            let detected = findings
                .into_iter()
                .map(|f| f.rule_name)
                .collect::<Vec<_>>();
            if !blocked {
                return Ok(Some(
                    json!({"size_bytes":body.len(),"detected_classes":detected}),
                ));
            }
            (
                403,
                AuditKind::CoordMessageBlocked,
                "coord.message_blocked",
                "collaboration message blocked: credential/secret detected",
                detected,
            )
        }
    };
    let metadata =
        json!({"room_id":access.room_id,"size_bytes":body.len(),"detected_classes":detected});
    let mut outcome = response(status, json!({"error":error,"detected_classes":detected}));
    outcome.audit = Some(AuditIntent {
        kind,
        event,
        severity: "high",
        addon: "agent-api",
        summary: error.into(),
        agent: match sender {
            Sender::Agent { name, .. } | Sender::Direction { name, .. } => Some(name.into()),
            Sender::Operator | Sender::Job { .. } => None,
        },
        request_id: None,
        host: None,
        details: metadata,
        approval: None,
    });
    Err(Box::new(outcome))
}

async fn prepare_send(
    client: &CoordClient,
    room_name: &str,
    sender: Sender<'_>,
    payload: &[u8],
) -> Outcome<'static> {
    let (principal, agent_name, sender_kind) = match sender {
        Sender::Agent { id, name } | Sender::Direction { id, name, .. } => {
            (id, Some(name), "agent")
        }
        Sender::Operator => ("operator", None, "operator"),
        Sender::Job { name } => (name, None, "job"),
    };
    let Ok(document) = serde_json::from_slice::<Value>(payload) else {
        return response(400, json!({"error":"invalid JSON body"}));
    };
    let Some(object) = document.as_object() else {
        return response(400, json!({"error":"JSON body must be an object"}));
    };
    let Some(body) = object.get("body").and_then(Value::as_str) else {
        return response(400, json!({"error":"body required (non-empty string)"}));
    };
    if body.is_empty() {
        return response(400, json!({"error":"body required (non-empty string)"}));
    }
    // Determine the body bound from current room authority without requiring
    // a broker. An unavailable/unauthorized room retains the ordinary bound.
    let access = client.sender_access(room_name, sender).await;
    let max_bytes = if access.as_ref().is_ok_and(|access| access.collaboration) {
        client.collaboration_config.max_message_bytes
    } else {
        MAX_BODY_BYTES
    };
    if max_bytes != 0 && body.len() > max_bytes {
        return response(413, json!({"error":"body too large","max_bytes":max_bytes}));
    }
    let content_type = match object.get("declared_content_type") {
        None => "text/markdown",
        Some(value) => match value.as_str() {
            Some(value) => value,
            None => return response(400, json!({"error":"content_type must be a string"})),
        },
    };
    if !matches!(content_type, "text/plain" | "text/markdown") {
        return response(400, json!({"error":"content_type is not allowed"}));
    }
    enum Notification {
        None,
        Room,
        LegacyRoom,
        Agents(Vec<String>),
    }
    let notification = match object.get("notify") {
        None => Notification::LegacyRoom,
        Some(Value::String(value)) if value == "none" => Notification::None,
        Some(Value::String(value)) if value == "room" => Notification::Room,
        Some(Value::Array(values)) => {
            let mut agents = Vec::with_capacity(values.len());
            for value in values {
                let Some(name) = value.as_str() else {
                    return response(400, json!({"error":"notify list must contain agent names"}));
                };
                agents.push(name.to_owned());
            }
            if agents.is_empty() {
                Notification::None
            } else {
                Notification::Agents(agents)
            }
        }
        Some(_) => {
            return response(
                400,
                json!({"error":"notify must be 'none', 'room', or a list of agent names"}),
            );
        }
    };
    // The SQLite grant is authoritative. A second snapshot below follows
    // provider I/O, before construction of the publication manifest.
    let access = match access {
        Ok(access) => access,
        Err(error) => return error_response(error),
    };
    if !access
        .permissions
        .iter()
        .any(|permission| permission == "send")
    {
        return response(403, json!({"error":"permission 'send' denied"}));
    }
    let inspected = match inspect_collaboration(client, &access, sender, body) {
        Ok(metadata) => metadata,
        Err(outcome) => return *outcome,
    };
    let connection = match client.client().await {
        Ok(connection) => connection,
        Err(error) => return error_response(error),
    };
    let jetstream = jetstream::new(connection.clone());
    let mut stream = match jetstream.get_stream(room_stream(&access.room_id)).await {
        Ok(stream) => stream,
        Err(_) => return error_response(CoordError::Unavailable),
    };
    // Establish the Stage-1 baseline before this process publishes its first
    // manifest. Existing retained history is then outside the native
    // projection contract, while an existing frontier remains untouched.
    if let Err(error) = client
        .ensure_room_projection(&access.room_id, stream.cached_info().state.last_sequence)
        .await
    {
        return error_response(error);
    }
    let resolved_names = match &notification {
        Notification::Agents(names) => match client.resolve_agent_names(names).await {
            Ok(resolved_names) => Some(resolved_names),
            Err(CoordError::Invalid | CoordError::Unavailable) => {
                return response(
                    400,
                    json!({"error":"notify target is not an active agent in this room"}),
                );
            }
            Err(error) => return error_response(error),
        },
        Notification::None | Notification::Room | Notification::LegacyRoom => None,
    };
    let since_sequence = match stream.info().await {
        Ok(info) => info.state.last_sequence,
        Err(_) => return error_response(CoordError::Unavailable),
    };
    // Stream lookup, baseline setup, and target-name resolution all perform
    // provider I/O. Re-read the newest active membership generation after
    // those operations so a revoke/regrant cannot authorize a stale manifest.
    let final_access = match client.sender_access(room_name, sender).await {
        Ok(access) => access,
        Err(error) => return error_response(error),
    };
    if final_access.room_id != access.room_id {
        return error_response(CoordError::Unavailable);
    }
    if !final_access
        .permissions
        .iter()
        .any(|permission| permission == "send")
    {
        return response(403, json!({"error":"permission 'send' denied"}));
    }
    let msg_id = format!("msg-{}", uuid::Uuid::new_v4().simple());
    let sent_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let recipient_agents = match &notification {
        Notification::None => Vec::new(),
        Notification::Room | Notification::LegacyRoom => final_access
            .members
            .iter()
            .filter(|member| {
                member.principal_kind == "agent"
                    && member.principal_id != principal
                    && member
                        .permissions
                        .iter()
                        .any(|permission| permission == "receive")
            })
            .map(|member| member.principal_id.clone())
            .collect::<Vec<_>>(),
        Notification::Agents(names) => {
            let resolved_names = resolved_names.as_ref().expect("agent names resolved");
            let mut ids = Vec::with_capacity(names.len());
            for name in names {
                let Some(agent_id) = resolved_names.get(name) else {
                    return response(
                        400,
                        json!({"error":"notify target is not an active agent in this room"}),
                    );
                };
                let Some(member) = final_access.members.iter().find(|member| {
                    member.principal_kind == "agent" && member.principal_id == *agent_id
                }) else {
                    return response(
                        400,
                        json!({"error":"notify target is not an active agent in this room"}),
                    );
                };
                if !member
                    .permissions
                    .iter()
                    .any(|permission| permission == "receive")
                {
                    return response(
                        403,
                        json!({"error":"notify target cannot receive in this room"}),
                    );
                }
                if !ids.contains(agent_id) {
                    ids.push(agent_id.clone());
                }
            }
            ids
        }
    };
    let recipients = recipient_agents
        .iter()
        .filter_map(|agent_id| {
            let member = final_access.members.iter().find(|member| {
                member.principal_kind == "agent" && &member.principal_id == agent_id
            })?;
            Some(Recipient {
                attention_id: format!("attn-{}", uuid::Uuid::new_v4().simple()),
                agent_id: agent_id.clone(),
                membership_granted_at: *member.receive_generations.first()?,
            })
        })
        .collect::<Vec<_>>();
    let recipients_json = recipients
        .iter()
        .map(|recipient| {
            json!({
                "attention_id": recipient.attention_id,
                "agent_id": recipient.agent_id,
                "membership_granted_at": recipient.membership_granted_at,
            })
        })
        .collect::<Vec<_>>();
    let manifest_mode = match &notification {
        Notification::None => "none",
        Notification::Room => "room",
        Notification::LegacyRoom => "legacy_room",
        Notification::Agents(_) => "agents",
    };
    let mut envelope = json!({
        "msg_id":msg_id,
        "sent_at":sent_at,
        "sender_kind":sender_kind,
        "sender_agent_id":if sender_kind=="agent" {Some(principal)} else {None},
        "sender_agent_name":agent_name,
        "origin_instance_id":client.remote.as_ref().map_or(final_access.instance_id.as_str(),|remote|remote.instance_id.as_str()),
        "content_type":content_type,
        "body":body,
    });
    if let Some(metadata) = inspected {
        envelope["inspection"] = metadata;
    }
    if let Sender::Job { name } = sender {
        envelope["sender_job_name"] = json!(name);
    }
    if let Some(remote) = &client.remote {
        envelope["origin_agent_id"] = json!(remote.agent_id);
    }
    let manifest = json!({
        "version":1,
        "msg_id":envelope["msg_id"],
        "mode":manifest_mode,
        "recipients":recipients_json
    });
    response(
        200,
        json!({"prepared": PreparedMessage {
            room_id: access.room_id,
            since_sequence,
            envelope,
            attention_manifest: manifest,
        }}),
    )
}

fn validate_prepared(
    access: &RoomAccess,
    sender: Sender<'_>,
    prepared: &PreparedMessage,
) -> Result<Vec<Recipient>, CoordError> {
    let envelope = &prepared.envelope;
    let (kind, id, name) = match sender {
        Sender::Operator => ("operator", Value::Null, Value::Null),
        Sender::Job { .. } => ("job", Value::Null, Value::Null),
        Sender::Agent { id, name } | Sender::Direction { id, name, .. } => {
            ("agent", json!(id), json!(name))
        }
    };
    let msg_id = envelope["msg_id"].as_str().ok_or(CoordError::Data)?;
    if prepared.room_id != access.room_id
        || envelope["origin_instance_id"] != access.instance_id
        || envelope["sender_kind"] != kind
        || envelope["sender_agent_id"] != id
        || envelope["sender_agent_name"] != name
        || matches!(sender, Sender::Job { name } if envelope["sender_job_name"] != name)
        || envelope["sent_at"].as_i64().is_none_or(|value| value <= 0)
        || !matches!(
            envelope["content_type"].as_str(),
            Some("text/plain" | "text/markdown")
        )
        || envelope["body"].as_str().is_none_or(str::is_empty)
        || !msg_id.strip_prefix("msg-").is_some_and(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        })
    {
        return Err(CoordError::Data);
    }
    let header = prepared.attention_manifest.to_string();
    let recipients = parse_attention_manifest(Some(&header), msg_id)?
        .ok_or(CoordError::Data)?
        .recipients;
    Ok(recipients)
}

async fn publish_prepared(
    client: &CoordClient,
    request: Request<'_>,
    room_name: &str,
    sender: Sender<'_>,
    prepared: &PreparedMessage,
    progress: &mut publication::Progress<'_>,
) -> Outcome<'static> {
    let connection = match client.client().await {
        Ok(connection) => connection,
        Err(error) => return error_response(error),
    };
    let jetstream = jetstream::new(connection.clone());
    let access = match client.sender_access(room_name, sender).await {
        Ok(access) => access,
        Err(error) => return error_response(error),
    };
    if !access.permissions.iter().any(|p| p == "send") {
        return error_response(CoordError::Forbidden);
    }
    let recipients = match validate_prepared(&access, sender, prepared) {
        Ok(recipients) => recipients,
        Err(error) => return error_response(error),
    };
    if recipients.iter().any(|recipient| {
        !recipient_receives(
            &access,
            &recipient.agent_id,
            recipient.membership_granted_at,
        )
    }) {
        return error_response(CoordError::Forbidden);
    }
    let mut stream = match jetstream.get_stream(room_stream(&access.room_id)).await {
        Ok(stream) => stream,
        Err(_) => return error_response(CoordError::Unavailable),
    };
    let mut envelope = prepared.envelope.clone();
    match inspect_collaboration(
        client,
        &access,
        sender,
        envelope["body"].as_str().unwrap_or_default(),
    ) {
        Ok(Some(metadata)) => {
            envelope["inspection"] = metadata;
        }
        Ok(None) => {}
        Err(outcome) => return *outcome,
    }
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(
        "Nats-Msg-Id",
        envelope["msg_id"].as_str().unwrap_or_default(),
    );
    headers.insert(
        "SafeYolo-Coord-Attention",
        prepared.attention_manifest.to_string(),
    );
    let encoded = envelope.to_string();
    // NATS includes the serialized header block in max_payload. The protocol
    // uses one CRLF after the status line and each header, plus a final CRLF.
    let header_bytes = 12
        + headers
            .iter()
            .map(|(name, values)| {
                values
                    .iter()
                    .map(|value| {
                        <async_nats::HeaderName as AsRef<str>>::as_ref(name).len()
                            + value.as_str().len()
                            + 4
                    })
                    .sum::<usize>()
            })
            .sum::<usize>();
    let serialized_bytes = encoded.len().saturating_add(header_bytes);
    let broker_max = connection.server_info().max_payload;
    let stream_max = stream.cached_info().config.max_message_size;
    let max_bytes = if stream_max > 0 {
        broker_max.min(stream_max as usize)
    } else {
        broker_max
    };
    if serialized_bytes > max_bytes {
        return response(
            413,
            json!({"error":"serialized message exceeds the broker or room ceiling","max_envelope_bytes":max_bytes,"serialized_bytes":serialized_bytes}),
        );
    }
    // Preparation can precede a durable restart. Check the latest grant after
    // provider I/O, preserving the same authority check as ordinary send.
    let latest = match client.sender_access(room_name, sender).await {
        Ok(access) => access,
        Err(error) => return error_response(error),
    };
    if latest.room_id != access.room_id
        || latest.instance_id != access.instance_id
        || !latest.permissions.iter().any(|p| p == "send")
        || recipients.iter().any(|recipient| {
            !recipient_receives(
                &latest,
                &recipient.agent_id,
                recipient.membership_granted_at,
            )
        })
    {
        return error_response(CoordError::Forbidden);
    }
    progress.submitting();
    let ack = match jetstream
        .publish_with_headers(room_subject(&access.room_id), headers, Bytes::from(encoded))
        .await
    {
        Ok(ack) => ack,
        Err(_) => return publish_unknown_response(client, request).await,
    };
    progress.submitted();
    let sequence = match ack.await {
        Ok(ack) => ack.sequence,
        Err(_) => return publish_unknown_response(client, request).await,
    };
    progress.acknowledged(sequence);
    let projection_outcome = client
        .project_room_through(&access.room_id, &mut stream, sequence)
        .await;
    let attention_status = match projection_outcome {
        Ok(ProjectionOutcome::Projected) => "ready",
        Ok(ProjectionOutcome::Lost) => "lost",
        Err(_) => "pending",
    };
    progress.projected(attention_status);
    let mut outcome = response(
        200,
        json!({
            "envelope": envelope,
            "sequence": sequence,
            "attention_status":attention_status,
            "attention_intent":{"mode":match prepared.attention_manifest["mode"].as_str() {
                Some("agents") => "targeted", Some("none") => "none", _ => "room"
            }},
            "attention_recipients":recipients.iter().map(|recipient| json!({
                "agent_id":recipient.agent_id,
                "attention_id":recipient.attention_id,
            })).collect::<Vec<_>>(),
        }),
    );
    if latest.collaboration {
        let flagged = envelope["inspection"]["detected_classes"]
            .as_array()
            .is_some_and(|items| !items.is_empty());
        outcome.audit = Some(AuditIntent {
            kind: if flagged {
                AuditKind::CoordMessageFlagged
            } else {
                AuditKind::CoordMessageAllowed
            },
            event: if flagged {
                "coord.message_flagged"
            } else {
                "coord.message_allowed"
            },
            severity: if flagged { "medium" } else { "low" },
            addon: "agent-api",
            summary: "Collaboration message inspected and accepted".into(),
            agent: match sender {
                Sender::Agent { name, .. } | Sender::Direction { name, .. } => Some(name.into()),
                Sender::Operator | Sender::Job { .. } => None,
            },
            request_id: Some(request.request_id.into()),
            host: None,
            details: json!({"room_id":latest.room_id,"message_id":envelope["msg_id"],"sequence":sequence,"inspection":envelope["inspection"]}),
            approval: None,
        });
    }
    outcome
}

struct ConsumerCleanup {
    stream: Option<jetstream::stream::Stream>,
    name: String,
    owner: Arc<CoordCleanup>,
}

impl ConsumerCleanup {
    async fn finish(&mut self) -> Result<(), CoordError> {
        let Some(stream) = self.stream.as_ref() else {
            return Ok(());
        };
        // Keep the stream in the guard while the delete RPC is pending.  If
        // cancellation interrupts this await, Drop can still hand the same
        // cleanup operation to the runtime instead of losing the handle.
        let result = stream.delete_consumer(&self.name).await;
        match result {
            Ok(_) => {
                self.stream = None;
                Ok(())
            }
            Err(error) if consumer_delete_not_found(&error) => {
                self.stream = None;
                Ok(())
            }
            Err(_) => Err(CoordError::Unavailable),
        }
    }
}

impl Drop for ConsumerCleanup {
    fn drop(&mut self) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        let name = self.name.clone();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // Cancellation can drop this guard while a fetch or acknowledgement
        // is pending.  Retain the deletion join handle in the process owner;
        // Proxy::shutdown drains these tasks after listeners stop, so cleanup
        // cannot become an unobserved fire-and-forget operation.
        self.owner.enqueue(&handle, stream, name);
    }
}

fn consumer_delete_not_found(error: &jetstream::stream::ConsumerError) -> bool {
    matches!(
        error.kind(),
        jetstream::stream::ConsumerErrorKind::JetStream(error)
            if error.error_code() == jetstream::ErrorCode::CONSUMER_NOT_FOUND
    )
}

fn fetch_max_messages(wake_mode: bool, limit: usize) -> usize {
    if wake_mode {
        1
    } else {
        limit.saturating_add(1)
    }
}

fn pull_byte_limit_reached(error: &async_nats::Error) -> bool {
    // async-nats 0.47 Batch erases the status into an I/O error. Match only
    // NATS's byte-budget response; other pull failures must still fail.
    error.to_string()
        == "error while processing messages from the stream: 409, Some(\"Message Size Exceeds MaxBytes\")"
}

async fn read_messages(
    client: &CoordClient,
    room_name: &str,
    access: RoomAccess,
    sender: Sender<'_>,
    since: u64,
    limit: usize,
) -> Outcome<'static> {
    read_messages_with_timeout(
        client,
        room_name,
        access,
        sender,
        since,
        limit,
        Duration::from_millis(500),
        false,
        false,
        tokio::sync::watch::channel(false).1,
    )
    .await
}

async fn wait_room(
    context: &CoordContext<'_>,
    room_name: &str,
    principal: &str,
    since: u64,
    limit: usize,
    timeout_seconds: f64,
    exclude_self: bool,
) -> Outcome<'static> {
    let access = match context.client.access(room_name, principal).await {
        Ok(access) => access,
        Err(error) => return error_response(error),
    };
    if !access
        .permissions
        .iter()
        .any(|permission| permission == "receive")
    {
        return response(403, json!({"error":"permission 'receive' denied"}));
    }
    read_messages_with_timeout(
        context.client,
        room_name,
        access,
        Sender::Agent {
            id: principal,
            name: "",
        },
        since,
        limit,
        Duration::from_secs_f64(bounded_timeout_seconds(timeout_seconds)),
        exclude_self,
        true,
        context.cancellation.clone(),
    )
    .await
}

// The message-read and room-wait callers have distinct fetch-window, wake-mode,
// and cancellation contracts; a generic context object would hide those inputs.
#[allow(clippy::too_many_arguments)]
async fn read_messages_with_timeout(
    client: &CoordClient,
    room_name: &str,
    access: RoomAccess,
    sender: Sender<'_>,
    since: u64,
    limit: usize,
    fetch_timeout: Duration,
    exclude_self: bool,
    wake_mode: bool,
    mut cancellation: tokio::sync::watch::Receiver<bool>,
) -> Outcome<'static> {
    let principal = match sender {
        Sender::Agent { id, .. } | Sender::Direction { id, .. } => id,
        Sender::Operator | Sender::Job { .. } => "operator",
    };
    let connection = match client.client().await {
        Ok(connection) => connection,
        Err(error) => return error_response(error),
    };
    let jetstream = jetstream::new(connection);
    let mut stream = match jetstream.get_stream(room_stream(&access.room_id)).await {
        Ok(stream) => stream,
        Err(_) => return error_response(CoordError::Unavailable),
    };
    let state = match stream.info().await {
        Ok(info) => (info.state.first_sequence, info.state.last_sequence),
        Err(_) => return error_response(CoordError::Unavailable),
    };
    let config = pull::Config {
        deliver_policy: DeliverPolicy::ByStartSequence {
            start_sequence: since.saturating_add(1),
        },
        ack_policy: AckPolicy::Explicit,
        ..Default::default()
    };
    let consumer = match stream.create_consumer(config).await {
        Ok(consumer) => consumer,
        Err(_) => return error_response(CoordError::Unavailable),
    };
    let cleanup_name = consumer.cached_info().name.clone();
    let mut cleanup = ConsumerCleanup {
        stream: Some(stream),
        name: cleanup_name,
        owner: client.owner.cleanup.clone(),
    };
    let mut byte_limited = false;
    let result = async {
        let deadline = tokio::time::Instant::now() + fetch_timeout;
        let mut page: Vec<WaitCandidate> = Vec::new();
        loop {
            if *cancellation.borrow() {
                return Err(CoordError::Cancelled);
            }
            // Recheck the grant before every additional provider fetch. If a
            // regrant rotated the membership generation, discard candidates
            // from the previous snapshot and keep waiting for a new match.
            if wake_mode {
                let current = match client.sender_access(room_name, sender).await {
                    Ok(current) => current,
                    Err(CoordError::NotFound) => {
                        return Ok((Vec::new(), (since, since)));
                    }
                    Err(error) => return Err(error),
                };
                if !current
                    .permissions
                    .iter()
                    .any(|permission| permission == "receive")
                {
                    return Ok((Vec::new(), (since, since)));
                }
                if !matches!(sender, Sender::Operator) {
                    page = filter_wait_candidates(page, principal, &current, exclude_self)?;
                }
                if page.len() >= limit.saturating_add(1) {
                    break;
                }
            }
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or_default();
            if remaining.is_zero() {
                break;
            }
            let messages = consumer
                .fetch()
                .max_messages(fetch_max_messages(wake_mode, limit))
                .max_bytes(if access.collaboration {
                    ROOM_MAX_BYTES.max(crate::coord_rooms::COLLABORATION_MAX_ENVELOPE_BYTES)
                } else {
                    ROOM_MAX_BYTES
                })
                .expires(remaining)
                .messages();
            let mut messages = tokio::select! {
                biased;
                cancelled = wait_cancelled(&mut cancellation) => {
                    if cancelled {
                        return Err(CoordError::Cancelled);
                    }
                    continue;
                }
                result = messages => result.map_err(|_| CoordError::Unavailable)?,
            };
            // Evaluate the attention manifest against a grant snapshot taken
            // after this provider fetch, before any message is exposed.
            let evaluation_access = if wake_mode {
                match client.sender_access(room_name, sender).await {
                    Ok(access) => Some(access),
                    Err(CoordError::NotFound) => {
                        return Ok((Vec::new(), (since, since)));
                    }
                    Err(error) => return Err(error),
                }
            } else {
                None
            };
            loop {
                let message = tokio::select! {
                    biased;
                    cancelled = wait_cancelled(&mut cancellation) => {
                        if cancelled {
                            return Err(CoordError::Cancelled);
                        }
                        continue;
                    }
                    message = messages.next() => message,
                };
                let Some(message) = message else {
                    break;
                };
                let message = match message {
                    Ok(message) => message,
                    Err(error) if !page.is_empty() && pull_byte_limit_reached(&error) => {
                        byte_limited = true;
                        break;
                    }
                    Err(_) => return Err(CoordError::Unavailable),
                };
                // JetStream delivers the authoritative stream sequence in the
                // message metadata. Nats-Sequence is absent from valid pull
                // messages on some server paths.
                let sequence = message
                    .info()
                    .map_err(|_| CoordError::Data)?
                    .stream_sequence;
                let mut value: Value =
                    serde_json::from_slice(&message.payload).map_err(|_| CoordError::Data)?;
                let qualifies = if wake_mode && !matches!(sender, Sender::Operator) {
                    message_wakes_waiter(
                        message.headers.as_ref(),
                        &value,
                        principal,
                        evaluation_access.as_ref().unwrap_or(&access),
                        exclude_self,
                    )?
                } else {
                    true
                };
                let mut return_after_ack = false;
                if qualifies {
                    // Recover notification routing from the accepted NATS
                    // manifest, never from message text or caller assertions.
                    let intent = message_attention_intent(message.headers.as_ref(), &value)?;
                    let object = value.as_object_mut().ok_or(CoordError::Data)?;
                    object.insert("sequence".to_owned(), Value::from(sequence));
                    object.insert("attention_intent".to_owned(), intent);
                    page.push(WaitCandidate {
                        value,
                        headers: message.headers.clone(),
                    });
                    // A room wait is an event-driven wake. Returning as soon
                    // as one message qualifies avoids waiting for the pull
                    // expiry when the batch contains fewer than its limit.
                    return_after_ack = wake_mode;
                }
                message.ack().await.map_err(|_| CoordError::Unavailable)?;
                if return_after_ack {
                    break;
                }
                if page.len() >= limit.saturating_add(1) {
                    break;
                }
            }
            if !wake_mode {
                break;
            }
            if !page.is_empty() {
                // A revoke or regrant can race the provider fetch. Re-read
                // the current grant before returning a wake page, then apply
                // the same candidate authorization against that snapshot.
                let current = match client.sender_access(room_name, sender).await {
                    Ok(current) => current,
                    Err(CoordError::NotFound) => {
                        return Ok((Vec::new(), (since, since)));
                    }
                    Err(error) => return Err(error),
                };
                if !current
                    .permissions
                    .iter()
                    .any(|permission| permission == "receive")
                {
                    return Ok((Vec::new(), (since, since)));
                }
                if !matches!(sender, Sender::Operator) {
                    page = filter_wait_candidates(page, principal, &current, exclude_self)?;
                }
                if !page.is_empty() {
                    break;
                }
            }
            // A self-only, non-targeted, or generation-stale batch must not
            // terminate a wait. The same consumer advances beyond every
            // acknowledged message; the next loop rechecks membership before
            // fetching again.
        }
        if !wake_mode {
            // A revoke can land during the ordinary fetch/ack window. Never
            // return messages after that grant has ceased to authorize receipt.
            let current = client.sender_access(room_name, sender).await?;
            if !current
                .permissions
                .iter()
                .any(|permission| permission == "receive")
            {
                return Err(CoordError::Forbidden);
            }
        }
        Ok::<_, CoordError>((page, state))
    }
    .await;
    let cleanup_result = cleanup.finish().await;
    if let Err(error) = cleanup_result {
        return error_response(error);
    }
    let (page, (first_sequence, last_sequence)) = match result {
        Ok(value) => value,
        Err(error) => return error_response(error),
    };
    let mut page = page
        .into_iter()
        .map(|candidate| candidate.value)
        .collect::<Vec<_>>();
    // The byte limit proves there is another message, even if it arrived
    // after the stream state snapshot.
    let has_more = byte_limited || page.len() > limit;
    page.truncate(limit);
    let next_cursor = page
        .last()
        .and_then(|message| message.get("sequence"))
        .and_then(Value::as_u64)
        // A purged stream or deleted suffix can retain a last sequence with
        // no messages after `since`. Finish that range without looping on it.
        .unwrap_or_else(|| {
            if wake_mode {
                since
            } else {
                since.max(last_sequence)
            }
        });
    let mut result = json!({
        "messages": page,
        "next_cursor":next_cursor,
        "history_truncated": first_sequence > 0 && since < first_sequence.saturating_sub(1),
        "oldest_available_at":Value::Null,
    });
    if !wake_mode {
        result["has_more"] = Value::from(has_more || last_sequence > next_cursor);
    }
    response(200, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pull_byte_limit_does_not_hide_other_provider_failures() {
        for (message, expected) in [
            (
                "error while processing messages from the stream: 409, Some(\"Message Size Exceeds MaxBytes\")",
                true,
            ),
            (
                "error while processing messages from the stream: 409, Some(\"Consumer Deleted\")",
                false,
            ),
            (
                "error while processing messages from the stream: 503, Some(\"Message Size Exceeds MaxBytes\")",
                false,
            ),
            ("connection reset", false),
        ] {
            let error: async_nats::Error = Box::new(std::io::Error::other(message));
            assert_eq!(pull_byte_limit_reached(&error), expected, "{message}");
        }
    }

    #[test]
    fn collaboration_scanner_is_scoped_and_failure_is_explicit() {
        let directory = tempfile::tempdir().unwrap();
        let mut owner = CoordOwner::new(Some(directory.path().to_owned()));
        let access = RoomAccess {
            room_id: "rm-collaboration".into(),
            room_name: "collaboration".into(),
            permissions: vec![],
            members: vec![],
            instance_id: "sy-test".into(),
            brief: Value::Null,
            collaboration: true,
        };
        let client = CoordClient::new(None, None);
        let sender = Sender::Agent {
            id: "ag-alice",
            name: "alice",
        };
        let inspected =
            inspect_collaboration(&client, &access, sender, "bearer abcdefghijklmnopqrst")
                .ok()
                .flatten()
                .unwrap();
        assert_eq!(
            inspected["detected_classes"],
            json!(["generic-bearer-in-body"])
        );
        assert_eq!(
            inspect_collaboration(&client, &access, sender, "sk-admin-12345678")
                .err()
                .unwrap()
                .response
                .status,
            403
        );
        owner.collaboration_scanner = None;
        let unavailable = CoordClient::with_owner(Arc::new(owner), None);
        assert_eq!(
            inspect_collaboration(&unavailable, &access, sender, "ordinary body")
                .err()
                .unwrap()
                .response
                .status,
            503
        );
        let ordinary = RoomAccess {
            collaboration: false,
            ..access
        };
        assert!(
            matches!(
                inspect_collaboration(&unavailable, &ordinary, sender, "sk-admin-12345678"),
                Ok(None)
            ),
            "the collaboration scanner must not become policy for unrelated rooms"
        );
    }

    fn test_coord_request(method: &'static str, path_and_query: &'static str) -> Request<'static> {
        Request {
            method,
            path_and_query,
            authorization: None,
            identity: crate::network_guard::Identity::Resolved("alice"),
            client_ip: None,
            request_id: "req-00000000000000000000000000000000",
        }
    }

    fn current_coord_db(directory: &tempfile::TempDir) -> PathBuf {
        std::fs::create_dir(directory.path().join("data")).unwrap();
        std::fs::write(directory.path().join("data/instance_id"), "instance").unwrap();
        std::fs::write(directory.path().join("config.toml"), "admin_port=0\n").unwrap();
        crate::coord_rooms::bootstrap(directory.path()).unwrap();
        directory.path().join("data/coord/v0.db")
    }

    fn coord_client_with_receive_access(directory: &tempfile::TempDir) -> CoordClient {
        let policy_file = directory.path().join("policy.toml");
        std::fs::write(&policy_file, "[agents.alice]\nagent_id = 'ag-alice'\n").unwrap();
        let db = current_coord_db(directory);
        let conn = open_db(&db, true).unwrap();
        conn.execute_batch(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-shared', 'shared', 0);
             INSERT INTO memberships
                 (room_id, principal_kind, principal_id, permissions, granted_at)
                 VALUES ('rm-shared', 'agent', 'ag-alice', 'receive', 7);",
        )
        .unwrap();
        CoordClient::with_owner(
            Arc::new(CoordOwner::new(Some(directory.path().join("data/coord")))),
            Some(policy_file),
        )
    }

    #[tokio::test]
    async fn offline_operator_keeps_independent_room_access_with_invalid_saved_policy() {
        let directory = tempfile::tempdir().unwrap();
        let client = coord_client_with_receive_access(&directory);
        let conn = open_db(&client.owner.data_dir.join("v0.db"), true).unwrap();
        conn.execute("INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at) VALUES('rm-shared','operator','operator','receive,send',8)", []).unwrap();
        std::fs::write(client.policy_file.as_ref().unwrap(), "[invalid").unwrap();
        let access = client
            .sender_access("shared", Sender::Operator)
            .await
            .unwrap();
        assert_eq!(access.permissions, ["receive", "send"]);
    }

    #[tokio::test]
    async fn recipient_lookup_excludes_duplicate_ids_without_hiding_other_agents() {
        let directory = tempfile::tempdir().unwrap();
        let client = coord_client_with_receive_access(&directory);
        std::fs::write(client.policy_file.as_ref().unwrap(), "[agents.alice]\nagent_id='ag-alice'\n[agents.bob]\nagent_id='ag-bob'\n[agents.alias]\nagent_id='ag-bob'\n").unwrap();
        assert!(matches!(
            client.resolve_agent_names(&["bob".into()]).await,
            Err(CoordError::Invalid)
        ));
        let names = client.resolve_agent_names(&["alice".into()]).await.unwrap();
        assert_eq!(names.get("alice").map(String::as_str), Some("ag-alice"));
        assert!(client.display_names(&["ag-bob".into()]).await.is_empty());
        // An ambiguous local name still conflicts with a peer's display name.
        // Excluding duplicate IDs must not retarget that name to the peer.
        open_db(&client.owner.data_dir.join("v0.db"), true).unwrap().execute_batch(
            "INSERT INTO coord_federation_peers VALUES('sy-peer','synthetic',1,1);
             INSERT INTO coord_federation_agents VALUES('fg-remote-bob','sy-peer','ag-remote-bob','bob');"
        ).unwrap();
        assert!(matches!(
            client.resolve_agent_names(&["bob".into()]).await,
            Err(CoordError::Invalid)
        ));
        let names = client.resolve_agent_names(&["alice".into()]).await.unwrap();
        assert_eq!(names.get("alice").map(String::as_str), Some("ag-alice"));
    }

    #[test]
    fn coord_routes_are_parsed_without_accepting_extra_segments() {
        let request = Request {
            method: "GET",
            path_and_query: "/api/coord/rooms/shared/messages?since=2&limit=3",
            authorization: None,
            identity: crate::network_guard::Identity::Resolved("alice"),
            client_ip: None,
            request_id: "req-00000000000000000000000000000000",
        };
        assert_eq!(
            route_parts(request),
            Some(("shared".to_owned(), "messages"))
        );
        let invalid = Request {
            path_and_query: "/api/coord/rooms/shared/messages/extra",
            ..request
        };
        assert_eq!(route_parts(invalid), None);
    }

    #[test]
    fn attention_manifest_uses_simple_uuid_attention_ids() {
        let header = json!({
            "version": 1,
            "msg_id": "msg-1",
            "mode": "agents",
            "recipients": [{
                "attention_id": "attn-0123456789abcdef0123456789abcdef",
                "agent_id": "ag-alice",
                "membership_granted_at": 7,
            }],
        })
        .to_string();
        assert!(parse_attention_manifest(Some(&header), "msg-1").is_ok());

        let invalid = header.replace(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0",
        );
        assert!(matches!(
            parse_attention_manifest(Some(&invalid), "msg-1"),
            Err(CoordError::Data)
        ));

        let uppercase = header.replace("abcdef", "ABCDEF");
        assert!(matches!(
            parse_attention_manifest(Some(&uppercase), "msg-1"),
            Err(CoordError::Data)
        ));
        assert!(!valid_agent_id("ag-"));
        assert!(valid_agent_id("ag-Alice_1"));
        assert!(!valid_agent_id("ag-Alice!"));
    }

    #[test]
    fn history_notification_intent_comes_from_the_accepted_manifest() {
        let value = json!({
            "msg_id":"msg-1",
            "attention_intent":{"mode":"targeted","agent_ids":["ag-forged"]},
        });
        let mut headers = async_nats::HeaderMap::new();
        for (mode, expected) in [
            ("agents", "targeted"),
            ("room", "room"),
            ("legacy_room", "room"),
        ] {
            let manifest = json!({
                "version":1, "msg_id":"msg-1", "mode":mode,
                "recipients":[{"attention_id":"attn-0123456789abcdef0123456789abcdef","agent_id":"ag-relay","membership_granted_at":7}],
            });
            headers.insert("SafeYolo-Coord-Attention", manifest.to_string());
            assert_eq!(
                message_attention_intent(Some(&headers), &value).unwrap(),
                json!({"mode":expected,"agent_ids":["ag-relay"]})
            );
        }
        assert!(message_attention_intent(None, &value).unwrap().is_null());
        headers.insert("SafeYolo-Coord-Attention", "malformed");
        assert!(matches!(
            message_attention_intent(Some(&headers), &value),
            Err(CoordError::Data)
        ));
    }

    #[test]
    fn explicit_room_manifest_matches_recipient_generation() {
        let value = json!({"msg_id":"msg-1", "sender_agent_id":"ag-bob"});
        let header = json!({
            "version": 1,
            "msg_id": "msg-1",
            "mode": "room",
            "recipients": [{
                "attention_id": "attn-0123456789abcdef0123456789abcdef",
                "agent_id": "ag-alice",
                "membership_granted_at": 7,
            }],
        })
        .to_string();
        let access = RoomAccess {
            collaboration: false,
            room_id: "rm-shared".to_owned(),
            room_name: "shared".to_owned(),
            permissions: vec!["receive".to_owned()],
            members: vec![Membership {
                principal_kind: "agent".to_owned(),
                principal_id: "ag-alice".to_owned(),
                receive_generations: vec![7],
                permissions: vec!["receive".to_owned()],
            }],
            instance_id: "instance".to_owned(),
            brief: Value::Null,
        };
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("SafeYolo-Coord-Attention", header);
        assert!(
            message_wakes_waiter(Some(&headers), &value, "ag-alice", &access, false,)
                .expect("valid manifest")
        );
        let mut stale = access;
        stale.members[0].receive_generations = vec![6, 7, 8];
        assert!(message_wakes_waiter(Some(&headers), &value, "ag-alice", &stale, false).unwrap());
        stale.members[0].receive_generations = vec![6, 8];
        assert!(
            !message_wakes_waiter(Some(&headers), &value, "ag-alice", &stale, false,)
                .expect("valid manifest")
        );
    }

    #[test]
    fn legacy_unannotated_wait_requires_active_grant_after_revoke() {
        let access = RoomAccess {
            collaboration: false,
            room_id: "rm-shared".to_owned(),
            room_name: "shared".to_owned(),
            permissions: vec!["receive".to_owned()],
            members: vec![Membership {
                principal_kind: "agent".to_owned(),
                principal_id: "ag-alice".to_owned(),
                receive_generations: vec![7],
                permissions: vec!["receive".to_owned()],
            }],
            instance_id: "instance".to_owned(),
            brief: Value::Null,
        };
        let legacy = json!({"body": "old client message"});
        assert!(message_wakes_waiter(None, &legacy, "ag-alice", &access, false).unwrap());

        let self_message = json!({"sender_agent_id": "ag-alice"});
        assert!(!message_wakes_waiter(None, &self_message, "ag-alice", &access, true,).unwrap());

        let annotated = json!({"msg_id": "msg-legacy", "sender_agent_id": "ag-bob"});
        let mut headers = async_nats::HeaderMap::new();
        headers.insert(
            "SafeYolo-Coord-Attention",
            json!({
                "version": 1,
                "msg_id": "msg-legacy",
                "mode": "legacy_room",
                "recipients": [{
                    "attention_id": "attn-0123456789abcdef0123456789abcdef",
                    "agent_id": "ag-alice",
                    "membership_granted_at": 7,
                }],
            })
            .to_string(),
        );
        assert!(
            message_wakes_waiter(Some(&headers), &annotated, "ag-alice", &access, false).unwrap()
        );
        let self_annotated = json!({"msg_id": "msg-legacy", "sender_agent_id": "ag-alice"});
        assert!(
            !message_wakes_waiter(Some(&headers), &self_annotated, "ag-alice", &access, true,)
                .unwrap()
        );
        assert!(
            message_wakes_waiter(Some(&headers), &self_annotated, "ag-alice", &access, false,)
                .unwrap()
        );

        // A legacy/unannotated pull can wake after a revoke raced the fetch;
        // the post-fetch grant snapshot must suppress that delivery.
        let mut revoked = access;
        revoked.members.clear();
        assert!(!message_wakes_waiter(None, &legacy, "ag-alice", &revoked, false).unwrap());
        assert!(
            !message_wakes_waiter(Some(&headers), &annotated, "ag-alice", &revoked, false,)
                .unwrap()
        );
        assert!(
            filter_wait_candidates(
                vec![WaitCandidate {
                    value: legacy,
                    headers: None,
                }],
                "ag-alice",
                &revoked,
                false,
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn stage1_header_requires_native_message_id() {
        let header = json!({
            "version": 1,
            "msg_id": "msg-1",
            "mode": "none",
            "recipients": [],
        })
        .to_string();
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("SafeYolo-Coord-Attention", header);
        let access = RoomAccess {
            collaboration: false,
            room_id: "rm-shared".to_owned(),
            room_name: "shared".to_owned(),
            permissions: vec!["receive".to_owned()],
            members: Vec::new(),
            instance_id: "instance".to_owned(),
            brief: Value::Null,
        };
        assert!(matches!(
            message_wakes_waiter(
                Some(&headers),
                &json!({"body": "missing msg_id"}),
                "ag-alice",
                &access,
                false,
            ),
            Err(CoordError::Data)
        ));
    }

    #[test]
    fn brief_attention_object_reads_created_at_as_public_updated_at() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let db = current_coord_db(&directory);
        let conn = open_db(&db, true).unwrap();
        conn.execute_batch(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-shared', 'shared', 0);
             INSERT INTO coord_brief_revisions
                 (room_id, revision, markdown, content_hash, actor_kind, actor_id,
                  operation_id, created_at)
                 VALUES ('rm-shared', 3, '# brief',
                         'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                         'operator', 'operator', 'brief-revision', 1234);",
        )
        .unwrap();
        drop(conn);

        let edge = AttentionEdge {
            attention_id: "attn-0123456789abcdef0123456789abcdef".to_owned(),
            room_id: Some("rm-shared".to_owned()),
            kind: "brief_changed".to_owned(),
            object_id: "brief-shared".to_owned(),
            revision_or_sequence: 3,
            membership_granted_at: 7,
        };
        let object = read_brief_revision(&db, &edge).unwrap();
        assert_eq!(object["updated_at"], 1234);
        assert_eq!(object["revision"], 3);
        assert_eq!(object["markdown"], "# brief");
    }

    #[test]
    fn capability_grammar_matches_retained_public_validator() {
        for value in ["svc:2fa", "a:2", "2:2", "svc.reader:worker-2"] {
            assert!(valid_capability(value), "expected capability: {value}");
        }
        for value in [
            "binding:host",
            "svc:binding",
            "svc:credentials",
            "credentials:x",
            "persona:x",
            "route:x",
            "host:x",
            "svc:host",
            "svc:persona",
            "svc:route",
            "svc:bad term",
        ] {
            assert!(!valid_capability(value), "unexpected capability: {value}");
        }
    }

    #[test]
    fn room_wait_fetches_one_message_to_wake_before_pull_expiry() {
        assert_eq!(fetch_max_messages(true, 1), 1);
        assert_eq!(fetch_max_messages(true, 200), 1);
        assert_eq!(fetch_max_messages(false, 3), 4);
    }

    #[tokio::test]
    async fn wait_cancellation_observes_connection_close() {
        let (sender, mut receiver) = tokio::sync::watch::channel(false);
        sender.send(true).unwrap();
        assert!(wait_cancelled(&mut receiver).await);

        let (sender, mut receiver) = tokio::sync::watch::channel(false);
        drop(sender);
        assert!(wait_cancelled(&mut receiver).await);
    }

    #[test]
    fn query_parameters_follow_source_defaults_clamps_and_cursor_validation() {
        assert_eq!(
            query_u64("/api?since=0", "since", 0, 0, i64::MAX as u64),
            Ok(0)
        );
        assert_eq!(
            query_u64("/api?since=", "since", 0, 0, i64::MAX as u64),
            Ok(0)
        );
        assert_eq!(query_f64("/api?timeout=", "timeout", 30.0), Ok(30.0));
        assert_eq!(
            query_u64("/api?limit=", "limit", 50, 1, i64::MAX as u64),
            Ok(50)
        );
        assert_eq!(
            query_u64("/api?limit=201", "limit", 50, 1, i64::MAX as u64),
            Ok(201)
        );
        assert!(query_u64("/api?limit=0", "limit", 50, 1, MAX_PAGE as u64).is_err());
        assert!(query_u64("/api?limit=-1", "limit", 50, 1, MAX_PAGE as u64).is_err());
        assert!(query_u64("/api?limit=oops", "limit", 50, 1, MAX_PAGE as u64).is_err());
        assert!(query_u64("/api?since=-1", "since", 0, 0, i64::MAX as u64).is_err());
        assert!(
            query_u64(
                "/api?since=9223372036854775808",
                "since",
                0,
                0,
                i64::MAX as u64
            )
            .is_err()
        );
        assert_eq!(
            query_f64("/api?timeout=301", "timeout", 30.0).map(bounded_timeout_seconds),
            Ok(300.0)
        );
        assert_eq!(
            query_f64("/api?timeout=-1", "timeout", 30.0).map(bounded_timeout_seconds),
            Ok(0.1)
        );
        assert_eq!(
            query_f64("/api?timeout=NaN", "timeout", 30.0).map(bounded_timeout_seconds),
            Ok(0.1)
        );
        assert_eq!(
            query_f64("/api?timeout=inf", "timeout", 30.0).map(bounded_timeout_seconds),
            Ok(300.0)
        );
        assert_eq!(
            query_f64("/api?timeout=-inf", "timeout", 30.0).map(bounded_timeout_seconds),
            Ok(0.1)
        );
        assert!(query_f64("/api?timeout=oops", "timeout", 30.0).is_err());
        assert_eq!(
            query_bool("/api?include_self=TrUe", "include_self", false),
            Ok(true)
        );
        assert_eq!(
            query_bool("/api?include_self=unexpected", "include_self", false),
            Ok(false)
        );
    }

    #[tokio::test]
    async fn room_wait_route_normalizes_nan_timeout_before_duration_conversion() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let client = coord_client_with_receive_access(&directory);
        let access = client.access("shared", "ag-alice").await.unwrap();
        assert_eq!(access.permissions, vec!["receive"]);
        let (_, cancellation) = tokio::sync::watch::channel(false);
        let outcome = respond_payload(
            test_coord_request(
                "GET",
                "/api/coord/rooms/shared/wait?since=0&limit=1&timeout=NaN",
            ),
            Some(CoordContext {
                source: None,
                attempt_id: None,
                client: &client,
                cancellation,
                runtime: None,
            }),
            None,
        )
        .await;
        assert_eq!(outcome.response.status, 503);
    }

    #[tokio::test]
    async fn send_body_limits_preserve_utf8_byte_semantics() {
        let client = CoordClient::new(None, None);
        let oversized =
            serde_json::to_vec(&json!({"body": "x".repeat(MAX_BODY_BYTES + 1)})).unwrap();
        let outcome = send(
            &client,
            test_coord_request("POST", "/api/coord/rooms/shared/send"),
            &mut publication::Progress::unobserved(),
            "shared",
            Sender::Agent {
                id: "ag-alice",
                name: "alice",
            },
            &oversized,
        )
        .await;
        assert_eq!(outcome.response.status, 413);

        let multibyte = "é";
        let accepted_body = multibyte.repeat(MAX_BODY_BYTES / multibyte.len());
        assert_eq!(accepted_body.len(), MAX_BODY_BYTES);
        let exact_limit = serde_json::to_vec(&json!({
            "body": accepted_body,
            "declared_content_type": 1,
        }))
        .unwrap();
        let outcome = send(
            &client,
            test_coord_request("POST", "/api/coord/rooms/shared/send"),
            &mut publication::Progress::unobserved(),
            "shared",
            Sender::Agent {
                id: "ag-alice",
                name: "alice",
            },
            &exact_limit,
        )
        .await;
        assert_eq!(outcome.response.status, 400);
        let body: Value = serde_json::from_slice(&outcome.response.body_bytes()).unwrap();
        assert_eq!(body["error"], "content_type must be a string");
    }

    #[test]
    fn access_snapshot_keeps_only_newest_active_generation() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let db = current_coord_db(&directory);
        let conn = open_db(&db, true).unwrap();
        conn.execute_batch(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-shared', 'shared', 0);
             INSERT INTO memberships
                 (room_id, principal_kind, principal_id, permissions, granted_at)
                 VALUES ('rm-shared', 'agent', 'ag-alice', 'receive', 7);
             INSERT INTO memberships
                 (room_id, principal_kind, principal_id, permissions, granted_at)
                 VALUES ('rm-shared', 'agent', 'ag-alice', 'send', 8);",
        )
        .unwrap();
        drop(conn);

        let access = read_access(&db, "shared", "ag-alice").unwrap();
        assert_eq!(access.permissions, vec!["send"]);
        assert_eq!(access.members.len(), 1);
        assert!(access.members[0].receive_generations.is_empty());
    }

    #[test]
    fn projection_advances_across_manifestless_messages() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let db = current_coord_db(&directory);
        let conn = open_db(&db, true).unwrap();
        conn.execute_batch(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-shared', 'shared', 0);
             INSERT INTO coord_message_attention_projection
                 (room_id, last_sequence, updated_at) VALUES ('rm-shared', 0, 0);",
        )
        .unwrap();
        drop(conn);

        let result = project_attention_prefix(
            &db,
            "rm-shared",
            0,
            vec![ProjectedMessage {
                sequence: 1,
                envelope: json!({"legacy": true}),
                recipients: Vec::new(),
                has_attention_manifest: false,
            }],
        )
        .unwrap();
        assert!(matches!(result, ProjectionCommit::Advanced(1)));
        let conn = Connection::open(db).unwrap();
        let frontier: i64 = conn
            .query_row(
                "SELECT last_sequence FROM coord_message_attention_projection WHERE room_id='rm-shared'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(frontier, 1);
    }

    #[test]
    fn retention_gap_stages_a_current_audit_record_with_the_recorded_loss() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let db = current_coord_db(&directory);
        let conn = open_db(&db, true).unwrap();
        conn.execute_batch(
            "INSERT INTO rooms VALUES('rm-owned','owned',0);
            INSERT INTO coord_message_attention_projection VALUES('rm-owned',0,0);",
        )
        .unwrap();
        assert!(matches!(
            advance_over_retention_gap(&db, "rm-owned", 0, 4).unwrap(),
            GapAdvance::Advanced {
                frontier: 3,
                lost_last: 3
            }
        ));
        let payload: String = conn
            .query_row(
                "SELECT payload_json FROM coord_outbox WHERE destination='audit-jsonl'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let record = crate::audit::parse_record(&payload).unwrap();
        assert_eq!(record["schema_version"], 2);
        assert_eq!(record["event"], "coord.attention_projection_lost");
        assert_eq!(record["details"]["from_sequence"], 1);
        assert_eq!(record["details"]["to_sequence"], 3);
        assert!(record.get("agent").is_none());
    }

    #[test]
    fn reload_facades_share_only_process_coord_owner() {
        let owner = Arc::new(CoordOwner::new(None));
        let first = CoordClient::with_owner(owner.clone(), Some(PathBuf::from("old.toml")));
        let replacement = CoordClient::with_owner(owner, Some(PathBuf::from("new.toml")));
        assert!(Arc::ptr_eq(&first.owner(), &replacement.owner()));
        assert_ne!(first.policy_file, replacement.policy_file);
    }
}
