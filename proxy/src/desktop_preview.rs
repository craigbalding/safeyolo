//! Loopback desktop preview owned by the native proxy.

use crate::Error;
use percent_encoding::percent_decode_str;
use serde_json::json;
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex as StdMutex, Weak},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, watch},
    task::{JoinHandle, JoinSet},
};

const GUEST_PORT: u16 = 6080;
const MAX_HEADER: usize = 128 * 1024;
const MAX_RETRY_BODY: usize = 1024 * 1024;
const MAX_UNLOCK_BODY: usize = 1024 * 1024;
const UNLOCK_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>SafeYolo Preview Unlock</title><style>body{font-family:system-ui,sans-serif;margin:3rem;max-width:32rem}input,button{font:inherit;padding:.6rem;margin-top:.5rem}</style></head><body><h1>Unlock Preview</h1><form method=\"post\" action=\"/_safeyolo_preview/unlock\"><label>Unlock code<br><input name=\"code\" autocomplete=\"one-time-code\" autofocus></label><br><button type=\"submit\">Unlock</button></form></body></html>";

struct Unlock {
    code: Option<String>,
    expires: Instant,
    failures: u8,
    locked: bool,
}

impl Unlock {
    fn new() -> Self {
        Self {
            code: Some(new_unlock_code()),
            expires: Instant::now() + Duration::from_secs(300),
            failures: 0,
            locked: false,
        }
    }

    fn renew(&mut self) -> String {
        let code = new_unlock_code();
        self.code = Some(code.clone());
        self.expires = Instant::now() + Duration::from_secs(300);
        self.failures = 0;
        self.locked = false;
        code
    }
}

fn new_unlock_code() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system randomness is required for preview unlock");
    let raw = format!("{:08}", u64::from_le_bytes(bytes) % 100_000_000);
    format!("{}-{}", &raw[..4], &raw[4..])
}

pub(crate) struct Access {
    state: crate::RuntimeState,
    agent: String,
    agent_id: String,
    run_id: Option<String>,
    guest_port: u16,
    web: bool,
    diagnostics: Mutex<Option<(Instant, serde_json::Value)>>,
    #[cfg(target_os = "macos")]
    viewer_assets: tokio::sync::Semaphore,
    sessions: crate::desktop_session::Sessions,
    config: std::path::PathBuf,
    host_port: u16,
    token: String,
    cookie_name: String,
    unlock: Mutex<Unlock>,
    stop: watch::Sender<bool>,
    connections: Arc<tokio::sync::Semaphore>,
    named_host: bool,
    expiry_id: uuid::Uuid,
    authority_revision: std::sync::atomic::AtomicU64,
    authorities: StdMutex<BTreeMap<String, PreviewAuthority>>,
}

#[derive(Clone)]
pub(crate) enum PreviewAuthority {
    Operator,
    OperatorUntil(Instant),
    Action {
        issued: Box<crate::policy::delegation::IssuedAccess>,
        state: crate::RuntimeState,
        store: crate::approvals::pending::Store,
        renewed_until: Option<String>,
    },
}

impl PreviewAuthority {
    fn id(&self) -> String {
        match self {
            Self::Operator => "operator".into(),
            Self::OperatorUntil(_) => "operator".into(),
            Self::Action { issued, .. } => issued.approval_id.clone(),
        }
    }

    pub(crate) fn active(&self) -> bool {
        match self {
            Self::Operator => true,
            Self::OperatorUntil(until) => Instant::now() < *until,
            Self::Action {
                issued,
                state,
                store,
                renewed_until,
            } => {
                let policy = state.read().ok().and_then(|runtime| runtime.policy.clone());
                policy.is_some_and(|policy| {
                    issued.active_with_expiry(
                        &policy,
                        renewed_until.as_deref().or(issued.expires_at.as_deref()),
                    )
                }) && crate::operator_actions::configuration_current(state, &issued.action)
                    && store
                        .get(&issued.approval_id)
                        .ok()
                        .flatten()
                        .is_some_and(|record| {
                            record.status == "approved"
                                && matches!(
                                    record.result["status"].as_str(),
                                    Some("starting" | "started")
                                )
                                && record.result["issued_access"] == json!(issued)
                        })
            }
        }
    }
}

impl Access {
    fn authorized(&self) -> bool {
        self.authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(PreviewAuthority::active)
    }
    // Permission to inspect a configured target does not depend on its readiness.
    // Each preview retains the agent and sandbox generation captured at opening.
    pub(crate) fn check_target(&self) -> std::io::Result<()> {
        // DOC: docs/DEVELOPERS.md
        let policy = crate::active_policy(&self.state)
            .map_err(|_| std::io::Error::other("target inspection failed"))?;
        let agent = policy
            .agent_metadata(&self.agent)
            .map_err(|_| std::io::Error::other("target inspection failed"))?;
        if agent.is_none_or(|agent| agent.id != self.agent_id)
            || crate::host_runs::id(&self.agent)
                .is_ok_and(|current| self.run_id.as_ref() != Some(&current))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "preview target was removed or replaced",
            ));
        }
        Ok(())
    }

    fn check_run(&self) -> std::io::Result<()> {
        self.check_target()?;
        let run = crate::host_runs::read(&self.agent).ok().flatten();
        if self.run_id.is_none()
            || crate::host_runs::id(&self.agent).ok() != self.run_id
            || run.as_ref().is_none_or(|run| {
                run["state"] == "stopped"
                    || run["run_id"].as_str()
                        != self
                            .run_id
                            .as_deref()
                            .and_then(|id| id.strip_prefix("safeyolo-"))
            })
        {
            return Err(std::io::Error::other("preview run identity is unverified"));
        }
        Ok(())
    }
}

pub(crate) struct Preview {
    pub(crate) url: String,
    access: Arc<Access>,
    task: Option<JoinHandle<()>>,
    shared: Option<Arc<SharedListener>>,
    tailnet: Arc<Mutex<Option<crate::tailnet::Session>>>,
    authority_task: JoinHandle<()>,
    tailnet_port: Option<u16>,
    opened: bool,
}

type NamedPreviews = Arc<StdMutex<BTreeMap<String, Weak<Access>>>>;

/// One explicitly opened loopback port, with a separate browser origin per agent.
pub(crate) struct SharedListener {
    port: u16,
    routes: NamedPreviews,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl SharedListener {
    async fn start(port: u16) -> Result<Self, Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        let routes = NamedPreviews::default();
        let (stop, receiver) = watch::channel(false);
        let task = tokio::spawn(accept(listener, Target::Named(routes.clone()), receiver));
        Ok(Self {
            port,
            routes,
            stop,
            task,
        })
    }
}

impl Drop for SharedListener {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

impl Preview {
    pub(crate) fn shared_listener(&self, port: u16) -> Option<Arc<SharedListener>> {
        self.shared
            .as_ref()
            .filter(|listener| listener.port == port && !listener.task.is_finished())
            .cloned()
    }

    pub(crate) async fn start(
        state: &crate::RuntimeState,
        agent: &crate::host_agents::Agent,
        host_port: u16,
        tailnet_port: Option<u16>,
        shared: Option<Arc<SharedListener>>,
        authority: PreviewAuthority,
    ) -> Result<Self, Error> {
        Self::start_port(
            state,
            agent,
            host_port,
            tailnet_port,
            shared,
            authority,
            None,
        )
        .await
    }

    pub(crate) async fn start_web(
        state: &crate::RuntimeState,
        agent: &crate::host_agents::Agent,
        guest_port: u16,
        tailnet_port: Option<u16>,
        authority: PreviewAuthority,
    ) -> Result<Self, Error> {
        Self::start_port(
            state,
            agent,
            0,
            tailnet_port,
            None,
            authority,
            Some(guest_port),
        )
        .await
    }

    async fn start_port(
        state: &crate::RuntimeState,
        target: &crate::host_agents::Agent,
        host_port: u16,
        tailnet_port: Option<u16>,
        shared: Option<Arc<SharedListener>>,
        authority: PreviewAuthority,
        web_port: Option<u16>,
    ) -> Result<Self, Error> {
        let agent = target.name.as_str();
        let agent_id = target.id.as_str();
        let web = web_port.is_some();
        let guest_port = web_port.unwrap_or(GUEST_PORT);
        let named_host = host_port != 0 && tailnet_port.is_none();
        let (listener, shared, port) = if named_host {
            let shared = match shared {
                Some(shared) => shared,
                None => Arc::new(SharedListener::start(host_port).await?),
            };
            (None, Some(shared), host_port)
        } else {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, host_port)).await?;
            let port = listener.local_addr()?.port();
            (Some(listener), None, port)
        };
        let (stop, receiver) = watch::channel(false);
        let access = Arc::new(Access {
            state: state.clone(),
            agent: agent.to_owned(),
            agent_id: agent_id.to_owned(),
            run_id: crate::host_runs::id(agent).ok(),
            guest_port,
            web,
            diagnostics: Mutex::new(None),
            // The VZ shell bridge admits six streams. Do not let parallel
            // module imports consume all of them while viewers and the fixed
            // guest-local diagnostic use the same bridge.
            #[cfg(target_os = "macos")]
            viewer_assets: tokio::sync::Semaphore::new(3),
            sessions: Default::default(),
            config: crate::host_platform::config_path(),
            host_port: port,
            token: format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            ),
            cookie_name: format!("safeyolo_preview_token_{}", tailnet_port.unwrap_or(port)),
            unlock: Mutex::new(Unlock::new()),
            stop,
            connections: Arc::new(tokio::sync::Semaphore::new(64)),
            named_host,
            expiry_id: uuid::Uuid::new_v4(),
            authority_revision: std::sync::atomic::AtomicU64::new(1),
            authorities: StdMutex::new(BTreeMap::from([(authority.id(), authority)])),
        });
        let tailnet = Arc::new(Mutex::new(None::<crate::tailnet::Session>));
        let weak_access = Arc::downgrade(&access);
        let active_tailnet = tailnet.clone();
        let authority_task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let Some(access) = weak_access.upgrade() else {
                    break;
                };
                let valid = crate::host_platform::in_config(access.config.clone(), async {
                    access.authorized() && (!access.web || access.check_run().is_ok())
                })
                .await;
                if !valid || *access.stop.borrow() {
                    access.stop.send_replace(true);
                    if !valid {
                        crate::host_platform::in_config(access.config.clone(), async {
                            crate::host_events::write(
                                &access.agent,
                                "agent.preview_expired",
                                "agent",
                                "No valid preview authority remains; viewers disconnected".into(),
                                Some("agent-preview"),
                                json!({"agent_id":access.agent_id,"host_port":access.host_port}),
                            );
                        })
                        .await;
                    }
                    break;
                }
            }
            if let Some(mut session) = active_tailnet.lock().await.take() {
                session.stop().await;
            }
        });
        let task = listener.map(|listener| {
            tokio::spawn(accept(listener, Target::Single(access.clone()), receiver))
        });
        if let Some(shared) = &shared {
            shared
                .routes
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .insert(agent.to_owned(), Arc::downgrade(&access));
        }
        let host = if named_host {
            format!("{agent}.localhost")
        } else {
            "127.0.0.1".into()
        };
        let mut preview = Self {
            url: format!(
                "http://{host}:{port}{}",
                if web { "/" } else { "/_safeyolo_desktop/" }
            ),
            access,
            task,
            shared,
            tailnet,
            authority_task,
            tailnet_port,
            opened: false,
        };
        if let Some(tailnet_port) = tailnet_port {
            match crate::tailnet::Session::start(port, tailnet_port).await {
                Ok(session) => {
                    preview.url = session.url(if web { "/" } else { "/_safeyolo_desktop/" });
                    *preview.tailnet.lock().await = Some(session);
                }
                Err(error) => {
                    preview.close().await;
                    return Err(error);
                }
            }
        }
        crate::host_events::write(
            agent,
            "agent.preview_open",
            "agent",
            format!("Preview opened for {agent}:127.0.0.1:{guest_port}"),
            Some("agent-preview"),
            json!({"agent":agent,"guest_port":guest_port,"host":"127.0.0.1",
                "host_port":port,"tailnet_port":tailnet_port,"url":preview.url}),
        );
        preview.opened = true;
        Ok(preview)
    }

    pub(crate) fn is_running(&mut self) -> bool {
        !*self.access.stop.borrow()
            && crate::host_platform::with_config(self.access.config.clone(), || {
                self.access.authorized()
            })
            && self.task.as_ref().is_none_or(|task| !task.is_finished())
            && self
                .shared
                .as_ref()
                .is_none_or(|listener| !listener.task.is_finished())
            && !self
                .access
                .check_target()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            && self.tailnet.try_lock().is_ok_and(|mut session| {
                session
                    .as_mut()
                    .is_none_or(crate::tailnet::Session::is_running)
            })
    }

    pub(crate) fn add_authority(&self, authority: PreviewAuthority) {
        let mut authorities = self
            .access
            .authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        authorities.insert(authority.id(), authority);
        self.access
            .authority_revision
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn expiring_access_id(&self) -> String {
        format!("preview:{}", self.access.expiry_id)
    }

    fn renewable_lifetime(
        &self,
        sources: &BTreeMap<String, PreviewAuthority>,
        now: Instant,
        wall_now: time::OffsetDateTime,
    ) -> Option<(f64, std::collections::BTreeSet<String>)> {
        if *self.access.stop.borrow()
            || self.access.config != crate::host_platform::config_path()
            || self.access.check_run().is_err()
        {
            return None;
        }
        let mut remaining: f64 = 0.;
        let mut active_sources = std::collections::BTreeSet::new();
        for (id, authority) in sources.iter().filter(|(_, authority)| authority.active()) {
            active_sources.insert(id.clone());
            let seconds = match authority {
                PreviewAuthority::Operator => return None,
                PreviewAuthority::OperatorUntil(until) => {
                    until.saturating_duration_since(now).as_secs_f64()
                }
                PreviewAuthority::Action {
                    issued,
                    renewed_until,
                    ..
                } => {
                    let end = crate::policy::parse_expiry(
                        renewed_until.as_deref().or(issued.expires_at.as_deref())?,
                    )?;
                    (end - wall_now).as_seconds_f64()
                }
            };
            remaining = remaining.max(seconds);
        }
        (remaining > 0.).then_some((remaining, active_sources))
    }

    fn expiry_revision(&self, active_sources: &std::collections::BTreeSet<String>) -> u64 {
        let version = self
            .access
            .authority_revision
            .load(std::sync::atomic::Ordering::Relaxed);
        crate::expiring_access::expiry_revision(&(version, active_sources))
    }

    fn expiry_view(
        &self,
        expires_at: Option<i64>,
        revision: u64,
        max_add_seconds: u32,
    ) -> crate::expiring_access::ExpiringAccess {
        crate::expiring_access::ExpiringAccess {
            id: self.expiring_access_id(),
            revision,
            kind: if self.access.web {
                "web_publication"
            } else {
                "desktop_preview"
            }
            .into(),
            agent: self.access.agent.clone(),
            expires_at,
            end_condition: Some("Current guest run ends or preview is stopped or revoked".into()),
            guest_port: self.access.web.then_some(self.access.guest_port),
            audience: Some(
                if self.is_tailnet() {
                    "tailnet"
                } else {
                    "local"
                }
                .into(),
            ),
            max_add_seconds,
            scope: None,
        }
    }

    fn source_max_extension(source: &PreviewAuthority, end: i64, now: time::OffsetDateTime) -> u32 {
        match source {
            PreviewAuthority::Operator => 0,
            PreviewAuthority::OperatorUntil(_) => u32::MAX,
            PreviewAuthority::Action { issued, state, .. } => state
                .read()
                .ok()
                .and_then(|runtime| {
                    runtime.policy.as_ref().map(|policy| {
                        time::OffsetDateTime::from_unix_timestamp(end)
                            .ok()
                            .map_or(0, |end| issued.max_extension(policy, end, now))
                    })
                })
                .unwrap_or(0),
        }
    }

    fn max_extension(
        sources: &BTreeMap<String, PreviewAuthority>,
        end: i64,
        now: time::OffsetDateTime,
    ) -> u32 {
        sources
            .values()
            .filter(|source| source.active())
            .map(|source| Self::source_max_extension(source, end, now))
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn expiring_access(&self) -> Option<crate::expiring_access::ExpiringAccess> {
        let sources = self.access.authorities.lock().ok()?;
        let wall_now = time::OffsetDateTime::now_utc();
        if !*self.access.stop.borrow()
            && self.access.check_run().is_ok()
            && sources
                .values()
                .any(|source| matches!(source, PreviewAuthority::Operator) && source.active())
        {
            return Some(self.expiry_view(
                None,
                self.expiry_revision(&sources.keys().cloned().collect()),
                0,
            ));
        }
        let (remaining, active_sources) =
            self.renewable_lifetime(&sources, Instant::now(), wall_now)?;
        let expires_at =
            crate::expiring_access::display_expiry(wall_now.unix_timestamp(), remaining)?;
        Some(self.expiry_view(
            Some(expires_at),
            self.expiry_revision(&active_sources),
            Self::max_extension(&sources, expires_at, wall_now),
        ))
    }

    pub(crate) fn extend_expiring_access(
        &self,
        request: &crate::expiring_access::Extend,
    ) -> Result<crate::expiring_access::Extension, &'static str> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut sources = self
            .access
            .authorities
            .lock()
            .map_err(|_| "Preview state unavailable.")?;
        let now = Instant::now();
        let wall_now = time::OffsetDateTime::now_utc();
        let (remaining, active_sources) = self
            .renewable_lifetime(&sources, now, wall_now)
            .ok_or("The preview ended or its guest run changed. Refresh expiring access.")?;
        let revision = self.expiry_revision(&active_sources);
        if revision != request.revision {
            return Err("The preview changed. Refresh expiring access.");
        }
        let old_expiry =
            crate::expiring_access::display_expiry(wall_now.unix_timestamp(), remaining)
                .ok_or("The current expiry is outside the supported time range.")?;
        let new_expiry = old_expiry
            .checked_add(i64::from(request.add_seconds))
            .ok_or("The extended expiry is outside the supported time range.")?;
        let until = now
            .checked_add(Duration::from_secs_f64(
                remaining + f64::from(request.add_seconds),
            ))
            .ok_or("The extended expiry is outside the supported time range.")?;
        let old_limit = Self::max_extension(&sources, old_expiry, wall_now);
        if request.add_seconds == 0 || request.add_seconds > old_limit {
            return Err(
                "The extension exceeds the current authority bounds. Refresh expiring access.",
            );
        }
        let source = sources
            .values_mut()
            .find(|source| {
                source.active()
                    && Self::source_max_extension(source, old_expiry, wall_now)
                        >= request.add_seconds
            })
            .ok_or("The preview authority changed. Refresh expiring access.")?;
        match source {
            PreviewAuthority::OperatorUntil(deadline) => *deadline = until,
            PreviewAuthority::Action { renewed_until, .. } => {
                *renewed_until = Some(
                    time::OffsetDateTime::from_unix_timestamp(new_expiry)
                        .map_err(|_| "The extended expiry is outside the supported time range.")?
                        .format(&time::format_description::well_known::Rfc3339)
                        .map_err(|_| "The extended expiry is outside the supported time range.")?,
                );
            }
            PreviewAuthority::Operator => return Err("This preview has no finite deadline."),
        }
        self.access.authority_revision.fetch_add(1, Relaxed);
        let new_revision = self.expiry_revision(&active_sources);
        Ok(crate::expiring_access::Extension {
            previous: self.expiry_view(Some(old_expiry), revision, old_limit),
            current: self.expiry_view(
                Some(new_expiry),
                new_revision,
                Self::max_extension(&sources, new_expiry, wall_now),
            ),
        })
    }

    pub(crate) fn is_tailnet(&self) -> bool {
        self.tailnet_port.is_some()
    }

    pub(crate) fn authority_view(&self, approval_id: Option<&str>) -> Option<serde_json::Value> {
        let authorities = self
            .access
            .authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if approval_id.is_some_and(|id| {
            authorities
                .get(id)
                .is_none_or(|authority| !authority.active())
        }) {
            return None;
        }
        let sources: Vec<_> = authorities
            .values()
            .filter(|authority| authority.active())
            .map(|authority| match authority {
                PreviewAuthority::Operator => json!({"kind":"operator"}),
                PreviewAuthority::OperatorUntil(until) => json!({"kind":"operator","remaining_seconds":until.saturating_duration_since(Instant::now()).as_secs()}),
                PreviewAuthority::Action { issued, renewed_until, .. } => {
                    json!({"kind":"action","authority":issued,"effective_expires_at":renewed_until.as_deref().or(issued.expires_at.as_deref())})
                }
            })
            .collect();
        Some(
            json!({"agent_id":self.access.agent_id,"agent":self.access.agent,"run_id":self.access.run_id,"guest_port":self.access.guest_port,"sources":sources}),
        )
    }

    pub(crate) fn authority_active(&self, approval_id: &str) -> bool {
        !*self.access.stop.borrow()
            && self
                .access
                .authorities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(approval_id)
                .is_some_and(PreviewAuthority::active)
    }

    pub(crate) fn authority_expiry(&self, approval_id: &str) -> Option<String> {
        let authorities = self.access.authorities.lock().ok()?;
        match authorities.get(approval_id)? {
            PreviewAuthority::Action {
                issued,
                renewed_until,
                ..
            } => renewed_until.clone().or_else(|| issued.expires_at.clone()),
            _ => None,
        }
    }

    pub(crate) fn remove_authority(&self, approval_id: &str) {
        let mut authorities = self
            .access
            .authorities
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if authorities.remove(approval_id).is_some() {
            self.access
                .authority_revision
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(crate) async fn open_existing(&mut self) -> Option<serde_json::Value> {
        if !self.is_running() {
            return None;
        }
        let mut unlock = self.access.unlock.lock().await;
        let item = self.expiring_access()?;
        Some(json!({
            "id": item.id, "agent_id": self.access.agent_id, "url": self.url,
            "unlock_code": unlock.renew()
        }))
    }

    pub(crate) async fn issue_unlock_code(&self) -> String {
        self.access.unlock.lock().await.renew()
    }

    pub(crate) async fn unlock_code(&self) -> String {
        self.access
            .unlock
            .lock()
            .await
            .code
            .clone()
            .unwrap_or_default()
    }

    pub(crate) async fn close(&mut self) {
        self.access.stop.send_replace(true);
        let _ = (&mut self.authority_task).await;
        if let Some(task) = &mut self.task {
            let _ = task.await;
        }
        // A shared listener can keep serving other agents. Wait only for this
        // route's clients to release their streams before retiring the route.
        let _closed = self.access.connections.acquire_many(64).await;
        if let Some(mut shared) = self.shared.take()
            && let Some(listener) = Arc::get_mut(&mut shared)
        {
            let _ = listener.stop.send(true);
            let _ = (&mut listener.task).await;
        }
        if let Some(mut tailnet) = self.tailnet.lock().await.take() {
            tailnet.stop().await;
        }
        if self.opened {
            crate::host_events::write(
                &self.access.agent,
                "agent.preview_close",
                "agent",
                format!(
                    "Preview closed for {}:127.0.0.1:{}",
                    self.access.agent, self.access.guest_port
                ),
                Some("agent-preview"),
                json!({"agent":self.access.agent,"guest_port":self.access.guest_port,
                    "host_port":self.access.host_port,"tailnet_port":self.tailnet_port}),
            );
            self.opened = false;
        }
    }
}

impl Drop for Preview {
    fn drop(&mut self) {
        self.access.stop.send_replace(true);
        // The authority task observes stop and retires only this preview's Serve
        // session. Its weak reference cannot keep a retired preview alive.
    }
}

#[derive(Clone)]
enum Target {
    Single(Arc<Access>),
    Named(NamedPreviews),
}

impl Target {
    fn select(&self, request: &Request) -> Option<Arc<Access>> {
        match self {
            Self::Single(access) => Some(access.clone()),
            Self::Named(routes) => {
                let mut hosts = request
                    .headers
                    .iter()
                    .filter(|header| header.name.eq_ignore_ascii_case("Host"));
                let host = &hosts.next()?.value;
                if hosts.next().is_some() {
                    return None;
                }
                let authority = host.parse::<hyper::http::uri::Authority>().ok()?;
                if host.contains('@') || (host.contains(':') && authority.port_u16().is_none()) {
                    return None;
                }
                let host = authority.host().to_ascii_lowercase();
                let agent = host.strip_suffix(".localhost")?;
                if !crate::host_platform::valid_agent_name(agent) {
                    return None;
                }
                routes
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .get(agent)?
                    .upgrade()
            }
        }
    }
}

async fn accept(listener: TcpListener, target: Target, mut stop: watch::Receiver<bool>) {
    let mut connections = JoinSet::new();
    // Bound clients still sending their headers. Each selected preview keeps
    // its own existing 64-connection limit.
    let slots = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else { continue; };
                    let target = target.clone();
                    connections.spawn(async move {
                        let _ = connection(socket, target, slot).await;
                    });
                }
                Err(_) => break,
            },
            Some(_) = connections.join_next() => {}
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

#[derive(Clone)]
struct Header {
    name: String,
    value: String,
}

struct Request {
    method: String,
    path: String,
    version: String,
    headers: Vec<Header>,
    rest: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }
    fn upgrade(&self) -> bool {
        self.header("Upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
            && self
                .header("Connection")
                .is_some_and(|value| value.to_ascii_lowercase().contains("upgrade"))
    }
}

async fn read_head<R: AsyncRead + Unpin>(stream: &mut R) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut data = Vec::new();
    loop {
        if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = data.split_off(end + 4);
            return Ok((data, rest));
        }
        if data.len() >= MAX_HEADER {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "preview headers too large",
            ));
        }
        let mut chunk = [0u8; 4096];
        let size = stream.read(&mut chunk).await?;
        if size == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "preview relay closed before response headers",
            ));
        }
        data.extend_from_slice(&chunk[..size]);
    }
}

async fn read_request(socket: &mut TcpStream) -> std::io::Result<Request> {
    let (head, rest) = read_head(socket).await?;
    // HTTP/1 header values are byte strings. Latin-1 decoding retains each
    // octet so a valid non-UTF-8 header does not become a rejected request.
    let head: String = head.into_iter().map(char::from).collect();
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or_default().split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let version = parts.next().unwrap_or_default().to_owned();
    if method.is_empty()
        || !path.starts_with('/')
        || !version.starts_with("HTTP/1.")
        || parts.next().is_some()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid preview request line",
        ));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid preview header")
        })?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid preview header name",
            ));
        }
        headers.push(Header {
            name: name.to_owned(),
            value: value.trim_matches([' ', '\t']).to_owned(),
        });
    }
    Ok(Request {
        method,
        path,
        version,
        headers,
        rest,
    })
}

async fn reply(
    socket: &mut TcpStream,
    status: &str,
    headers: &[(&str, String)],
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    socket.write_all(head.as_bytes()).await?;
    if !head_only {
        socket.write_all(body).await?;
    }
    Ok(())
}

async fn reply_status(
    socket: &mut TcpStream,
    status: &str,
    code: u16,
    headers: &[(&str, String)],
    body: &[u8],
    head_only: bool,
) -> std::io::Result<(u16, u64)> {
    reply(socket, status, headers, body, head_only).await?;
    Ok((code, if head_only { 0 } else { body.len() as u64 }))
}

fn cookie_token(request: &Request, cookie_name: &str) -> Option<String> {
    request.header("Cookie")?.split(';').find_map(|entry| {
        let (name, value) = entry.trim().split_once('=')?;
        (name == cookie_name).then(|| value.trim_matches('"').to_owned())
    })
}

fn authorized(request: &Request, access: &Access) -> bool {
    request
        .header("X-SafeYolo-Preview-Token")
        .map(str::to_owned)
        .or_else(|| cookie_token(request, &access.cookie_name))
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(access.token.as_bytes())))
}

fn forwarded_https(request: &Request) -> bool {
    request.header("X-Forwarded-Proto") == Some("https")
        && request
            .header("X-Forwarded-Host")
            .is_some_and(|value| !value.is_empty())
}

fn local_origin(request: &Request, access: &Access) -> bool {
    if matches!(
        request.header("Sec-Fetch-Site"),
        Some("cross-site" | "same-site")
    ) {
        return false;
    }
    let Some(origin) = request.header("Origin") else {
        return true;
    };
    let (scheme, host) = if !access.named_host && forwarded_https(request) {
        (
            "https",
            request.header("X-Forwarded-Host").unwrap_or_default(),
        )
    } else {
        ("http", request.header("Host").unwrap_or_default())
    };
    origin == format!("{scheme}://{host}")
}

fn form_value(request: &Request, body: &[u8], field: &str) -> String {
    if !request
        .header("Content-Type")
        .is_some_and(|value| value.contains("application/x-www-form-urlencoded"))
    {
        return String::new();
    }
    let Ok(body) = std::str::from_utf8(body) else {
        return String::new();
    };
    body.split('&')
        .find_map(|part| {
            let (name, value) = part.split_once('=')?;
            (name == field).then(|| {
                percent_decode_str(&value.replace('+', " "))
                    .decode_utf8_lossy()
                    .trim()
                    .to_owned()
            })
        })
        .unwrap_or_default()
}

fn unlock_html(request: &Request, web: bool) -> String {
    if !web {
        return UNLOCK_HTML.into();
    }
    let target = request
        .path
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    UNLOCK_HTML.replace(
        "<label>",
        &format!("<input type=\"hidden\" name=\"return_to\" value=\"{target}\"><label>"),
    )
}

fn preview_log_path<'a>(request: &'a Request, access: &Access) -> &'a str {
    if access.web {
        request.path.split('?').next().unwrap_or("/")
    } else {
        &request.path
    }
}

fn log_preview(
    access: &Access,
    request: &Request,
    event: &str,
    summary: String,
    status: Option<u16>,
    started: Instant,
    bytes_out: u64,
) {
    // An app callback can carry an authorization code in its query. Retain the
    // route and transport facts, never those query values in preview events.
    let path = preview_log_path(request, access);
    let mut details = json!({
        "agent":access.agent,"guest_port":access.guest_port,"host_port":access.host_port,
        "method":request.method,"path":path,"bytes_in":0,"bytes_out":bytes_out,
        "duration_ms":((started.elapsed().as_secs_f64() * 10_000.0).round() / 10.0)
    });
    details["query_withheld"] = json!(access.web && request.path.contains('?'));
    if let Some(status) = status {
        details["status"] = status.into();
    }
    crate::host_events::write(
        &access.agent,
        event,
        if event.starts_with("agent.") {
            "agent"
        } else {
            "traffic"
        },
        summary,
        Some("agent-preview"),
        details,
    );
}

async fn read_body(
    socket: &mut TcpStream,
    request: &Request,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let length = request
        .header("Content-Length")
        .unwrap_or("0")
        .parse::<usize>()
        .unwrap_or(0);
    if length > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "preview body too large",
        ));
    }
    let mut body = request.rest[..request.rest.len().min(length)].to_vec();
    while body.len() < length {
        let mut chunk = vec![0u8; (length - body.len()).min(64 * 1024)];
        let size = socket.read(&mut chunk).await?;
        if size == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "preview client closed during body",
            ));
        }
        body.extend_from_slice(&chunk[..size]);
    }
    Ok(body)
}

async fn connection(
    mut socket: TcpStream,
    target: Target,
    pending: tokio::sync::OwnedSemaphorePermit,
) -> std::io::Result<()> {
    let request =
        match tokio::time::timeout(Duration::from_secs(10), read_request(&mut socket)).await {
            Ok(Ok(request)) => request,
            Ok(Err(error)) => {
                let _ = reply(
                    &mut socket,
                    "400 Bad Request",
                    &[("Content-Type", "application/json".into())],
                    b"{\"error\":\"invalid preview request\"}",
                    false,
                )
                .await;
                return Err(error);
            }
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "preview request headers timed out",
                ));
            }
        };
    drop(pending);
    let Some(access) = target.select(&request) else {
        return reply(
            &mut socket,
            "404 Not Found",
            &[("Content-Type", "application/json".into())],
            b"{\"error\":\"no open preview for this agent host\"}",
            request.method == "HEAD",
        )
        .await;
    };
    let Ok(_slot) = access.connections.clone().try_acquire_owned() else {
        return Ok(());
    };
    let mut stop = access.stop.subscribe();
    if *stop.borrow() {
        return Ok(());
    }
    crate::host_platform::in_config(access.config.clone(), async {
        if !access.authorized() {
            return reply(
                &mut socket,
                "403 Forbidden",
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"preview authority expired or revoked\"}",
                false,
            )
            .await;
        }
        tokio::select! {
            result = serve(socket, request, access.clone()) => result,
            _ = stop.changed() => Ok(()),
        }
    })
    .await
}

async fn serve(
    mut socket: TcpStream,
    mut request: Request,
    access: Arc<Access>,
) -> std::io::Result<()> {
    let started = Instant::now();
    let head_only = request.method == "HEAD";
    if request.path.starts_with("/_safeyolo_preview") {
        if request.path != "/_safeyolo_preview/unlock" {
            return reply(
                &mut socket,
                "404 Not Found",
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"preview control path not found\"}",
                head_only,
            )
            .await;
        }
        if request.method == "GET" {
            return reply(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "text/html; charset=utf-8".into()),
                    ("Cache-Control", "no-store".into()),
                ],
                unlock_html(&request, access.web).as_bytes(),
                false,
            )
            .await;
        }
        if request.method != "POST" {
            return reply(
                &mut socket,
                "405 Method Not Allowed",
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"method not allowed\"}",
                head_only,
            )
            .await;
        }
        if !local_origin(&request, &access) {
            let result = reply(
                &mut socket,
                "403 Forbidden",
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"unlock request rejected\"}",
                false,
            )
            .await;
            log_preview(
                &access,
                &request,
                "traffic.preview_error",
                "preview unlock origin rejected".into(),
                Some(403),
                started,
                0,
            );
            return result;
        }
        let body = match tokio::time::timeout(
            Duration::from_secs(10),
            read_body(&mut socket, &request, MAX_UNLOCK_BODY),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "preview unlock body timed out",
            )
        })? {
            Ok(body) => body,
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                let result = reply(
                    &mut socket,
                    "413 Content Too Large",
                    &[("Content-Type", "application/json".into())],
                    b"{\"error\":\"preview unlock body too large\"}",
                    false,
                )
                .await;
                log_preview(
                    &access,
                    &request,
                    "traffic.preview_error",
                    "preview unlock body too large".into(),
                    Some(413),
                    started,
                    0,
                );
                return result;
            }
            Err(error) => return Err(error),
        };
        let code = form_value(&request, &body, "code");
        let mut unlock = access.unlock.lock().await;
        if unlock.locked || unlock.code.is_none() {
            let result = reply(
                &mut socket,
                "423 Locked",
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"preview unlock is locked\"}",
                false,
            )
            .await;
            log_preview(
                &access,
                &request,
                "traffic.preview_error",
                "preview unlock locked".into(),
                Some(423),
                started,
                0,
            );
            return result;
        }
        if Instant::now() > unlock.expires {
            unlock.locked = true;
            let result = reply(
                &mut socket,
                "410 Gone",
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"preview unlock code expired\"}",
                false,
            )
            .await;
            log_preview(
                &access,
                &request,
                "traffic.preview_error",
                "preview unlock expired".into(),
                Some(410),
                started,
                0,
            );
            return result;
        }
        if !bool::from(
            code.as_bytes()
                .ct_eq(unlock.code.as_ref().unwrap().as_bytes()),
        ) {
            unlock.failures += 1;
            if unlock.failures >= 5 {
                unlock.locked = true;
            }
            let result = reply(
                &mut socket,
                "403 Forbidden",
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"preview unlock code invalid\"}",
                false,
            )
            .await;
            log_preview(
                &access,
                &request,
                "traffic.preview_error",
                "preview unlock code invalid".into(),
                Some(403),
                started,
                0,
            );
            return result;
        }
        unlock.code = None;
        drop(unlock);
        let secure = if !access.named_host && forwarded_https(&request) {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!(
            "{}={}; Path=/; HttpOnly; SameSite=Strict{secure}",
            access.cookie_name, access.token
        );
        let target = form_value(&request, &body, "return_to");
        let target = if access.web
            && target.starts_with('/')
            && !target.starts_with("//")
            && !target.contains('\\')
            && !target.chars().any(|c| c.is_control() || c.is_whitespace())
            && !target.starts_with("/_safeyolo_preview")
        {
            target.as_str()
        } else if access.web {
            "/"
        } else {
            "/_safeyolo_desktop/"
        };
        let result = reply(
            &mut socket,
            "303 See Other",
            &[
                ("Location", target.into()),
                ("Set-Cookie", cookie),
                ("Cache-Control", "no-store".into()),
            ],
            b"",
            false,
        )
        .await;
        if result.is_ok() {
            log_preview(
                &access,
                &request,
                "agent.preview_unlock",
                "preview unlocked".into(),
                Some(303),
                started,
                0,
            );
        }
        return result;
    }
    if !authorized(&request, &access) {
        if request.path.starts_with("/_safeyolo_desktop/") && request.path != "/_safeyolo_desktop/"
        {
            return reply(
                &mut socket,
                "401 Unauthorized",
                &[
                    ("Content-Type", "application/json".into()),
                    ("Cache-Control", "no-store".into()),
                ],
                b"{\"access\":\"unlock_required\"}",
                head_only,
            )
            .await;
        }
        let result = reply(
            &mut socket,
            "200 OK",
            &[
                ("Content-Type", "text/html; charset=utf-8".into()),
                ("Cache-Control", "no-store".into()),
            ],
            unlock_html(&request, access.web).as_bytes(),
            head_only,
        )
        .await;
        log_preview(
            &access,
            &request,
            "traffic.preview_error",
            "preview session missing".into(),
            Some(401),
            Instant::now(),
            0,
        );
        return result;
    }
    if let Err(error) = access.check_target() {
        let (status, body) = if error.kind() == std::io::ErrorKind::NotFound {
            ("410 Gone", "{\"access\":\"target_changed\"}")
        } else {
            ("503 Service Unavailable", "{\"access\":\"unknown\"}")
        };
        return reply(
            &mut socket,
            status,
            &[
                ("Content-Type", "application/json".into()),
                ("Cache-Control", "no-store".into()),
            ],
            body.as_bytes(),
            head_only,
        )
        .await;
    }
    // Preview cookies are host-scoped. A page on another localhost port must
    // not use those cookies to open this agent's legacy viewer WebSocket.
    if !local_origin(&request, &access) {
        return reply(
            &mut socket,
            "403 Forbidden",
            &[("Content-Type", "application/json".into())],
            b"{\"access\":\"origin_refused\"}",
            head_only,
        )
        .await;
    }
    let mut viewer_id = None;
    let mut viewer_asset = false;
    if !access.web && request.path.starts_with("/_safeyolo_desktop/") {
        if request.method != "GET" && request.method != "HEAD" {
            return reply(
                &mut socket,
                "405 Method Not Allowed",
                &[],
                b"Use GET or HEAD",
                head_only,
            )
            .await;
        }
        let headers = [
            ("Cache-Control", "no-store".into()),
            ("X-Content-Type-Options", "nosniff".into()),
        ];
        match request.path.as_str() {
            "/_safeyolo_desktop/" => {
                return reply(
                    &mut socket,
                    "200 OK",
                    &[
                        headers[0].clone(),
                        headers[1].clone(),
                        ("Content-Type", "text/html; charset=utf-8".into()),
                    ],
                    include_bytes!("desktop_page.html"),
                    head_only,
                )
                .await;
            }
            "/_safeyolo_desktop/page.js" => {
                return reply(
                    &mut socket,
                    "200 OK",
                    &[
                        headers[0].clone(),
                        headers[1].clone(),
                        ("Content-Type", "text/javascript; charset=utf-8".into()),
                    ],
                    include_bytes!("desktop_page.js"),
                    head_only,
                )
                .await;
            }
            "/_safeyolo_desktop/diagnostics" => {
                let mut cached = access.diagnostics.lock().await;
                if cached
                    .as_ref()
                    .is_none_or(|(when, _)| when.elapsed() >= Duration::from_secs(3))
                {
                    let value =
                        crate::desktop_diagnostics::snapshot(&access.agent, &access.agent_id).await;
                    *cached = Some((Instant::now(), value));
                }
                if let Err(error) = access.check_target() {
                    let status = if error.kind() == std::io::ErrorKind::NotFound {
                        "410 Gone"
                    } else {
                        "503 Service Unavailable"
                    };
                    return reply(
                        &mut socket,
                        status,
                        &[("Content-Type", "application/json".into())],
                        b"{\"access\":\"target_changed\"}",
                        head_only,
                    )
                    .await;
                }
                let mut value = cached.as_ref().unwrap().1.clone();
                value["access"] = "valid".into();
                return reply(
                    &mut socket,
                    "200 OK",
                    &[
                        headers[0].clone(),
                        ("Content-Type", "application/json".into()),
                    ],
                    &serde_json::to_vec(&value)?,
                    head_only,
                )
                .await;
            }
            path if path.starts_with("/_safeyolo_desktop/session?") => {
                let id = path.trim_start_matches("/_safeyolo_desktop/session?");
                if valid_attempt_id(id) {
                    let bytes =
                        serde_json::to_vec(&crate::desktop_session::status(&access.sessions, id))?;
                    return reply(
                        &mut socket,
                        "200 OK",
                        &[
                            headers[0].clone(),
                            ("Content-Type", "application/json".into()),
                        ],
                        &bytes,
                        head_only,
                    )
                    .await;
                }
            }
            path if path.starts_with("/_safeyolo_desktop/viewer?") && request.upgrade() => {
                let id = path.trim_start_matches("/_safeyolo_desktop/viewer?");
                if valid_attempt_id(id) {
                    viewer_id = Some(id.to_owned());
                    request.path = "/websockify".into();
                    // The native guest bridge does not negotiate compression.
                    request.headers.retain(|header| {
                        !header.name.eq_ignore_ascii_case("Sec-WebSocket-Extensions")
                    });
                }
            }
            path if path.starts_with("/_safeyolo_desktop/assets/") => {
                if let Some((id, asset)) = path
                    .trim_start_matches("/_safeyolo_desktop/assets/")
                    .split_once('/')
                    && valid_attempt_id(id)
                {
                    request.path = format!("/{asset}");
                    viewer_asset = true;
                }
            }
            _ => (),
        }
        if request.path.starts_with("/_safeyolo_desktop/") {
            return reply(
                &mut socket,
                "404 Not Found",
                &[],
                b"Desktop path not found",
                head_only,
            )
            .await;
        }
    }
    let started = Instant::now();
    log_preview(
        &access,
        &request,
        "traffic.preview_request",
        format!(
            "preview {} {}",
            request.method,
            preview_log_path(&request, &access)
        ),
        None,
        started,
        0,
    );
    let transfer = async {
        if viewer_asset {
            // Dynamic imports cannot cancel their fetches. Bound the complete
            // asset relay, including a guest that sends headers but no body.
            tokio::time::timeout(Duration::from_secs(20), async {
                #[cfg(target_os = "macos")]
                let _asset_slot = access
                    .viewer_assets
                    .acquire()
                    .await
                    .map_err(std::io::Error::other)?;
                relay(socket, &request, &access, viewer_id).await
            })
            .await
            .unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "viewer asset response timed out",
                ))
            })
        } else {
            relay(socket, &request, &access, viewer_id).await
        }
    };
    let result = tokio::select! {
        result = transfer => result,
        error = wait_for_run_change(&access) => Err(error),
    };
    match &result {
        Ok((status, bytes_out)) => log_preview(
            &access,
            &request,
            "traffic.preview_response",
            format!(
                "preview {} {} -> {status}",
                request.method,
                preview_log_path(&request, &access)
            ),
            Some(*status),
            started,
            *bytes_out,
        ),
        Err(error) => log_preview(
            &access,
            &request,
            "traffic.preview_error",
            error.to_string(),
            Some(
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) {
                    499
                } else {
                    502
                },
            ),
            started,
            0,
        ),
    }
    result.map(|_| ())
}

fn valid_attempt_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn guest_request(request: &Request, access: &Access) -> Vec<u8> {
    let upgrade = request.upgrade();
    let mut result = Vec::new();
    result.extend_from_slice(request.method.as_bytes());
    result.push(b' ');
    result.extend(request.path.chars().map(|value| value as u8));
    result.push(b' ');
    result.extend_from_slice(request.version.as_bytes());
    if access.web {
        // Preserve the browser origin (including an SSH-forwarded endpoint)
        // for app redirects and OAuth callbacks. The publication token and
        // same-origin checks remain owned by this preview listener.
        result.extend_from_slice(
            format!(
                "\r\nHost: {}\r\n",
                request.header("Host").unwrap_or_default()
            )
            .as_bytes(),
        );
    } else {
        result
            .extend_from_slice(format!("\r\nHost: 127.0.0.1:{}\r\n", access.guest_port).as_bytes());
    }
    for header in &request.headers {
        let lower = header.name.to_ascii_lowercase();
        if lower == "host"
            || lower == "x-safeyolo-preview-token"
            || lower.starts_with("tailscale-")
            || matches!(
                lower.as_str(),
                "forwarded"
                    | "x-forwarded-for"
                    | "x-forwarded-host"
                    | "x-forwarded-proto"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "keep-alive"
                    | "te"
                    | "trailer"
            )
            || (!upgrade && matches!(lower.as_str(), "connection" | "upgrade"))
        {
            continue;
        }
        if lower == "cookie" {
            let cookies = header
                .value
                .split(';')
                .filter(|part| !part.trim().starts_with("safeyolo_preview_token_"))
                .collect::<Vec<_>>()
                .join("; ");
            if !cookies.is_empty() {
                result.extend_from_slice(header.name.as_bytes());
                result.extend_from_slice(b": ");
                result.extend(cookies.chars().map(|value| value as u8));
                result.extend_from_slice(b"\r\n");
            }
        } else {
            result.extend_from_slice(header.name.as_bytes());
            result.extend_from_slice(b": ");
            result.extend(header.value.chars().map(|value| value as u8));
            result.extend_from_slice(b"\r\n");
        }
    }
    result.extend_from_slice(b"X-SafeYolo-Preview: 1\r\n");
    if !upgrade {
        result.extend_from_slice(b"Connection: close\r\n");
    }
    result.extend_from_slice(b"\r\n");
    result
}

async fn relay(
    mut socket: TcpStream,
    request: &Request,
    access: &Access,
    viewer_id: Option<String>,
) -> std::io::Result<(u16, u64)> {
    let agent = &access.agent;
    if access.check_run().is_err() {
        return reply_status(
            &mut socket,
            "502 Bad Gateway",
            502,
            &[("Content-Type", "application/json".into())],
            b"{\"error\":\"guest run identity is unverified\"}",
            request.method == "HEAD",
        )
        .await;
    }
    let upgrade = request.upgrade();
    // The relay reads one body length and forwards raw HTTP/1 headers. A
    // second length could make the guest parse a different request boundary.
    if request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("Content-Length"))
        .count()
        > 1
    {
        return reply_status(
            &mut socket,
            "502 Bad Gateway",
            502,
            &[("Content-Type", "application/json".into())],
            b"{\"error\":\"ambiguous preview request Content-Length\"}",
            request.method == "HEAD",
        )
        .await;
    }
    if request
        .header("Transfer-Encoding")
        .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
    {
        return reply_status(
            &mut socket,
            "502 Bad Gateway",
            502,
            &[("Content-Type", "application/json".into())],
            b"{\"error\":\"chunked request bodies are not supported by preview\"}",
            request.method == "HEAD",
        )
        .await;
    }
    let length = match request.header("Content-Length") {
        Some(value) => match value.parse::<usize>() {
            Ok(length) => length,
            Err(_) => {
                return reply_status(
                    &mut socket,
                    "502 Bad Gateway",
                    502,
                    &[("Content-Type", "application/json".into())],
                    b"{\"error\":\"invalid preview request Content-Length\"}",
                    request.method == "HEAD",
                )
                .await;
            }
        },
        None => 0,
    };
    let retryable = !upgrade && length <= MAX_RETRY_BODY;
    let body = if retryable {
        Some(read_body(&mut socket, request, MAX_RETRY_BODY).await?)
    } else {
        None
    };
    let header = guest_request(request, access);
    let started = Instant::now();
    loop {
        // A retry must not send the previous run's request to a new run.
        access.check_run()?;
        let mut guest = match tokio::time::timeout(
            Duration::from_secs(12),
            crate::host_platform::open_guest_port(agent, access.guest_port),
        )
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "guest transport timed out",
            ))
        }) {
            Ok(guest) => guest,
            Err(error) => {
                if retryable && error.kind() == std::io::ErrorKind::ConnectionRefused {
                    if request.header("X-SafeYolo-Waiting-Room-Poll") != Some("1")
                        && started.elapsed() < Duration::from_secs(5)
                    {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                    return waiting_room(&mut socket, request, agent, access.guest_port, upgrade)
                        .await;
                }
                return reply_status(
                    &mut socket,
                    "502 Bad Gateway",
                    502,
                    &[("Content-Type", "application/json".into())],
                    b"{\"error\":\"preview relay could not reach agent\"}",
                    request.method == "HEAD",
                )
                .await;
            }
        };
        access.check_run()?;
        let sent = async {
            guest.write_all(&header).await?;
            if let Some(body) = &body {
                guest.write_all(body).await?;
            } else if !upgrade {
                let initial = request.rest.len().min(length);
                guest.write_all(&request.rest[..initial]).await?;
                let mut remaining = length.saturating_sub(initial);
                while remaining > 0 {
                    let mut chunk = vec![0u8; remaining.min(64 * 1024)];
                    let size = socket.read(&mut chunk).await?;
                    if size == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "preview client closed during body",
                        ));
                    }
                    guest.write_all(&chunk[..size]).await?;
                    remaining -= size;
                }
            } else {
                guest.write_all(&request.rest).await?;
            }
            guest.flush().await
        }
        .await;
        if sent.is_err() {
            return reply_status(
                &mut socket,
                "502 Bad Gateway",
                502,
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"preview relay failed\"}",
                request.method == "HEAD",
            )
            .await;
        }
        let (head, rest) =
            match tokio::time::timeout(Duration::from_secs(12), read_head(&mut guest))
                .await
                .unwrap_or_else(|_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "guest response timed out",
                    ))
                }) {
                Ok(response) => response,
                Err(error)
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
                        && retryable
                        && matches!(request.method.as_str(), "GET" | "HEAD") =>
                {
                    // A form or API operation may have completed before the
                    // reply was lost. Never replay those application bytes.
                    if request.header("X-SafeYolo-Waiting-Room-Poll") != Some("1")
                        && started.elapsed() < Duration::from_secs(5)
                    {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                    return waiting_room(&mut socket, request, agent, access.guest_port, upgrade)
                        .await;
                }
                Err(_) => {
                    return reply_status(
                        &mut socket,
                        "502 Bad Gateway",
                        502,
                        &[("Content-Type", "application/json".into())],
                        b"{\"error\":\"preview relay failed\"}",
                        request.method == "HEAD",
                    )
                    .await;
                }
            };
        let status = head
            .split(|byte| *byte == b'\r')
            .next()
            .and_then(|line| std::str::from_utf8(line).ok())
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|code| (100..=599).contains(code));
        let Some(status) = status else {
            return reply_status(
                &mut socket,
                "502 Bad Gateway",
                502,
                &[("Content-Type", "application/json".into())],
                b"{\"error\":\"invalid preview response\"}",
                request.method == "HEAD",
            )
            .await;
        };
        let mut response = head;
        response.truncate(response.len() - 2);
        response.extend_from_slice(
            format!(
                "X-SafeYolo-Agent: {agent}\r\nX-SafeYolo-Preview-Port: {}\r\n\r\n",
                access.guest_port
            )
            .as_bytes(),
        );
        socket.write_all(&response).await?;
        if request.method == "HEAD" {
            return Ok((status, 0));
        }
        if viewer_id.is_none() || !upgrade || status != 101 {
            socket.write_all(&rest).await?;
        }
        let transferred = if upgrade && status == 101 {
            if let Some(id) = viewer_id {
                let guest = crate::tunnels::Prefixed::new(guest, rest.clone());
                crate::desktop_session::relay(
                    Box::new(socket),
                    Box::new(guest),
                    &access.sessions,
                    id,
                    access,
                )
                .await
                .map_err(|_| std::io::Error::other("desktop viewer transport interrupted"))?
            } else {
                tokio::io::copy_bidirectional(&mut socket, &mut guest)
                    .await?
                    .1
            }
        } else {
            tokio::io::copy(&mut guest, &mut socket).await?
        };
        return Ok((status, rest.len() as u64 + transferred));
    }
}

async fn wait_for_run_change(access: &Access) -> std::io::Error {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if let Err(error) = access.check_run() {
            return error;
        }
    }
}

async fn waiting_room(
    socket: &mut TcpStream,
    request: &Request,
    agent: &str,
    guest_port: u16,
    upgrade: bool,
) -> std::io::Result<(u16, u64)> {
    if upgrade
        || !request
            .header("Accept")
            .is_some_and(|value| value.to_ascii_lowercase().contains("text/html"))
    {
        return reply_status(
            socket,
            "503 Service Unavailable",
            503,
            &[
                ("Content-Type", "application/json".into()),
                ("Retry-After", "2".into()),
                ("X-SafeYolo-Waiting-Room", "1".into()),
                ("Cache-Control", "no-store".into()),
            ],
            b"{\"error\":\"upstream not ready\"}",
            request.method == "HEAD",
        )
        .await;
    }
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"60\"><title>Waiting for {agent}</title></head><body><h1>Waiting for {agent}</h1><p>Port {guest_port} inside the sandbox has no listener. This page reloads automatically.</p><script>setInterval(async()=>{{try{{const r=await fetch(location.href,{{cache:'no-store',credentials:'include',headers:{{'X-SafeYolo-Waiting-Room-Poll':'1'}}}});if(!r.headers.get('X-SafeYolo-Waiting-Room'))location.reload()}}catch(e){{}}}},1000)</script></body></html>"
    );
    reply_status(
        socket,
        "200 OK",
        200,
        &[
            ("Content-Type", "text/html; charset=utf-8".into()),
            ("X-SafeYolo-Waiting-Room", "1".into()),
            ("Cache-Control", "no-store".into()),
        ],
        html.as_bytes(),
        request.method == "HEAD",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preview_target_and_renewal_use_active_identity_and_current_run() {
        let (root, mut proxy, path) = crate::active_policy_tests::fixture().await;
        let source = std::fs::read_to_string(&path).unwrap();
        let context = root
            .path()
            .join("agents/alice/config-share/host-launch-context.json");
        std::fs::create_dir_all(context.parent().unwrap()).unwrap();
        let generation = "1".repeat(32);
        std::fs::write(&context, json!({"generation":generation}).to_string()).unwrap();
        crate::host_platform::in_config(root.path().join("config.toml"), async {
            crate::host_runs::save("alice", &json!({"run_id":generation,"state":"running"}))
                .unwrap();
            let agent = crate::active_policy(&proxy.runtime)
                .unwrap()
                .agent_metadata("alice")
                .unwrap()
                .unwrap();
            let mut preview = Preview::start(
                &proxy.runtime,
                &agent,
                0,
                None,
                None,
                PreviewAuthority::OperatorUntil(Instant::now() + Duration::from_secs(3600)),
            )
            .await
            .unwrap();
            std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
            assert!(proxy.reload_policy_if_changed().await.is_err());
            std::fs::remove_file(&path).unwrap();
            assert!(preview.is_running());
            let current = preview.expiring_access().unwrap();
            let request = crate::expiring_access::Extend {
                id: current.id,
                revision: current.revision,
                add_seconds: 1,
                mattermost_operator: None,
            };
            let extension = preview.extend_expiring_access(&request).unwrap();
            assert_eq!(
                extension.current.expires_at.unwrap(),
                extension.previous.expires_at.unwrap() + 1
            );

            std::fs::write(&context, json!({"generation":"2".repeat(32)}).to_string()).unwrap();
            assert!(!preview.is_running());
            assert!(preview.expiring_access().is_none());
            assert!(preview.extend_expiring_access(&request).is_err());
            preview.close().await;
            std::fs::write(&context, json!({"generation":generation}).to_string()).unwrap();
            std::fs::write(&path, &source).unwrap();
            for candidate in [
                source.replace(&agent.id, "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                String::new(),
            ] {
                crate::apply_native_policy(&proxy.runtime, &source).unwrap();
                let mut preview = Preview::start(
                    &proxy.runtime,
                    &agent,
                    0,
                    None,
                    None,
                    PreviewAuthority::OperatorUntil(Instant::now() + Duration::from_secs(3600)),
                )
                .await
                .unwrap();
                let current = preview.expiring_access().unwrap();
                crate::apply_native_policy(&proxy.runtime, &candidate).unwrap();
                assert!(!preview.is_running());
                assert!(preview.expiring_access().is_none());
                assert!(
                    preview
                        .extend_expiring_access(&crate::expiring_access::Extend {
                            id: current.id,
                            revision: current.revision,
                            add_seconds: 1,
                            mattermost_operator: None,
                        })
                        .is_err()
                );
                preview.close().await;
            }
        })
        .await;
        proxy.shutdown().await;
    }
}
