//! Native pending records identify fixed network, credential and gateway
//! requests. Decisions use existing host-policy edits and the gateway grant
//! store. Audit text cannot create pending authority.

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::policy::{
    LargeIntegerContext, expired_host_entries, expiry_has_offset, parse_expiry,
    restore_large_toml_integers, split_destination,
};

pub mod delegations;
pub mod network_action;
pub mod outcome_port;
pub mod pending;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Invalid,
    GatewayRequesterUnavailable,
    Unsupported,
    Io,
    Activation,
    Rollback,
}

#[derive(Debug)]
pub struct ApprovalError {
    pub kind: ErrorKind,
    pub message: String,
}
impl fmt::Display for ApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)
    }
}
impl std::error::Error for ApprovalError {}
impl From<std::io::Error> for ApprovalError {
    fn from(error: std::io::Error) -> Self {
        Self {
            kind: ErrorKind::Io,
            message: error.to_string(),
        }
    }
}
pub type Result<T> = std::result::Result<T, ApprovalError>;
pub fn invalid(message: impl Into<String>) -> ApprovalError {
    ApprovalError {
        kind: ErrorKind::Invalid,
        message: message.into(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkScope {
    pub host: String,
    pub agent: Option<String>,
    pub port: Option<u16>,
}

impl NetworkScope {
    pub fn new(host: &str, agent: Option<&str>, port: Option<u16>) -> Result<Self> {
        let (host, embedded) =
            split_destination(host).map_err(|error| invalid(error.to_string()))?;
        if host.is_empty() || port == Some(0) {
            return Err(invalid(
                "host must be present and port must be from 1 to 65535",
            ));
        }
        if embedded.is_some() && port.is_some() && embedded != port {
            return Err(invalid("host endpoint and port disagree"));
        }
        Ok(Self {
            host,
            agent: agent.map(str::to_owned),
            port: port.or(embedded),
        })
    }

    /// New sensor events always have a port; legacy operator events may not.
    pub fn from_event(event: &Json) -> Result<Self> {
        if !event.is_object() {
            return Err(invalid("approval event must be an object"));
        }
        for path in ["/approval", "/approval/scope_hint", "/details"] {
            if event.pointer(path).is_some_and(|value| !value.is_object()) {
                return Err(invalid(format!("{path} must be an object")));
            }
        }
        for path in ["/host", "/approval/target", "/agent"] {
            if event
                .pointer(path)
                .is_some_and(|value| !value.is_string() && !value.is_null())
            {
                return Err(invalid(format!("{path} must be a string")));
            }
        }
        let port = event
            .pointer("/approval/scope_hint/port")
            .filter(|value| !value.is_null())
            .or_else(|| {
                event
                    .pointer("/details/port")
                    .filter(|value| !value.is_null())
            });
        let port = port
            .map(|value| {
                value
                    .as_u64()
                    .filter(|port| *port > 0)
                    .and_then(|port| u16::try_from(port).ok())
                    .ok_or_else(|| invalid("port must be an integer from 1 to 65535"))
            })
            .transpose()?;
        let host = event
            .get("host")
            .and_then(Json::as_str)
            .or_else(|| event.pointer("/approval/target").and_then(Json::as_str))
            .unwrap_or("");
        Self::new(
            host,
            event
                .get("agent")
                .and_then(Json::as_str)
                .filter(|agent| !agent.is_empty()),
            port,
        )
    }

    pub fn destination(&self) -> String {
        match self.port {
            None => self.host.clone(),
            Some(port) if self.host.contains(':') => format!("[{}]:{port}", self.host),
            Some(port) => format!("{}:{port}", self.host),
        }
    }

    pub fn approval_key(&self) -> Result<String> {
        validate_scope(self)?;
        let port = self
            .port
            .ok_or_else(|| invalid("new network prompts require a destination port"))?;
        // Python json.dumps defaults to ASCII escapes. Preserve the actual key,
        // including UTF-16 surrogate pairs for non-BMP agent names.
        let compact =
            serde_json::to_string(&(self.agent.as_deref().unwrap_or(""), &self.host, port))
                .map_err(|error| invalid(error.to_string()))?;
        let mut key = String::new();
        for character in compact.chars() {
            if character.is_ascii() && character != '\u{7f}' {
                key.push(character);
            } else {
                for unit in character.encode_utf16(&mut [0u16; 2]) {
                    key.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
        Ok(key)
    }

    pub fn resolved_key(&self) -> Result<String> {
        if self.port.is_none() {
            return Ok(format!("{}:{}", self.host, self.host));
        }
        Ok(format!("{}:{}", self.approval_key()?, self.destination()))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NetworkPrompt {
    required: bool,
    approval_type: &'static str,
    pub key: String,
    pub target: String,
    pub scope_hint: PortHint,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PortHint {
    pub port: u16,
}

impl NetworkPrompt {
    pub fn new(scope: &NetworkScope) -> Result<Self> {
        Ok(Self {
            required: true,
            approval_type: "network_egress",
            key: scope.approval_key()?,
            target: scope.destination(),
            scope_hint: PortHint {
                port: scope.port.unwrap(),
            },
        })
    }
}

#[derive(Debug, Serialize)]
pub struct AllowedHost {
    status: &'static str,
    pub host: String,
    pub rate: Option<u64>,
    pub agent: Option<String>,
    pub port: Option<u16>,
    pub global_budget: Option<u64>,
    rate_source: &'static str,
}

#[derive(Debug, Serialize)]
pub struct DeniedHost {
    status: &'static str,
    pub host: String,
    pub expires: Option<String>,
    pub agent: Option<String>,
    pub port: Option<u16>,
}

/// Existing network approve operation. The caller supplies the current policy
/// activation operation; returning an error restores and reactivates old text.
pub fn allow_host(
    path: &Path,
    scope: &NetworkScope,
    rate: Option<u64>,
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<AllowedHost> {
    validate_scope(scope)?;
    let global = update_policy(
        path,
        false,
        |document, _| {
            let global = validate_rate(document, rate)?;
            let mut fields = InlineTable::new();
            fields.insert("egress", Value::from("allow"));
            if let Some(rate) = rate {
                fields.insert(
                    "rate",
                    Value::from(
                        i64::try_from(rate)
                            .map_err(|_| invalid("rate exceeds TOML integer range"))?,
                    ),
                );
            }
            replace_host(document, scope, fields)?;
            Ok(global)
        },
        activate,
    )?;
    Ok(AllowedHost {
        status: "added",
        host: scope.host.clone(),
        rate,
        agent: scope.agent.clone(),
        port: scope.port,
        global_budget: global,
        rate_source: if rate.is_some() { "host" } else { "global" },
    })
}

pub fn deny_host(
    path: &Path,
    scope: &NetworkScope,
    expires: Option<&str>,
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<DeniedHost> {
    validate_scope(scope)?;
    let expiry = expires
        .filter(|value| !value.is_empty())
        .map(|value| {
            let parsed = parse_expiry(value)
                .ok_or_else(|| invalid("expires must be an ISO datetime string"))?;
            let mut rendered = parsed
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|error| invalid(error.to_string()))?;
            if !expiry_has_offset(value) {
                rendered.truncate(rendered.len() - 1); // Preserve naive datetime storage.
            }
            rendered
                .parse::<toml_edit::Datetime>()
                .map(Value::from)
                .map_err(|error| invalid(error.to_string()))
        })
        .transpose()?;
    update_policy(
        path,
        false,
        |document, _| {
            let mut fields = InlineTable::new();
            fields.insert("egress", Value::from("deny"));
            if let Some(expiry) = expiry {
                fields.insert("expires", expiry);
            }
            replace_host(document, scope, fields)
        },
        activate,
    )?;
    Ok(DeniedHost {
        status: "denied",
        host: scope.host.clone(),
        expires: expires.map(str::to_owned),
        agent: scope.agent.clone(),
        port: scope.port,
    })
}

/// Add a credential identifier to one durable host entry while preserving its
/// existing egress, rate and bypass fields. Credential identifiers are policy
/// references; this operation never receives or stores secret material.
pub fn allow_credential(
    path: &Path,
    destination: &str,
    credential: &str,
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<usize> {
    allow_credentials(path, destination, &[credential.to_owned()], activate)
}

/// Add several credential identifiers to one durable host entry while
/// preserving existing egress, rate and bypass fields. The caller owns the
/// activation boundary and this function retains no secret material.
pub fn allow_credentials(
    path: &Path,
    destination: &str,
    credentials: &[String],
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<usize> {
    allow_credentials_for_agent(path, destination, None, credentials, None, activate)
}

/// Add several credential identifiers to either an agent-scoped host entry
/// (`[agents.<agent>.hosts.<host>]`) or top-level `[hosts.<host>]`.
pub fn allow_credentials_for_agent(
    path: &Path,
    destination: &str,
    agent: Option<&str>,
    credentials: &[String],
    approval_id: Option<&str>,
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<usize> {
    update_policy(
        path,
        false,
        |document, _| {
            insert_credentials_for_agent(document, destination, agent, credentials, approval_id)
        },
        activate,
    )
}

/// Reuse the same host edit inside the running proxy's policy transaction.
pub fn insert_credentials(
    document: &mut DocumentMut,
    destination: &str,
    credentials: &[String],
) -> Result<usize> {
    insert_credentials_for_agent(document, destination, None, credentials, None)
}

/// Insert credential identifiers into `[agents.<agent>.hosts.<host>]` when
/// `agent` is `Some`, or top-level `[hosts.<host>]` when `agent` is `None`.
/// Optionally records `credential_approval_ids` for each fingerprint without
/// corrupting inline tables.
pub fn insert_credentials_for_agent(
    document: &mut DocumentMut,
    destination: &str,
    agent: Option<&str>,
    credentials: &[String],
    approval_id: Option<&str>,
) -> Result<usize> {
    if agent == Some("") {
        return Err(invalid("agent must be non-empty"));
    }
    let scope = NetworkScope::new(destination, agent, None)?;
    if credentials.is_empty() || credentials.iter().any(String::is_empty) {
        return Err(invalid("credential identifier must be non-empty"));
    }
    let hosts = hosts_table(document, &scope)?;
    let item = hosts
        .entry(&scope.destination())
        .or_insert(Item::Value(Value::InlineTable(InlineTable::new())));
    let is_inline = item.is_inline_table();
    let table = item
        .as_table_like_mut()
        .ok_or_else(|| invalid("host entry must be a table"))?;
    let allow = match table.get_mut("allow") {
        Some(item) => item
            .as_value_mut()
            .and_then(Value::as_array_mut)
            .ok_or_else(|| invalid("host allow must be an array"))?,
        None => {
            table.insert("allow", Item::Value(Value::Array(toml_edit::Array::new())));
            table
                .get_mut("allow")
                .and_then(Item::as_value_mut)
                .and_then(Value::as_array_mut)
                .ok_or_else(|| invalid("host allow must be an array"))?
        }
    };
    for credential in credentials {
        if !allow.iter().any(|value| value.as_str() == Some(credential)) {
            allow.push(credential);
        }
    }
    let count = allow.len();
    if let Some(approval_id) = approval_id {
        if !table.contains_key("credential_approval_ids") {
            let ids_item = if is_inline {
                Item::Value(Value::InlineTable(InlineTable::new()))
            } else {
                Item::Table(Table::new())
            };
            table.insert("credential_approval_ids", ids_item);
        }
        let ids = table
            .get_mut("credential_approval_ids")
            .and_then(Item::as_table_like_mut)
            .ok_or_else(|| invalid("credential_approval_ids must be a table"))?;
        for credential in credentials {
            ids.insert(credential, toml_edit::value(approval_id));
        }
    }
    Ok(count)
}

/// Update only a host's rate field, retaining all other operator policy data.
pub fn update_host_rate(
    path: &Path,
    scope: &NetworkScope,
    rate: u64,
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<Option<u64>> {
    validate_scope(scope)?;
    if rate == 0 {
        return Err(invalid("rate must be a positive integer"));
    }
    update_policy(
        path,
        false,
        |document, _| {
            validate_rate(document, Some(rate))?;
            let hosts = hosts_table(document, scope)?;
            let item = hosts
                .entry(&scope.destination())
                .or_insert(Item::Value(Value::InlineTable(InlineTable::new())));
            let table = item
                .as_table_like_mut()
                .ok_or_else(|| invalid("host entry must be a table"))?;
            let old = table
                .get("rate")
                .and_then(Item::as_integer)
                .and_then(|value| u64::try_from(value).ok());
            table.insert(
                "rate",
                Item::Value(Value::from(
                    i64::try_from(rate).map_err(|_| invalid("rate exceeds TOML range"))?,
                )),
            );
            Ok(old)
        },
        activate,
    )
}

/// Add an addon bypass to one host while retaining its other fields.
pub fn add_host_bypass(
    path: &Path,
    scope: &NetworkScope,
    addon: &str,
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<Vec<String>> {
    validate_scope(scope)?;
    if addon.is_empty() {
        return Err(invalid("addon must be non-empty"));
    }
    update_policy(
        path,
        false,
        |document, _| {
            let hosts = hosts_table(document, scope)?;
            let item = hosts
                .entry(&scope.destination())
                .or_insert(Item::Value(Value::InlineTable(InlineTable::new())));
            let table = item
                .as_table_like_mut()
                .ok_or_else(|| invalid("host entry must be a table"))?;
            let bypass = match table.get_mut("bypass") {
                Some(item) => item
                    .as_value_mut()
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| invalid("host bypass must be an array"))?,
                None => {
                    table.insert("bypass", Item::Value(Value::Array(toml_edit::Array::new())));
                    table
                        .get_mut("bypass")
                        .and_then(Item::as_value_mut)
                        .and_then(Value::as_array_mut)
                        .ok_or_else(|| invalid("host bypass must be an array"))?
                }
            };
            if !bypass.iter().any(|value| value.as_str() == Some(addon)) {
                bypass.push(addon);
            }
            Ok(bypass
                .iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect())
        },
        activate,
    )
}

/// Removes expired entries durably at an explicit load/reload boundary. The
/// native expiry fix covers agent hosts as well as top-level hosts.
pub fn prune_expired(
    path: &Path,
    now_ms: f64,
    activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<usize> {
    update_policy(
        path,
        true,
        |document, context| {
            let value =
                crate::policy::parse_toml_document_with_context(&document.to_string(), context)
                    .map_err(|error| invalid(error.to_string()))?;
            let expired =
                expired_host_entries(&value, now_ms).map_err(|error| invalid(error.to_string()))?;
            for (agent, host) in &expired {
                let scope = NetworkScope {
                    host: host.clone(),
                    agent: agent.clone(),
                    port: None,
                };
                hosts_table(document, &scope)?.remove(host);
            }
            Ok(expired.len())
        },
        activate,
    )
}

fn validate_scope(scope: &NetworkScope) -> Result<()> {
    let normalized = NetworkScope::new(&scope.host, scope.agent.as_deref(), scope.port)?;
    if normalized != *scope {
        return Err(invalid(
            "use NetworkScope::new to normalize the destination",
        ));
    }
    Ok(())
}

fn validate_rate(document: &DocumentMut, rate: Option<u64>) -> Result<Option<u64>> {
    if rate == Some(0) {
        return Err(invalid("rate must be a positive integer"));
    }
    let positive = |item: &Item| {
        item.as_integer()
            .and_then(|value| u64::try_from(value).ok())
            .filter(|value| *value > 0)
            .ok_or_else(|| invalid("global network budget must be a positive integer"))
    };
    // Match both the engine's precheck and its latest-locked-document check.
    let current = document
        .get("budget")
        .or_else(|| document.get("global_budget"))
        .or_else(|| {
            document
                .get("budgets")
                .and_then(|item| item.get("network:request"))
        })
        .map(positive)
        .transpose()?;
    if let (Some(rate), Some(global)) = (rate, current)
        && rate > global
    {
        return Err(invalid(format!(
            "rate {rate} exceeds global budget {global}"
        )));
    }
    let locked_global = document.get("budget").map(positive).transpose()?;
    if rate.is_none() && locked_global.is_none() {
        return Err(invalid(
            "no global network budget is configured; pass rate or configure budget",
        ));
    }
    Ok(locked_global)
}

fn hosts_table<'a>(
    document: &'a mut DocumentMut,
    scope: &NetworkScope,
) -> Result<&'a mut dyn TableLike> {
    let mut table: &mut dyn TableLike = document.as_table_mut();
    if let Some(agent) = scope.agent.as_deref().filter(|agent| !agent.is_empty()) {
        for key in ["agents", agent] {
            if !table.contains_key(key) {
                table.insert(key, Item::Table(Table::new()));
            }
            table = table
                .get_mut(key)
                .and_then(Item::as_table_like_mut)
                .ok_or_else(|| invalid("agent policy must be a table"))?;
        }
    }
    if !table.contains_key("hosts") {
        table.insert("hosts", Item::Table(Table::new()));
    }
    table
        .get_mut("hosts")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| invalid("hosts must be a table"))
}

fn replace_host(
    document: &mut DocumentMut,
    scope: &NetworkScope,
    mut fields: InlineTable,
) -> Result<()> {
    fields.fmt();
    hosts_table(document, scope)?.insert(
        &scope.destination(),
        Item::Value(Value::InlineTable(fields)),
    );
    Ok(())
}

struct TemporaryPolicy(PathBuf);
impl Drop for TemporaryPolicy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) struct SaveError {
    pub(crate) error: std::io::Error,
    committed: bool,
}

pub(crate) fn save_policy(path: &Path, source: &str) -> std::result::Result<(), SaveError> {
    save_policy_with_metadata(path, source).map(|_| ())
}

/// Return metadata from the written descriptor after rename. The change time
/// includes the rename, and another path replacement cannot retarget this read.
pub(crate) fn save_policy_with_metadata(
    path: &Path,
    source: &str,
) -> std::result::Result<std::fs::Metadata, SaveError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary =
        TemporaryPolicy(parent.join(format!(".policy-{}.toml", uuid::Uuid::new_v4().simple())));
    let mut committed = false;
    let result = (|| -> std::io::Result<std::fs::Metadata> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary.0)?;
        file.write_all(source.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary.0, path)?;
        committed = true;
        File::open(parent)?.sync_all()?;
        file.metadata()
    })();
    result.map_err(|error| SaveError { error, committed })
}

/// Share the policy.toml mutation lock among native admin, grant, and expiry
/// writers, including writers in other processes that use the same lock file.
pub(crate) fn lock_policy(path: &Path) -> std::io::Result<File> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(parent.join(".policy.toml.lock"))?;
    #[cfg(any(test, feature = "runtime-tests"))]
    {
        let callback = BEFORE_NEXT_POLICY_LOCK.lock().unwrap().remove(path);
        if let Some(callback) = callback {
            callback();
        }
    }
    lock.lock()?;
    Ok(lock)
}

#[cfg(any(test, feature = "runtime-tests"))]
type LockCallback = Box<dyn FnOnce() + Send>;

#[cfg(any(test, feature = "runtime-tests"))]
static BEFORE_NEXT_POLICY_LOCK: std::sync::Mutex<
    std::collections::BTreeMap<PathBuf, LockCallback>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(any(test, feature = "runtime-tests"))]
#[doc(hidden)]
pub fn before_next_policy_lock(path: PathBuf, callback: impl FnOnce() + Send + 'static) {
    let mut pending = BEFORE_NEXT_POLICY_LOCK.lock().unwrap();
    assert!(pending.insert(path, Box::new(callback)).is_none());
}

pub fn update_policy<T>(
    path: &Path,
    skip_unchanged: bool,
    mutate: impl FnOnce(&mut DocumentMut, &mut LargeIntegerContext) -> Result<T>,
    mut activate: impl FnMut(&str) -> std::result::Result<(), String>,
) -> Result<T> {
    edit_policy(path, skip_unchanged, mutate, |source, _| activate(source))
}

/// An edit uses the same candidate/rollback activation as a whole replacement.
pub(crate) fn edit_policy<T>(
    path: &Path,
    skip_unchanged: bool,
    mutate: impl FnOnce(&mut DocumentMut, &mut LargeIntegerContext) -> Result<T>,
    activate: impl FnMut(&str, PolicyActivation) -> std::result::Result<(), String>,
) -> Result<T> {
    policy_transaction(
        path,
        skip_unchanged,
        |original| prepare_policy_edit(original, mutate),
        activate,
    )
}

pub(crate) fn prepare_policy_edit<T>(
    original: &str,
    mutate: impl FnOnce(&mut DocumentMut, &mut LargeIntegerContext) -> Result<T>,
) -> Result<(T, String)> {
    let (mut document, mut context) =
        crate::policy::parse_toml_for_edit(original).map_err(|error| invalid(error.to_string()))?;
    let result = mutate(&mut document, &mut context)?;
    let changed = restore_large_toml_integers(&document.to_string(), &context);
    Ok((result, changed))
}

#[derive(Clone)]
pub enum PolicyActivation {
    Candidate,
    Rollback {
        lists: crate::policy::watch::ListFileTimes,
    },
}

pub fn policy_transaction<T>(
    path: &Path,
    skip_unchanged: bool,
    prepare: impl FnOnce(&str) -> Result<(T, String)>,
    mut activate: impl FnMut(&str, PolicyActivation) -> std::result::Result<(), String>,
) -> Result<T> {
    if path.extension().and_then(|extension| extension.to_str()) != Some("toml") {
        return Err(ApprovalError {
            kind: ErrorKind::Unsupported,
            message: "durable network approvals currently require policy.toml".into(),
        });
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let lock = lock_policy(path)?;
    let original = std::fs::read_to_string(path)?;
    let (result, changed) = prepare(&original)?;
    if skip_unchanged && changed == original {
        return Ok(result);
    }
    if let Err(error) = save_policy(path, &changed) {
        if error.committed {
            restore_policy(path, &original, &mut activate)?;
        }
        return Err(error.error.into());
    }
    if let Err(error) = activate(&changed, PolicyActivation::Candidate) {
        restore_policy(path, &original, &mut activate)?;
        return Err(ApprovalError {
            kind: ErrorKind::Activation,
            message: format!("policy activation failed: {error}"),
        });
    }
    // Dropping this exact descriptor releases the process-compatible flock.
    drop(lock);
    Ok(result)
}

fn restore_policy(
    path: &Path,
    original: &str,
    activate: &mut impl FnMut(&str, PolicyActivation) -> std::result::Result<(), String>,
) -> Result<()> {
    // Capture inputs referenced by the original SAVED bytes before restoring
    // them. Reading the candidate file here would observe the wrong lists.
    // Invalid saved inputs must still be restored; the watcher retains its
    // existing validation/error behavior if it later reaches those inputs.
    let lists = crate::policy::Policy::saved_list_files(path, original).unwrap_or_default();
    save_policy(path, original).map_err(|error| ApprovalError {
        kind: ErrorKind::Rollback,
        message: format!("failed to restore original policy: {}", error.error),
    })?;
    activate(original, PolicyActivation::Rollback { lists }).map_err(|error| ApprovalError {
        kind: ErrorKind::Rollback,
        message: format!("failed to reactivate restored policy: {error}"),
    })
}

/// Existing one-day operator denial convenience; callers can supply their own
/// explicit expiry through deny_host without a newly imposed lifetime limit.
pub fn operator_denial_expiry(now: time::OffsetDateTime) -> Result<String> {
    (now + time::Duration::days(1))
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| invalid(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_credentials_for_agent_rejects_empty_agent_without_mutating() {
        let original = "[hosts]\n\"*\" = { egress = \"allow\" }\n";
        let mut doc: DocumentMut = original.parse().unwrap();
        let err = insert_credentials_for_agent(
            &mut doc,
            "api.example.com",
            Some(""),
            &["hmac:fp1".to_string()],
            Some("apr-1"),
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Invalid);
        assert_eq!(doc.to_string(), original);
    }

    #[test]
    fn insert_credentials_for_agent_supports_inline_and_standard_tables() {
        // 1. Fresh agent host creates an inline table with inline credential_approval_ids.
        let mut inline_doc: DocumentMut =
            "[hosts]\n\"*\" = { egress = \"allow\" }\n\n[agents.alice]\n"
                .parse()
                .unwrap();
        let count = insert_credentials_for_agent(
            &mut inline_doc,
            "api.example.com",
            Some("alice"),
            &["hmac:fp1".to_string()],
            Some("apr-1"),
        )
        .unwrap();
        assert_eq!(count, 1);
        let parsed: toml::Value = toml::from_str(&inline_doc.to_string()).unwrap();
        assert_eq!(
            parsed["agents"]["alice"]["hosts"]["api.example.com"]["allow"][0].as_str(),
            Some("hmac:fp1")
        );
        assert_eq!(
            parsed["agents"]["alice"]["hosts"]["api.example.com"]["credential_approval_ids"]
                ["hmac:fp1"]
                .as_str(),
            Some("apr-1")
        );
        assert!(parsed["hosts"].get("api.example.com").is_none());

        // 2. Pre-existing standard table host entry preserves standard subtable layout.
        let standard_source = r#"[hosts]
"*" = { egress = "allow" }

[agents.alice.hosts."api.example.com"]
egress = "allow"
allow = ["hmac:fp1"]

[agents.alice.hosts."api.example.com".credential_approval_ids]
"hmac:fp1" = "apr-1"
"#;
        let mut standard_doc: DocumentMut = standard_source.parse().unwrap();
        let count = insert_credentials_for_agent(
            &mut standard_doc,
            "api.example.com",
            Some("alice"),
            &["hmac:fp2".to_string()],
            Some("apr-2"),
        )
        .unwrap();
        assert_eq!(count, 2);
        let parsed: toml::Value = toml::from_str(&standard_doc.to_string()).unwrap();
        let ids = &parsed["agents"]["alice"]["hosts"]["api.example.com"]["credential_approval_ids"];
        assert_eq!(ids["hmac:fp1"].as_str(), Some("apr-1"));
        assert_eq!(ids["hmac:fp2"].as_str(), Some("apr-2"));

        // 3. Pre-existing standard table without credential_approval_ids creates a valid table.
        let no_ids_source = r#"[agents.alice.hosts."api.example.com"]
egress = "allow"
"#;
        let mut no_ids_doc: DocumentMut = no_ids_source.parse().unwrap();
        insert_credentials_for_agent(
            &mut no_ids_doc,
            "api.example.com",
            Some("alice"),
            &["hmac:fp3".to_string()],
            Some("apr-3"),
        )
        .unwrap();
        let parsed: toml::Value = toml::from_str(&no_ids_doc.to_string()).unwrap();
        assert_eq!(
            parsed["agents"]["alice"]["hosts"]["api.example.com"]["credential_approval_ids"]
                ["hmac:fp3"]
                .as_str(),
            Some("apr-3")
        );
    }
}
