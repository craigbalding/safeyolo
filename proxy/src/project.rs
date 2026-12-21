//! Project resolution and operator review through existing definition/policy owners.

use crate::{Error, policy::Policy};
use safeyolo_project::{
    Bindings, Candidate, Definitions, Dependency, Diagnostic, Inspection, Kind, Manifest,
    RequirementKind,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use toml_edit::{DocumentMut, Item};

mod workflow;
pub(crate) use workflow::launch;

struct Native;

mod lifecycle;
mod reconciliation;

fn text(bytes: &[u8]) -> Result<&str, Error> {
    Ok(std::str::from_utf8(bytes)?)
}

fn dependency(path: &str, kind: Kind, fixed: bool, field: &str) -> Dependency {
    Dependency {
        path: path.into(),
        kind,
        fixed,
        field: field.into(),
        sha256: None,
    }
}

fn policy_kind(kind: Kind) -> bool {
    matches!(kind, Kind::Policy | Kind::Agents | Kind::Grants)
}

fn private_policy(value: &Value) -> Result<(), Error> {
    for field in [
        "approval_results",
        "project_bindings",
        "host_catalogues",
        "host_bindings",
        "support_grants",
        "approval_delegations",
    ] {
        if value.get(field).is_some() {
            return Err(format!("{field}: adopted identities, approval receipts and deployment authority belong to the selected deployment").into());
        }
    }
    for (name, agent) in value["agents"].as_object().into_iter().flatten() {
        for field in [
            "agent_id",
            "folder",
            "mounts",
            "authentication",
            "network_slot",
            "tailnet_port",
            "vmcore_directory",
            "rootfs_overlay",
            "service_grants",
            "binding_grants",
        ] {
            if agent.get(field).is_some() {
                return Err(format!("agents.{name}.{field}: use a logical local requirement; machine bindings and issued identities stay outside portable source").into());
            }
        }
        for (service, config) in agent["services"].as_object().into_iter().flatten() {
            for field in ["token", "account"] {
                if config.get(field).is_some() {
                    return Err(format!("agents.{name}.services.{service}.{field}: credential values and private account locators belong in local bindings").into());
                }
            }
        }
    }
    Ok(())
}

impl Native {
    fn inspect(&self, kind: Kind, bytes: &[u8]) -> Result<Inspection, Error> {
        let mut result = Inspection::default();
        if kind == Kind::Artifact {
            return Ok(result);
        }
        let source = text(bytes)?;
        if policy_kind(kind) {
            let value = crate::policy::parse_toml_document(source)?;
            Policy::check_project_version(&value)?;
            private_policy(&value)?;
            crate::host_agents::check_project(source)?;
            for (name, list) in value["lists"].as_object().into_iter().flatten() {
                if let Some(path) = list.as_str() {
                    result.dependencies.push(dependency(
                        path,
                        Kind::Artifact,
                        false,
                        &format!("lists.{name}"),
                    ));
                } else if list.get("feed").is_some() {
                    result.target_checks.push(format!("lists.{name}: the selected deployment must resolve its maintained feed definition and current data"));
                }
            }
            for (name, check) in value["checks"].as_object().into_iter().flatten() {
                let evidence = &check["source"];
                if evidence["kind"] == "job"
                    && let Some(path) = evidence["spec"].as_str()
                {
                    let mut input =
                        dependency(path, Kind::Job, true, &format!("checks.{name}.source.spec"));
                    input.sha256 = evidence["spec_sha256"].as_str().map(str::to_owned);
                    result.dependencies.push(input);
                } else if matches!(
                    evidence["kind"].as_str(),
                    Some("recorded" | "feed" | "service")
                ) {
                    result.target_checks.push(format!("checks.{name}: live evidence or service authority requires the selected deployment; it was not read or invoked"));
                }
            }
            for (name, job) in value["jobs"].as_object().into_iter().flatten() {
                if let Some(path) = job["spec"].as_str() {
                    result.dependencies.push(dependency(
                        path,
                        Kind::Job,
                        true,
                        &format!("jobs.{name}.spec"),
                    ));
                }
            }
            for (name, agent) in value["agents"].as_object().into_iter().flatten() {
                if let Some(path) = agent["host_script"].as_str() {
                    result.dependencies.push(dependency(
                        path,
                        Kind::Artifact,
                        true,
                        &format!("agents.{name}.host_script"),
                    ));
                    result.target_checks.push(format!("agents.{name}.host_script: retained implementation only; host execution requires its existing adoption owner"));
                }
            }
        } else {
            match kind {
                Kind::Service => {
                    let service = crate::services::ServiceDefinition::from_yaml(source)?;
                    result.claims.push(format!("service:{}", service.name));
                    result
                        .capabilities
                        .extend(service.capabilities.keys().cloned());
                }
                Kind::Factory => {
                    let value = crate::policy::parse_toml_document(source)?;
                    if let Some(name) = value["name"].as_str() {
                        result.claims.push(format!("factory:{name}"));
                    }
                    let roles = value["roles"]
                        .as_object()
                        .ok_or("Factory roles must be a table")?;
                    for (name, role) in roles {
                        let path = role["contract"].as_str().ok_or_else(|| {
                            format!("roles.{name}.contract: an explicit contract path is required")
                        })?;
                        result
                            .dependencies
                            .push(dependency(path, Kind::Contract, true, path));
                    }
                }
                Kind::Configuration => {
                    let value = crate::policy::parse_toml_document(source)?;
                    result.claims.push("configuration".into());
                    for field in [
                        "onepassword_executable",
                        "protected_host_directories",
                        "via_token",
                        "tls_ca_file",
                    ] {
                        if value.get(field).is_some() {
                            return Err(format!("{field}: machine-specific paths or credentials belong to the selected deployment").into());
                        }
                    }
                    for field in [
                        "data_dir",
                        "policy_file",
                        "admin_api_token_file",
                        "readiness_file",
                        "audit_log_path",
                        "flow_store_db_path",
                        "circuit_state_file",
                        "gateway_builtin_services_dir",
                        "gateway_services_dir",
                        "upstream_ca_file",
                    ] {
                        if value[field]
                            .as_str()
                            .is_some_and(|path| Path::new(path).is_absolute())
                        {
                            return Err(format!("{field}: a machine-specific absolute path belongs to the selected deployment, outside portable source").into());
                        }
                    }
                    if let Some(path) = value["upstream_ca_file"].as_str() {
                        result.dependencies.push(dependency(
                            path,
                            Kind::Artifact,
                            true,
                            "upstream_ca_file",
                        ));
                    }
                    if let Some(path) = value["policy_file"].as_str() {
                        result.dependencies.push(dependency(
                            path,
                            Kind::Policy,
                            true,
                            "policy_file",
                        ));
                    }
                }
                Kind::Job => {
                    let job: crate::jobs::JobSpec = serde_json::from_str(source)?;
                    job.validate()?;
                    let artifacts: Vec<_> = match job.engine {
                        crate::jobs::JobEngine::Platform => Vec::new(),
                        crate::jobs::JobEngine::Hyperlight { runtime, guest, .. } => {
                            vec![runtime, guest]
                        }
                        crate::jobs::JobEngine::HyperlightUnikraft {
                            runtime, checker, ..
                        } => vec![runtime, checker],
                    };
                    for artifact in artifacts {
                        let field = artifact.path.to_string_lossy().into_owned();
                        result.dependencies.push(Dependency {
                            path: artifact.path,
                            kind: Kind::Artifact,
                            fixed: true,
                            sha256: Some(artifact.sha256),
                            field,
                        });
                    }
                }
                Kind::Contract | Kind::Brief => (),
                _ => unreachable!("policy and project kinds have dedicated owners"),
            }
        }
        Ok(result)
    }

    fn validate(
        &self,
        kind: Kind,
        bytes: &[u8],
        dependencies: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), Error> {
        match kind {
            Kind::Factory => crate::factory::check_project(text(bytes)?, dependencies)?,
            Kind::Configuration => {
                // Config validation resolves paths but reads no credentials. A
                // private empty root prevents target discovery through source.
                let scratch = tempfile::tempdir()?;
                let path = scratch.path().join("config.toml");
                std::fs::write(&path, bytes)?;
                crate::native_config::from_source(&path, text(bytes)?)?;
            }
            _ => (), // Policies are compiled together after composition.
        }
        Ok(())
    }

    fn validate_set(
        &self,
        candidate: &Candidate,
        inputs: &BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    ) -> Result<(), Error> {
        let scratch = tempfile::tempdir()?;
        let mut composed = DocumentMut::new();
        let mut origins = BTreeMap::new();
        let mut services = Vec::new();
        for (reference, file) in &candidate.files {
            if file.kind == Kind::Service {
                services.push((reference.clone(), text(&file.bytes)?.to_owned()));
            }
            if !policy_kind(file.kind) {
                continue;
            }
            let mut document: DocumentMut = text(&file.bytes)?.parse()?;
            if let Some(lists) = document.get_mut("lists").and_then(Item::as_table_like_mut) {
                for (name, list) in lists.iter_mut() {
                    let field = format!("lists.{name}");
                    let bytes = inputs.get(reference).and_then(|i| i.get(&field));
                    // A missing managed feed is a visible target-dependent
                    // check. An unavailable local list already has an unresolved
                    // diagnostic. Neither reads a host path during compilation.
                    let path = scratch.path().join(safeyolo_project::digest(
                        format!("{reference}:{name}").as_bytes(),
                    ));
                    std::fs::write(&path, bytes.map(Vec::as_slice).unwrap_or(b""))?;
                    *list = toml_edit::value(
                        path.to_str()
                            .ok_or("project staging path must be Unicode")?,
                    );
                }
            }
            safeyolo_project::adoption::merge_definitions(
                composed.as_table_mut(),
                document.as_table(),
                "",
                reference,
                &mut origins,
            )?;
        }
        // Even a project without policy may declare local service requirements.
        safeyolo_project::adoption::bind_services(
            &mut composed,
            &safeyolo_project::adoption::Deployment {
                services: selected_services(candidate)?,
                scope: safeyolo_project::adoption::Scope::Instance,
                ..Default::default()
            },
        )?;
        let registry = crate::services::Registry::from_sources(&services, &[])?;
        if !composed.is_empty() {
            Policy::check_project_source(
                &composed.to_string(),
                scratch.path(),
                Some(Arc::new(registry)),
            )?;
        }
        for (name, selection) in &candidate.selections {
            let requirement = &selection.requirement;
            if let Some(subject) = &requirement.subject {
                let agent = composed.get("agents").and_then(|i| i.get(subject));
                if requirement.kind == RequirementKind::MemoryMb
                    && let Some(fixed) = agent
                        .and_then(|a| a.get("memory_mb"))
                        .and_then(Item::as_integer)
                    && selection
                        .value
                        .as_ref()
                        .and_then(Value::as_i64)
                        .is_some_and(|value| value != fixed)
                {
                    return Err(format!("requirements.{name}: local memory selection conflicts with fixed agents.{subject}.memory_mb").into());
                }
            }
        }
        Ok(())
    }
}

impl Definitions for Native {
    fn inspect(&self, kind: Kind, bytes: &[u8]) -> Result<Inspection, String> {
        Native::inspect(self, kind, bytes).map_err(|e| e.to_string())
    }
    fn validate(
        &self,
        kind: Kind,
        bytes: &[u8],
        dependencies: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        Native::validate(self, kind, bytes, dependencies).map_err(|e| e.to_string())
    }
    fn validate_set(
        &self,
        candidate: &Candidate,
        inputs: &BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    ) -> Vec<Diagnostic> {
        match Native::validate_set(self, candidate, inputs) {
            Ok(()) => Vec::new(),
            Err(error) => vec![Diagnostic {
                state: "invalid".into(),
                source: "native composition".into(),
                message: error.to_string(),
            }],
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Adoption {
    pub candidate: Candidate,
    pub deployment: safeyolo_project::adoption::Deployment,
    pub bindings: Bindings,
    /// Host-selected discovery context; source cannot select an instance/root.
    #[serde(default)]
    pub source_manifest: Option<PathBuf>,
}

impl Adoption {
    /// Discovery location carries context, not authority. Identical reviewed
    /// controls, target and private bindings do not need another permission
    /// decision solely because the operator selected a copied source path.
    pub(crate) fn revision(&self) -> String {
        crate::approvals::pending::digest(&json!({
            "candidate":self.candidate,"deployment":self.deployment,"bindings":self.bindings
        }))
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdoptionRequest {
    pub operation_id: String,
    pub project: Adoption,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub retire: bool,
}

fn selected_services(candidate: &Candidate) -> Result<BTreeMap<String, String>, Error> {
    candidate
        .selections
        .iter()
        .filter(|(_, selection)| selection.requirement.kind == RequirementKind::Service)
        // The resolver already reports absent local choices as unresolved.
        // Resolved/adoption inputs still require every selected definition.
        .filter(|(_, selection)| {
            selection.service_reference.is_some() || candidate.status() == "resolved"
        })
        .map(|(name, selection)| {
            let file = selection
                .service_reference
                .as_ref()
                .and_then(|reference| candidate.files.get(reference))
                .ok_or("resolved local service input missing")?;
            let service = crate::services::ServiceDefinition::from_yaml(text(&file.bytes)?)?;
            if selection
                .requirement
                .capabilities
                .iter()
                .any(|capability| !service.capabilities.contains_key(capability))
            {
                return Err(
                    format!("local service {name} lacks a fixed required capability").into(),
                );
            }
            Ok((name.clone(), service.name))
        })
        .collect()
}

/// Definition loading grants no service access. New dependencies must already
/// have reached their trusted owner before dependent policy can be activated.
pub(crate) fn validate_adoption(input: &Adoption, policy: &Policy) -> Result<(), Error> {
    input.candidate.verify()?;
    if selected_services(&input.candidate)? != input.deployment.services {
        return Err("selected local service names differ from the resolved definitions".into());
    }
    if input.deployment.name.is_empty() {
        return Err("select a nonempty project deployment name".into());
    }
    for (name, value) in &input.bindings.values {
        if input
            .candidate
            .selections
            .get(name)
            .and_then(|selection| selection.value.as_ref())
            != Some(value)
        {
            return Err(
                format!("bindings.{name} differs from the resolved local selection").into(),
            );
        }
    }
    for (name, selection) in &input.candidate.selections {
        let origin = if selection.requirement.choice == safeyolo_project::Choice::Fixed {
            "fixed"
        } else if input.bindings.values.contains_key(name)
            || input.bindings.services.contains_key(name)
        {
            "local_binding"
        } else {
            "default"
        };
        if selection.origin != origin {
            return Err(format!(
                "requirements.{name}: selected value origin differs from the resolved bindings"
            )
            .into());
        }
    }
    for (logical, actual) in &input.deployment.agents {
        if !crate::host_platform::valid_agent_name(logical)
            || !crate::host_platform::valid_agent_name(actual)
            || policy.evidence_agent_id(actual).is_none()
        {
            return Err(format!("select an existing durable agent for {logical}").into());
        }
    }
    for (logical, actual) in &input.deployment.rooms {
        if !crate::coord_supervisor::simple_name(logical)
            || !crate::coord_supervisor::simple_name(actual)
        {
            return Err("project room bindings must use valid logical and local room names".into());
        }
    }
    for (reference, file) in &input.candidate.files {
        if file.kind != Kind::Project {
            let inspection = Native.inspect(file.kind, &file.bytes)?;
            let mut retained = BTreeMap::new();
            for dependency in inspection
                .dependencies
                .into_iter()
                .filter(|dependency| dependency.fixed)
            {
                let selected = input
                    .candidate
                    .dependencies
                    .get(reference)
                    .and_then(|edges| edges.get(&dependency.field))
                    .and_then(|selected| input.candidate.files.get(selected))
                    .ok_or_else(|| {
                        format!(
                            "{reference}: retained fixed dependency {} is missing",
                            dependency.field
                        )
                    })?;
                if selected.kind != dependency.kind
                    || dependency
                        .sha256
                        .as_ref()
                        .is_some_and(|pin| pin != &selected.sha256)
                {
                    return Err(format!(
                        "{reference}: fixed dependency {} was substituted",
                        dependency.field
                    )
                    .into());
                }
                retained.insert(dependency.field, selected.bytes.clone());
            }
            Native.validate(file.kind, &file.bytes, &retained)?;
        }
        if file.kind == Kind::Configuration {
            return Err("configuration definitions need their native configuration owner; project policy adoption cannot silently change config.toml".into());
        }
    }
    Ok(())
}

pub(crate) fn service_changes(input: &Adoption, policy: &Policy) -> Result<Vec<Value>, Error> {
    let registry = policy.gateway().and_then(|gateway| gateway.registry());
    let authored = crate::policy::parse_toml_document(
        policy
            .native_source_text()
            .ok_or("native policy unavailable")?,
    )?;
    let mut changes = Vec::new();
    for file in input
        .candidate
        .files
        .values()
        .filter(|file| file.kind == Kind::Service)
    {
        let proposed = crate::services::ServiceDefinition::from_yaml(text(&file.bytes)?)?;
        let accepted = registry
            .as_ref()
            .and_then(|registry| registry.services.get(&proposed.name));
        if accepted.is_some_and(|accepted| accepted.raw == proposed.raw) {
            continue;
        }
        let consumers: Vec<_> = authored["agents"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, agent)| agent["services"].get(&proposed.name).is_some())
            .map(|(name, _)| name)
            .collect();
        changes.push(json!({"service":proposed.name,"scope":"instance service definition; access remains subject to each consumer's current authority",
            "shared_consumers":consumers,"before":accepted.map(|definition|&definition.raw),"after":proposed.raw,
            "before_revision":accepted.map(|definition|crate::approvals::pending::digest(&definition.raw)),"after_revision":crate::approvals::pending::digest(&proposed.raw),
            "owner":"existing operator service catalogue","status":"trusted_adoption_required"}));
    }
    Ok(changes)
}

pub(crate) fn require_adopted_services(input: &Adoption, policy: &Policy) -> Result<(), Error> {
    if service_changes(input, policy)?.is_empty() {
        Ok(())
    } else {
        Err("selected service differs from its adopted definition; prepare a fresh project review and use its service owner before dependent policy activation".into())
    }
}

pub(crate) fn proposed_services(
    input: &Adoption,
    policy: &Policy,
) -> Result<Arc<crate::services::Registry>, Error> {
    let registry = policy.gateway().and_then(|gateway| gateway.registry());
    let current = registry
        .as_ref()
        .map(|registry| {
            registry
                .services
                .iter()
                .map(|(name, definition)| {
                    Ok((
                        format!("adopted:{name}"),
                        serde_json::to_string(&definition.raw)?,
                    ))
                })
                .collect::<Result<Vec<_>, Error>>()
        })
        .transpose()?
        .unwrap_or_default();
    let proposed = input
        .candidate
        .files
        .values()
        .filter(|file| file.kind == Kind::Service)
        .map(|file| Ok((file.reference.clone(), text(&file.bytes)?.to_owned())))
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Arc::new(crate::services::Registry::from_sources(
        &current, &proposed,
    )?))
}

/// Capture only material deployment settings. Live credentials, feed contents,
/// counters and briefs retain their owners and are not frozen here.
pub(crate) fn deployment_view(config: &crate::Config) -> Result<Value, Error> {
    fn settings(config: &crate::Config) -> Value {
        json!({"data_dir":config.data_dir,"policy_file":config.policy_file,
            "listeners":config.listeners,"ingress_bindings":config.ingress_bindings,
            "builtin_services":config.gateway_builtin_services_dir,"operator_services":config.gateway_services_dir,
            "agent_launcher":config.native_settings.as_ref().map(|settings|&settings.agent_launcher),
            "protected_host_directories":config.native_settings.as_ref().map(|settings|&settings.protected_host_directories)})
    }
    let saved = config
        .native_config_path
        .as_ref()
        .map(|path| crate::native_config::read(path))
        .transpose()?;
    Ok(
        json!({"configuration":config.native_config_path,"active":settings(config),"saved":saved.as_ref().map(settings),
        "scope":"Selected instance paths, launcher defaults and protected mount paths; saved settings can require their existing activation owner. Runtime readiness remains separate."}),
    )
}

/// The policy reference, not a notification or a retained historical receipt,
/// selects which control snapshot remains an adopted deployment input.
pub(crate) fn retains_review(policy: &Policy, record: &crate::approvals::pending::Record) -> bool {
    record.status == "approved"
        && record.authority.action["project_revision"]
            .as_str()
            .is_some_and(|revision| {
                policy
                    .project_bindings()
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                    .any(|(_, value)| {
                        value
                            .as_str()
                            .and_then(|source| serde_json::from_str::<Value>(source).ok())
                            .is_some_and(|binding| {
                                binding["project_revision"] == revision
                                    && binding["review_operation"]
                                        == record.authority.action["snapshot_request_id"]
                            })
                    })
            })
}

pub(crate) fn retain_binding(source: &str, input: &AdoptionRequest) -> Result<String, Error> {
    let mut document: DocumentMut = source.parse()?;
    let revision = input.project.revision();
    let previous = document
        .get("project_bindings")
        .and_then(|bindings| bindings.get(&input.project.deployment.name))
        .and_then(Item::as_str)
        .and_then(|value| serde_json::from_str::<Value>(value).ok());
    let operation = previous
        .as_ref()
        .filter(|binding| binding["project_revision"] == revision)
        .and_then(|binding| binding["review_operation"].as_str())
        .unwrap_or(&input.operation_id);
    let deployment_id = previous
        .as_ref()
        .and_then(|binding| binding["deployment_id"].as_str())
        .unwrap_or(&input.operation_id);
    document["project_bindings"][&input.project.deployment.name] =
        toml_edit::value(serde_json::to_string(&json!({
            "project_revision":revision,"review_operation":operation,"deployment_id":deployment_id
        }))?);
    Ok(document.to_string())
}

fn load_bindings(file: Option<&Path>) -> Result<Bindings, Error> {
    let Some(file) = file else {
        return Ok(Bindings::default());
    };
    let mut bindings = Bindings::from_toml(&std::fs::read_to_string(file)?)
        .map_err(|error| format!("{}: {error}", file.display()))?;
    for root in bindings.sources.values_mut() {
        if root.is_relative() {
            *root = std::path::absolute(file.parent().unwrap_or(Path::new(".")).join(&*root))?;
        }
    }
    Ok(bindings)
}

pub async fn run(config: &Path, args: &[String]) -> Result<i32, Error> {
    let words = crate::operator_output::without_json(args);
    if words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "status" | "retire" | "rollback"))
    {
        return reconciliation::run(config, &words).await;
    }
    if words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "prepare" | "run" | "brief"))
    {
        return lifecycle::run(config, &words).await;
    }
    if words
        .first()
        .is_none_or(|word| !matches!(word.as_str(), "review" | "adopt" | "show"))
    {
        return check_run(args);
    }
    if words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "adopt" | "show"))
        && words.len() != 2
    {
        return Err(crate::cli_spec::usage::PROJECT.into());
    }
    let view = if let [verb, name] = words.as_slice()
        && verb == "show"
    {
        crate::native_client::admin(
            config,
            &format!(
                "/admin/project/{}",
                percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC)
            ),
            hyper::Method::GET,
            Value::Null,
            std::time::Duration::from_secs(5),
        )
        .await?
    } else if let [verb, id] = words.as_slice()
        && verb == "adopt"
    {
        if !crate::approvals::pending::valid_id(id) {
            return Err("select a project review approval ID".into());
        }
        let current = crate::native_client::admin(
            config,
            &format!("/admin/approvals/{id}"),
            hyper::Method::GET,
            Value::Null,
            std::time::Duration::from_secs(5),
        )
        .await?;
        if current["assessment"]["project"].is_null() {
            return Err("selected approval is not a retained project review".into());
        }
        crate::native_client::admin(
            config,
            &format!("/admin/approvals/{id}"),
            hyper::Method::POST,
            json!({"decision":"approve","option":"apply"}),
            std::time::Duration::from_secs(30),
        )
        .await?
    } else {
        let mut manifest = None;
        let mut bindings = None;
        let mut deployment = safeyolo_project::adoption::Deployment::default();
        let mut operation = None;
        let mut explicit_name = false;
        let mut rest = &words[1..];
        while let Some(word) = rest.first() {
            match word.as_str() {
                "--bindings" | "--agent" | "--room" | "--scope" | "--operation-id" | "--name"
                    if rest.len() >= 2 =>
                {
                    let selected = &rest[1];
                    match word.as_str() {
                        "--bindings" => {
                            if bindings.replace(PathBuf::from(selected)).is_some() {
                                return Err("duplicate --bindings".into());
                            }
                        }
                        "--name" => {
                            deployment.name = selected.clone();
                            explicit_name = true;
                        }
                        "--agent" => {
                            let (logical, actual) = selected
                                .split_once('=')
                                .ok_or("use --agent LOGICAL=EXISTING")?;
                            if deployment
                                .agents
                                .insert(logical.into(), actual.into())
                                .is_some()
                            {
                                return Err("duplicate logical agent binding".into());
                            }
                        }
                        "--room" => {
                            let (logical, actual) =
                                selected.split_once('=').ok_or("use --room LOGICAL=LOCAL")?;
                            if !crate::coord_supervisor::simple_name(logical)
                                || !crate::coord_supervisor::simple_name(actual)
                                || deployment
                                    .rooms
                                    .insert(logical.into(), actual.into())
                                    .is_some()
                            {
                                return Err(
                                    "select distinct logical room names with --room LOGICAL=LOCAL"
                                        .into(),
                                );
                            }
                        }
                        "--scope" => {
                            deployment.scope = match selected.as_str() {
                                "agents" => safeyolo_project::adoption::Scope::Agents,
                                "instance" => safeyolo_project::adoption::Scope::Instance,
                                _ => return Err("scope must be agents or instance".into()),
                            }
                        }
                        "--operation-id" => {
                            if operation.replace(selected.clone()).is_some() {
                                return Err("duplicate --operation-id".into());
                            }
                        }
                        _ => unreachable!(),
                    }
                    rest = &rest[2..];
                }
                word if !word.starts_with('-') && manifest.is_none() => {
                    manifest = Some(PathBuf::from(word));
                    rest = &rest[1..];
                }
                _ => return Err(format!("unexpected project review argument: {word}").into()),
            }
        }
        let path = std::path::absolute(
            manifest.unwrap_or_else(|| PathBuf::from(".safeyolo/project.toml")),
        )?;
        if deployment.name.is_empty() {
            deployment.name = safeyolo_project::source_root(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("project")
                .to_owned();
        }
        let bindings = load_bindings(bindings.as_deref())?;
        let candidate = safeyolo_project::check(&path, bindings.clone(), &Native);
        candidate.verify()?;
        deployment.services = selected_services(&candidate)?;
        let expected_revision =
            reconciliation::selected_revision(config, &deployment.name, &path, explicit_name)
                .await?;
        let operation =
            operation.unwrap_or_else(|| format!("req-{}", uuid::Uuid::new_v4().simple()));
        if !crate::agent_api::valid_request_id(&operation) {
            return Err(
                "project review operation ID must be req- followed by 32 hexadecimal characters"
                    .into(),
            );
        }
        eprintln!(
            "Project review operation: {operation}. After a lost reply, inspect this original ID with approvals show."
        );
        crate::native_client::admin(
            config,
            "/admin/project/review",
            hyper::Method::POST,
            json!(AdoptionRequest {
                operation_id: operation,
                project: Adoption {
                    candidate,
                    deployment,
                    bindings,
                    source_manifest: Some(path)
                },
                expected_revision,
                retire: false
            }),
            std::time::Duration::from_secs(30),
        )
        .await?
    };
    if crate::operator_output::json_requested() {
        crate::operator_output::json(&view)?;
    } else {
        println!("Configuration: {}", crate::operator_output::path(config));
        println!(
            "Project: {}",
            crate::operator_output::text(
                &view["project_status"]
                    .as_str()
                    .map_or_else(|| view["status"].clone(), |s| json!(s))
            )
        );
        if let Some(id) = view.get("approval_id") {
            println!("Review: {}", crate::operator_output::text(id));
        }
        if let Some(project) = view["assessment"].get("project") {
            println!(
                "Selected deployment: {}",
                crate::operator_output::text(&project["deployment"])
            );
            println!(
                "Resolved control candidate: {}",
                crate::operator_output::text(&project["candidate"]["candidate_id"])
            );
        }
        if let Some(authority) = view.get("current_authority") {
            println!("{}", crate::operator_output::text(authority));
        }
        crate::operator_commands::show_policy_assessment(&view["assessment"]);
        if view["status"] == "pending" {
            println!(
                "Adopt with: {} project adopt {}. Reject or defer through approvals.",
                crate::operator_output::instance_command(config)?,
                crate::operator_output::text(&view["approval_id"])
            );
        } else if let Some(next) = view.get("next_action") {
            println!("Next: {}", crate::operator_output::text(next));
        } else {
            println!("Result: {}", crate::operator_output::text(&view["result"]));
        }
    }
    Ok(
        if matches!(view["status"].as_str(), Some("pending" | "approved")) {
            0
        } else {
            2
        },
    )
}

fn check_run(args: &[String]) -> Result<i32, Error> {
    let args = crate::operator_output::without_json(args);
    if args == ["schema"] {
        crate::operator_output::json(&serde_json::to_value(schemars::schema_for!(Manifest))?)?;
        return Ok(0);
    }
    if args.first().is_none_or(|a| a != "check") {
        return Err(crate::cli_spec::usage::PROJECT_CHECK.into());
    }
    let mut manifest = None;
    let mut bindings_file = None;
    let mut against = None;
    let mut rest = &args[1..];
    while let Some(argument) = rest.first() {
        match argument.as_str() {
            "--bindings" | "--against" if rest.len() >= 2 => {
                let selected = if argument == "--bindings" {
                    &mut bindings_file
                } else {
                    &mut against
                };
                if selected.replace(PathBuf::from(&rest[1])).is_some() {
                    return Err(format!("duplicate option {argument}").into());
                }
                rest = &rest[2..];
            }
            argument if !argument.starts_with('-') && manifest.is_none() => {
                manifest = Some(PathBuf::from(argument));
                rest = &rest[1..];
            }
            _ => return Err(format!("unexpected project check argument: {argument}").into()),
        }
    }
    let manifest =
        std::path::absolute(manifest.unwrap_or_else(|| PathBuf::from(".safeyolo/project.toml")))?;
    let bindings = load_bindings(bindings_file.as_deref())?;
    let candidate = safeyolo_project::check(&manifest, bindings, &Native);
    let changes = against
        .map(|file| -> Result<Value, Error> {
            let value: Value = serde_json::from_slice(&std::fs::read(file)?)?;
            let previous: Candidate =
                serde_json::from_value(value.get("candidate").cloned().unwrap_or(value))?;
            Ok(candidate.changes(&previous))
        })
        .transpose()?;
    if crate::operator_output::json_requested() {
        crate::operator_output::json(
            &json!({"status":candidate.status(),"candidate":candidate,"changes":changes}),
        )?;
    } else {
        println!(
            "Project check: {}\nSource: {}\nDefinition: {}\nCandidate: {}",
            candidate.status(),
            crate::operator_output::path(&manifest),
            candidate.definition_id,
            candidate.candidate_id
        );
        println!(
            "{} definitions, {} retained control inputs, {} local requirements",
            candidate.definitions.len(),
            candidate.files.len(),
            candidate.selections.len()
        );
        for (name, selection) in &candidate.selections {
            let private = matches!(
                selection.requirement.kind,
                RequirementKind::Credential
                    | RequirementKind::Workspace
                    | RequirementKind::Mount
                    | RequirementKind::Brief
                    | RequirementKind::Resource
            );
            let value = if private && selection.value.is_some() {
                "selected private binding".to_owned()
            } else {
                selection
                    .value
                    .as_ref()
                    .map(Value::to_string)
                    .unwrap_or_else(|| {
                        selection
                            .service_reference
                            .clone()
                            .unwrap_or_else(|| "unresolved".into())
                    })
            };
            println!(
                "  {}: {} ({})",
                crate::operator_output::text(&json!(name)),
                crate::operator_output::text(&json!(value)),
                selection.origin
            );
        }
        for diagnostic in &candidate.diagnostics {
            println!(
                "{}: {}: {}",
                diagnostic.state,
                crate::operator_output::text(&json!(diagnostic.source)),
                crate::operator_output::text(&json!(diagnostic.message))
            );
        }
        for check in &candidate.target_checks {
            println!(
                "Target check: {}",
                crate::operator_output::text(&json!(check))
            );
        }
        if let Some(changes) = changes {
            println!("Declared changes: {changes}");
        }
    }
    Ok(candidate.exit_code())
}
