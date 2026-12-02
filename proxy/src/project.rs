//! Read-only project composition through the existing native definition owners.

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

struct Native;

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
            merge(
                composed.as_table_mut(),
                document.as_table(),
                "",
                reference,
                &mut origins,
            )?;
        }
        // Even a project without policy may declare local service requirements.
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

/// Native tables compose only disjoint fields. There is no override order.
/// The listed sequence fields are additive native requests, validated by Policy.
fn merge(
    target: &mut toml_edit::Table,
    source: &toml_edit::Table,
    prefix: &str,
    origin: &str,
    origins: &mut BTreeMap<String, String>,
) -> Result<(), Error> {
    for (key, proposed) in source {
        let path = if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        };
        if !target.contains_key(key) {
            target.insert(key, proposed.clone());
            record_origin(proposed, &path, origin, origins);
            continue;
        }
        let current = target.get_mut(key).expect("existing native contribution");
        if path == "version" && current.as_str() == proposed.as_str() {
            continue;
        }
        if let (Some(left), Some(right)) = (current.as_table_mut(), proposed.as_table()) {
            merge(left, right, &path, origin, origins)?;
        } else if matches!(
            path.as_str(),
            "permissions" | "check_rules" | "work_bindings" | "scan_patterns"
        ) && let (Some(left), Some(right)) = (current.as_array_mut(), proposed.as_array())
        {
            for value in right {
                left.push(value.clone());
            }
        } else {
            return Err(format!("{origin}:{path}: duplicate or conflicting native contribution; also declared at {}:{path}; select one definition for this field", origins.get(&path).map(String::as_str).unwrap_or("another input")).into());
        }
    }
    Ok(())
}

fn record_origin(item: &Item, path: &str, origin: &str, origins: &mut BTreeMap<String, String>) {
    if let Some(table) = item.as_table() {
        for (key, value) in table {
            record_origin(value, &format!("{path}.{key}"), origin, origins);
        }
    } else {
        origins.insert(path.into(), origin.into());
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

pub fn run(args: &[String]) -> Result<i32, Error> {
    let args = crate::operator_output::without_json(args);
    if args == ["schema"] {
        crate::operator_output::json(&serde_json::to_value(schemars::schema_for!(Manifest))?)?;
        return Ok(0);
    }
    if args.first().is_none_or(|a| a != "check") {
        return Err("use safeyolo project check [MANIFEST] [--bindings FILE] [--against CANDIDATE] [--json], or project schema".into());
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
    let mut bindings = Bindings::default();
    if let Some(file) = bindings_file {
        bindings = Bindings::from_toml(&std::fs::read_to_string(&file)?)
            .map_err(|error| format!("{}: {error}", file.display()))?;
        for root in bindings.sources.values_mut() {
            if root.is_relative() {
                *root = std::path::absolute(file.parent().unwrap_or(Path::new(".")).join(&*root))?;
            }
        }
    }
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
