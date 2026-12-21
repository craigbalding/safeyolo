//! Portable composition and exact input retention. Native definition owners
//! supply inspection/validation; this crate has no deployment or network client.

pub mod adoption;
pub mod choices;
mod files;
pub mod lifecycle;
// Keep this component's production logic in the trusted source scanner's scope.
#[path = "../../src/project/contributions.rs"]
pub mod reconciliation;

use percent_encoding::{AsciiSet, CONTROLS, percent_encode, utf8_percent_encode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub const SCHEMA: &str = "safeyolo.project/v1";
pub const BINDINGS_SCHEMA: &str = "safeyolo.project-bindings/v1";

fn file_reference(source: &str, path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    const SOURCE: &AsciiSet = &CONTROLS.add(b'%').add(b':');
    const PATH: &AsciiSet = &CONTROLS.add(b'%');
    format!(
        "{}:{}",
        utf8_percent_encode(source, SOURCE),
        percent_encode(path.as_os_str().as_bytes(), PATH)
    )
}

pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(
    Clone, Copy, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Policy,
    Agents,
    Grants,
    Configuration,
    Service,
    Factory,
    Contract,
    Brief,
    Project,
    Job,
    Artifact,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub name: String,
    pub kind: Kind,
    pub path: PathBuf,
    /// Omit for a project-relative file. Other names select operator bindings.
    pub source: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    #[serde(default)]
    pub definitions: Vec<Definition>,
    #[serde(default)]
    pub requirements: BTreeMap<String, Requirement>,
    /// External fixed content, including native nested references.
    #[serde(default)]
    pub pins: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RequirementKind {
    Workspace,
    Mount,
    Credential,
    Resource,
    MemoryMb,
    Service,
    Parameter,
    Brief,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    Fixed,
    Default,
    #[default]
    Local,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    #[default]
    String,
    Integer,
    Boolean,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub kind: RequirementKind,
    /// Logical agent or role. This is not a durable deployment identity.
    pub subject: Option<String>,
    /// A mount's guest destination; the host path belongs to local bindings.
    pub destination: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    /// A credential requirement selects custody for this native service binding.
    pub service: Option<String>,
    #[serde(default)]
    pub choice: Choice,
    pub value_type: Option<ValueType>,
    pub value: Option<Value>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalFile {
    pub source: String,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub schema: String,
    #[serde(default)]
    pub sources: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub values: BTreeMap<String, Value>,
    #[serde(default)]
    pub services: BTreeMap<String, LocalFile>,
}

impl Bindings {
    pub fn from_toml(source: &str) -> Result<Self, String> {
        let bindings: Self = toml::from_str(source).map_err(|error| error.to_string())?;
        if bindings.schema != BINDINGS_SCHEMA {
            return Err("unsupported project bindings schema".into());
        }
        Ok(bindings)
    }
}

#[derive(Clone, Debug)]
pub struct Dependency {
    pub path: PathBuf,
    pub kind: Kind,
    pub fixed: bool,
    pub sha256: Option<String>,
    /// The native field that refers to this file.
    pub field: String,
}

#[derive(Default)]
pub struct Inspection {
    pub dependencies: Vec<Dependency>,
    pub claims: Vec<String>,
    pub target_checks: Vec<String>,
    pub capabilities: BTreeSet<String>,
}

/// Native parsers remain the owners of their schemas and semantics. Both
/// methods must be read-only; only retained inputs may be consumed by validate.
pub trait Definitions {
    fn inspect(&self, kind: Kind, bytes: &[u8]) -> Result<Inspection, String>;
    fn validate(
        &self,
        kind: Kind,
        bytes: &[u8],
        dependencies: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String>;
    fn validate_set(
        &self,
        _candidate: &Candidate,
        _inputs: &BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    ) -> Vec<Diagnostic> {
        Vec::new()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetainedFile {
    pub reference: String,
    pub kind: Kind,
    pub sha256: String,
    pub bytes: Vec<u8>,
    /// Local selections enter the candidate, not portable definition identity.
    pub local: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Selection {
    pub requirement: Requirement,
    pub value: Option<Value>,
    pub origin: String,
    pub service_reference: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Diagnostic {
    pub state: String,
    pub source: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Candidate {
    pub schema: String,
    pub definition_id: String,
    pub candidate_id: String,
    pub definitions: BTreeMap<String, String>,
    pub dependencies: BTreeMap<String, BTreeMap<String, String>>,
    pub files: BTreeMap<String, RetainedFile>,
    pub selections: BTreeMap<String, Selection>,
    pub diagnostics: Vec<Diagnostic>,
    pub target_checks: Vec<String>,
}

impl Candidate {
    /// Recompute identities at the deployment boundary. A serialized resolver
    /// result is candidate data, never a trusted validation receipt.
    pub fn verify(&self) -> Result<(), String> {
        if self.schema != "safeyolo.project-candidate/v1" || self.status() != "resolved" {
            return Err("a fully resolved current project candidate is required".into());
        }
        for (reference, file) in &self.files {
            if format!(
                "{}:{}",
                if file.local { "local" } else { "fixed" },
                file.reference
            ) != *reference
                || digest(&file.bytes) != file.sha256
            {
                return Err(format!("project input identity mismatch: {reference}"));
            }
        }
        let mut requirements = BTreeMap::new();
        let mut definitions = BTreeMap::new();
        for file in self
            .files
            .values()
            .filter(|file| file.kind == Kind::Project)
        {
            let manifest: Manifest =
                toml::from_str(std::str::from_utf8(&file.bytes).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            if manifest.schema != SCHEMA {
                return Err("unsupported retained project schema".into());
            }
            for (reference, pin) in &manifest.pins {
                if self
                    .files
                    .values()
                    .any(|file| !file.local && file.reference == *reference && file.sha256 != *pin)
                {
                    return Err(format!(
                        "retained fixed dependency {reference} differs from its manifest pin"
                    ));
                }
            }
            for definition in manifest.definitions {
                let selected = self
                    .definitions
                    .get(&definition.name)
                    .and_then(|reference| self.files.get(reference))
                    .ok_or("retained definition input missing")?;
                if selected.kind != definition.kind
                    || definition
                        .sha256
                        .as_ref()
                        .is_some_and(|pin| pin != &selected.sha256)
                    || definitions
                        .insert(definition.name, definition.kind)
                        .is_some()
                {
                    return Err(
                        "retained definition kind, pin or name conflicts with its manifest".into(),
                    );
                }
            }
            for (name, requirement) in manifest.requirements {
                if requirements.insert(name, requirement).is_some() {
                    return Err("duplicate retained requirement".into());
                }
            }
        }
        if definitions.len() != self.definitions.len() {
            return Err("retained definitions differ from their manifests".into());
        }
        if requirements.len() != self.selections.len() {
            return Err("retained requirements differ from local selections".into());
        }
        for (name, requirement) in requirements {
            let selection = self
                .selections
                .get(&name)
                .ok_or("retained requirement selection missing")?;
            if serde_json::to_value(&selection.requirement).map_err(|e| e.to_string())?
                != serde_json::to_value(&requirement).map_err(|e| e.to_string())?
                || requirement.choice == Choice::Fixed && selection.value != requirement.value
            {
                return Err(format!(
                    "requirements.{name}: local selection cannot change a fixed requirement or its declaration"
                ));
            }
        }
        let (definition, candidate) = self.identities();
        if self.definition_id != definition || self.candidate_id != candidate {
            return Err("resolved project candidate identity mismatch".into());
        }
        Ok(())
    }
    fn identities(&self) -> (String, String) {
        let fixed: BTreeMap<_, _> = self
            .files
            .iter()
            .filter(|(_, file)| !file.local)
            .map(|(key, file)| (key, (&file.sha256, file.kind)))
            .collect();
        let definition = digest(&serde_json::to_vec(&fixed).expect("fixed file identities"));
        let candidate = digest(&serde_json::to_vec(&json!({"definition_id":definition,
            "files":self.files.iter().map(|(key,file)|(key,(&file.sha256,file.kind,file.local))).collect::<BTreeMap<_,_>>(),
            "definitions":self.definitions,"dependencies":self.dependencies,"selections":self.selections})).expect("resolved candidate"));
        (definition, candidate)
    }
    pub fn status(&self) -> &'static str {
        if self.diagnostics.iter().any(|d| d.state == "invalid") {
            "invalid"
        } else if !self.diagnostics.is_empty() {
            "unresolved"
        } else {
            "resolved"
        }
    }
    pub fn exit_code(&self) -> i32 {
        match self.status() {
            "invalid" => 1,
            "unresolved" => 2,
            _ => 0,
        }
    }
    pub fn changes(&self, previous: &Self) -> Value {
        let changed_files: Vec<_> = self
            .files
            .keys()
            .chain(previous.files.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|key| {
                self.files.get(*key).map(|f| &f.sha256)
                    != previous.files.get(*key).map(|f| &f.sha256)
            })
            .collect();
        let changed_bindings: Vec<_> = self
            .selections
            .keys()
            .chain(previous.selections.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|key| {
                serde_json::to_value(self.selections.get(*key)).ok()
                    != serde_json::to_value(previous.selections.get(*key)).ok()
            })
            .collect();
        json!({"previous_definition_id":previous.definition_id,"definition_changed":self.definition_id!=previous.definition_id,
            "changed_files":changed_files,"changed_bindings":changed_bindings})
    }
}

pub fn source_root(manifest: &Path) -> PathBuf {
    let parent = manifest.parent().unwrap_or(Path::new("."));
    if parent.file_name().is_some_and(|s| s == ".safeyolo") {
        parent.parent().unwrap_or(Path::new(".")).to_owned()
    } else {
        parent.to_owned()
    }
}

pub fn check(manifest: &Path, bindings: Bindings, native: &impl Definitions) -> Candidate {
    let mut resolver = Resolver {
        native, roots: bindings.sources.clone(), bindings, pins: BTreeMap::new(),
        visiting: BTreeSet::new(), inspected: BTreeMap::new(), claims: BTreeMap::new(), inputs: BTreeMap::new(), names: BTreeSet::new(),
        result: Candidate { schema: "safeyolo.project-candidate/v1".into(), definition_id: String::new(), candidate_id: String::new(),
            definitions: BTreeMap::new(), dependencies: BTreeMap::new(), files: BTreeMap::new(), selections: BTreeMap::new(), diagnostics: Vec::new(),
            target_checks: vec!["Effective authority, credential validity and target readiness require a selected deployment; they were not checked.".into()] },
    };
    if !resolver.bindings.schema.is_empty() && resolver.bindings.schema != BINDINGS_SCHEMA {
        resolver.problem("invalid", "bindings", "unsupported bindings schema");
    }
    if resolver.roots.contains_key("project") {
        resolver.problem(
            "invalid",
            "bindings.sources.project",
            "project is reserved for the selected source root",
        );
    }
    let root = source_root(manifest);
    resolver.roots.insert("project".into(), root.clone());
    let relative = manifest.strip_prefix(&root).unwrap_or(manifest);
    resolver.visit("project", relative, Kind::Project, None, false);
    resolver.finish()
}

struct Resolver<'a, N> {
    native: &'a N,
    bindings: Bindings,
    roots: BTreeMap<String, PathBuf>,
    pins: BTreeMap<String, String>,
    visiting: BTreeSet<String>,
    inspected: BTreeMap<String, BTreeSet<String>>,
    claims: BTreeMap<String, String>,
    inputs: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    names: BTreeSet<String>,
    result: Candidate,
}

impl<N: Definitions> Resolver<'_, N> {
    fn problem(&mut self, state: &str, source: impl Into<String>, message: impl Into<String>) {
        self.result.diagnostics.push(Diagnostic {
            state: state.into(),
            source: source.into(),
            message: message.into(),
        });
    }

    fn visit(
        &mut self,
        source: &str,
        path: &Path,
        kind: Kind,
        pin: Option<&str>,
        local: bool,
    ) -> Option<String> {
        let requested = file_reference(source, path);
        let Some(root) = self.roots.get(source) else {
            self.problem("unresolved", &requested, format!("select source {source} in a private --bindings file; no acquisition was attempted"));
            return None;
        };
        let requested_path = root.join(path);
        let requested_reference = root
            .canonicalize()
            .ok()
            .and_then(|root| {
                requested_path
                    .strip_prefix(root)
                    .ok()
                    .map(|path| file_reference(source, path))
            })
            .unwrap_or_else(|| requested.clone());
        let requested_pin = pin
            .map(str::to_owned)
            .or_else(|| self.pins.get(&requested_reference).cloned());
        let selected = match files::read(&requested_path, self.roots.values()) {
            Ok(selected) => selected,
            Err(error) => {
                let state = if error.kind() == std::io::ErrorKind::InvalidInput {
                    "invalid"
                } else {
                    "unresolved"
                };
                self.problem(state, &requested, error.to_string());
                return None;
            }
        };
        // Resolve physical path semantics before choosing an identity. In
        // particular, a symlink followed by .. must not be collapsed lexically.
        let location = std::iter::once(source)
            .chain(self.roots.keys().map(String::as_str))
            .find_map(|name| {
                let root = self.roots[name].canonicalize().ok()?;
                Some((
                    name.to_owned(),
                    selected.path.strip_prefix(root).ok()?.to_owned(),
                ))
            });
        let Some((source, path)) = location else {
            self.problem("unresolved", &requested, "a selected source root changed during resolution; inspect the binding and check again");
            return None;
        };
        let reference = file_reference(&source, &path);
        let key = if local {
            format!("local:{reference}")
        } else {
            format!("fixed:{reference}")
        };
        if self.visiting.contains(&key) {
            self.problem("invalid", &reference, "definition reference cycle");
            return None;
        }
        let expected = requested_pin.or_else(|| self.pins.get(&reference).cloned());
        if let Some(expected) = &expected
            && (expected.len() != 64
                || !expected
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            self.problem(
                "invalid",
                &reference,
                "sha256 must be 64 lowercase hexadecimal digits",
            );
            return None;
        }
        let bytes = selected.bytes;
        let actual = digest(&bytes);
        if let Some(previous) = self.result.files.get(&key) {
            if previous.kind != kind
                || previous.sha256 != actual
                || expected.as_ref().is_some_and(|e| e != &actual)
            {
                self.problem(
                    "invalid",
                    &reference,
                    "conflicting kind or content identity for the same reference",
                );
                return None;
            }
            return Some(key);
        }
        if expected.as_ref().is_some_and(|e| e != &actual) {
            self.problem("invalid", &reference, format!("content identity mismatch: expected {}, observed {actual}; select the reviewed content or explicitly refresh the source pin", expected.unwrap()));
            return None;
        }
        if source != "project" && !local && expected.is_none() {
            self.problem("unresolved", &reference, format!("fixed external content needs an explicit source pin; observed sha256={actual}. Record it in definitions.sha256 or pins.{reference} before adoption"));
        }
        self.visiting.insert(key.clone());
        self.result.files.insert(
            key.clone(),
            RetainedFile {
                reference: reference.clone(),
                kind,
                sha256: actual,
                bytes: bytes.clone(),
                local,
            },
        );
        if kind == Kind::Project {
            self.manifest(&source, &path, &bytes, local);
        } else {
            match self.native.inspect(kind, &bytes) {
                Err(error) => self.problem("invalid", &reference, error),
                Ok(inspection) => {
                    self.inspected.insert(key.clone(), inspection.capabilities);
                    for claim in inspection.claims {
                        let claim = if local {
                            format!("local:{claim}")
                        } else {
                            claim
                        };
                        if let Some(previous) = self.claims.insert(claim.clone(), reference.clone())
                            && previous != reference
                        {
                            self.problem("invalid", &reference, format!("conflicting native definition {claim}; also declared at {previous}"));
                        }
                    }
                    self.result.target_checks.extend(
                        inspection
                            .target_checks
                            .into_iter()
                            .map(|message| format!("{reference}: {message}")),
                    );
                    let mut inputs = BTreeMap::new();
                    let mut complete = true;
                    for dependency in inspection.dependencies {
                        if dependency.fixed {
                            if let Some(dependency_key) = self.visit(
                                &source,
                                &selected
                                    .path
                                    .parent()
                                    .unwrap_or(Path::new("/"))
                                    .join(&dependency.path),
                                dependency.kind,
                                dependency.sha256.as_deref(),
                                local,
                            ) {
                                self.result
                                    .dependencies
                                    .entry(key.clone())
                                    .or_default()
                                    .insert(dependency.field.clone(), dependency_key.clone());
                                inputs.insert(
                                    dependency.field,
                                    self.result.files[&dependency_key].bytes.clone(),
                                );
                            } else {
                                complete = false;
                            }
                        } else {
                            // Live evidence is observed only when safely available. Its
                            // contents never enter the fixed control dependency set.
                            let selected = selected
                                .path
                                .parent()
                                .unwrap_or(Path::new("/"))
                                .join(&dependency.path);
                            match files::read(&selected, self.roots.values()) {
                                Ok(data) => {
                                    inputs.insert(dependency.field, data.bytes);
                                }
                                Err(error) => {
                                    self.problem(
                                        "unresolved",
                                        format!("{reference}:{}", dependency.field),
                                        error.to_string(),
                                    );
                                    complete = false;
                                }
                            }
                        }
                    }
                    if complete && let Err(error) = self.native.validate(kind, &bytes, &inputs) {
                        self.problem("invalid", &reference, error);
                    }
                    self.inputs.insert(key.clone(), inputs);
                }
            }
        }
        self.visiting.remove(&key);
        Some(key)
    }

    fn manifest(&mut self, source: &str, path: &Path, bytes: &[u8], local: bool) {
        let origin = format!("{source}:{}", path.display());
        let manifest: Manifest = match std::str::from_utf8(bytes)
            .map_err(|e| e.to_string())
            .and_then(|s| toml::from_str(s).map_err(|e| e.to_string()))
        {
            Ok(manifest) => manifest,
            Err(error) => {
                self.problem("invalid", origin, error);
                return;
            }
        };
        if manifest.schema != SCHEMA {
            self.problem(
                "invalid",
                &origin,
                "unsupported project schema (expected safeyolo.project/v1)",
            );
            return;
        }
        for (reference, pin) in manifest.pins {
            if let Some(previous) = self.pins.insert(reference.clone(), pin.clone())
                && previous != pin
            {
                self.problem(
                    "invalid",
                    &origin,
                    format!("conflicting pin for {reference}"),
                );
            }
        }
        let root = source_root(path);
        for definition in manifest.definitions {
            let location = format!("{origin}:definitions.{}", definition.name);
            if definition.name.is_empty() || !self.names.insert(definition.name.clone()) {
                self.problem(
                    "invalid",
                    location,
                    "definition names must be nonempty and unique",
                );
                continue;
            }
            if definition.path.is_absolute() {
                self.problem(
                    "unresolved",
                    &location,
                    "a host path needs an explicitly selected source binding",
                );
                continue;
            }
            let selected_source = definition.source.as_deref().unwrap_or(source);
            let selected_path = if definition.source.is_some() {
                definition.path
            } else {
                root.join(definition.path)
            };
            if let Some(key) = self.visit(
                selected_source,
                &selected_path,
                definition.kind,
                definition.sha256.as_deref(),
                local,
            ) {
                self.result.definitions.insert(definition.name, key);
            }
        }
        for (name, requirement) in manifest.requirements {
            let location = format!("{origin}:requirements.{name}");
            if name.is_empty() || self.result.selections.contains_key(&name) {
                self.problem(
                    "invalid",
                    location,
                    "requirement names must be nonempty and unique",
                );
                continue;
            }
            self.select(name, requirement, &location);
        }
    }

    fn select(&mut self, name: String, requirement: Requirement, location: &str) {
        let private = matches!(
            requirement.kind,
            RequirementKind::Workspace
                | RequirementKind::Mount
                | RequirementKind::Credential
                | RequirementKind::Resource
                | RequirementKind::Service
                | RequirementKind::Brief
        );
        if private && (requirement.choice != Choice::Local || requirement.value.is_some()) {
            self.problem("invalid", location, "host paths, credential references, local services and live brief references belong in private local bindings");
        }
        if requirement.choice == Choice::Local && requirement.value.is_some()
            || requirement.choice != Choice::Local && requirement.value.is_none()
        {
            self.problem(
                "invalid",
                location,
                "fixed/default choices require a value; local choices have no source value",
            );
        }
        if requirement.kind == RequirementKind::Mount
            && requirement
                .destination
                .as_ref()
                .is_none_or(|d| !d.starts_with('/'))
        {
            self.problem(
                "invalid",
                location,
                "a mount requirement needs an absolute guest destination",
            );
        }
        if requirement.read_only && requirement.kind != RequirementKind::Mount {
            self.problem(
                "invalid",
                location,
                "read_only belongs to a mount requirement",
            );
        }
        if requirement.service.is_some() && requirement.kind != RequirementKind::Credential {
            self.problem(
                "invalid",
                location,
                "service selects a credential requirement's native service binding",
            );
        }
        if requirement.destination.is_some() && requirement.kind != RequirementKind::Mount
            || !requirement.capabilities.is_empty() && requirement.kind != RequirementKind::Service
        {
            self.problem(
                "invalid",
                location,
                "destination belongs to mounts; capabilities belong to service requirements",
            );
        }
        let local = self.bindings.values.get(&name).cloned();
        if requirement.choice == Choice::Fixed
            && local
                .as_ref()
                .is_some_and(|v| Some(v) != requirement.value.as_ref())
        {
            self.problem("invalid", location, "a local selection cannot change a fixed requirement; change its source through the definition/adoption owner");
        }
        let mut origin = if requirement.choice == Choice::Fixed {
            "fixed"
        } else if local.is_some() {
            "local_binding"
        } else {
            match requirement.choice {
                Choice::Fixed => "fixed",
                Choice::Default => "default",
                Choice::Local => "unresolved",
            }
        };
        let value = local.or_else(|| requirement.value.clone());
        if let Some(value) = &value {
            let value_type = requirement.value_type.unwrap_or(
                if requirement.kind == RequirementKind::MemoryMb {
                    ValueType::Integer
                } else {
                    ValueType::String
                },
            );
            let valid = match value_type {
                ValueType::String => value.is_string(),
                ValueType::Integer => value.as_i64().is_some(),
                ValueType::Boolean => value.is_boolean(),
            };
            if !valid
                || requirement.kind == RequirementKind::MemoryMb
                    && value.as_i64().is_none_or(|v| v <= 0)
                || private && !value.is_string()
            {
                self.problem("invalid", location, "selected value does not match the requirement's type or positive memory_mb constraint");
            }
        }
        let service = self.bindings.services.get(&name).cloned();
        if service.is_some() && requirement.kind != RequirementKind::Service {
            self.problem(
                "invalid",
                location,
                "a bindings.services entry needs a service requirement",
            );
        }
        let mut service_reference = None;
        if requirement.kind == RequirementKind::Service {
            if value.is_some() {
                self.problem(
                    "invalid",
                    location,
                    "bind a service definition with bindings.services, not a string value",
                );
            }
            if let Some(file) = service {
                service_reference = self.visit(&file.source, &file.path, Kind::Service, None, true);
                if service_reference.is_some() {
                    origin = "local_binding";
                }
                if let Some(key) = &service_reference
                    && let Some(capabilities) = self.inspected.get(key)
                    && requirement
                        .capabilities
                        .iter()
                        .any(|c| !capabilities.contains(c))
                {
                    self.problem(
                        "invalid",
                        location,
                        "selected service definition lacks a required capability",
                    );
                }
            } else {
                self.problem(
                    "unresolved",
                    location,
                    "select a compatible local definition in bindings.services",
                );
            }
        } else if value.is_none() {
            self.problem(
                "unresolved",
                location,
                "select this requirement in private bindings.values",
            );
        }
        if private {
            self.result.target_checks.push(format!("{location}: the selected deployment must validate this binding and its current authority"));
        }
        self.result.selections.insert(
            name,
            Selection {
                requirement,
                value,
                origin: origin.into(),
                service_reference,
            },
        );
    }

    fn finish(mut self) -> Candidate {
        for name in self
            .bindings
            .values
            .keys()
            .chain(self.bindings.services.keys())
            .cloned()
            .collect::<BTreeSet<_>>()
        {
            if !self.result.selections.contains_key(&name) {
                self.problem(
                    "invalid",
                    format!("bindings.{name}"),
                    "binding has no declared requirement",
                );
            }
        }
        self.result
            .diagnostics
            .extend(self.native.validate_set(&self.result, &self.inputs));
        (self.result.definition_id, self.result.candidate_id) = self.result.identities();
        self.result
    }
}

#[cfg(test)]
mod tests;
