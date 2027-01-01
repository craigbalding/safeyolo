//! Core host-execution package projection, semantic assessment, catalogue
//! status, and binding validation helpers retained in `safeyolo-proxy-runtime`
//! for `policy::native`, `policy::watch`, `policy::capabilities`,
//! `services::authoring`, `services::effects::policy`, and approval revision
//! checks. Target transport, execution, setup/enrolment, and catalogue
//! reconciliation live in `safeyolo-jobs-signals`.

#[path = "host_execution/authority_effects.rs"]
mod authority_effects;
#[path = "host_execution/semantics.rs"]
pub mod semantics;

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::services::ServiceDefinition;
pub use safeyolo_host_executor::*;

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Projections {
    pub package_sha256: String,
    pub package_version: u64,
    pub target: BTreeMap<String, Operation>,
    pub gateway: BTreeMap<String, Value>,
    pub assessment: Option<Value>,
}

pub trait PackageGateway {
    fn projections(&self) -> Result<Projections, Error>;
    fn verify_projections(&self, projections: &Projections) -> Result<(), Error>;
    fn gateway_projection(&self, id: &str, op: &Operation) -> Value;
}

impl PackageGateway for Package {
    fn projections(&self) -> Result<Projections, Error> {
        self.validate()?;
        for (id, operation) in &self.operations {
            ServiceDefinition::from_value(self.gateway_projection(id, operation))?;
        }
        Ok(Projections {
            package_sha256: revision(self),
            package_version: self.version,
            target: self.operations.clone(),
            assessment: semantics::service(self)?.map(|service| service.raw),
            gateway: self
                .operations
                .iter()
                .map(|(id, op)| (id.clone(), self.gateway_projection(id, op)))
                .collect(),
        })
    }

    fn verify_projections(&self, projections: &Projections) -> Result<(), Error> {
        if revision(&self.projections()?) != revision(projections) {
            return Err(
                "host-execution projections differ from their common source/version".into(),
            );
        }
        Ok(())
    }

    fn gateway_projection(&self, id: &str, op: &Operation) -> Value {
        let mut bindings = Map::new();
        bindings.insert(
            "resource_id".into(),
            json!({"type":"enum","options":op.resources}),
        );
        let mut args = Map::new();
        for (name, arg) in &op.arguments {
            bindings.insert(format!("argument:{name}"), binding(arg));
            args.insert(name.clone(), constraint(arg, &format!("argument:{name}")));
        }
        let string = json!({"type":"string","required":true});
        let invocation = json!({"type":"object","required":true,"object":{"allow":{
            "operation_id":{"type":"string","required":true,"enum":[id]},
            "resource_id":{"type":"string","required":true,"equals_var":"resource_id"},
            "operation_sha256":{"type":"string","required":true,"enum":[self.operation_sha256(id).expect("operation")]},
            "implementation_sha256":{"type":"string","required":true,"enum":[op.implementation_sha256()]},
            "expected_assessment_sha256":{"type":"string","required":true},
            "arguments":{"type":"object","required":true,"object":{"allow":args,"deny_unknown":true}}
        },"deny_unknown":true}});
        let action = json!({"type":"object","required":true,"object":{"allow":{"kind":{"required":true,"enum":["invoke"]},"invocation":invocation},"deny_unknown":true}});
        let request = json!({"type":"object","required":true,"object":{"allow":{
            "version":{"required":true,"enum":[VERSION]},"required_features":{"type":"array","required":true,"items":{"type":"string"}},
            "request_id":string,"target_id":string,"issuer_id":string,"grant_id":string,
            "principal":{"type":"object","required":true},"expires_at":{"type":"integer","required":true},
            "expected":{"type":"object","required":true},"action":action,"untrusted_rationale":{"type":"string","required":true}
        },"deny_unknown":true}});
        let uses:Vec<_>=op.effects.keys().map(|effect|json!({"effect":effect,"resource":"target_resource","when":{"kind":"always"},"evidence":["package"]})).collect();
        let mut named_effects = json!(op.effects);
        for value in named_effects.as_object_mut().expect("effects").values_mut() {
            value["evidence"] = json!(["package"]);
        }
        let mut generated = json!({"schema_version":1,"name":format!("{}:{id}",self.name),"default_host":"",
        "host_execution_source":{"package_sha256":revision(self),"package_version":self.version,"operation_id":id,"implementation_sha256":op.implementation_sha256(),"semantic_revisions":self.operation_revisions(id)},
        "capabilities":{"invoke":{"routes":[{"methods":["POST"],"path":Verb::Invoke.path()}],"contract":{
            "template":format!("host-execution:{}:{id}",self.operation_sha256(id).expect("operation")),"bindings":bindings,"enforcement":{"request_shape":"enforced"},
            "operations":[{"name":"invoke","request":{"method":"POST","path":Verb::Invoke.path(),"query":{"deny_unknown":true},"body":{"allow":{"request":request,"key_id":string,"signature":string},"deny_unknown":true}}}]
        }}},"effect_model":{
            "sources":{"package":{"location":self.source.location,"version":format!("{}:{}:{}",self.source.version,self.version,revision(self))}},
            "resources":{"target_resource":{"description":"Selected target operation resource","identity":["id"]}},
            "effects":named_effects,"operations":{"invoke":{"method":"POST","path":Verb::Invoke.path(),"coverage":"modeled","arguments":{},
                "resources":{"target_resource":{"id":{"kind":"unresolved","reason":"Nested signed resource selector is enforced by the target; the current gateway effect analyser does not prove its identity."}}},
                "effects":uses,"execution_authority":"Authenticated issuer grant intersected with target adoption and local ceiling; native executor dependencies remain explicit.","evidence":["package"],"gaps":op.enforcement.unresolved}},
            "enforcement":{},"rules":{},"alternatives":{},"regressions":[],
            "gaps":["Gateway route membership grants no target invocation. Native effect analysis does not prove nested signed selectors or arbitrary executable behavior."]
        }});
        if self.semantics.is_some() {
            // Native argument/target enforcement is not a flat HTTP binding.
            // Preserve the reviewed inventory, but never infer its identity
            // from an example signed request at this route-only boundary.
            if let Ok(Some(service)) = semantics::service(self) {
                let mut model = service.raw["effect_model"].clone();
                model["operations"][id]["path"] = json!(Verb::Invoke.path());
                for operation in model["operations"].as_object_mut().unwrap().values_mut() {
                    for identity in operation["resources"].as_object_mut().unwrap().values_mut() {
                        for value in identity.as_object_mut().unwrap().values_mut() {
                            if value["kind"] == "argument" {
                                *value = json!({"kind":"unresolved","reason":"This route-only assessment has no verified native target/argument authority. Use the adopted native authority assessment; gateway invocation integration retains its own owner."});
                            }
                        }
                    }
                }
                generated["effect_model"] = model;
                generated["host_operation_guidance"] =
                    semantics::route_guidance(self).expect("validated host guidance");
            }
        }
        generated
    }
}

fn binding(arg: &Argument) -> Value {
    json!({"type":arg.kind,"options":arg.options})
}

fn constraint(arg: &Argument, name: &str) -> Value {
    let kind = match arg.kind {
        ArgumentType::String => "string",
        ArgumentType::Integer => "integer",
        ArgumentType::Boolean => "boolean",
        ArgumentType::StringList => "array",
        ArgumentType::Enum => "",
    };
    let mut constraint = json!({"type":kind,"required":arg.required,"equals_var":name});
    if let Some(default) = &arg.default {
        constraint["default"] = default.clone();
    }
    if matches!(arg.kind, ArgumentType::StringList) {
        constraint["items"] = json!({"type":"string"});
    }
    if matches!(arg.kind, ArgumentType::Enum) {
        constraint["enum"] = json!(arg.options);
    }
    constraint
}

#[doc(hidden)]
pub fn catalogue_adoptions(document: &Value) -> Result<BTreeMap<String, CatalogueAdoption>, Error> {
    let Some(values) = document.get("host_catalogues") else {
        return Ok(BTreeMap::new());
    };
    let values = values
        .as_object()
        .ok_or("host_catalogues must be a table of encoded adoption documents")?;
    values
        .iter()
        .map(|(name, value)| {
            let adoption: CatalogueAdoption = serde_json::from_str(
                value
                    .as_str()
                    .ok_or("host catalogue adoption must be a JSON string")?,
            )?;
            if name != &adoption.policy.package_name {
                return Err("host catalogue key must match its adopted package name".into());
            }
            Ok((name.clone(), adoption))
        })
        .collect()
}

/// The native policy transaction owns both the adoption and the generated
/// gateway definitions. No publisher-supplied definition or invocation grant is
/// inserted. Endpoint, credential and agent/task bindings retain their owners.
#[doc(hidden)]
pub fn catalogue_registry(
    adoptions: &BTreeMap<String, CatalogueAdoption>,
    registry: Option<std::sync::Arc<crate::services::Registry>>,
    now: u64,
) -> Result<Option<std::sync::Arc<crate::services::Registry>>, Error> {
    if adoptions.is_empty()
        && registry.as_ref().is_none_or(|r| {
            !r.source_by_service
                .values()
                .any(|source| source.starts_with("host-catalogue:"))
        })
    {
        return Ok(registry);
    }
    let mut definitions = Vec::new();
    for (name, adoption) in adoptions {
        let plan = gateway_plan(adoption, now)?;
        let projections = plan.package.projections()?;
        plan.package.verify_projections(&projections)?;
        let services = projections
            .gateway
            .into_values()
            .map(|mut service| {
                service["host_catalogue_status"] = json!(plan.status);
                service
            })
            .collect();
        definitions.push((name.clone(), services));
    }
    let next = registry
        .as_deref()
        .cloned()
        .unwrap_or_default()
        .replace_host_catalogues(&definitions)?;
    if let Some(current) = &registry
        && revision(
            &current
                .services
                .iter()
                .map(|(name, s)| (name, &s.raw))
                .collect::<BTreeMap<_, _>>(),
        ) == revision(
            &next
                .services
                .iter()
                .map(|(name, s)| (name, &s.raw))
                .collect::<BTreeMap<_, _>>(),
        )
        && current.source_by_service == next.source_by_service
    {
        return Ok(registry);
    }
    Ok(Some(std::sync::Arc::new(next)))
}

fn gateway_plan(adoption: &CatalogueAdoption, now: u64) -> Result<CataloguePlan, Error> {
    let mut plan = adoption.plan(now)?;
    if plan.status.active != revision(&adoption.active.catalogue.package) {
        plan.package = adoption.active.catalogue.package.clone();
        plan.status.active = revision(&plan.package);
        plan.status.state = "qualified".into();
        plan.status.reason = "The candidate passed contract qualification; the existing policy adoption transaction must save and activate this exact revision before gateway use.".into();
    }
    Ok(plan)
}

pub fn catalogue_statuses(document: &Value, now: u64) -> Result<Value, Error> {
    catalogue_statuses_for(&catalogue_adoptions(document)?, now)
}

fn catalogue_statuses_for(
    adoptions: &BTreeMap<String, CatalogueAdoption>,
    now: u64,
) -> Result<Value, Error> {
    let statuses = adoptions
        .iter()
        .map(|(name, adoption)| Ok((name, gateway_plan(adoption, now)?.status)))
        .collect::<Result<BTreeMap<_, _>, Error>>()?;
    Ok(json!(statuses))
}

#[doc(hidden)]
pub fn catalogues_changed(
    adoptions: &BTreeMap<String, CatalogueAdoption>,
    registry: Option<&crate::services::Registry>,
    now: u64,
) -> Result<bool, Error> {
    let mut active = BTreeMap::new();
    if let Some(registry) = registry {
        for (service, source) in &registry.source_by_service {
            if let Some(name) = source.strip_prefix("host-catalogue:") {
                active.insert(
                    name.to_owned(),
                    registry.services[service].raw["host_catalogue_status"].clone(),
                );
            }
        }
    }
    Ok(catalogue_statuses_for(adoptions, now)? != json!(active))
}

pub mod gateway {
    use super::*;
    use crate::{Runtime, host_runs::AgentRun, policy::Policy};
    use std::{path::PathBuf, sync::Arc};

    #[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    pub struct Binding {
        pub target: Target,
        pub issuer_id: String,
        pub grant_id: String,
        pub key_id: String,
        /// Reference in the existing encrypted credential store. Never key bytes.
        pub credential: String,
        pub service: String,
        pub endpoint: Endpoint,
        pub task_revision: String,
        /// Permit activation of the exact task retained with the vault-held key.
        /// Raw task documents never enter public preparation or encoded bindings.
        #[serde(default)]
        pub resume_task: bool,
        #[serde(default)]
        pub intent: Option<safeyolo_host_executor::enrolment::TaskIntent>,
        /// Target-reported bootstrap observation, not current application reach.
        #[serde(default)]
        pub target_enrolled_at: Option<u64>,
        #[serde(default)]
        pub target_network_enforcement: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        pub target_platform_capabilities: safeyolo_host_executor::enrolment::PlatformCapabilities,
        pub timeout_ms: u64,
        pub request_bytes: usize,
        pub response_bytes: usize,
    }

    #[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
    #[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Endpoint {
        Unix {
            socket: PathBuf,
            executor_uid: u32,
        },
        Https {
            host: String,
            port: u16,
            certificate_pem: String,
        },
    }

    #[doc(hidden)]
    pub fn tls_configuration(pem: &str) -> Result<Arc<rustls::ClientConfig>, Error> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(certificate?)?;
        }
        if roots.is_empty() {
            return Err("host HTTPS trust file contains no certificates".into());
        }
        Ok(Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
        ))
    }

    impl Endpoint {
        fn validate(&self) -> Result<(), Error> {
            match self {
                Self::Unix { socket, .. } => {
                    if !socket.is_absolute()
                        || socket
                            .components()
                            .any(|p| matches!(p, std::path::Component::ParentDir))
                    {
                        return Err(
                            "host socket must be an absolute path without parent traversal".into(),
                        );
                    }
                }
                Self::Https {
                    host,
                    port,
                    certificate_pem,
                } => {
                    rustls::pki_types::ServerName::try_from(host.clone())?;
                    if *port == 0 {
                        return Err("host HTTPS needs a nonzero port".into());
                    }
                    tls_configuration(certificate_pem)?;
                }
            }
            Ok(())
        }
    }

    #[doc(hidden)]
    pub fn bindings(document: &Value) -> Result<BTreeMap<String, Binding>, Error> {
        let Some(raw) = document.get("host_bindings") else {
            return Ok(BTreeMap::new());
        };
        let values = raw
            .as_object()
            .ok_or("host_bindings must be a table of JSON binding documents")?;
        values
            .iter()
            .map(|(name, raw)| {
                let binding: Binding = serde_json::from_str(
                    raw.as_str().ok_or("host binding must be a JSON string")?,
                )?;
                binding.validate()?;
                if !literal(name) {
                    return Err("host binding names must be literal selectors".into());
                }
                Ok((name.clone(), binding))
            })
            .collect()
    }

    #[doc(hidden)]
    pub fn literal(value: &str) -> bool {
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    }

    #[doc(hidden)]
    pub fn refused(code: RefusalCode, message: &str) -> Refusal {
        Refusal {
            code,
            message: message.into(),
        }
    }

    impl Binding {
        #[doc(hidden)]
        pub fn issuer_current(&self, policy: &Policy) -> bool {
            policy
                .identity_root()
                .and_then(|root| crate::peer_support::events::instance(root).ok())
                .as_deref()
                == Some(self.issuer_id.as_str())
        }

        #[doc(hidden)]
        pub fn grant(&self) -> Result<&Grant, Refusal> {
            self.target
                .issuers
                .get(&self.issuer_id)
                .and_then(|issuer| issuer.authority.grants.get(&self.grant_id))
                .ok_or_else(|| {
                    refused(
                        RefusalCode::Authority,
                        "host binding grant is absent or revoked",
                    )
                })
        }

        #[doc(hidden)]
        pub fn validate(&self) -> Result<(), Error> {
            self.target.validate()?;
            self.endpoint.validate()?;
            let grant = self.grant()?;
            if !literal(&self.issuer_id)
                || !literal(&self.grant_id)
                || !literal(&self.key_id)
                || self.credential.is_empty()
                || self.service.is_empty()
                || grant
                    .principal
                    .task_id
                    .as_deref()
                    .is_none_or(|id| !literal(id))
                || self.task_revision.len() != 64
                || self.timeout_ms == 0
                || self.request_bytes == 0
                || self.response_bytes == 0
                || !self.target.issuers[&self.issuer_id]
                    .public_keys
                    .contains_key(&self.key_id)
            {
                return Err("host binding needs a target issuer/grant/key, vault reference, service, authenticated endpoint, approved task revision and positive transport limits".into());
            }
            Ok(())
        }

        pub fn principal(&self, runtime: &Runtime, run: &AgentRun) -> Result<Principal, Refusal> {
            let principal = self.eligible_run(runtime, run)?;
            let grant = self.grant()?;
            let active = runtime
                .tasks
                .active()
                .map_err(|_| refused(RefusalCode::Unavailable, "task registry unavailable"))?;
            if active.as_ref().is_none_or(|(id, task)| {
                Some(id) != grant.principal.task_id.as_ref()
                    || revision(task.document()) != self.task_revision
            }) {
                return Err(refused(
                    RefusalCode::Principal,
                    "host binding requires its activated operator task revision; resume this binding when its standing authority permits it",
                ));
            }
            Ok(principal)
        }

        pub fn eligible_run(
            &self,
            runtime: &Runtime,
            run: &AgentRun,
        ) -> Result<Principal, Refusal> {
            let policy = runtime
                .policy
                .as_ref()
                .ok_or_else(|| refused(RefusalCode::Unavailable, "host policy unavailable"))?;
            if !self.issuer_current(policy) {
                return Err(refused(
                    RefusalCode::Issuer,
                    "host binding belongs to another issuing instance",
                ));
            }
            let grant = self.grant()?;
            let authority = &self.target.issuers[&self.issuer_id].authority;
            if now() < grant.not_before
                || now() >= grant.expires_at
                || now() < authority.observed_at
                || now() >= authority.valid_until
                || now().saturating_sub(authority.observed_at)
                    >= self.target.max_authority_age_seconds
            {
                return Err(refused(
                    RefusalCode::Expired,
                    "host grant or authority freshness expired",
                ));
            }
            let principal = Principal {
                run: run.clone(),
                task_id: grant.principal.task_id.clone(),
            };
            if !run.current(policy) || !grant.allows_principal(&principal) {
                return Err(refused(
                    RefusalCode::Principal,
                    "host binding requires its trusted current run and activated operator task revision",
                ));
            }
            Ok(principal)
        }

        #[doc(hidden)]
        pub fn permission(
            &self,
            policy: &Policy,
            run: &AgentRun,
            action: &Action,
        ) -> Result<(), Refusal> {
            // Current gateway/task hard denials remain effective. Native bounds are
            // additional requirements, never a replacement policy evaluator.
            let decision = policy.evaluate_gateway_request(crate::policy::GatewayRequest {
                agent: &run.agent,
                service: &self.service,
                capability: "host_execution",
                method: "POST",
                path: action.verb().path(),
            });
            if decision.effect != crate::policy::Effect::Allow {
                return Err(refused(
                    RefusalCode::Authority,
                    "current gateway/task policy does not allow this host protocol operation",
                ));
            }
            Ok(())
        }
    }

    pub fn binding(policy: &Policy, name: &str) -> Result<Binding, Refusal> {
        policy
            .host_bindings()
            .map_err(|_| refused(RefusalCode::Unavailable, "host bindings unavailable"))?
            .remove(name)
            .ok_or_else(|| {
                refused(
                    RefusalCode::Authority,
                    "host binding unavailable for this caller",
                )
            })
    }

    /// Approval/current-state readers use the same binding and revision owners.
    /// The target still rechecks its independently adopted authority at admission.
    #[doc(hidden)]
    pub fn approval_revision(policy: &Policy, action: &Value) -> Option<String> {
        let binding = binding(policy, action["host_binding"].as_str()?).ok()?;
        let request: Request = serde_json::from_value(action["request"].clone()).ok()?;
        let grant = binding.grant().ok()?;
        if !binding.issuer_current(policy)
            || !grant.allows_principal(&request.principal)
            || !request.principal.run.current(policy)
            || action["binding_revision"] != revision(&binding)
            || action["policy_revision"] != policy.host_gateway_revision()
            || !crate::policy::checks::challenges::current(policy, action)
            || now() >= request.expires_at
            || binding
                .permission(policy, &request.principal.run, &request.action)
                .is_err()
        {
            return None;
        }
        Some(revision(action))
    }

    /// Full operator-adopted authority, rather than an example payload. The
    /// existing policy assessment owns its audience and never probes an endpoint.
    #[doc(hidden)]
    pub fn assess(policy: &Policy) -> Result<Value, Error> {
        let entries=policy.host_bindings()?.into_iter().map(|(name,binding)| {
            let grant=binding.grant()?;
            let checkers = policy.named_checks().route_challenges.iter().flat_map(|(name,challenge)| {
                challenge.steps.iter().filter_map(move |step| {
                    let crate::policy::checks::challenges::Step::TaskAction { check, max_attempts, disclose_rationale, .. } = step else { return None };
                    let definition = policy.named_checks().checks.get(check)?;
                    Some(json!({"challenge":name,"selectors":challenge,"check":check,
                        "definition_revision":revision(definition),"source":definition.source,
                        "implementation_version":definition.implementation_version,"configuration_version":definition.configuration_version,
                        "model_inputs":definition.inputs,"max_attempts":max_attempts,"disclose_rationale":disclose_rationale}))
                })
            }).collect::<Vec<_>>();
            let model=semantics::assess_target(&binding.target,&binding.issuer_id,&grant.principal,None,&[],now())
                .unwrap_or_else(|error|json!({"status":"unavailable","reason":error.to_string()}));
            Ok(json!({"binding":name,"target_id":binding.target.target_id,"issuer_id":binding.issuer_id,
                "grant_id":binding.grant_id,"principal":grant.principal,"full_grant":grant,"target_ceiling":binding.target.ceiling,
                "target_families":binding.target.families,"binding_revision":revision(&binding),"task_revision":binding.task_revision,
                "credential_custody":"Signing material remains in the existing encrypted vault. The binding contains only its reference.",
                "agent_interpretation_of_intent":binding.intent,
                "recorded_target_network_enforcement":{"enrolled_at":binding.target_enrolled_at,
                    "operations":binding.target_network_enforcement,
                    "platform_capabilities":binding.target_platform_capabilities,
                    "source":"Target bootstrap's native qualification. This is a recorded target report, not current runtime, application readiness or audience reach."},
                "target_transport":binding.endpoint,
                "service_readiness_and_reach":{"binding":"unobserved","application":"unobserved","audience_reach":"unverified",
                    "authentication":"not inferred from control-channel TLS","limits":"Intent is caller-supplied context. The full grant and target ceiling above describe authority; only actual workload observations can establish application binding, readiness, publication or reach."},
                "enforcement_and_effects":model,"limitations":["Issuer-adopted input, not a current target or running-job observation. Gateway policy and action checks still apply.",
                    "A grant ending does not undo persistent effects or stop an admitted job. Target execution deadlines and explicit cancellation govern running work."],
                "independent_task_action_checks":{"adopted":checkers,
                    "configuration_owner":"The issuing instance's policy, task registry, pinned job and existing service grants. Agent rationale selects none of these.",
                    "composed_authority":"Compare the full grant, target ceiling and modeled combined effects with the checker paths and model dependencies shown here. Broad host authority can include authority to change the checker, policy or credentials; configuration separation alone cannot establish independence.",
                    "limitation":"Another model can share failure modes or be misled. Its finding is an additional signal, never a containment guarantee."}}))
        }).collect::<Result<Vec<_>,Error>>()?;
        Ok(json!(entries))
    }
}
