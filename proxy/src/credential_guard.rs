//! Native HTTP credential guard over the shared policy and Python-regex adapter.
//!
//! The caller supplies reconciled identity and the ordered fields at each
//! enforcement boundary. No secret header or match is
//! retained in outcomes, errors, traces or audit intents. Raw-header decoding
//! and source-byte representation are owned by `credential_text`.
//!
//! The historical PDP evaluates credential policy then NETWORK for every allowed
//! credential, with no agent context. That additional charge is intentional source
//! compatibility here; the caller must not repeat any of these evaluations.

use crate::{
    credentials::Secret,
    network_guard::{AuditDecision, Identity, PdpEffect, Response, Severity, sanitize},
    policy::{Addon, CredentialRequest, Effect, NetworkRequest, Policy},
};
use ring::hmac;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
};

// Preserve the guard API while the inspection component owns detection.
pub(crate) use safeyolo_inspection::credential_detection::decode_basic_credentials;
use safeyolo_inspection::credential_detection::{
    CredentialRules, Detection, classify, compile_rules,
};
pub use safeyolo_inspection::credential_detection::{Error, Finding, Header, LoadReport};
type Result<T> = std::result::Result<T, Error>;

pub mod codex;
#[doc(hidden)]
pub mod ghcr;

pub struct Request<'a> {
    pub identity: Identity<'a>,
    pub host: &'a str,
    pub port: u16,
    pub method: &'a str,
    pub path: &'a str,
    pub scheme: &'a str,
    pub request_id: Option<&'a str>,
    pub connection_id: &'a str,
    pub prior_response: bool,
    pub headers: &'a [Header<'a>],
}
pub enum Pdp<'a> {
    Ready(&'a Policy),
    Unconfigured,
    Failed {
        policy: &'a Policy,
        exception_type: &'static str,
    },
}
impl Pdp<'_> {
    fn policy(&self) -> Option<&Policy> {
        match self {
            Self::Ready(policy) | Self::Failed { policy, .. } => Some(policy),
            Self::Unconfigured => None,
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub block: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self { block: true }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ApprovalIntent {
    pub required: bool,
    pub approval_type: &'static str,
    pub key: String,
    pub target: String,
    pub scope_hint: Value,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuditIntent {
    pub event: &'static str,
    pub kind: &'static str,
    pub addon: &'static str,
    pub decision: AuditDecision,
    pub severity: Severity,
    pub summary: String,
    pub host: String,
    pub agent: Option<String>,
    pub request_id: Option<String>,
    pub approval: Option<ApprovalIntent>,
    pub details: Value,
}

impl AuditIntent {
    /// Convert one guard intent at its source hook.  Attribution is supplied
    /// by the trusted transport owner; no HTTP header or secret value is used
    /// to construct the canonical event.
    pub fn event(&self, attribution: crate::audit::Attribution) -> crate::audit::Event {
        let mut event = crate::audit::Event::new(
            self.event,
            crate::audit::Kind::Security,
            match self.severity {
                Severity::Low => crate::audit::Severity::Low,
                Severity::Medium => crate::audit::Severity::Medium,
                Severity::High => crate::audit::Severity::High,
                Severity::Critical => crate::audit::Severity::Critical,
            },
            &self.summary,
        );
        event.addon = Some(self.addon.into());
        event.decision = Some(match self.decision {
            AuditDecision::Allow => crate::audit::Decision::Allow,
            AuditDecision::Deny => crate::audit::Decision::Deny,
            AuditDecision::Warn => crate::audit::Decision::Warn,
            AuditDecision::RequireApproval => crate::audit::Decision::RequireApproval,
            AuditDecision::BudgetExceeded => crate::audit::Decision::BudgetExceeded,
        });
        event.host = Some(self.host.clone());
        event.agent = self.agent.clone();
        event.request_id = self.request_id.clone();
        event.attribution = Some(attribution);
        event.approval = self
            .approval
            .as_ref()
            .map(|approval| crate::audit::Approval {
                required: approval.required,
                approval_type: crate::audit::ApprovalType::Credential,
                key: approval.key.clone(),
                target: approval.target.clone(),
                scope_hint: approval.scope_hint.clone().into(),
            });
        event.details = self.details.clone().into();
        event
    }
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TraceIntent {
    pub hook: &'static str,
    pub state: &'static str,
    pub outcome: Option<&'static str>,
    pub reason: Option<&'static str>,
    pub detection_count: Option<usize>,
    pub status: Option<u16>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Evaluation {
    pub finding: Finding,
    pub effect: PdpEffect,
    pub reason: String,
    pub reason_codes: Vec<&'static str>,
    pub required_checks: Vec<&'static str>,
    pub budget_remaining: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    Bypassed,
    NoDetection,
    Allowed,
    Warned,
    Blocked,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Outcome {
    pub kind: OutcomeKind,
    pub response: Option<Response>,
    pub metadata: Value,
    pub trace: Vec<TraceIntent>,
    pub audit: Vec<AuditIntent>,
    pub evaluations: Vec<Evaluation>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Stats {
    pub violations_total: u64,
    pub violations_by_type: HashMap<String, u64>,
    pub rules_count: usize,
    pub checks: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub warned: u64,
}
#[derive(Clone)]
pub struct CredentialGuard {
    key: Arc<hmac::Key>,
    snapshot: Arc<RwLock<Arc<CredentialRules>>>,
    stats: Arc<Mutex<Stats>>,
    ghcr_tokens: Arc<Mutex<ghcr::Tokens>>,
    codex_vault: Option<crate::credentials::Vault>,
    codex_mcp_bootstrap: bool,
}
impl CredentialGuard {
    /// The root owns loading/generating the existing HMAC key file. Its bytes
    /// never enter configuration, serialized evidence, or error messages here.
    pub fn new(key: &[u8]) -> Self {
        Self {
            key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, key)),
            snapshot: Arc::new(RwLock::new(Arc::new(CredentialRules::default()))),
            stats: Arc::new(Mutex::new(Stats::default())),
            ghcr_tokens: Arc::new(Mutex::new(ghcr::Tokens::default())),
            codex_vault: None,
            codex_mcp_bootstrap: false,
        }
    }
    pub fn stats(&self) -> Result<Stats> {
        let mut stats = self.stats.lock().map_err(|_| Error::State)?.clone();
        stats.rules_count = self.snapshot()?.rules_count();
        Ok(stats)
    }
    pub fn stats_json(&self) -> Result<Value> {
        let s = self.stats()?;
        Ok(
            json!({"violations_total":s.violations_total,"violations_by_type":s.violations_by_type,"rules_count":s.rules_count}),
        )
    }
    pub fn load_sensor_config(&self, source: &Value) -> Result<LoadReport> {
        let (snapshot, report) = compile_rules(source)?;
        let mut current = self.snapshot.write().map_err(|_| Error::State)?;
        *current = Arc::new(snapshot);
        Ok(report)
    }
    /// Compile a policy generation without mutating the currently published
    /// detector. The caller publishes the returned guard only after all other
    /// runtime preparation succeeds; HMAC key and counters remain shared.
    pub fn prepare_policy(&self, policy: &Policy) -> Result<(Self, LoadReport)> {
        self.prepare_policy_with_key(policy, None)
    }
    /// Build a generation with a newly loaded HMAC key, retaining counters.
    /// The caller owns the source configure condition and key lifetime.
    pub(crate) fn prepare_policy_with_key(
        &self,
        policy: &Policy,
        key: Option<&[u8]>,
    ) -> Result<(Self, LoadReport)> {
        let (snapshot, report) = policy
            .with_credential_guard_config(compile_rules)
            .map_err(|_| Error::InvalidConfig)??;
        Ok((
            Self {
                key: key.map_or_else(
                    || self.key.clone(),
                    |key| Arc::new(hmac::Key::new(hmac::HMAC_SHA256, key)),
                ),
                snapshot: Arc::new(RwLock::new(Arc::new(snapshot))),
                stats: self.stats.clone(),
                ghcr_tokens: if key.is_some() {
                    Arc::new(Mutex::new(ghcr::Tokens::default()))
                } else {
                    self.ghcr_tokens.clone()
                },
                codex_vault: self.codex_vault.clone(),
                codex_mcp_bootstrap: self.codex_mcp_bootstrap,
            },
            report,
        ))
    }
    /// None represents the source config-cache unavailable path: retain current
    /// rules. Failed candidate compilation also preserves the entire snapshot.
    pub fn maybe_reload(&self, source: Option<&Value>) -> Result<Option<LoadReport>> {
        let Some(source) = source else {
            return Ok(None);
        };
        let hash = source
            .get("policy_hash")
            .and_then(Value::as_str)
            .unwrap_or("");
        if self
            .snapshot
            .read()
            .map_err(|_| Error::State)?
            .policy_hash()
            == hash
        {
            return Ok(None);
        }
        self.load_sensor_config(source).map(Some)
    }
    fn snapshot(&self) -> Result<Arc<CredentialRules>> {
        Ok(self.snapshot.read().map_err(|_| Error::State)?.clone())
    }
    /// Safe detection evidence; no match text escapes this method.
    pub fn classify_headers(&self, headers: &[Header<'_>]) -> Result<Vec<Finding>> {
        let snapshot = self.snapshot()?;
        snapshot.classify_headers(&self.key, headers)
    }

    /// Adapt parser-owned ordered fields and enforce one request in a
    /// single guard call.  This is the forwarding integration seam: it never
    /// consults the post-parser `HeaderMap`, so duplicate order and original
    /// spelling remain the source view. A name conversion error is distinct
    /// from no detection and must be contained by the caller before egress.
    #[allow(clippy::too_many_arguments)]
    pub fn enforce_ordered<'a, 'b>(
        &self,
        pdp: Pdp<'_>,
        identity: Identity<'a>,
        host: &'a str,
        port: u16,
        method: &'a str,
        path: &'a str,
        scheme: &'a str,
        request_id: Option<&'a str>,
        connection_id: &'a str,
        prior_response: bool,
        fields: impl IntoIterator<Item = (&'b [u8], &'b [u8])>,
        options: Options,
        now_ms: f64,
    ) -> Result<Outcome> {
        // Applicability decisions do not consume header text. Keep source
        // bypasses and identity containment independent of the source-text
        // adapter: an invalid value on a disabled/prior/conflict request must
        // not turn an already-established outcome into a decoder failure.
        let applicable = !prior_response
            && identity != Identity::Conflict
            && pdp.policy().is_none_or(|policy| {
                policy.is_addon_enabled(
                    Addon::CredentialGuard,
                    Some(host),
                    match identity {
                        Identity::Resolved(agent) => Some(agent),
                        Identity::Current(run) => Some(run.agent.as_str()),
                        _ => None,
                    },
                )
            });
        if !applicable {
            let headers = [];
            return self.enforce(
                pdp,
                Request {
                    identity,
                    host,
                    port,
                    method,
                    path,
                    scheme,
                    request_id,
                    connection_id,
                    prior_response,
                    headers: &headers,
                },
                options,
                now_ms,
            );
        }
        let adapted = crate::credential_text::Headers::from_ordered(fields)
            .map_err(|_| Error::InvalidHeaderEncoding)?;
        let headers = crate::credential_text::guard_headers(&adapted);
        self.enforce(
            pdp,
            Request {
                identity,
                host,
                port,
                method,
                path,
                scheme,
                request_id,
                connection_id,
                prior_response,
                headers: &headers,
            },
            options,
            now_ms,
        )
    }
    /// Bind a vaulted reference to its current contents without serializing a
    /// secret-bearing record or retaining plaintext in approval state.
    #[doc(hidden)]
    pub fn approval_binding(&self, credential: &crate::credentials::Credential) -> String {
        let reference = zeroize::Zeroizing::new(
            serde_json::to_string(&credential.reference).expect("credential reference"),
        );
        let expires_at = credential
            .expires_at
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(crate::approvals::pending::normalized_expiry);
        let fields = [
            Some(credential.name.as_str()),
            Some(credential.credential_type.as_str()),
            Some(credential.value.expose_secret()),
            Some(reference.as_str()),
            credential
                .refresh_token
                .as_ref()
                .map(crate::credentials::Secret::expose_secret),
            credential.token_url.as_deref(),
            credential.client_id.as_deref(),
            credential
                .client_secret
                .as_ref()
                .map(crate::credentials::Secret::expose_secret),
            expires_at.as_deref(),
        ];
        let subscription_fields = [
            credential.subscription_client.map(|client| match client {
                crate::credentials::SubscriptionClient::Codex => "codex",
                crate::credentials::SubscriptionClient::Claude => "claude",
            }),
            credential.refresh_scope.as_deref(),
            credential.chatgpt_account_id.as_deref(),
        ];
        // Records without subscription metadata retain their existing binding.
        let subscription_fields = if subscription_fields.iter().any(Option::is_some) {
            &subscription_fields[..]
        } else {
            &[]
        };
        let mut binding = hmac::Context::with_key(&self.key);
        binding.update(b"safeyolo.pending-credential.v1");
        for field in fields.iter().chain(subscription_fields) {
            binding.update(&[u8::from(field.is_some())]);
            if let Some(field) = field {
                binding.update(&(field.len() as u64).to_be_bytes());
                binding.update(field.as_bytes());
            }
        }
        if let Some(codex) = &credential.codex {
            binding.update(b"codex-authorization\0");
            binding.update(&serde_json::to_vec(codex).expect("Codex scope"));
        }
        if let Some(app) = &credential.github_app {
            binding.update(b"github-app\0");
            binding.update(&serde_json::to_vec(app).expect("GitHub App authority"));
        }
        format!(
            "hmac256:{}",
            binding
                .sign()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    }

    pub(crate) fn approval_resource(&self, target: &str) -> String {
        let mut binding = hmac::Context::with_key(&self.key);
        binding.update(b"safeyolo.pending-resource.v1");
        binding.update(target.as_bytes());
        format!(
            "hmac256:{}",
            binding
                .sign()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    }
    pub fn enforce(
        &self,
        pdp: Pdp<'_>,
        request: Request<'_>,
        options: Options,
        now_ms: f64,
    ) -> Result<Outcome> {
        self.enforce_inner(pdp, request, options, now_ms, None, false)
    }

    /// Only the gateway's selected, materialized credential header enters here,
    /// after service, caller, route and vault authorization. An imported coding
    /// subscription reuses recognized credential policy. Other credentials keep
    /// their existing policy. Explicit rules, budgets and network checks remain.
    pub fn enforce_gateway_header(
        &self,
        pdp: Pdp<'_>,
        request: Request<'_>,
        subscription: Option<crate::credentials::SubscriptionClient>,
        options: Options,
        now_ms: f64,
    ) -> Result<Outcome> {
        self.enforce_inner(pdp, request, options, now_ms, None, subscription.is_some())
    }

    fn enforce_inner(
        &self,
        pdp: Pdp<'_>,
        request: Request<'_>,
        options: Options,
        now_ms: f64,
        refresh_credential: Option<(&str, bool)>,
        gateway_credential: bool,
    ) -> Result<Outcome> {
        let mut output = Outcome {
            kind: OutcomeKind::Bypassed,
            response: None,
            metadata: json!({}),
            trace: vec![],
            audit: vec![],
            evaluations: vec![],
        };
        if request.prior_response {
            output.trace.push(trace(
                request.method,
                "bypassed",
                None,
                Some("prior_response"),
            ));
            return Ok(output);
        }
        if request.identity == Identity::Conflict {
            self.stats.lock().map_err(|_| Error::State)?.blocked += 1;
            output.kind = OutcomeKind::Blocked;
            output.metadata =
                json!({"blocked_by":"credential-guard","block_reason":"agent_identity_conflict"});
            let mut response = response(
                403,
                json!({"error":"Trusted agent identity sources disagree","reason":"agent_identity_conflict"}),
            );
            if let Some(id) = request.request_id.filter(|id| !id.is_empty()) {
                response
                    .headers
                    .push(("X-SafeYolo-Request-Id".into(), id.into()));
            }
            output.response = Some(response);
            let mut entry = trace(request.method, "evaluated", Some("blocked"), None);
            entry.status = Some(403);
            output.trace.push(entry);
            return Ok(output);
        }
        let agent = match request.identity {
            Identity::Resolved(agent) => Some(agent),
            Identity::Current(run) => Some(run.agent.as_str()),
            _ => None,
        };
        let project = agent.unwrap_or("default");
        if pdp.policy().is_some_and(|policy| {
            !policy.is_addon_enabled(Addon::CredentialGuard, Some(request.host), Some(project))
        }) {
            output.trace.push(trace(
                request.method,
                "bypassed",
                None,
                Some("policy_disabled"),
            ));
            return Ok(output);
        }
        let snapshot = self.snapshot()?;
        let detections = if let Some((value, _)) = refresh_credential {
            vec![Detection::new(
                Secret::new(value),
                Finding {
                    rule: "unknown_secret".into(),
                    credential_type: None,
                    header: "refresh_token".into(),
                    fingerprint: self.codex_refresh_fingerprint(value),
                    confidence: "high",
                    tier: 1,
                },
            )]
        } else {
            snapshot.detect(&self.key, request.headers)?
        };
        if detections.is_empty() {
            output.kind = OutcomeKind::NoDetection;
            output.trace.push(trace(
                request.method,
                "evaluated",
                Some("no_detection"),
                None,
            ));
            return Ok(output);
        }
        let mut entry = trace(request.method, "evaluated", Some("detected"), None);
        entry.detection_count = Some(detections.len());
        output.trace.push(entry);
        output.kind = OutcomeKind::Allowed;
        let host = request.host.to_lowercase();
        for mut detection in detections {
            if !matches!(pdp, Pdp::Unconfigured) {
                classify(&snapshot, &mut detection)?;
                if request.port == 0 {
                    return Err(Error::InvalidEvent);
                }
            }
            let event_id = format!(
                "evt_{}",
                request
                    .request_id
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!(
                        "req_{}",
                        &uuid::Uuid::new_v4().simple().to_string()[..12]
                    ))
            );
            let observed_ghcr_pull = self.observed_ghcr_pull(
                &request,
                &detection.finding.header,
                detection.value.expose_secret(),
                now_ms,
            )?;
            let observed_codex = refresh_credential.is_some_and(|(value, recognized)| {
                recognized && value == detection.value.expose_secret()
            }) || self.observed_codex_access(
                &pdp,
                &request,
                &detection.finding.header,
                detection.value.expose_secret(),
            )?;
            let decision = evaluate(
                &pdp,
                &request,
                &detection.finding,
                now_ms,
                observed_ghcr_pull || observed_codex || gateway_credential,
            );
            let fingerprint = format!("hmac:{}", detection.finding.fingerprint);
            let expected_hosts = snapshot.expected_hosts(&detection);
            let mut details = json!({"rule":detection.finding.rule,"location":format!("header:{}",detection.finding.header),"fingerprint":fingerprint,"confidence":detection.finding.confidence,"tier":detection.finding.tier,"project_id":project,"reason_codes":decision.codes,"method":request.method,"port":request.port,"connection_id":request.connection_id});
            if observed_ghcr_pull {
                details["observed_anonymous_ghcr_pull"] = json!(true);
            }
            if observed_codex {
                details["codex_authorized"] = json!(true);
            }
            if gateway_credential {
                details["gateway_subscription_authorized"] = json!(true);
            }
            // Bind new operator prompts to the policy's current identity. The
            // first-launch picker must not attribute an older agent's prompt
            // to a recreated name. No credential value enters this evidence.
            if let (Pdp::Ready(policy), Some(agent)) = (&pdp, agent)
                && let Some(id) = policy.evidence_agent_id(agent)
            {
                details["agent_id"] = json!(id);
            }
            let (audit_decision, severity, summary, approval) = if decision.effect
                == PdpEffect::Allow
            {
                (
                    AuditDecision::Allow,
                    Severity::Low,
                    format!(
                        "Credential {} allowed to {}",
                        detection.finding.rule,
                        sanitize(&host)
                    ),
                    None,
                )
            } else {
                let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                stats.violations_total += 1;
                *stats
                    .violations_by_type
                    .entry(detection.finding.rule.clone())
                    .or_default() += 1;
                output.metadata["credential_fingerprint"] = json!(fingerprint);
                let (reason, audit_decision) = match decision.effect {
                    PdpEffect::Deny => ("destination_mismatch", AuditDecision::Deny),
                    PdpEffect::RequireApproval => {
                        ("requires_approval", AuditDecision::RequireApproval)
                    }
                    PdpEffect::BudgetExceeded => ("budget_exceeded", AuditDecision::BudgetExceeded),
                    _ => (decision.reason.as_str(), AuditDecision::Deny),
                };
                details["reason"] = json!(reason);
                if let Some(budget) = decision.exhausted_budget {
                    details["budget"] = json!(budget);
                }
                if decision.effect == PdpEffect::Deny {
                    details["expected_hosts"] = json!(expected_hosts);
                }
                let approval=matches!(decision.effect,PdpEffect::Deny|PdpEffect::RequireApproval).then(||ApprovalIntent {required:true,approval_type:"credential",key:fingerprint.clone(),target:host.clone(),scope_hint:json!({"rule":detection.finding.rule,"credential_type":detection.finding.credential_type,"header":detection.finding.header,"expected_hosts":expected_hosts})});
                let mode = if options.block {
                    output.kind = OutcomeKind::Blocked;
                    output.metadata["blocked_by"] = json!("credential-guard");
                    "blocked"
                } else {
                    output.kind = OutcomeKind::Warned;
                    stats.warned += 1;
                    output
                        .trace
                        .push(trace(request.method, "evaluated", Some("warned"), None));
                    "would be blocked"
                };
                (
                    if options.block {
                        audit_decision
                    } else {
                        AuditDecision::Warn
                    },
                    if options.block {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    format!(
                        "Credential {} {mode} to {}: {reason}",
                        detection.finding.rule,
                        sanitize(&host)
                    ),
                    approval,
                )
            };
            output.audit.push(AuditIntent {
                event: "security.credential_guard",
                kind: "security",
                addon: "credential-guard",
                decision: audit_decision,
                severity,
                summary,
                host: host.clone(),
                agent: agent.map(str::to_owned),
                request_id: request.request_id.map(str::to_owned),
                approval,
                details,
            });
            output.evaluations.push(Evaluation {
                finding: detection.finding.clone(),
                effect: decision.effect,
                reason: decision.reason.clone(),
                reason_codes: decision.codes.clone(),
                required_checks: decision.checks.clone(),
                budget_remaining: decision.remaining,
            });
            if decision.effect != PdpEffect::Allow && options.block {
                output.response = Some(if decision.legacy {
                    response(
                        428,
                        json!({"error":"Credential requires approval","type":"requires_approval","credential_type":detection.finding.rule,"destination":host,"credential_fingerprint":fingerprint,"reason":decision.reason,"action":"wait_for_approval","reflection":"This credential requires human approval before use."}),
                    )
                } else {
                    let status = match decision.effect {
                        PdpEffect::Deny => 403,
                        PdpEffect::RequireApproval => 428,
                        PdpEffect::BudgetExceeded => 429,
                        _ => 500,
                    };
                    response(
                        status,
                        if decision.internal_error {
                            json!({"error":"PDP evaluation failed","event_id":event_id,"reason_codes":decision.codes})
                        } else {
                            json!({"error":match decision.effect {PdpEffect::Deny=>"Deny",PdpEffect::RequireApproval=>"Require Approval",PdpEffect::BudgetExceeded=>"Budget Exceeded",_=>"Error"},"event_id":event_id,"reason":decision.raw_reason,"reason_codes":decision.codes})
                        },
                    )
                });
                break;
            }
        }
        Ok(output)
    }
}
fn trace(
    method: &str,
    state: &'static str,
    outcome: Option<&'static str>,
    reason: Option<&'static str>,
) -> TraceIntent {
    TraceIntent {
        hook: if method == "CONNECT" {
            "http_connect"
        } else {
            "request"
        },
        state,
        outcome,
        reason,
        detection_count: None,
        status: None,
    }
}
fn response(status: u16, body: Value) -> Response {
    Response {
        status,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("X-Blocked-By".into(), "credential-guard".into()),
        ],
        body,
    }
}
struct Decision {
    effect: PdpEffect,
    reason: String,
    raw_reason: String,
    codes: Vec<&'static str>,
    checks: Vec<&'static str>,
    remaining: Option<u64>,
    exhausted_budget: Option<safeyolo_policy::ExhaustedBudget>,
    legacy: bool,
    internal_error: bool,
}
fn evaluate(
    pdp: &Pdp<'_>,
    request: &Request<'_>,
    finding: &Finding,
    now_ms: f64,
    recognized_credential: bool,
) -> Decision {
    let error = |reason: String, codes, legacy| Decision {
        effect: PdpEffect::Error,
        raw_reason: reason.clone(),
        reason,
        codes,
        checks: vec![],
        remaining: None,
        exhausted_budget: None,
        legacy,
        internal_error: !legacy,
    };
    let policy = match pdp {
        Pdp::Ready(policy) => policy,
        Pdp::Unconfigured => {
            return error(
                "Policy engine not configured (fail-closed)".into(),
                vec!["PDP_NOT_CONFIGURED"],
                true,
            );
        }
        Pdp::Failed { exception_type, .. } => {
            return error(
                format!("Policy evaluation failed: {exception_type}"),
                vec!["PDP_EVALUATION_FAILED"],
                true,
            );
        }
    };
    let failed = || {
        error(
            "Internal evaluation error: PolicyError".into(),
            vec!["PDP_ERROR", "INTERNAL_ERROR"],
            false,
        )
    };
    if crate::is_probe_host(request.host) {
        return Decision {
            effect: PdpEffect::Allow,
            reason: "Internal pipeline probe (system-reserved)".into(),
            raw_reason: String::new(),
            codes: vec!["INTERNAL_PIPELINE_PROBE"],
            checks: vec![],
            remaining: None,
            exhausted_budget: None,
            legacy: false,
            internal_error: false,
        };
    }
    let credential_type = finding.credential_type.as_deref().unwrap_or("unknown");
    let path = request.path.split('?').next().unwrap();
    let credential = CredentialRequest {
        credential_type,
        destination: request.host,
        path,
        credential_hmac: Some(&finding.fingerprint),
    };
    let Ok(credential) = policy.evaluate_credential_for_run(
        credential,
        now_ms,
        recognized_credential,
        request.identity.agent(),
        request.identity.run(),
    ) else {
        return failed();
    };
    let network = credential.effect == Effect::Allow;
    let decision = if network {
        // Keep the transport's selected policy partition, including for external
        // ingress with no sandbox run. A resolved name never supplies run authority.
        let run = request.identity.run();
        match policy.evaluate_for_run(
            NetworkRequest {
                agent: request.identity.agent(),
                host: request.host,
                port: Some(request.port),
                method: request.method,
                path,
            },
            now_ms,
            true,
            run,
        ) {
            Ok(decision) => decision,
            Err(_) => return failed(),
        }
    } else {
        credential
    };
    let raw_reason = match decision.effect {
        Effect::Deny if network && decision.matched_resource.is_none() => {
            "No matching permission (default deny)".into()
        }
        Effect::Prompt if !network && decision.matched_resource.is_none() => format!(
            "No permission for '{}' credential to '{}'",
            credential_type, request.host
        ),
        Effect::BudgetExceeded => {
            if network {
                format!("Request budget exceeded for {}", request.host)
            } else {
                format!(
                    "Budget exceeded for {} to {}",
                    credential_type, request.host
                )
            }
        }
        _ => String::new(),
    };
    let (effect, fallback, mut codes) = match decision.effect {
        Effect::Allow => (
            PdpEffect::Allow,
            "allow",
            vec![
                "ALLOWED",
                if network {
                    "PERMISSION_NETWORK_REQUEST"
                } else {
                    "PERMISSION_CREDENTIAL_USE"
                },
            ],
        ),
        Effect::Deny => (PdpEffect::Deny, "deny", vec!["DENIED"]),
        Effect::Prompt => (
            PdpEffect::RequireApproval,
            "require_approval",
            vec!["REQUIRE_APPROVAL"],
        ),
        Effect::BudgetExceeded => (
            PdpEffect::BudgetExceeded,
            "budget_exceeded",
            vec!["BUDGET_EXCEEDED", "RATE_LIMITED"],
        ),
        Effect::Budget => (PdpEffect::Error, "error", vec![]),
    };
    if effect == PdpEffect::RequireApproval {
        if raw_reason.to_lowercase().contains("credential") {
            codes.push("CREDENTIAL_NOT_APPROVED");
        }
        if raw_reason.to_lowercase().contains("destination") {
            codes.push("CREDENTIAL_DESTINATION_MISMATCH");
        }
    }
    Decision {
        effect,
        reason: if raw_reason.is_empty() {
            format!("Decision: {fallback}")
        } else {
            raw_reason.clone()
        },
        raw_reason,
        codes,
        checks: vec![
            "rate_limit",
            "credential_detection",
            "credential_validation",
        ],
        remaining: decision.budget_remaining,
        exhausted_budget: decision.exhausted_budget,
        legacy: false,
        internal_error: false,
    }
}
