//! Unified relational composition evaluator producing `DecisionRecord`.
//!
//! Composes direct and transitive `GuestAdmin` reach, local host `startup_control`
//! vs `shared_workspace` mounts, inherited service capabilities (evaluated through
//! adopted `EffectModel::assess`), and approval `common_control` conflicts into
//! one canonical `DecisionRecord` with resolved human principal names.

mod approval;
pub(crate) mod host;
pub mod policy_diff;
pub use approval::{assess_approval_explanation_record, assess_approval_record};
pub use host::assess_host_decision_record;
pub use policy_diff::{assess_policy_assessment_record, render_redacted_toml_diff};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use safeyolo_operator_cli::decision_record::{
    AssessmentGap, AuthorityConflict, ComposedConsequence, DecisionEvidence, DecisionOption,
    DecisionRecord, DecisionStatus, DecisionSubject, GapKind, MODEL_VERSION, OwnerCoverageRow,
    PrincipalRef,
};
use serde_json::{Map, Value, json};

use crate::{
    peer_support::authority::{Capability, Fact, Principal, Report},
    policy::{
        Policy,
        delegation::{Delegation, Scope as DelegationScope},
        support::{Grant, Lifecycle},
    },
    services::effects::{
        Scope as EffectScope,
        assessment::{Match, Permission},
    },
};

const MAX_STEPS: usize = 50_000;
const MAX_DEPTH: usize = 32;

struct PrincipalResolver {
    local_instance_id: String,
    names: BTreeMap<Principal, String>,
    owner_labels: BTreeMap<String, String>,
}

impl PrincipalResolver {
    fn from_report(policy: &Policy, report: &Report) -> Self {
        let local_instance_id = report
            .inventory
            .iter()
            .find(|owner| owner.home.is_none())
            .map(|owner| owner.instance_id.clone())
            .or_else(|| crate::peer_support::instance_id().ok())
            .unwrap_or_default();

        let mut owner_labels = BTreeMap::new();
        for owner in &report.inventory {
            if let Some(home) = &owner.home {
                owner_labels.insert(owner.instance_id.clone(), home.clone());
            }
        }

        let mut names = BTreeMap::new();
        for (name, id) in policy.agent_identities() {
            names.insert(Principal::new(&local_instance_id, id), name.to_owned());
        }
        for snapshot in &report.snapshots {
            for binding in &snapshot.bindings {
                names
                    .entry(binding.principal.clone())
                    .or_insert_with(|| binding.name.clone());
            }
        }

        Self {
            local_instance_id,
            names,
            owner_labels,
        }
    }

    fn resolve(&self, principal: &Principal, fallback_name: Option<&str>) -> PrincipalRef {
        let name = self
            .names
            .get(principal)
            .map(String::as_str)
            .or(fallback_name)
            .unwrap_or(&principal.agent_id)
            .to_owned();
        if principal.instance_id == self.local_instance_id {
            PrincipalRef::local(
                name,
                principal.agent_id.clone(),
                principal.instance_id.clone(),
            )
        } else {
            let label = self
                .owner_labels
                .get(&principal.instance_id)
                .cloned()
                .unwrap_or_else(|| principal.instance_id.clone());
            PrincipalRef::remote(
                name,
                principal.agent_id.clone(),
                principal.instance_id.clone(),
                label,
            )
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StartupControlEdge {
    controller: Principal,
    target: Principal,
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SharedWorkspaceRelation {
    writer: Principal,
    reader: Principal,
    path: PathBuf,
    reader_readonly: bool,
}

#[derive(Default)]
struct LocalMountAnalysis {
    startup_controls: Vec<StartupControlEdge>,
    shared_workspaces: Vec<SharedWorkspaceRelation>,
    gaps: Vec<AssessmentGap>,
}

fn resolve_existing_or_trusted_path(path: &Path, require_exists: bool) -> Option<PathBuf> {
    if let Ok(canon) = path.canonicalize() {
        return Some(canon);
    }
    if require_exists {
        return None;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let mut cur = path;
    let mut tail = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut canon) = parent.canonicalize() {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            return Some(canon);
        }
        cur = parent;
    }
    None
}

fn display_local_path(path: &Path) -> String {
    safeyolo_operator_cli::operator_output::path(path)
}

fn analyze_local_mounts(policy: &Policy, local_instance_id: &str) -> LocalMountAnalysis {
    let mut analysis = LocalMountAnalysis::default();
    let Some((agents, identity_root)) = policy.native_agents() else {
        return analysis;
    };

    let mut agent_principals: BTreeMap<String, Principal> = BTreeMap::new();
    let mut writable_paths: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let mut all_mounts: BTreeMap<String, Vec<(PathBuf, bool)>> = BTreeMap::new();
    let mut startup_paths: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();

    for (name, fields) in agents {
        let Some(agent_id) = fields["agent_id"].as_str() else {
            continue;
        };
        agent_principals.insert(name.clone(), Principal::new(local_instance_id, agent_id));

        let mut writes = Vec::new();
        let mut mounts = Vec::new();

        if let Some(folder) = fields["folder"].as_str() {
            let p = Path::new(folder);
            match resolve_existing_or_trusted_path(p, true) {
                Some(canon) => {
                    writes.push(canon.clone());
                    mounts.push((canon, false));
                }
                None => {
                    analysis.gaps.push(AssessmentGap {
                        kind: GapKind::UnverifiedMountPath,
                        message: format!(
                            "Could not resolve {name}'s workspace path ({folder}); mount overlap is unverified"
                        ),
                    });
                }
            }
        }
        for mount in fields["mounts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            match crate::host_boot::mount(mount) {
                Ok((host_path, _guest_path, readonly)) => {
                    match resolve_existing_or_trusted_path(&host_path, true) {
                        Some(resolved) => {
                            if !readonly {
                                writes.push(resolved.clone());
                            }
                            mounts.push((resolved, readonly));
                        }
                        None => {
                            analysis.gaps.push(AssessmentGap {
                                kind: GapKind::UnverifiedMountPath,
                                message: format!(
                                    "Could not resolve {name}'s mount ({mount}); mount overlap is unverified"
                                ),
                            });
                        }
                    }
                }
                Err(_) => {
                    analysis.gaps.push(AssessmentGap {
                        kind: GapKind::UnverifiedMountPath,
                        message: format!(
                            "Could not resolve {name}'s mount ({mount}); mount overlap is unverified"
                        ),
                    });
                }
            }
        }

        let home = identity_root.join("agents").join(name).join("home");
        let mut trusted = vec![
            home.clone(),
            home.join(".codex"),
            home.join(".safeyolo"),
            home.join(".safeyolo-command"),
            home.join(".safeyolo-interactive-command"),
        ];
        if let Some(script) = fields["host_script"].as_str() {
            trusted.push(PathBuf::from(script));
        }
        let trusted: Vec<PathBuf> = trusted
            .into_iter()
            .map(|p| resolve_existing_or_trusted_path(&p, false).unwrap_or(p))
            .collect();

        writable_paths.insert(name.clone(), writes);
        all_mounts.insert(name.clone(), mounts);
        startup_paths.insert(name.clone(), trusted);
    }

    for (writer_name, writer_writes) in &writable_paths {
        let Some(writer_principal) = agent_principals.get(writer_name) else {
            continue;
        };
        for (target_name, target_principal) in &agent_principals {
            if writer_name == target_name {
                continue;
            }
            if let Some(trusted) = startup_paths.get(target_name) {
                let target_home = trusted.first();
                for target_path in trusted {
                    if let Some(matched_write) = writer_writes.iter().find(|w| {
                        target_path.starts_with(w)
                            || target_home.is_some_and(|home| w.starts_with(home))
                    }) {
                        let reported_path =
                            if target_home.is_some_and(|home| matched_write.starts_with(home)) {
                                matched_write.clone()
                            } else {
                                target_path.clone()
                            };
                        analysis.startup_controls.push(StartupControlEdge {
                            controller: writer_principal.clone(),
                            target: target_principal.clone(),
                            path: reported_path,
                        });
                        break;
                    }
                }
            }
            if let Some(target_mounts) = all_mounts.get(target_name) {
                for w in writer_writes {
                    for (t_path, t_ro) in target_mounts {
                        if w.starts_with(t_path) || t_path.starts_with(w) {
                            let overlap = if w.starts_with(t_path) {
                                w.clone()
                            } else {
                                t_path.clone()
                            };
                            let is_startup =
                                startup_paths.get(target_name).is_some_and(|trusted| {
                                    let target_home = trusted.first();
                                    trusted.iter().any(|tp| tp.starts_with(&overlap))
                                        || target_home.is_some_and(|home| overlap.starts_with(home))
                                });
                            if !is_startup {
                                analysis.shared_workspaces.push(SharedWorkspaceRelation {
                                    writer: writer_principal.clone(),
                                    reader: target_principal.clone(),
                                    path: overlap,
                                    reader_readonly: *t_ro,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    analysis.startup_controls.sort();
    analysis.startup_controls.dedup();
    analysis.shared_workspaces.sort();
    analysis.shared_workspaces.dedup();
    analysis
}

#[derive(Clone, Debug)]
struct ControlEdge {
    target: Principal,
    reason: String,
}

#[derive(Clone, Debug)]
struct ControlPath {
    hops: Vec<(Principal, String)>,
}

fn push_unique_gap(gaps: &mut Vec<AssessmentGap>, gap: AssessmentGap) {
    if !gaps
        .iter()
        .any(|existing| existing.kind == gap.kind && existing.message == gap.message)
    {
        gaps.push(gap);
    }
}

fn control_closure_with_budget(
    facts: &[&Fact],
    startup_controls: &[StartupControlEdge],
    root: &Principal,
    resolver: &PrincipalResolver,
    remaining_steps: &mut usize,
    gaps: &mut Vec<AssessmentGap>,
) -> (BTreeMap<Principal, ControlPath>, bool) {
    let mut adj: BTreeMap<Principal, Vec<ControlEdge>> = BTreeMap::new();
    for fact in facts.iter().filter(|f| f.current) {
        if let Capability::GuestAdmin { target } = &fact.capability {
            adj.entry(fact.holder.clone())
                .or_default()
                .push(ControlEdge {
                    target: target.clone(),
                    reason: "full VM control".into(),
                });
        }
    }
    for edge in startup_controls {
        adj.entry(edge.controller.clone())
            .or_default()
            .push(ControlEdge {
                target: edge.target.clone(),
                reason: format!("writes startup path {}", display_local_path(&edge.path)),
            });
    }

    let mut visited: BTreeMap<Principal, ControlPath> =
        BTreeMap::from([(root.clone(), ControlPath { hops: Vec::new() })]);
    let mut queue = VecDeque::from([root.clone()]);
    let mut complete = true;

    while let Some(holder) = queue.pop_front() {
        for edge in adj.get(&holder).into_iter().flatten() {
            if *remaining_steps == 0 {
                complete = false;
                push_unique_gap(
                    gaps,
                    AssessmentGap {
                        kind: GapKind::BudgetReached,
                        message:
                            "Authority traversal hit its step limit; deeper indirect reach is unknown"
                                .into(),
                    },
                );
                return (visited, complete);
            }
            *remaining_steps -= 1;
            if visited.contains_key(&edge.target) {
                continue;
            }
            let current_hops = &visited[&holder].hops;
            if current_hops.len() >= MAX_DEPTH {
                complete = false;
                let label = resolver.resolve(&edge.target, None).display_name();
                push_unique_gap(
                    gaps,
                    AssessmentGap {
                        kind: GapKind::BudgetReached,
                        message: format!(
                            "Authority traversal hit its depth limit at {label}; deeper reach is unknown"
                        ),
                    },
                );
                continue;
            }
            let mut next = current_hops.clone();
            next.push((edge.target.clone(), edge.reason.clone()));
            visited.insert(edge.target.clone(), ControlPath { hops: next });
            queue.push_back(edge.target.clone());
        }
    }
    (visited, complete)
}

#[derive(Clone, Debug)]
struct DirectServicePermission {
    service_name: String,
    capability_name: String,
    capability_description: String,
    scope_labels: Vec<String>,
    permissions: Vec<Permission>,
}

fn direct_service_permissions_for_agent(
    policy: &Policy,
    agent_name: &str,
) -> Vec<DirectServicePermission> {
    let Some(snapshot) = policy.gateway() else {
        return Vec::new();
    };
    let Some(registry) = snapshot.registry() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen_caps = BTreeSet::new();
    let mut candidate_caps: Vec<(&str, &str)> = Vec::new();
    for token in snapshot
        .tokens()
        .iter()
        .filter(|token| token.agent.as_str() == Some(agent_name))
    {
        let Some(service_name) = token.service.as_str() else {
            continue;
        };
        for cap_name in token.capabilities() {
            if snapshot.token_is_active(policy, agent_name, service_name, cap_name) {
                candidate_caps.push((service_name, cap_name));
            }
        }
        let standing = snapshot.canonical_gateway()["token_map"][token.token.expose_secret()]
            .get("delegated")
            .is_none();
        if standing
            && token
                .capability
                .as_str()
                .is_some_and(|cap| snapshot.token_is_active(policy, agent_name, service_name, cap))
        {
            for (cb, issued) in snapshot.delegated_contracts() {
                if cb.agent == agent_name
                    && cb.service == service_name
                    && issued.action["authorize_capability"] == true
                    && issued.active(policy)
                {
                    candidate_caps.push((cb.service.as_str(), cb.capability.as_str()));
                }
            }
        }
    }
    for (service_name, cap_name) in candidate_caps {
        if !seen_caps.insert((service_name.to_owned(), cap_name.to_owned())) {
            continue;
        }
        let Some(service) = registry.services.get(service_name) else {
            continue;
        };
        let Some(capability) = service.capabilities.get(cap_name) else {
            continue;
        };
        let cap_desc = service
            .raw
            .pointer(&format!("/capabilities/{cap_name}/description"))
            .and_then(Value::as_str)
            .unwrap_or(cap_name)
            .to_owned();

        let mut bindings: Vec<&crate::contracts::ContractBinding> = snapshot
            .contracts()
            .iter()
            .filter(|b| {
                b.agent == agent_name && b.service == service_name && b.capability == cap_name
            })
            .collect();
        bindings.extend(
            snapshot
                .delegated_contracts()
                .iter()
                .filter(|(b, issued)| {
                    b.agent == agent_name
                        && b.service == service_name
                        && b.capability == cap_name
                        && issued.active(policy)
                })
                .map(|(b, _)| b),
        );

        let mut scope_labels: Vec<String> = bindings
            .iter()
            .filter_map(|b| {
                let owner = b.bound_values.get("owner").and_then(Value::as_str);
                let repo = b.bound_values.get("repository").and_then(Value::as_str);
                match (owner, repo) {
                    (Some(o), Some(r)) => Some(format!("{o}/{r}")),
                    _ => None,
                }
            })
            .collect();
        scope_labels.sort();
        scope_labels.dedup();

        let mut permissions = Vec::new();
        if let Some(model) = &service.effect_model {
            if let Some(contract) = capability.contract.as_ref().filter(|c| c.is_grantable()) {
                for binding in &bindings {
                    for op_name in model.operations.keys() {
                        let enforcement = model.enforcement.iter().find(|(_, mapping)| {
                            mapping.capability == cap_name && mapping.operation == *op_name
                        });
                        let Some((enf_name, mapping)) = enforcement else {
                            continue;
                        };
                        let contract_op_name = mapping.contract_operation_name();
                        if !binding
                            .grantable_operations
                            .iter()
                            .any(|g| g == contract_op_name)
                        {
                            continue;
                        }
                        if !contract
                            .grantable_operations()
                            .any(|op| op.name == contract_op_name)
                        {
                            continue;
                        }
                        permissions.push(Permission {
                            id: format!(
                                "{agent_name}:{service_name}:{cap_name}:{}:{op_name}",
                                binding.binding_id
                            ),
                            operation: op_name.clone(),
                            enforcement: Some(enf_name.clone()),
                            bindings: binding.bound_values.clone(),
                            path_arguments: BTreeMap::new(),
                            native_arguments: BTreeMap::new(),
                            unresolved: Vec::new(),
                            proposed: false,
                        });
                    }
                }
            } else {
                // Route-wide (non-contract) capability: include matching modeled operations.
                for (op_name, op) in &model.operations {
                    let matches_any = capability.routes.iter().any(|route| {
                        route
                            .methods
                            .iter()
                            .any(|m| m.eq_ignore_ascii_case(&op.method))
                            && route_roughly_matches(&route.path, &op.path)
                    });
                    if matches_any {
                        permissions.push(Permission {
                            id: format!("{agent_name}:{service_name}:{cap_name}:route:{op_name}"),
                            operation: op_name.clone(),
                            enforcement: None,
                            bindings: Map::new(),
                            path_arguments: BTreeMap::new(),
                            native_arguments: BTreeMap::new(),
                            unresolved: Vec::new(),
                            proposed: false,
                        });
                    }
                }
            }
        }

        out.push(DirectServicePermission {
            service_name: service_name.to_owned(),
            capability_name: cap_name.to_owned(),
            capability_description: cap_desc,
            scope_labels,
            permissions,
        });
    }
    out
}

fn glob_intersects_affix(pattern: &str, prefix: &str, suffix: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let prefix: Vec<char> = prefix.chars().collect();
    let suffix: Vec<char> = suffix.chars().collect();
    // NFA states for `^prefix.+suffix$`:
    // - 0..prefix.len()        : next char must match prefix[s]
    // - prefix.len()           : inner-0 (needs >= 1 non-'/' char to reach inner-1+)
    // - prefix.len() + 1       : inner-1+ (accepts any non-'/' char, or suffix[0])
    // - prefix.len() + 2..=end : next char must match suffix[s - (prefix.len() + 1)]
    let p = prefix.len();
    let inner0 = p;
    let inner1 = p + 1;
    let accept = p + 1 + suffix.len();
    let mut prev = vec![false; accept + 1];
    prev[0] = true;

    let mut i = 0;
    while i < pattern.len() {
        let mut next = vec![false; accept + 1];
        if pattern[i] == '*' {
            next.copy_from_slice(&prev);
            for s in 0..accept {
                next[s + 1] |= next[s];
            }
            i += 1;
        } else {
            let (token_end, any_segment_char) = if pattern[i] == '[' {
                let mut start = i + 1;
                let negate = pattern.get(start) == Some(&'!');
                if negate {
                    start += 1;
                }
                let mut end = start;
                if pattern.get(end) == Some(&']') {
                    end += 1;
                }
                while end < pattern.len() && pattern[end] != ']' {
                    end += 1;
                }
                if end < pattern.len() {
                    let can_match_non_slash =
                        negate || (start < end && !(end == start + 1 && pattern[start] == '/'));
                    (end, can_match_non_slash)
                } else {
                    (i, true)
                }
            } else {
                (i, pattern[i] == '?' || pattern[i] != '/')
            };
            let token_str: String = pattern[i..=token_end].iter().collect();
            let matches_char = |ch: char| crate::policy::glob(&ch.to_string(), &token_str);

            for (s, &active) in prev.iter().enumerate() {
                if !active {
                    continue;
                }
                if s < p {
                    if matches_char(prefix[s]) {
                        next[s + 1] = true;
                    }
                } else if s == inner0 {
                    if any_segment_char {
                        next[inner1] = true;
                    }
                } else if s == inner1 {
                    if any_segment_char {
                        next[inner1] = true;
                    }
                    if !suffix.is_empty() && matches_char(suffix[0]) {
                        next[inner1 + 1] = true;
                    }
                } else if s < accept {
                    let si = s - inner1;
                    if matches_char(suffix[si]) {
                        next[s + 1] = true;
                    }
                }
            }
            i = token_end + 1;
        }
        prev = next;
    }
    prev[accept]
}

fn segment_matches(route_seg: &str, op_seg: &str) -> bool {
    if route_seg == "*" || route_seg == op_seg {
        return true;
    }
    if !op_seg.contains(['{', '}']) {
        return crate::policy::glob(op_seg, route_seg);
    }
    let Some((prefix, rest)) = op_seg.split_once('{') else {
        return true;
    };
    let Some((field, suffix)) = rest.split_once('}') else {
        return true;
    };
    let invalid = ['{', '}', '*', '?', '['];
    if field.is_empty()
        || prefix.contains(invalid)
        || field.contains(invalid)
        || suffix.contains(invalid)
    {
        // Fail conservatively on malformed or multi-placeholder templates so
        // DecisionRecord never silently drops an operation.
        return true;
    }
    if !route_seg.contains(['*', '?', '[']) {
        return route_seg
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .is_some_and(|inner| !inner.is_empty());
    }
    glob_intersects_affix(route_seg, prefix, suffix)
}

fn route_roughly_matches(route_pattern: &str, op_template: &str) -> bool {
    let rp: Vec<_> = route_pattern
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let op: Vec<_> = op_template
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    fn match_slices(rp: &[&str], op: &[&str]) -> bool {
        match (rp.first(), op.first()) {
            (None, None) => true,
            (Some(&"**"), _) => {
                match_slices(&rp[1..], op) || (!op.is_empty() && match_slices(rp, &op[1..]))
            }
            (Some(r), Some(o)) if segment_matches(r, o) => match_slices(&rp[1..], &op[1..]),
            _ => false,
        }
    }
    match_slices(&rp, &op)
}

fn format_scope_summary(scope: &BTreeMap<String, EffectScope>) -> Option<String> {
    if let (Some(EffectScope::Known { value: o }), Some(EffectScope::Known { value: r })) =
        (scope.get("owner"), scope.get("repository"))
    {
        return Some(format!("{o}/{r}"));
    }
    let known: Vec<String> = scope
        .iter()
        .filter_map(|(k, v)| match v {
            EffectScope::Known { value } => Some(format!("{k}={value}")),
            _ => None,
        })
        .collect();
    if known.is_empty() {
        None
    } else {
        Some(known.join(", "))
    }
}

type MatchedRuleKey = (String, String, Option<String>);

fn matched_rules_for_principal(
    policy: &Policy,
    principal_perms: &[DirectServicePermission],
    gaps: &mut Vec<AssessmentGap>,
) -> (BTreeMap<MatchedRuleKey, String>, bool) {
    let Some(registry) = policy.gateway().and_then(|g| g.registry()) else {
        return (BTreeMap::new(), true);
    };
    let mut by_service: BTreeMap<&str, Vec<Permission>> = BTreeMap::new();
    for item in principal_perms {
        by_service
            .entry(item.service_name.as_str())
            .or_default()
            .extend(item.permissions.iter().cloned());
    }
    let mut matched = BTreeMap::new();
    let mut complete = true;
    for (service_name, perms) in by_service {
        if perms.is_empty() {
            continue;
        }
        let Some(service) = registry.services.get(service_name) else {
            continue;
        };
        let Some(model) = &service.effect_model else {
            continue;
        };
        match model.assess(service, &perms) {
            Ok(assessed) => {
                for (rule_id, rule) in &assessed.rules {
                    if !matches!(rule.status, Match::Match | Match::Unresolved) {
                        continue;
                    }
                    let mut emitted_any = false;
                    for combo in rule
                        .combinations
                        .iter()
                        .filter(|c| matches!(c.status, Match::Match | Match::Unresolved))
                    {
                        let scope_text = format_scope_summary(&combo.scope);
                        matched.insert(
                            (service_name.to_owned(), rule_id.clone(), scope_text),
                            rule.consequence.clone(),
                        );
                        emitted_any = true;
                    }
                    if !emitted_any {
                        matched.insert(
                            (service_name.to_owned(), rule_id.clone(), None),
                            rule.consequence.clone(),
                        );
                    }
                }
            }
            Err(err) => {
                complete = false;
                push_unique_gap(
                    gaps,
                    AssessmentGap {
                        kind: GapKind::Other,
                        message: format!(
                            "Could not evaluate {} effect model ({err}); combined service risks are unverified",
                            service_display_name(service_name)
                        ),
                    },
                );
            }
        }
    }
    (matched, complete)
}

fn service_display_name(service: &str) -> String {
    match service {
        "claude" => "Claude".into(),
        "codex" => "Codex".into(),
        "github" => "GitHub".into(),
        "github-git" => "GitHub Git".into(),
        "gmail" => "Gmail".into(),
        "minifuse" => "MiniFuse".into(),
        "slack" => "Slack".into(),
        other => other.to_owned(),
    }
}

fn collect_common_control_conflicts(
    facts: &[&Fact],
    startup_controls: &[StartupControlEdge],
    resolver: &PrincipalResolver,
    gaps: &mut Vec<AssessmentGap>,
) -> (Vec<AuthorityConflict>, bool) {
    let mut roots: BTreeSet<Principal> = BTreeSet::new();
    for fact in facts.iter().filter(|f| f.current) {
        roots.insert(fact.holder.clone());
    }
    for edge in startup_controls {
        roots.insert(edge.controller.clone());
    }

    let mut conflicts = Vec::new();
    let mut seen: BTreeSet<(Principal, Principal, Principal)> = BTreeSet::new();
    let mut complete = true;
    let mut remaining_steps = MAX_STEPS;

    for root in roots {
        let (closure, ok) = control_closure_with_budget(
            facts,
            startup_controls,
            &root,
            resolver,
            &mut remaining_steps,
            gaps,
        );
        complete &= ok;
        for fact in facts.iter().filter(|f| f.current) {
            let Capability::ApprovalDecision { beneficiaries, .. } = &fact.capability else {
                continue;
            };
            let Some(rev_path) = closure.get(&fact.holder) else {
                continue;
            };
            for beneficiary in beneficiaries {
                let Some(ben_path) = closure.get(beneficiary) else {
                    continue;
                };
                if !seen.insert((root.clone(), fact.holder.clone(), beneficiary.clone())) {
                    continue;
                }
                let ctrl_ref = resolver.resolve(&root, None);
                let rev_ref = resolver.resolve(&fact.holder, None);
                let ben_ref = resolver.resolve(beneficiary, None);
                let summary = if root == fact.holder {
                    format!(
                        "Reviewer {} has administrative control over {}; {} is not an independent reviewer",
                        rev_ref.display_name(),
                        ben_ref.display_name(),
                        rev_ref.display_name()
                    )
                } else if root == *beneficiary {
                    format!(
                        "{} has administrative control over its own reviewer {}; {} is not independent",
                        ben_ref.display_name(),
                        rev_ref.display_name(),
                        rev_ref.display_name()
                    )
                } else {
                    format!(
                        "{} has administrative control over both reviewer {} and {}; {} is not independent of {}",
                        ctrl_ref.display_name(),
                        rev_ref.display_name(),
                        ben_ref.display_name(),
                        rev_ref.display_name(),
                        ctrl_ref.display_name()
                    )
                };
                let format_chain = |path: &ControlPath| -> Vec<String> {
                    let mut out = vec![ctrl_ref.display_name()];
                    for (hop, reason) in &path.hops {
                        out.push(format!(
                            "{} ({reason})",
                            resolver.resolve(hop, None).display_name()
                        ));
                    }
                    out
                };
                conflicts.push(AuthorityConflict {
                    controller: ctrl_ref.clone(),
                    reviewer: rev_ref,
                    beneficiary: ben_ref,
                    summary,
                    reviewer_chain: format_chain(rev_path),
                    beneficiary_chain: format_chain(ben_path),
                });
            }
        }
    }
    (conflicts, complete)
}

fn build_before_after_facts<'a>(
    report: &'a Report,
    proposal_source_type: &str,
    proposal_name: &str,
    local_instance_id: &str,
) -> (Vec<&'a Fact>, Vec<&'a Fact>) {
    let before: Vec<&Fact> = report
        .snapshots
        .iter()
        .flat_map(|s| s.facts.iter())
        .collect();
    let mut after: Vec<&Fact> = before
        .iter()
        .copied()
        .filter(|fact| {
            !(fact.owner_instance_id == local_instance_id
                && fact.source_type == proposal_source_type
                && fact.source_id == proposal_name)
        })
        .collect();
    after.extend(report.proposed_facts.iter());
    (before, after)
}

fn format_expiry(expires_at: Option<&str>) -> String {
    match expires_at {
        None => "No expiry (until revoked)".into(),
        Some(ts) => format!("Until {ts}"),
    }
}

fn lifecycle_summary(actions: &[Lifecycle]) -> Option<String> {
    if actions.is_empty() {
        return None;
    }
    let has_all = actions.len() == 5;
    if has_all {
        return Some("Start, stop, and restart the VM and coding agent".into());
    }
    let labels: Vec<&str> = actions
        .iter()
        .map(|a| match a {
            Lifecycle::StartSandbox => "start VM",
            Lifecycle::StopSandbox => "stop VM",
            Lifecycle::RestartSandbox => "restart VM",
            Lifecycle::StartHarness => "start coding agent",
            Lifecycle::RestartHarness => "restart coding agent",
        })
        .collect();
    Some(format!("Lifecycle actions: {}", labels.join(", ")))
}

fn collect_report_gaps(
    report: &Report,
    local_instance_id: &str,
    gaps: &mut Vec<AssessmentGap>,
) -> bool {
    let mut complete = true;
    if report.coverage.is_empty() {
        complete = false;
        push_unique_gap(
            gaps,
            AssessmentGap {
                kind: GapKind::OwnerUnavailable,
                message: "Authority coverage is empty; owner metadata was not verified".into(),
            },
        );
    }
    for coverage in &report.coverage {
        if coverage.status != "current" {
            complete = false;
            let owner = coverage
                .owner
                .home
                .as_deref()
                .unwrap_or(&coverage.owner.instance_id);
            push_unique_gap(
                gaps,
                AssessmentGap {
                    kind: GapKind::OwnerUnavailable,
                    message: format!(
                        "Owner {owner} metadata is {} — authority on that host is unverified",
                        coverage.status
                    ),
                },
            );
        }
    }
    if report.added.is_none() || report.snapshots.iter().any(|s| s.truncated) {
        complete = false;
        push_unique_gap(
            gaps,
            AssessmentGap {
                kind: GapKind::BudgetReached,
                message:
                    "Authority snapshot hit its fact budget; additional indirect reach is unknown"
                        .into(),
            },
        );
    }
    for item in &report.unresolved_frontier {
        complete = false;
        push_unique_gap(
            gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: item.clone(),
            },
        );
    }
    if report
        .snapshots
        .iter()
        .any(|s| s.owner_instance_id != local_instance_id)
    {
        complete = false;
        push_unique_gap(
            gaps,
            AssessmentGap {
                kind: GapKind::RemoteMountsUnavailable,
                message: "Remote host workspace mounts are not included in federated metadata"
                    .into(),
            },
        );
    }
    complete
}

fn build_owner_coverage(report: &Report) -> Vec<OwnerCoverageRow> {
    report
        .coverage
        .iter()
        .map(|c| {
            let observed = c.observed_at.and_then(|ms| {
                time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
                    .ok()
                    .and_then(|dt| {
                        dt.format(&time::format_description::well_known::Rfc3339)
                            .ok()
                    })
            });
            OwnerCoverageRow {
                owner_label: c
                    .owner
                    .home
                    .clone()
                    .unwrap_or_else(|| "this instance".into()),
                instance_id: c.owner.instance_id.clone(),
                status: c.status.clone(),
                observed_at_rfc3339: observed,
                all_agents: c.all_agents,
            }
        })
        .collect()
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "unknown".into())
}

pub fn assess_support_grant_preview(
    policy: &Policy,
    name: &str,
    before: Option<&Grant>,
    after: &Grant,
    report: &Report,
    acknowledgment_revision: &Value,
) -> DecisionRecord {
    let acknowledgment =
        json!({"revision": acknowledgment_revision, "report_id": report.report_id});
    let resolver = PrincipalResolver::from_report(policy, report);
    let local_id = resolver.local_instance_id.clone();
    let mounts = analyze_local_mounts(policy, &local_id);

    let mut gaps = Vec::new();
    for gap in mounts.gaps {
        push_unique_gap(&mut gaps, gap);
    }
    let mut analysis_complete = gaps.is_empty();
    analysis_complete &= collect_report_gaps(report, &local_id, &mut gaps);

    let (before_facts, after_facts) =
        build_before_after_facts(report, "support_grant", name, &local_id);

    let supporter_principal = Principal::new(
        after.support_instance_id.as_deref().unwrap_or(&local_id),
        &after.support.agent_id,
    );
    let supporter_ref = resolver.resolve(&supporter_principal, Some(&after.support.name));
    let target_refs: Vec<PrincipalRef> = after
        .targets
        .iter()
        .map(|t| resolver.resolve(&Principal::new(&local_id, &t.agent_id), Some(&t.name)))
        .collect();
    let target_label = target_refs
        .iter()
        .map(PrincipalRef::display_name)
        .collect::<Vec<_>>()
        .join(", ");

    // Plain-English `Allows:` lines.
    let mut allows = Vec::new();
    if after.guest_admin {
        allows.push(format!(
            "Full control inside {target_label}'s VM (any command, sudo, files, mounts, and active service tokens; vaulted keys stay on the host)"
        ));
    } else if !after.guest_logs.is_empty() {
        allows.push(format!(
            "Read guest log files on {target_label}: {}",
            after.guest_logs.join(", ")
        ));
    }
    if let Some(lc) = lifecycle_summary(&after.lifecycle) {
        allows.push(lc);
    }
    if !after.notifications.is_empty() {
        allows.push(format!(
            "Receive {} operational notice type(s) for {target_label}",
            after.notifications.len()
        ));
    }
    if !after.factory_directions.is_empty() {
        let factories: Vec<_> = after
            .factory_directions
            .iter()
            .map(|d| format!("{} ({})", d.factory, d.types.join(", ")))
            .collect();
        allows.push(format!(
            "Publish factory directions: {}",
            factories.join("; ")
        ));
    }
    if after.diagnostics.is_some() {
        allows.push(format!(
            "Read selected diagnostic evidence for {target_label}"
        ));
    }
    if allows.is_empty() {
        allows.push(format!(
            "View status and runtime health for {target_label} (read-only inspection)"
        ));
    }

    // Identify the supporter PLUS any upstream controller whose after-closure reaches the supporter.
    let mut candidate_roots: BTreeSet<Principal> = BTreeSet::new();
    for fact in after_facts.iter().filter(|f| f.current) {
        candidate_roots.insert(fact.holder.clone());
    }
    for edge in &mounts.startup_controls {
        candidate_roots.insert(edge.controller.clone());
    }
    candidate_roots.remove(&supporter_principal);

    let mut remaining_steps = MAX_STEPS;
    let (supporter_before_ctrl, ok_sb) = control_closure_with_budget(
        &before_facts,
        &mounts.startup_controls,
        &supporter_principal,
        &resolver,
        &mut remaining_steps,
        &mut gaps,
    );
    let (supporter_after_ctrl, ok_sa) = control_closure_with_budget(
        &after_facts,
        &mounts.startup_controls,
        &supporter_principal,
        &resolver,
        &mut remaining_steps,
        &mut gaps,
    );
    analysis_complete &= ok_sb && ok_sa;

    type ControlClosure = BTreeMap<Principal, ControlPath>;
    let mut affected_controllers: Vec<(Principal, ControlClosure, ControlClosure)> = vec![(
        supporter_principal.clone(),
        supporter_before_ctrl.clone(),
        supporter_after_ctrl,
    )];

    for root in candidate_roots {
        let (after_c, ok_a) = control_closure_with_budget(
            &after_facts,
            &mounts.startup_controls,
            &root,
            &resolver,
            &mut remaining_steps,
            &mut gaps,
        );
        analysis_complete &= ok_a;
        if after_c.contains_key(&supporter_principal) {
            let (before_c, ok_b) = control_closure_with_budget(
                &before_facts,
                &mounts.startup_controls,
                &root,
                &resolver,
                &mut remaining_steps,
                &mut gaps,
            );
            analysis_complete &= ok_b;
            affected_controllers.push((root, before_c, after_c));
        }
    }

    // Collect local service permissions per agent name.
    let mut perms_by_principal: BTreeMap<Principal, Vec<DirectServicePermission>> = BTreeMap::new();
    for (agent_name, agent_id) in policy.agent_identities() {
        let p = Principal::new(&local_id, agent_id);
        let perms = direct_service_permissions_for_agent(policy, agent_name);
        if !perms.is_empty() {
            perms_by_principal.insert(p, perms);
        }
    }

    let collect_effective_perms = |closure: &BTreeMap<Principal, ControlPath>| {
        let mut all = Vec::new();
        for p in closure.keys() {
            if let Some(items) = perms_by_principal.get(p) {
                all.extend(items.iter().cloned());
            }
        }
        all
    };

    let mut consequences = Vec::new();
    let mut new_chains = Vec::new();
    let mut seen_headlines = BTreeSet::new();

    for (controller_p, before_ctrl, after_ctrl) in &affected_controllers {
        let controller_ref = resolver.resolve(controller_p, None);
        let (before_rules, ok_rb) =
            matched_rules_for_principal(policy, &collect_effective_perms(before_ctrl), &mut gaps);
        let (after_rules, ok_ra) =
            matched_rules_for_principal(policy, &collect_effective_perms(after_ctrl), &mut gaps);
        analysis_complete &= ok_rb && ok_ra;

        // Newly controlled targets & inherited service capabilities + shared workspaces.
        for (target_p, path) in after_ctrl {
            if target_p == controller_p || before_ctrl.contains_key(target_p) {
                continue;
            }
            let target_ref = resolver.resolve(target_p, None);
            let chain_text = {
                let mut parts = vec![controller_ref.display_name()];
                for (hop, reason) in &path.hops {
                    parts.push(format!(
                        "{} ({reason})",
                        resolver.resolve(hop, None).display_name()
                    ));
                }
                parts.join(" -> ")
            };
            new_chains.push(chain_text.clone());

            // Surface indirect VM control for upstream controllers explicitly.
            if *controller_p != supporter_principal {
                let headline = format!(
                    "{} also gains full control inside {}'s VM (via {})",
                    controller_ref.display_name(),
                    target_ref.display_name(),
                    supporter_ref.display_name()
                );
                if seen_headlines.insert(headline.clone()) {
                    consequences.push(ComposedConsequence {
                        headline,
                        detail: None,
                        chain: vec![chain_text.clone()],
                        rule_id: None,
                    });
                }
            }

            if let Some(target_perms) = perms_by_principal.get(target_p) {
                for item in target_perms {
                    let svc = service_display_name(&item.service_name);
                    let scopes: Vec<Option<&str>> = if item.scope_labels.is_empty() {
                        vec![None]
                    } else {
                        item.scope_labels.iter().map(|s| Some(s.as_str())).collect()
                    };
                    for scope in scopes {
                        let scope_suffix = scope.map(|s| format!(" on {s}")).unwrap_or_default();
                        let headline = format!(
                            "{} can use {}'s {svc} access ({}){scope_suffix}",
                            controller_ref.display_name(),
                            target_ref.display_name(),
                            item.capability_description
                        );
                        let chain_entry = format!(
                            "{chain_text} -> {svc}: {} ({}{})",
                            item.capability_description,
                            item.capability_name,
                            scope.map(|s| format!(", {s}")).unwrap_or_default()
                        );
                        new_chains.push(chain_entry.clone());
                        if seen_headlines.insert(headline.clone()) {
                            consequences.push(ComposedConsequence {
                                headline,
                                detail: None,
                                chain: vec![chain_entry],
                                rule_id: None,
                            });
                        }
                    }
                }
            }

            for ws in mounts
                .shared_workspaces
                .iter()
                .filter(|w| w.writer == *target_p && w.reader != *controller_p)
            {
                let reader_ref = resolver.resolve(&ws.reader, None);
                let verb = if ws.reader_readonly {
                    "reads"
                } else {
                    "also edits"
                };
                let display = display_local_path(&ws.path);
                let headline = format!(
                    "{} can edit {display}, which {} {verb}",
                    controller_ref.display_name(),
                    reader_ref.display_name()
                );
                let chain_entry = format!(
                    "{chain_text} -> {display} ({} mount in {})",
                    if ws.reader_readonly {
                        "read-only"
                    } else {
                        "read-write"
                    },
                    reader_ref.display_name()
                );
                new_chains.push(chain_entry.clone());
                if seen_headlines.insert(headline.clone()) {
                    consequences.push(ComposedConsequence {
                        headline,
                        detail: None,
                        chain: vec![chain_entry],
                        rule_id: None,
                    });
                }
            }
        }

        // Newly triggered cross-principal EffectModel rules (keyed per scope!).
        let controller_before_services: BTreeSet<String> = collect_effective_perms(before_ctrl)
            .into_iter()
            .map(|p| p.service_name)
            .collect();
        for ((service_name, rule_id, scope_text), consequence_text) in &after_rules {
            if before_rules.contains_key(&(
                service_name.clone(),
                rule_id.clone(),
                scope_text.clone(),
            )) {
                continue;
            }
            let svc = service_display_name(service_name);
            let scope_part = scope_text
                .as_deref()
                .map(|s| format!(" on {s}"))
                .unwrap_or_default();
            let headline = if controller_before_services.contains(service_name) {
                format!(
                    "Combined with {}'s existing {svc} access{scope_part}: {consequence_text}",
                    controller_ref.display_name()
                )
            } else {
                format!(
                    "{} gains combined {svc} access{scope_part}: {consequence_text}",
                    controller_ref.display_name()
                )
            };
            if seen_headlines.insert(headline.clone()) {
                consequences.push(ComposedConsequence {
                    headline,
                    detail: None,
                    chain: vec![format!("{service_name}:{rule_id}")],
                    rule_id: Some(format!("{service_name}:{rule_id}")),
                });
            }
        }
    }

    // Active common-control conflicts after applying this grant.
    let (conflicts, conflicts_ok) = collect_common_control_conflicts(
        &after_facts,
        &mounts.startup_controls,
        &resolver,
        &mut gaps,
    );
    analysis_complete &= conflicts_ok;
    analysis_complete &= gaps.is_empty();

    // Tier-2 unchanged summary for the supporter.
    let existing_targets: Vec<String> = supporter_before_ctrl
        .keys()
        .filter(|p| **p != supporter_principal)
        .map(|p| resolver.resolve(p, None).display_name())
        .collect();
    let direct_gateway_count = perms_by_principal
        .get(&supporter_principal)
        .map_or(0, Vec::len);
    let unchanged_summary = if existing_targets.is_empty() && direct_gateway_count == 0 {
        None
    } else {
        let mut parts = Vec::new();
        if !existing_targets.is_empty() {
            parts.push(format!(
                "Full VM control on {}",
                existing_targets.join(", ")
            ));
        }
        if direct_gateway_count > 0 {
            parts.push(format!("{direct_gateway_count} direct service grant(s)"));
        }
        let total = report.remaining.len();
        if total > 0 {
            parts.push(format!("use --json for all {total} unchanged effects"));
        }
        Some(parts.join("; "))
    };

    let duration = format_expiry(after.expires_at.as_deref());
    let title = if after.expires_at.is_none() {
        format!("Grant \"{name}\" — no expiry")
    } else {
        format!("Grant \"{name}\" — {duration}")
    };

    let before_summary = match before {
        None => "Not configured".into(),
        Some(prev) => {
            let prev_supporter = resolver
                .resolve(
                    &Principal::new(
                        prev.support_instance_id.as_deref().unwrap_or(&local_id),
                        &prev.support.agent_id,
                    ),
                    Some(&prev.support.name),
                )
                .display_name();
            let prev_targets = prev
                .targets
                .iter()
                .map(|t| {
                    resolver
                        .resolve(&Principal::new(&local_id, &t.agent_id), Some(&t.name))
                        .display_name()
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{prev_supporter} -> {prev_targets} ({})",
                if prev.guest_admin {
                    "full VM control"
                } else if !prev.lifecycle.is_empty() {
                    "restart & view"
                } else {
                    "view only"
                }
            )
        }
    };
    let after_summary = format!(
        "{} ({}) -> {}",
        supporter_ref.display_name(),
        supporter_ref.agent_id,
        target_refs
            .iter()
            .map(|t| format!("{} ({})", t.display_name(), t.agent_id))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut after_lines = vec![format!("Expires: {duration}")];
    if let Some(lc) = lifecycle_summary(&after.lifecycle) {
        after_lines.push(lc);
    }

    let instance_display = policy.identity_root().map(display_local_path);

    let decision_id = crate::approvals::pending::digest(&json!([
        MODEL_VERSION,
        "support_grant",
        name,
        report.report_id,
        after.revision()
    ]));

    DecisionRecord {
        decision_id,
        model_version: MODEL_VERSION.into(),
        evaluated_at_rfc3339: now_rfc3339(),
        status: DecisionStatus::Pending,
        title,
        subject: DecisionSubject::SingleGrant {
            actor: supporter_ref,
            target_label,
            target_principal: (target_refs.len() == 1).then(|| target_refs[0].clone()),
            credential: None,
            duration,
        },
        allows,
        replaces: before.map(|_| format!("Existing \"{name}\" support grant")),
        consequences,
        conflicts,
        gaps,
        analysis_complete,
        options: vec![
            DecisionOption {
                id: "apply".into(),
                key: "a".into(),
                label: "Apply".into(),
                extra_scope_note: None,
            },
            DecisionOption {
                id: "edit".into(),
                key: "e".into(),
                label: "Edit a field".into(),
                extra_scope_note: None,
            },
            DecisionOption {
                id: "details".into(),
                key: "d".into(),
                label: "Details".into(),
                extra_scope_note: None,
            },
            DecisionOption {
                id: "cancel".into(),
                key: "q".into(),
                label: "Cancel".into(),
                extra_scope_note: None,
            },
        ],
        untrusted_context: None,
        acknowledgment,
        evidence: DecisionEvidence {
            instance_display,
            instance_id: Some(local_id),
            before_summary,
            after_summary,
            after_lines,
            new_chains,
            unchanged_summary,
            owner_coverage: build_owner_coverage(report),
            extra_sections: Vec::new(),
        },
    }
}

fn describe_delegation_scope(scope: &DelegationScope) -> String {
    match scope {
        DelegationScope::NetworkEgress {
            host,
            ports,
            all_ports,
            actions,
        } => {
            let port_desc = if *all_ports {
                "all ports".into()
            } else {
                ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                "Approve {} to {host} (ports: {port_desc})",
                actions.join(" / ")
            )
        }
        DelegationScope::Credential { host, .. } => {
            format!("Approve selected credentials for {host}")
        }
        DelegationScope::ServiceAuthorization {
            service,
            capability,
            resources,
            ..
        } => {
            let svc = service_display_name(service);
            if resources.is_empty() {
                format!("Approve {svc} access ({capability})")
            } else {
                format!(
                    "Approve {svc} access ({capability}) on {}",
                    resources.join(", ")
                )
            }
        }
        DelegationScope::GatewayRoute {
            service,
            capability,
            method,
            path,
            ..
        } => format!(
            "Approve {} {method} {path} ({capability})",
            service_display_name(service)
        ),
        DelegationScope::ContractBinding {
            service,
            capability,
            ..
        } => format!(
            "Approve {} contract binding ({capability})",
            service_display_name(service)
        ),
        DelegationScope::CoordRoom {
            room_id,
            permissions,
            ..
        } => format!(
            "Approve Coord room {room_id} access ({})",
            permissions.join(", ")
        ),
        DelegationScope::DesktopPresent { presentation, .. } => {
            let route = match presentation {
                crate::desktop_present::Route::Local => "local",
                crate::desktop_present::Route::Tailnet => "tailnet",
            };
            format!("Approve desktop preview ({route})")
        }
    }
}

pub fn assess_approval_delegation_preview(
    policy: &Policy,
    name: &str,
    before: Option<&Delegation>,
    after: &Delegation,
    report: &Report,
    acknowledgment_revision: &Value,
) -> DecisionRecord {
    let acknowledgment =
        json!({"revision": acknowledgment_revision, "report_id": report.report_id});
    let resolver = PrincipalResolver::from_report(policy, report);
    let local_id = resolver.local_instance_id.clone();
    let mounts = analyze_local_mounts(policy, &local_id);

    let mut gaps = Vec::new();
    for gap in mounts.gaps {
        push_unique_gap(&mut gaps, gap);
    }
    let mut analysis_complete = gaps.is_empty();
    analysis_complete &= collect_report_gaps(report, &local_id, &mut gaps);

    let (_before_facts, after_facts) =
        build_before_after_facts(report, "approval_delegation", name, &local_id);

    let reviewer_refs: Vec<PrincipalRef> = after
        .reviewers
        .iter()
        .map(|r| {
            let inst = r.instance_id.as_deref().unwrap_or(&local_id);
            resolver.resolve(&Principal::new(inst, &r.agent_id), Some(&r.name))
        })
        .collect();
    let beneficiary_refs: Vec<PrincipalRef> = after
        .beneficiaries
        .iter()
        .map(|b| resolver.resolve(&Principal::new(&local_id, &b.agent_id), Some(&b.name)))
        .collect();

    let reviewer_display = reviewer_refs
        .iter()
        .map(PrincipalRef::display_name)
        .collect::<Vec<_>>()
        .join(", ");
    let beneficiary_display = beneficiary_refs
        .iter()
        .map(PrincipalRef::display_name)
        .collect::<Vec<_>>()
        .join(", ");

    let allows: Vec<String> = after.scopes.iter().map(describe_delegation_scope).collect();

    let (conflicts, conflicts_ok) = collect_common_control_conflicts(
        &after_facts,
        &mounts.startup_controls,
        &resolver,
        &mut gaps,
    );
    analysis_complete &= conflicts_ok;
    analysis_complete &= gaps.is_empty();

    let mut consequences = Vec::new();
    // Preserve reviewer_write_warnings only when not already surfaced as a conflict or mount gap.
    let has_startup_conflict = conflicts.iter().any(|c| {
        c.reviewer_chain
            .iter()
            .any(|hop| hop.contains("writes startup path"))
    });
    let has_mount_gap = gaps.iter().any(|g| g.kind == GapKind::UnverifiedMountPath);
    for warning in policy.reviewer_write_warnings(after) {
        let is_unresolved_mount =
            warning.contains("unavailable workspace path") || warning.contains("unresolved mount");
        if (is_unresolved_mount && has_mount_gap) || (!is_unresolved_mount && has_startup_conflict)
        {
            continue;
        }
        consequences.push(ComposedConsequence {
            headline: warning,
            detail: None,
            chain: Vec::new(),
            rule_id: Some("reviewer_startup_write".into()),
        });
    }
    if !after.reciprocal_agent_pairs(policy).is_empty() {
        consequences.push(ComposedConsequence {
            headline: "Selected reviewers and beneficiaries also review approvals for each other"
                .into(),
            detail: None,
            chain: Vec::new(),
            rule_id: Some("reciprocal_review".into()),
        });
    }

    let mut new_chains = Vec::new();
    for rev in &reviewer_refs {
        for ben in &beneficiary_refs {
            new_chains.push(format!(
                "{} -> {} (can approve {} scope(s))",
                rev.display_name(),
                ben.display_name(),
                after.scopes.len()
            ));
        }
    }

    let duration = format_expiry(after.expires_at.as_deref());
    let grant_lifetime = after
        .grant_seconds
        .map_or_else(|| "Current worker run".into(), |s| format!("{s} seconds"));

    let title = format!("Approval delegation \"{name}\"");
    let before_summary = match before {
        None => "Not configured".into(),
        Some(prev) => format!(
            "{} -> {} ({} scope(s))",
            prev.reviewers
                .iter()
                .map(|r| {
                    let inst = r.instance_id.as_deref().unwrap_or(&local_id);
                    resolver
                        .resolve(&Principal::new(inst, &r.agent_id), Some(&r.name))
                        .display_name()
                })
                .collect::<Vec<_>>()
                .join(", "),
            prev.beneficiaries
                .iter()
                .map(|b| {
                    resolver
                        .resolve(&Principal::new(&local_id, &b.agent_id), Some(&b.name))
                        .display_name()
                })
                .collect::<Vec<_>>()
                .join(", "),
            prev.scopes.len()
        ),
    };
    let after_summary = format!(
        "Reviewers: {} -> Beneficiaries: {}",
        reviewer_refs
            .iter()
            .map(|r| format!("{} ({})", r.display_name(), r.agent_id))
            .collect::<Vec<_>>()
            .join(", "),
        beneficiary_refs
            .iter()
            .map(|b| format!("{} ({})", b.display_name(), b.agent_id))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let after_lines = vec![
        format!("Delegation expires: {duration}"),
        format!("Issued permission lifetime: {grant_lifetime}"),
    ];

    // Preserve exact PrincipalRef invariant for a single reviewer (including remote instance_label);
    // for multiple reviewers, use a joined label without attaching one reviewer's agent_id.
    let actor = if reviewer_refs.len() == 1 {
        reviewer_refs[0].clone()
    } else {
        PrincipalRef::local(reviewer_display, "", local_id.clone())
    };

    let decision_id = crate::approvals::pending::digest(&json!([
        MODEL_VERSION,
        "approval_delegation",
        name,
        report.report_id,
        after.revision()
    ]));

    DecisionRecord {
        decision_id,
        model_version: MODEL_VERSION.into(),
        evaluated_at_rfc3339: now_rfc3339(),
        status: DecisionStatus::Pending,
        title,
        subject: DecisionSubject::SingleGrant {
            actor,
            target_label: beneficiary_display,
            target_principal: (beneficiary_refs.len() == 1).then(|| beneficiary_refs[0].clone()),
            credential: None,
            duration,
        },
        allows,
        replaces: before.map(|_| format!("Existing \"{name}\" approval delegation")),
        consequences,
        conflicts,
        gaps,
        analysis_complete,
        options: vec![
            DecisionOption {
                id: "apply".into(),
                key: "a".into(),
                label: "Apply".into(),
                extra_scope_note: None,
            },
            DecisionOption {
                id: "edit".into(),
                key: "e".into(),
                label: "Edit a field".into(),
                extra_scope_note: None,
            },
            DecisionOption {
                id: "details".into(),
                key: "d".into(),
                label: "Details".into(),
                extra_scope_note: None,
            },
            DecisionOption {
                id: "cancel".into(),
                key: "q".into(),
                label: "Cancel".into(),
                extra_scope_note: None,
            },
        ],
        untrusted_context: None,
        acknowledgment,
        evidence: DecisionEvidence {
            instance_display: policy.identity_root().map(display_local_path),
            instance_id: Some(local_id),
            before_summary,
            after_summary,
            after_lines,
            new_chains,
            unchanged_summary: None,
            owner_coverage: build_owner_coverage(report),
            extra_sections: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_support::authority::{Binding, Coverage, Owner, Reach, Snapshot};
    use crate::policy::delegation::Agent;
    use std::sync::Arc;

    const LOCAL: &str = "sy-11111111111111111111111111111111";
    const REMOTE: &str = "sy-22222222222222222222222222222222";
    const CODEY_ID: &str = "ag-11111111111111111111111111111111";
    const DRON_ID: &str = "ag-22222222222222222222222222222222";
    const LAYA_ID: &str = "ag-33333333333333333333333333333333";

    #[test]
    fn composes_cross_principal_github_effects_shared_workspace_and_common_control() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("work/safeyolo");
        std::fs::create_dir_all(&shared).unwrap();
        let github_yaml = include_str!("../../../cli/src/safeyolo/services/github.yaml");
        let registry = Arc::new(
            crate::services::Registry::from_sources(
                &[("github.yaml".into(), github_yaml.into())],
                &[],
            )
            .unwrap(),
        );
        let policy_toml = format!(
            r#"
[hosts."*"]
egress = "deny"
[hosts."api.github.com"]
egress = "allow"
service = "github"

[agents.codey]
agent_id = "{CODEY_ID}"
[agents.codey.services.github]
capability = "publish_checks"
token = "gh-pat"
[[agents.codey.contract_bindings]]
binding_id = "b-checks"
service = "github"
capability = "publish_checks"
template = "github.publish_checks.v1"
grantable_operations = ["create_check"]
[agents.codey.contract_bindings.bound_values]
owner = "craigbalding"
repository = "safeyolo"
check_name = "SafeYolo CI"

[agents.dron]
agent_id = "{DRON_ID}"
folder = "{shared}"
[agents.dron.services.github]
capability = "publish_candidate"
token = "gh-pat"
[[agents.dron.contract_bindings]]
binding_id = "b-pr"
service = "github"
capability = "publish_candidate"
template = "github.publish_candidate.v1"
grantable_operations = ["publish_candidate"]
[agents.dron.contract_bindings.bound_values]
owner = "craigbalding"
repository = "safeyolo"

[agents.laya]
agent_id = "{LAYA_ID}"
mounts = ["{shared}:/work:ro"]
"#,
            shared = shared.display()
        );
        let policy = Policy::native_source(
            &policy_toml,
            &dir.path().join("policy.toml"),
            Some(registry),
            1_700_000_000_000.0,
        )
        .unwrap();

        let codey_p = Principal::new(LOCAL, CODEY_ID);
        let dron_p = Principal::new(LOCAL, DRON_ID);
        let laya_p = Principal::new(LOCAL, LAYA_ID);

        let proposed_guest_admin = Fact {
            fact_id: "f-ga".into(),
            owner_instance_id: LOCAL.into(),
            source_type: "support_grant".into(),
            source_id: "dron".into(),
            revision: "rev1".into(),
            holder: codey_p.clone(),
            capability: Capability::GuestAdmin {
                target: dron_p.clone(),
            },
            current: true,
            validity: "current".into(),
            peer_epoch: None,
            expires_at: None,
            observed_at: 0,
            proposed: true,
        };
        let report = Report {
            report_id: "rep-1".into(),
            evidence_revision: "ev-1".into(),
            proposal_revision: "prop-1".into(),
            inventory: vec![Owner {
                instance_id: LOCAL.into(),
                home: None,
            }],
            collection_started_at: 0,
            collection_finished_at: 0,
            coverage: vec![Coverage {
                owner: Owner {
                    instance_id: LOCAL.into(),
                    home: None,
                },
                status: "current".into(),
                revision: Some("r1".into()),
                observed_at: Some(1_700_000_000_000),
                all_agents: true,
                facts: 1,
            }],
            snapshots: vec![Snapshot {
                owner_instance_id: LOCAL.into(),
                revision: "r1".into(),
                policy_revision: "pr1".into(),
                observed_at: 1_700_000_000_000,
                all_agents: true,
                truncated: false,
                bindings: vec![
                    Binding {
                        principal: codey_p.clone(),
                        name: "codey".into(),
                        execution: "not_observed".into(),
                    },
                    Binding {
                        principal: dron_p.clone(),
                        name: "dron".into(),
                        execution: "not_observed".into(),
                    },
                    Binding {
                        principal: laya_p.clone(),
                        name: "laya".into(),
                        execution: "not_observed".into(),
                    },
                ],
                configured_destinations: None,
                facts: vec![],
                known_influences: vec![],
            }],
            proposed_facts: vec![proposed_guest_admin],
            before: Reach::default(),
            after: Reach::default(),
            added: Some(vec![]),
            removed: Some(vec![]),
            remaining: vec![],
            unresolved_frontier: vec![],
            summary: "ok".into(),
            limits: String::new(),
        };

        let grant = Grant {
            instance_id: LOCAL.into(),
            support: Agent {
                name: "codey".into(),
                agent_id: CODEY_ID.into(),
            },
            support_instance_id: None,
            support_peer_epoch: None,
            targets: vec![Agent {
                name: "dron".into(),
                agent_id: DRON_ID.into(),
            }],
            guest_admin: true,
            guest_logs: vec![],
            lifecycle: vec![
                Lifecycle::StartSandbox,
                Lifecycle::StartHarness,
                Lifecycle::RestartHarness,
                Lifecycle::StopSandbox,
                Lifecycle::RestartSandbox,
            ],
            notifications: vec![],
            signal_rooms: vec![],
            factory_directions: vec![],
            diagnostics: None,
            expires_at: None,
            acknowledgment: None,
        };

        let record = assess_support_grant_preview(
            &policy,
            "dron",
            None,
            &grant,
            &report,
            &json!({"revision": "rev1"}),
        );

        assert!(record.analysis_complete);
        assert!(
            record.conflicts.is_empty(),
            "read-only shared workspace mount in laya must NOT trigger false-positive common_control"
        );
        assert!(
            record.consequences.iter().any(|c| c
                .headline
                .contains("codey can use dron's GitHub access")
                && c.headline.contains("craigbalding/safeyolo")),
            "expected inherited GitHub capability consequence: {:?}",
            record.consequences
        );
        assert!(
            record.consequences.iter().any(|c| c.rule_id.as_deref()
                == Some("github:self_checked_pull_request")
                && c.headline.contains("craigbalding/safeyolo")),
            "expected cross-principal self_checked_pull_request rule composition: {:?}",
            record.consequences
        );
        assert!(
            record
                .consequences
                .iter()
                .any(|c| c.headline.contains("which laya reads")
                    && c.headline.contains("work/safeyolo")),
            "expected shared workspace data-influence note: {:?}",
            record.consequences
        );
    }

    #[test]
    fn remote_principals_resolve_as_name_at_host_and_startup_control_triggers_common_control() {
        let dir = tempfile::tempdir().unwrap();
        let laya_home = dir.path().join("agents/laya/home");
        std::fs::create_dir_all(&laya_home).unwrap();
        let policy_toml = format!(
            r#"
[hosts."*"]
egress = "deny"

[agents.dron]
agent_id = "{DRON_ID}"
folder = "{laya_home}"

[agents.laya]
agent_id = "{LAYA_ID}"
"#,
            laya_home = laya_home.display()
        );
        let policy = Policy::native_source(
            &policy_toml,
            &dir.path().join("policy.toml"),
            None,
            1_700_000_000_000.0,
        )
        .unwrap();

        let remote_ops = Principal::new(REMOTE, CODEY_ID);
        let dron_p = Principal::new(LOCAL, DRON_ID);
        let laya_p = Principal::new(LOCAL, LAYA_ID);

        let delegation_fact = Fact {
            fact_id: "f-del".into(),
            owner_instance_id: LOCAL.into(),
            source_type: "approval_delegation".into(),
            source_id: "review".into(),
            revision: "rev-d".into(),
            holder: laya_p.clone(),
            capability: Capability::ApprovalDecision {
                beneficiaries: vec![dron_p.clone()],
                scopes: vec![],
                grant_seconds: None,
                gateway_once: true,
            },
            current: true,
            validity: "current".into(),
            peer_epoch: None,
            expires_at: None,
            observed_at: 0,
            proposed: false,
        };
        let remote_ga = Fact {
            fact_id: "f-rga".into(),
            owner_instance_id: LOCAL.into(),
            source_type: "support_grant".into(),
            source_id: "dron".into(),
            revision: "rev-g".into(),
            holder: remote_ops.clone(),
            capability: Capability::GuestAdmin {
                target: dron_p.clone(),
            },
            current: true,
            validity: "current".into(),
            peer_epoch: Some(1),
            expires_at: None,
            observed_at: 0,
            proposed: true,
        };
        let report = Report {
            report_id: "rep-2".into(),
            evidence_revision: "ev-2".into(),
            proposal_revision: "prop-2".into(),
            inventory: vec![
                Owner {
                    instance_id: LOCAL.into(),
                    home: None,
                },
                Owner {
                    instance_id: REMOTE.into(),
                    home: Some("prod-mac".into()),
                },
            ],
            collection_started_at: 0,
            collection_finished_at: 0,
            coverage: vec![
                Coverage {
                    owner: Owner {
                        instance_id: LOCAL.into(),
                        home: None,
                    },
                    status: "current".into(),
                    revision: Some("r1".into()),
                    observed_at: Some(1_700_000_000_000),
                    all_agents: true,
                    facts: 1,
                },
                Coverage {
                    owner: Owner {
                        instance_id: REMOTE.into(),
                        home: Some("prod-mac".into()),
                    },
                    status: "current".into(),
                    revision: Some("r2".into()),
                    observed_at: Some(1_700_000_000_000),
                    all_agents: true,
                    facts: 0,
                },
            ],
            snapshots: vec![
                Snapshot {
                    owner_instance_id: LOCAL.into(),
                    revision: "r1".into(),
                    policy_revision: "pr1".into(),
                    observed_at: 1_700_000_000_000,
                    all_agents: true,
                    truncated: false,
                    bindings: vec![
                        Binding {
                            principal: dron_p.clone(),
                            name: "dron".into(),
                            execution: "not_observed".into(),
                        },
                        Binding {
                            principal: laya_p.clone(),
                            name: "laya".into(),
                            execution: "not_observed".into(),
                        },
                    ],
                    configured_destinations: None,
                    facts: vec![delegation_fact],
                    known_influences: vec![],
                },
                Snapshot {
                    owner_instance_id: REMOTE.into(),
                    revision: "r2".into(),
                    policy_revision: "pr2".into(),
                    observed_at: 1_700_000_000_000,
                    all_agents: true,
                    truncated: false,
                    bindings: vec![Binding {
                        principal: remote_ops.clone(),
                        name: "ops".into(),
                        execution: "not_observed".into(),
                    }],
                    configured_destinations: None,
                    facts: vec![],
                    known_influences: vec![],
                },
            ],
            proposed_facts: vec![remote_ga],
            before: Reach::default(),
            after: Reach::default(),
            added: Some(vec![]),
            removed: Some(vec![]),
            remaining: vec![],
            unresolved_frontier: vec![],
            summary: "ok".into(),
            limits: String::new(),
        };

        let grant = Grant {
            instance_id: LOCAL.into(),
            support: Agent {
                name: "ops".into(),
                agent_id: CODEY_ID.into(),
            },
            support_instance_id: Some(REMOTE.into()),
            support_peer_epoch: Some(1),
            targets: vec![Agent {
                name: "dron".into(),
                agent_id: DRON_ID.into(),
            }],
            guest_admin: true,
            guest_logs: vec![],
            lifecycle: vec![],
            notifications: vec![],
            signal_rooms: vec![],
            factory_directions: vec![],
            diagnostics: None,
            expires_at: None,
            acknowledgment: None,
        };

        let record =
            assess_support_grant_preview(&policy, "dron", None, &grant, &report, &Value::Null);
        match &record.subject {
            DecisionSubject::SingleGrant { actor, .. } => {
                assert_eq!(actor.display_name(), "ops@prod-mac");
            }
            other => panic!("unexpected subject: {other:?}"),
        }
        assert!(
            record
                .conflicts
                .iter()
                .any(|c| c.controller.display_name() == "ops@prod-mac"
                    && c.reviewer.display_name() == "laya"
                    && c.beneficiary.display_name() == "dron"),
            "startup_control path dron -> laya/home must combine with ops@prod-mac -> dron GuestAdmin into a common_control conflict: {:?}",
            record.conflicts
        );
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.kind == GapKind::RemoteMountsUnavailable),
            "federated snapshot should note remote mount gap"
        );
        assert!(
            !record.analysis_complete,
            "analysis_complete must be false when RemoteMountsUnavailable gap is present"
        );
    }

    #[test]
    fn upstream_controller_inherits_new_target_effect_rules_and_multi_repo_diff_is_not_suppressed()
    {
        let dir = tempfile::tempdir().unwrap();
        let github_yaml = include_str!("../../../cli/src/safeyolo/services/github.yaml");
        let registry = Arc::new(
            crate::services::Registry::from_sources(
                &[("github.yaml".into(), github_yaml.into())],
                &[],
            )
            .unwrap(),
        );
        // `laya` already controls `codey` via GuestAdmin.
        // `laya` has publish_checks on both sandbox/toy and prod/critical, and publish_candidate on sandbox/toy.
        // `dron` has publish_candidate on prod/critical.
        // Granting `codey -> dron` gives upstream controller `laya` `self_checked_pull_request` on `prod/critical`
        // EVEN THOUGH `laya` already triggered `self_checked_pull_request` on `sandbox/toy`!
        let policy_toml = format!(
            r#"
[hosts."*"]
egress = "deny"
[hosts."api.github.com"]
egress = "allow"
service = "github"

[agents.laya]
agent_id = "{LAYA_ID}"
[agents.laya.services.github]
capability = "publish_checks"
token = "gh-pat"
[[agents.laya.contract_bindings]]
binding_id = "b-laya-checks-toy"
service = "github"
capability = "publish_checks"
template = "github.publish_checks.v1"
grantable_operations = ["create_check"]
[agents.laya.contract_bindings.bound_values]
owner = "sandbox"
repository = "toy"
check_name = "CI"
[[agents.laya.contract_bindings]]
binding_id = "b-laya-checks-prod"
service = "github"
capability = "publish_checks"
template = "github.publish_checks.v1"
grantable_operations = ["create_check"]
[agents.laya.contract_bindings.bound_values]
owner = "prod"
repository = "critical"
check_name = "CI"

[agents.codey]
agent_id = "{CODEY_ID}"
[agents.codey.services.github]
capability = "publish_candidate"
token = "gh-pat"
[[agents.codey.contract_bindings]]
binding_id = "b-codey-toy"
service = "github"
capability = "publish_candidate"
template = "github.publish_candidate.v1"
grantable_operations = ["publish_candidate"]
[agents.codey.contract_bindings.bound_values]
owner = "sandbox"
repository = "toy"

[agents.dron]
agent_id = "{DRON_ID}"
[agents.dron.services.github]
capability = "publish_candidate"
token = "gh-pat"
[[agents.dron.contract_bindings]]
binding_id = "b-dron-prod"
service = "github"
capability = "publish_candidate"
template = "github.publish_candidate.v1"
grantable_operations = ["publish_candidate"]
[agents.dron.contract_bindings.bound_values]
owner = "prod"
repository = "critical"
"#
        );
        let policy = Policy::native_source(
            &policy_toml,
            &dir.path().join("policy.toml"),
            Some(registry),
            1_700_000_000_000.0,
        )
        .unwrap();

        let laya_p = Principal::new(LOCAL, LAYA_ID);
        let codey_p = Principal::new(LOCAL, CODEY_ID);
        let dron_p = Principal::new(LOCAL, DRON_ID);

        let existing_laya_to_codey = Fact {
            fact_id: "f-lc".into(),
            owner_instance_id: LOCAL.into(),
            source_type: "support_grant".into(),
            source_id: "codey".into(),
            revision: "rev-0".into(),
            holder: laya_p.clone(),
            capability: Capability::GuestAdmin {
                target: codey_p.clone(),
            },
            current: true,
            validity: "current".into(),
            peer_epoch: None,
            expires_at: None,
            observed_at: 0,
            proposed: false,
        };
        let proposed_codey_to_dron = Fact {
            fact_id: "f-cd".into(),
            owner_instance_id: LOCAL.into(),
            source_type: "support_grant".into(),
            source_id: "dron".into(),
            revision: "rev-1".into(),
            holder: codey_p.clone(),
            capability: Capability::GuestAdmin {
                target: dron_p.clone(),
            },
            current: true,
            validity: "current".into(),
            peer_epoch: None,
            expires_at: None,
            observed_at: 0,
            proposed: true,
        };
        let report = Report {
            report_id: "rep-up".into(),
            evidence_revision: "ev-up".into(),
            proposal_revision: "prop-up".into(),
            inventory: vec![Owner {
                instance_id: LOCAL.into(),
                home: None,
            }],
            collection_started_at: 0,
            collection_finished_at: 0,
            coverage: vec![Coverage {
                owner: Owner {
                    instance_id: LOCAL.into(),
                    home: None,
                },
                status: "current".into(),
                revision: Some("r1".into()),
                observed_at: Some(1_700_000_000_000),
                all_agents: true,
                facts: 1,
            }],
            snapshots: vec![Snapshot {
                owner_instance_id: LOCAL.into(),
                revision: "r1".into(),
                policy_revision: "pr1".into(),
                observed_at: 1_700_000_000_000,
                all_agents: true,
                truncated: false,
                bindings: vec![
                    Binding {
                        principal: laya_p,
                        name: "laya".into(),
                        execution: "not_observed".into(),
                    },
                    Binding {
                        principal: codey_p,
                        name: "codey".into(),
                        execution: "not_observed".into(),
                    },
                    Binding {
                        principal: dron_p,
                        name: "dron".into(),
                        execution: "not_observed".into(),
                    },
                ],
                configured_destinations: None,
                facts: vec![existing_laya_to_codey],
                known_influences: vec![],
            }],
            proposed_facts: vec![proposed_codey_to_dron],
            before: Reach::default(),
            after: Reach::default(),
            added: Some(vec![]),
            removed: Some(vec![]),
            remaining: vec![],
            unresolved_frontier: vec![],
            summary: "ok".into(),
            limits: String::new(),
        };
        let grant = Grant {
            instance_id: LOCAL.into(),
            support: Agent {
                name: "codey".into(),
                agent_id: CODEY_ID.into(),
            },
            support_instance_id: None,
            support_peer_epoch: None,
            targets: vec![Agent {
                name: "dron".into(),
                agent_id: DRON_ID.into(),
            }],
            guest_admin: true,
            guest_logs: vec![],
            lifecycle: vec![],
            notifications: vec![],
            signal_rooms: vec![],
            factory_directions: vec![],
            diagnostics: None,
            expires_at: None,
            acknowledgment: None,
        };

        let record =
            assess_support_grant_preview(&policy, "dron", None, &grant, &report, &Value::Null);
        assert!(record.analysis_complete);
        assert!(
            record.consequences.iter().any(|c| c
                .headline
                .contains("laya also gains full control inside dron's VM")),
            "expected upstream controller laya VM control consequence: {:?}",
            record.consequences
        );
        assert!(
            record.consequences.iter().any(|c| {
                c.rule_id.as_deref() == Some("github:self_checked_pull_request")
                    && c.headline.contains("laya")
                    && c.headline.contains("prod/critical")
            }),
            "expected upstream controller laya to trigger self_checked_pull_request on new scope prod/critical even though sandbox/toy already matched: {:?}",
            record.consequences
        );
    }

    #[test]
    fn missing_folder_and_empty_coverage_clear_analysis_complete_and_double_star_routes_match() {
        assert!(route_roughly_matches(
            "/gmail/v1/users/me/**",
            "/gmail/v1/users/me/messages/{id}/send"
        ));
        assert!(route_roughly_matches(
            "/repos/*/*/pulls/*/merge",
            "/repos/{owner}/{repository}/pulls/{pull_number}/merge"
        ));
        assert!(!route_roughly_matches(
            "/gmail/v1/users/other/**",
            "/gmail/v1/users/me/messages/{id}/send"
        ));

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let policy_toml = format!(
            r#"
[hosts."*"]
egress = "deny"
[agents.codey]
agent_id = "{CODEY_ID}"
[agents.dron]
agent_id = "{DRON_ID}"
folder = "{missing}"
"#,
            missing = missing.display()
        );
        let policy = Policy::native_source(
            &policy_toml,
            &dir.path().join("policy.toml"),
            None,
            1_700_000_000_000.0,
        )
        .unwrap();
        let report = Report {
            report_id: "rep-empty".into(),
            evidence_revision: "ev-empty".into(),
            proposal_revision: "prop-empty".into(),
            inventory: vec![Owner {
                instance_id: LOCAL.into(),
                home: None,
            }],
            collection_started_at: 0,
            collection_finished_at: 0,
            coverage: vec![],
            snapshots: vec![],
            proposed_facts: vec![],
            before: Reach::default(),
            after: Reach::default(),
            added: Some(vec![]),
            removed: Some(vec![]),
            remaining: vec![],
            unresolved_frontier: vec![],
            summary: "empty".into(),
            limits: String::new(),
        };
        let grant = Grant {
            instance_id: LOCAL.into(),
            support: Agent {
                name: "codey".into(),
                agent_id: CODEY_ID.into(),
            },
            support_instance_id: None,
            support_peer_epoch: None,
            targets: vec![Agent {
                name: "dron".into(),
                agent_id: DRON_ID.into(),
            }],
            guest_admin: false,
            guest_logs: vec![],
            lifecycle: vec![],
            notifications: vec![],
            signal_rooms: vec![],
            factory_directions: vec![],
            diagnostics: None,
            expires_at: None,
            acknowledgment: None,
        };
        let record =
            assess_support_grant_preview(&policy, "dron", None, &grant, &report, &Value::Null);
        assert!(
            !record.analysis_complete,
            "missing folder and empty coverage must set analysis_complete=false"
        );
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.kind == GapKind::UnverifiedMountPath)
        );
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.kind == GapKind::OwnerUnavailable)
        );
    }

    #[test]
    fn approval_delegation_preserves_remote_actor_principal_ref_invariant() {
        let dir = tempfile::tempdir().unwrap();
        let policy_toml = format!(
            r#"
[hosts."*"]
egress = "deny"
[agents.dron]
agent_id = "{DRON_ID}"
"#
        );
        let policy = Policy::native_source(
            &policy_toml,
            &dir.path().join("policy.toml"),
            None,
            1_700_000_000_000.0,
        )
        .unwrap();
        let remote_ops = Principal::new(REMOTE, CODEY_ID);
        let report = Report {
            report_id: "rep-del".into(),
            evidence_revision: "ev-del".into(),
            proposal_revision: "prop-del".into(),
            inventory: vec![
                Owner {
                    instance_id: LOCAL.into(),
                    home: None,
                },
                Owner {
                    instance_id: REMOTE.into(),
                    home: Some("prod-mac".into()),
                },
            ],
            collection_started_at: 0,
            collection_finished_at: 0,
            coverage: vec![Coverage {
                owner: Owner {
                    instance_id: LOCAL.into(),
                    home: None,
                },
                status: "current".into(),
                revision: Some("r1".into()),
                observed_at: Some(1_700_000_000_000),
                all_agents: true,
                facts: 0,
            }],
            snapshots: vec![Snapshot {
                owner_instance_id: REMOTE.into(),
                revision: "r2".into(),
                policy_revision: "pr2".into(),
                observed_at: 1_700_000_000_000,
                all_agents: true,
                truncated: false,
                bindings: vec![Binding {
                    principal: remote_ops,
                    name: "ops".into(),
                    execution: "not_observed".into(),
                }],
                configured_destinations: None,
                facts: vec![],
                known_influences: vec![],
            }],
            proposed_facts: vec![],
            before: Reach::default(),
            after: Reach::default(),
            added: Some(vec![]),
            removed: Some(vec![]),
            remaining: vec![],
            unresolved_frontier: vec![],
            summary: "ok".into(),
            limits: String::new(),
        };
        let delegation = Delegation {
            reviewers: vec![crate::policy::delegation::Reviewer {
                name: "ops".into(),
                agent_id: CODEY_ID.into(),
                instance_id: Some(REMOTE.into()),
                peer_epoch: Some(1),
            }],
            beneficiaries: vec![Agent {
                name: "dron".into(),
                agent_id: DRON_ID.into(),
            }],
            scopes: vec![DelegationScope::NetworkEgress {
                host: "api.example.com".into(),
                ports: vec![443],
                all_ports: false,
                actions: vec!["request".into()],
            }],
            expires_at: None,
            grant_seconds: None,
            gateway_once: true,
            definition_revisions: BTreeMap::new(),
            acknowledgment: None,
        };
        let record = assess_approval_delegation_preview(
            &policy,
            "remote-review",
            None,
            &delegation,
            &report,
            &Value::Null,
        );
        match &record.subject {
            DecisionSubject::SingleGrant { actor, .. } => {
                assert_eq!(actor.name, "ops");
                assert_eq!(actor.instance_label.as_deref(), Some("prod-mac"));
                assert_eq!(actor.display_name(), "ops@prod-mac");
            }
            other => panic!("unexpected subject: {other:?}"),
        }
        assert!(!record.evidence.new_chains.is_empty());
        assert!(!record.analysis_complete);
    }

    #[test]
    fn segment_matches_handles_prefix_and_suffix_template_segments() {
        // Exact prefix/suffix template wildcards and literals
        assert!(segment_matches("sdk-*", "sdk-{sdk_key}"));
        assert!(segment_matches("sdk-abc123", "sdk-{sdk_key}"));
        assert!(!segment_matches("sdk-", "sdk-{sdk_key}"));
        assert!(!segment_matches("other-abc", "sdk-{sdk_key}"));
        assert!(segment_matches("*.git", "{repository}.git"));
        assert!(segment_matches("repo.git", "{repository}.git"));
        assert!(!segment_matches(".git", "{repository}.git"));
        assert!(segment_matches("admin.*", "admin.{method}"));
        assert!(!segment_matches("users.admin.*", "admin.{method}"));

        // Broader partial globs over template segments must match (never fail open)
        assert!(segment_matches("s*", "sdk-{sdk_key}"));
        assert!(segment_matches("*sdk-*", "sdk-{sdk_key}"));
        assert!(segment_matches("sdk-foo*", "sdk-{sdk_key}"));
        assert!(segment_matches("sdk-?*", "sdk-{sdk_key}"));
        assert!(segment_matches("[a-z]dk-*", "sdk-{sdk_key}"));
        assert!(!segment_matches("[0-9]dk-*", "sdk-{sdk_key}"));
        assert!(!segment_matches("other*", "sdk-{sdk_key}"));
        assert!(segment_matches("users.*", "users.admin.{method}"));
        assert!(segment_matches("*.g*", "{repository}.git"));
        assert!(!segment_matches("*.png", "{repository}.git"));

        // Partial globs over literal segments
        assert!(segment_matches("conversations.*", "conversations.list"));
        assert!(segment_matches("conversations.*", "conversations.history"));
        assert!(!segment_matches("conversations.*", "chat.postMessage"));
        assert!(segment_matches("messages*", "messages"));

        // Malformed / multi-placeholder templates fail conservatively (true)
        assert!(segment_matches("foo-bar", "{a}-{b}"));
    }

    #[test]
    fn decision_record_projects_five_bundled_services_cleanly_without_scope_leaks() {
        assert_eq!(service_display_name("claude"), "Claude");
        assert_eq!(service_display_name("codex"), "Codex");
        assert_eq!(service_display_name("minifuse"), "MiniFuse");
        assert_eq!(service_display_name("gmail"), "Gmail");
        assert_eq!(service_display_name("slack"), "Slack");

        let claude_yaml = include_str!("../../../cli/src/safeyolo/services/claude.yaml");
        let codex_yaml = include_str!("../../../cli/src/safeyolo/services/codex.yaml");
        // Override Slack reader's conversation routes with a partial glob to prove B3 holds end-to-end.
        let slack_yaml = include_str!("../../../cli/src/safeyolo/services/slack.yaml").replace(
            "path: \"/api/conversations.history\"",
            "path: \"/api/conversations.*\"",
        );
        let gmail_yaml = include_str!("../../../cli/src/safeyolo/services/gmail.yaml");
        let minifuse_yaml = include_str!("../../../cli/src/safeyolo/services/minifuse.yaml");

        let registry = std::sync::Arc::new(
            crate::services::Registry::from_sources(
                &[
                    ("claude.yaml".into(), claude_yaml.into()),
                    ("codex.yaml".into(), codex_yaml.into()),
                    ("slack.yaml".into(), slack_yaml),
                    ("gmail.yaml".into(), gmail_yaml.into()),
                    ("minifuse.yaml".into(), minifuse_yaml.into()),
                ],
                &[],
            )
            .unwrap(),
        );
        let dir = tempfile::tempdir().unwrap();
        let policy_toml = format!(
            r#"
[hosts."*"]
egress = "deny"
[hosts."api.anthropic.com"]
egress = "allow"
service = "claude"
[hosts."chatgpt.com"]
egress = "allow"
service = "codex"
[hosts."slack.com"]
egress = "allow"
service = "slack"
[hosts."gmail.googleapis.com"]
egress = "allow"
service = "gmail"
[hosts."feeds.example"]
egress = "allow"
service = "minifuse"

[agents.laya]
agent_id = "{LAYA_ID}"
[agents.laya.services.gmail]
capability = "search_headers"
token = "gmail-tok"
[agents.laya.services.slack]
capability = "reader"
token = "slack-tok"
[agents.laya.services.claude]
capability = "inference"
token = "claude-tok"

[agents.dron]
agent_id = "{DRON_ID}"
[agents.dron.services.gmail]
capability = "read_and_send"
token = "gmail-tok"
[agents.dron.services.slack]
capability = "poster"
token = "slack-tok"
[agents.dron.services.minifuse]
capability = "writer"
token = "mf-tok"
[agents.dron.services.codex]
capability = "inference"
token = "codex-tok"
"#
        );
        let policy = Policy::native_source(
            &policy_toml,
            &dir.path().join("policy.toml"),
            Some(registry),
            1_700_000_000_000.0,
        )
        .unwrap();

        // Claude inference includes evaluate_feature_flags via prefix-wildcard segment matching.
        let laya_perms = direct_service_permissions_for_agent(&policy, "laya");
        let claude_perm = laya_perms
            .iter()
            .find(|p| p.service_name == "claude")
            .expect("claude permission");
        assert!(
            claude_perm
                .permissions
                .iter()
                .any(|p| p.operation == "evaluate_feature_flags"),
            "claude inference should match evaluate_feature_flags via sdk-*"
        );
        // Slack reader with /api/conversations.* still matches read_conversation_history (B3).
        let slack_perm = laya_perms
            .iter()
            .find(|p| p.service_name == "slack")
            .expect("slack permission");
        assert!(
            slack_perm
                .permissions
                .iter()
                .any(|p| p.operation == "read_conversation_history"),
            "partial glob /api/conversations.* must match conversations.history"
        );

        let laya_p = Principal::new(LOCAL, LAYA_ID);
        let dron_p = Principal::new(LOCAL, DRON_ID);
        let proposed = Fact {
            fact_id: "f-ld".into(),
            owner_instance_id: LOCAL.into(),
            source_type: "support_grant".into(),
            source_id: "dron".into(),
            revision: "rev-1".into(),
            holder: laya_p.clone(),
            capability: Capability::GuestAdmin {
                target: dron_p.clone(),
            },
            current: true,
            validity: "current".into(),
            peer_epoch: None,
            expires_at: None,
            observed_at: 0,
            proposed: true,
        };
        let report = Report {
            report_id: "rep-5svc".into(),
            evidence_revision: "ev-5svc".into(),
            proposal_revision: "prop-5svc".into(),
            inventory: vec![Owner {
                instance_id: LOCAL.into(),
                home: None,
            }],
            collection_started_at: 0,
            collection_finished_at: 0,
            coverage: vec![Coverage {
                owner: Owner {
                    instance_id: LOCAL.into(),
                    home: None,
                },
                status: "current".into(),
                revision: Some("r1".into()),
                observed_at: Some(1_700_000_000_000),
                all_agents: true,
                facts: 0,
            }],
            snapshots: vec![Snapshot {
                owner_instance_id: LOCAL.into(),
                revision: "r1".into(),
                policy_revision: "pr1".into(),
                observed_at: 1_700_000_000_000,
                all_agents: true,
                truncated: false,
                bindings: vec![
                    Binding {
                        principal: laya_p,
                        name: "laya".into(),
                        execution: "not_observed".into(),
                    },
                    Binding {
                        principal: dron_p,
                        name: "dron".into(),
                        execution: "not_observed".into(),
                    },
                ],
                configured_destinations: None,
                facts: vec![],
                known_influences: vec![],
            }],
            proposed_facts: vec![proposed],
            before: Reach::default(),
            after: Reach::default(),
            added: Some(vec![]),
            removed: Some(vec![]),
            remaining: vec![],
            unresolved_frontier: vec![],
            summary: "ok".into(),
            limits: String::new(),
        };
        let grant = Grant {
            instance_id: LOCAL.into(),
            support: Agent {
                name: "laya".into(),
                agent_id: LAYA_ID.into(),
            },
            support_instance_id: None,
            support_peer_epoch: None,
            targets: vec![Agent {
                name: "dron".into(),
                agent_id: DRON_ID.into(),
            }],
            guest_admin: true,
            guest_logs: vec![],
            lifecycle: vec![],
            notifications: vec![],
            signal_rooms: vec![],
            factory_directions: vec![],
            diagnostics: None,
            expires_at: None,
            acknowledgment: None,
        };
        let record =
            assess_support_grant_preview(&policy, "dron", None, &grant, &report, &Value::Null);
        assert!(record.analysis_complete, "gaps: {:?}", record.gaps);

        let all_text = std::iter::once(record.title.as_str())
            .chain(record.consequences.iter().map(|c| c.headline.as_str()))
            .chain(
                record
                    .consequences
                    .iter()
                    .filter_map(|c| c.detail.as_deref()),
            )
            .collect::<Vec<_>>()
            .join("\n");
        // B2: never leak raw API path alias "user=me" into operator prose.
        assert!(
            !all_text.contains("user=me"),
            "DecisionRecord must not leak 'user=me':\n{all_text}"
        );
        // Composed rules across Gmail, Slack, and MiniFuse all surface cleanly.
        assert!(
            record.consequences.iter().any(|c| c.rule_id.as_deref()
                == Some("gmail:read_and_send_email")
                && c.headline.contains("Gmail")),
            "expected Gmail read_and_send_email consequence:\n{all_text}"
        );
        assert!(
            record
                .consequences
                .iter()
                .any(|c| c.rule_id.as_deref() == Some("gmail:read_and_delete_email")),
            "expected Gmail read_and_delete_email (batchDelete) consequence:\n{all_text}"
        );
        assert!(
            record.consequences.iter().any(|c| c.rule_id.as_deref()
                == Some("slack:read_and_post_messages")
                && c.headline.contains("Slack")),
            "expected Slack read_and_post_messages consequence:\n{all_text}"
        );
        assert!(
            record.consequences.iter().any(|c| c.rule_id.as_deref()
                == Some("minifuse:feed_replace_or_delete")
                && c.headline.contains("MiniFuse")),
            "expected MiniFuse feed lifecycle consequence:\n{all_text}"
        );
    }
}
