//! Project current native routing authority into the adopted effect model.
//! No upstream requests or submitted payload values are used here.

use serde_json::{Value, json};

use super::{assessment::Permission, *};
use crate::{
    grants::Grant,
    policy::{Decision, Effect, GatewayRequest, Policy, RiskyRouteRequest},
};

pub(crate) fn prepared(policy: &Policy, action: &Value, grants: &[Grant]) -> Result<Value, Error> {
    let snapshot = policy.gateway().ok_or("gateway unavailable")?;
    let registry = snapshot.registry().ok_or("catalogue unavailable")?;
    let service = registry
        .services
        .get(action["service"].as_str().unwrap_or(""))
        .ok_or("service unavailable")?;
    let mut active: Vec<_> = grants
        .iter()
        .filter(|grant| {
            grant.agent == action["agent"]
                && grant.service == service.name
                && !grant.is_expired(time::OffsetDateTime::now_utc())
                && grant.work_binding_active(Some(policy))
                && grant.delegated.as_ref().is_none_or(|encoded| {
                    serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded)
                        .is_ok_and(|issued| {
                            issued.active(policy) && issued.action["run"] == action["run"]
                        })
                })
        })
        .cloned()
        .collect();
    active.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
    let mut result = json!({"model":null,"alternatives":[],"unresolved_conditions":[],
        "input_revision":crate::approvals::pending::digest(&json!({
            "policy":policy.approval_revision(action["agent"].as_str().unwrap_or(""),"gateway_route",Some(&service.name)),
            "temporary_grants":active})),
        "limitations":["An absent annotation or matching rule is not proof of safety. This assessment does not verify upstream state or undo persistent effects."]});
    if let Some(endpoint) = &service.docker
        && let Some(access) = service
            .capabilities
            .get(action["capability"].as_str().unwrap_or(""))
            .and_then(|capability| capability.docker_access.as_ref())
    {
        result["docker_authority"] = access.authority(endpoint.execution_boundary);
    }
    let Some(model) = &service.effect_model else {
        result["unresolved_conditions"] = json!([
            "This adopted service has no effect model; operation effects are uncharacterised."
        ]);
        result["risk_policy"] = json!(risk_decision(policy, service, action, &[]));
        return Ok(result);
    };
    let projected = project(policy, service, model, action, &active, true)?;
    let assessed = model.assess(service, &projected.permissions)?;
    let enables = assessed.enables_for(&projected.candidate_permissions);
    result["risk_policy"] = json!(risk_decision(policy, service, action, &enables));
    result["enables"] = json!(enables);
    result["model"] = json!(assessed);
    result["unresolved_conditions"] = json!(projected.gaps);
    result["alternatives"] = json!(alternatives(
        policy,
        service,
        model,
        action,
        &projected.permissions
    )?);
    Ok(result)
}

/// Compare complete compiled authority, without injecting a proposed route.
/// Uses the same path partition, contract semantics and composed effect rules
/// as a canonical gateway approval.
pub(crate) fn whole_policy(policy: &Policy, grants: &[Grant]) -> Result<Value, Error> {
    let Some(snapshot) = policy.gateway() else {
        return Ok(json!([]));
    };
    let Some(registry) = snapshot.registry() else {
        return Ok(json!([]));
    };
    let pairs: BTreeSet<_> = snapshot
        .tokens
        .iter()
        .filter_map(|token| {
            Some((
                token.agent.as_str()?.to_owned(),
                token.service.as_str()?.to_owned(),
            ))
        })
        .collect();
    let mut result = Vec::new();
    for (agent, name) in pairs {
        let Some(service) = registry.services.get(&name) else {
            result.push(json!({"agent":agent,"service":name,"coverage":"uncharacterised; adopted definition unavailable"}));
            continue;
        };
        let action = json!({"agent":agent,"service":name});
        let mut active: Vec<_> = grants
            .iter()
            .filter(|grant| {
                grant.agent == agent
                    && grant.service == name
                    && !grant.is_expired(time::OffsetDateTime::now_utc())
                    && grant.work_binding_active(Some(policy))
                    && grant.delegated.as_ref().is_none_or(|encoded| {
                        serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded)
                            .is_ok_and(|issued| issued.source_applicable(policy))
                    })
            })
            .cloned()
            .collect();
        active.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
        let mut entry = json!({"agent":agent,"service":name,
            "definition_revision":crate::approvals::pending::digest(&service.raw),
            "temporary_grants":active,"coverage":"uncharacterised; no adopted effect model"});
        if let Some(model) = &service.effect_model {
            let projected = project(policy, service, model, &action, &active, false)?;
            let assessed = model.assess(service, &projected.permissions)?;
            let risk: Vec<_> = assessed.direct.iter().filter_map(|direct| {
                let selected = projected.actions.get(&direct.permission.id)?;
                Some(json!({"permission":direct.permission.id,"account":selected["account"],"decision":risk_decision(policy,service,selected,&assessed.enables_for(&BTreeSet::from([direct.permission.id.clone()]))) }))
            }).collect();
            entry["coverage"] = json!("adopted_partial_model");
            entry["model"] = json!(assessed);
            entry["risk_policy"] = json!(risk);
            entry["alternatives"] = json!(alternatives(
                policy,
                service,
                model,
                &action,
                &projected.permissions
            )?);
            entry["limitations"] = json!(projected.gaps);
        }
        result.push(entry);
    }
    Ok(json!(result))
}

pub(crate) fn risk_decision(
    policy: &Policy,
    service: &ServiceDefinition,
    action: &Value,
    enables: &[String],
) -> Decision {
    let method = action["method"].as_str().unwrap_or("");
    let path = action["path"].as_str().unwrap_or("");
    let route = service
        .risky_routes
        .iter()
        .find(|route| route.matches(method, path));
    if route.is_none() && enables.is_empty() {
        return Decision {
            effect: Effect::Allow,
            matched_resource: None,
            budget_remaining: None,
            exhausted_budget: None,
        };
    }
    let mut all_enables = enables.to_vec();
    all_enables.extend(route.into_iter().flat_map(|route| route.enables.clone()));
    all_enables.sort();
    all_enables.dedup();
    let decision = policy.evaluate_risky_route(RiskyRouteRequest {
        service: &service.name,
        agent: action["agent"].as_str().unwrap_or(""),
        account: action["account"].as_str().unwrap_or(""),
        tactics: route.map_or(&[], |route| &route.tactics),
        enables: &all_enables,
        irreversible: route.is_some_and(|route| route.irreversible),
        method,
        path,
    });
    // Unannotated routes previously had no default risk prompt. Adopted effects
    // participate in explicit operator rules without inventing an uncertainty policy.
    if route.is_none() && decision.matched_resource.is_none() {
        Decision {
            effect: Effect::Allow,
            matched_resource: None,
            budget_remaining: None,
            exhausted_budget: None,
        }
    } else {
        decision
    }
}

struct RoutePermissions {
    permissions: Vec<Permission>,
    gaps: Vec<String>,
    candidate_permissions: BTreeSet<String>,
    actions: BTreeMap<String, Value>,
}

fn project(
    policy: &Policy,
    service: &ServiceDefinition,
    model: &EffectModel,
    action: &Value,
    grants: &[Grant],
    include_candidate: bool,
) -> Result<RoutePermissions, Error> {
    let snapshot = policy.gateway().ok_or("gateway unavailable")?;
    let agent = action["agent"].as_str().unwrap_or("");
    let mut permissions = Vec::new();
    let mut gaps = Vec::new();
    let mut candidate_modeled = false;
    let mut candidate_permissions = BTreeSet::new();
    let mut actions = BTreeMap::new();
    let candidate_scopes = candidate_scopes(model, action);
    for token in snapshot
        .tokens
        .iter()
        .filter(|token| token.agent == agent && token.service == service.name)
    {
        let token_key = token.token.expose_secret();
        let entry = &snapshot.canonical["token_map"][token_key];
        let token_live = entry["agent"] == agent
            && entry["service"] == service.name
            && entry
                .get("expires_at")
                .and_then(Value::as_str)
                .is_none_or(|exp| !crate::policy::delegation::expired(Some(exp)))
            && entry.get("work_binding").is_none_or(|raw| {
                serde_json::from_value::<crate::coord_rooms::work::WorkBinding>(raw.clone())
                    .is_ok_and(|binding| binding.is_active(policy))
            })
            && entry.get("delegated").is_none_or(|encoded| {
                encoded.as_str().is_some_and(|encoded| {
                    serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded)
                        .is_ok_and(|issued| {
                            if include_candidate {
                                issued.active(policy)
                            } else {
                                issued.source_applicable(policy)
                            }
                        })
                })
            });
        if !token_live {
            continue;
        }
        let mut cap_names: Vec<&str> = token.capabilities();
        if entry.get("delegated").is_none() {
            for (cb, issued) in &snapshot.delegated_contracts {
                if cb.agent == agent
                    && cb.service == service.name
                    && issued.action["authorize_capability"] == true
                    && (if include_candidate {
                        issued.active(policy)
                    } else {
                        issued.source_applicable(policy)
                    })
                    && !cap_names.contains(&cb.capability.as_str())
                {
                    cap_names.push(cb.capability.as_str());
                }
            }
        }
        for cap_name in cap_names {
            let Some(capability) = service.capabilities.get(cap_name) else {
                continue;
            };
            let mut bindings: Vec<Option<&crate::contracts::ContractBinding>> = snapshot
                .contracts
                .iter()
                .filter(|binding| {
                    binding.agent == agent
                        && binding.service == service.name
                        && binding.capability == capability.name
                })
                .map(Some)
                .collect();
            bindings.extend(
                snapshot
                    .delegated_contracts
                    .iter()
                    .filter(|(binding, issued)| {
                        binding.agent == agent
                            && binding.service == service.name
                            && binding.capability == capability.name
                            && (if include_candidate {
                                issued.active(policy)
                            } else {
                                issued.source_applicable(policy)
                            })
                    })
                    .map(|(binding, _)| Some(binding)),
            );
            if bindings.is_empty() {
                bindings.push(None);
            }
            if capability.contract.is_none() {
                bindings = vec![None];
            }
            for binding in bindings {
                let mut capability_token = token.clone();
                capability_token.capability = json!(capability.name);
                capability_token.extra_capabilities.clear();
                let routes = super::super::compile_routes(
                    service,
                    &capability_token,
                    &binding.into_iter().cloned().collect::<Vec<_>>(),
                );
                let derived = binding.is_some_and(|binding| {
                    snapshot
                        .delegated_contracts
                        .iter()
                        .any(|(derived, _)| std::ptr::eq(binding, derived))
                });
                let scoped = derived.then(|| policy.with_gateway_routes(&routes));
                let effective = scoped.as_ref().unwrap_or(policy);
                for (name, operation) in &model.operations {
                    let enforced = capability
                        .contract
                        .as_ref()
                        .filter(|contract| contract.is_grantable());
                    let enforcement_entry = model.enforcement.iter().find(|(_, mapping)| {
                        mapping.capability == capability.name && mapping.operation == *name
                    });
                    let contract_op_name = enforcement_entry
                        .map(|(_, mapping)| mapping.contract_operation_name())
                        .unwrap_or(name.as_str());
                    let contract_operation = enforced.and_then(|contract| {
                        contract
                            .grantable_operations()
                            .find(|op| op.name == contract_op_name)
                    });
                    if enforced.is_some() && contract_operation.is_none() {
                        continue;
                    }
                    let bound_path = if enforced.is_some() {
                        routes
                            .iter()
                            .find(|route| {
                                route.methods.contains(&operation.method)
                                    && contract_operation.is_some_and(|op| {
                                        op.resolved_path(
                                            &binding.map_or_else(Map::new, |binding| {
                                                binding.bound_values.clone()
                                            }),
                                        )
                                        .as_deref()
                                            == Some(&route.path)
                                    })
                            })
                            .map(|route| route.path.clone())
                    } else {
                        None
                    };
                    if enforced.is_some() && bound_path.is_none() {
                        continue;
                    }
                    let enforcement = enforcement_entry.map(|(name, _)| name.clone());
                    let request = GatewayRequest {
                        agent,
                        service: &service.name,
                        capability: &capability.name,
                        method: &operation.method,
                        path: "",
                    };
                    let (mut patterns, mut unresolved_paths) =
                        effective.gateway_path_patterns(request);
                    patterns.extend(policy.risk_path_patterns());
                    patterns.extend(service.risky_routes.iter().map(|route| route.path.clone()));
                    if derived {
                        let (independent, unresolved) = policy.gateway_path_patterns(request);
                        patterns.extend(independent);
                        unresolved_paths |= unresolved;
                    }
                    // A known candidate job also partitions the other operations on
                    // that declared resource. This can prove overlap through a
                    // complex policy selector without interpreting that selector or
                    // treating unresolved remainder regions as known authority.
                    patterns.extend(
                        candidate_scopes
                            .iter()
                            .map(|scopes| scope_path(operation, scopes)),
                    );
                    let relevant: Vec<_> = grants
                        .iter()
                        .filter(|grant| {
                            grant.method.eq_ignore_ascii_case(&operation.method)
                                && grant.delegated.as_ref().is_some_and(|encoded| {
                                    serde_json::from_str::<crate::policy::delegation::IssuedAccess>(
                                        encoded,
                                    )
                                    .is_ok_and(|issued| {
                                        issued.action["route_exception"] == true
                                            && issued.action["capability"] == capability.name
                                            && issued.action["binding_id"].as_str()
                                                == binding
                                                    .map(|binding| binding.binding_id.as_str())
                                            && ((!include_candidate
                                                && snapshot.canonical["host_map"].get(
                                                    issued.action["host"].as_str().unwrap_or(""),
                                                ) == Some(&json!(service.name)))
                                                || issued.action["host"] == action["host"]
                                                    && issued.action["port"] == action["port"]
                                                    && issued.action["scheme"] == action["scheme"])
                                            && issued.action["credential"] == token.vault_token
                                            && issued.action["account"] == token.account
                                    })
                                })
                        })
                        .collect();
                    patterns.extend(relevant.iter().map(|grant| grant.path.clone()));
                    let candidate = include_candidate
                        && capability.name == action["capability"]
                        && operation.method == action["method"]
                        && binding.map(|binding| binding.binding_id.as_str())
                            == action["binding_id"].as_str();
                    if candidate {
                        patterns.push(action["path"].as_str().unwrap_or("").into());
                    }
                    let (cells, unknown) = cells(operation, &patterns, bound_path.as_deref());
                    let unknown = unknown || unresolved_paths;
                    if unknown {
                        gaps.push("The route partition has incomplete pattern coverage or reached its work budget; additional authority is unknown.".into());
                    }
                    for (path, path_arguments) in cells {
                        let original = policy.evaluate_gateway_request(GatewayRequest {
                            path: &path,
                            ..request
                        });
                        if derived
                            && original.matched_resource.is_some()
                            && original.effect != Effect::Allow
                        {
                            continue;
                        }
                        let decision = effective.evaluate_gateway_request(GatewayRequest {
                            path: &path,
                            ..request
                        });
                        if decision.matched_resource.is_some() && decision.effect != Effect::Allow {
                            continue;
                        }
                        let temporary = relevant.iter().find(|grant| {
                            if grant.literal_path {
                                grant.path == path
                            } else {
                                super::super::resource_matches(&path, &grant.path)
                            }
                        });
                        let is_candidate = candidate && action["path"] == path;
                        if is_candidate {
                            candidate_modeled = true;
                        }
                        if decision.effect != Effect::Allow
                            && temporary.is_none()
                            && !is_candidate
                            && !unknown
                        {
                            continue;
                        }
                        let mut unresolved = Vec::new();
                        if unknown
                            && path_arguments
                                .values()
                                .any(|scope| !matches!(scope, Scope::Known { .. }))
                        {
                            unresolved.push("The effective path policy contains a pattern outside the evaluator's literal/whole-segment/tail-wildcard partition. Authority in this region is unresolved.".into());
                        }
                        if enforced.is_some() && enforcement.is_none() {
                            unresolved.push("This contract operation has no reviewed semantic enforcement mapping; its parameter restrictions cannot be attributed to the effect model.".into());
                        }
                        let source = if decision.effect == Effect::Allow {
                            "baseline"
                        } else if is_candidate {
                            "candidate"
                        } else {
                            temporary.map_or("unresolved", |grant| &grant.grant_id)
                        };
                        let id = format!(
                            "{source}:{}/{}:{name}:{}:{}",
                            capability.name,
                            binding.map_or("", |binding| binding.binding_id.as_str()),
                            crate::approvals::pending::digest(&json!(path_arguments)),
                            crate::approvals::pending::digest(&json!([
                                token.account,
                                token.vault_token
                            ]))
                        );
                        let permission = Permission {
                            native_arguments: BTreeMap::new(),
                            id,
                            operation: name.clone(),
                            enforcement: enforced.and(enforcement.clone()),
                            bindings: if enforced.is_some() && enforcement.is_some() {
                                binding
                                    .map_or_else(Map::new, |binding| binding.bound_values.clone())
                            } else {
                                Map::new()
                            },
                            path_arguments,
                            unresolved,
                            proposed: is_candidate
                                && decision.effect != Effect::Allow
                                && temporary.is_none(),
                        };
                        let mut permission_action = action.clone();
                        permission_action["method"] = json!(operation.method);
                        permission_action["path"] = json!(path);
                        permission_action["account"] = json!(token.account);
                        let direct = model.assess(service, std::slice::from_ref(&permission))?;
                        let risk =
                            risk_decision(policy, service, &permission_action, &direct.enables());
                        // A denied route is not baseline authority. Keep the
                        // candidate so its own prohibited effects remain visible.
                        // An unresolved partition cannot establish a whole-region
                        // denial from its representative alone.
                        if !is_candidate
                            && permission.unresolved.is_empty()
                            && !matches!(risk.effect, Effect::Allow | Effect::Prompt)
                        {
                            continue;
                        }
                        if is_candidate {
                            candidate_permissions.insert(permission.id.clone());
                        }
                        actions.insert(permission.id.clone(), permission_action);
                        permissions.push(permission);
                    }
                }
            }
        }
    }
    if include_candidate && !candidate_modeled {
        gaps.push("The candidate route has no characterised operation in the adopted model or its effective binding. Missing coverage does not establish safety.".into());
    }
    permissions.sort_by(|a, b| a.id.cmp(&b.id));
    permissions.dedup_by(|a, b| a.id == b.id);
    Ok(RoutePermissions {
        permissions,
        gaps,
        candidate_permissions,
        actions,
    })
}

/// Partition only model path parameters, using literal boundaries from current
/// route policy. Each supported policy pattern is constant within a cell. A
/// representative is passed to the real PDP, never to an upstream service.
type PathCell = (String, BTreeMap<String, Scope>);

fn candidate_scopes(model: &EffectModel, action: &Value) -> Vec<assessment::ResourceScopes> {
    model
        .operations
        .values()
        .filter(|operation| operation.method == action["method"])
        .flat_map(|operation| {
            let (paths, _) = cells(operation, &[], action["path"].as_str());
            paths.into_iter().map(move |(_, arguments)| {
                operation
                    .resources
                    .iter()
                    .map(|(resource, identity)| {
                        let keys = identity
                            .iter()
                            .filter_map(|(key, source)| {
                                let value = match source {
                                    Identity::Fixed { value } => Some(Scope::Known {
                                        value: value.clone(),
                                    }),
                                    Identity::Argument { argument } => {
                                        arguments.get(argument).cloned()
                                    }
                                    _ => None,
                                };
                                value.map(|value| (key.clone(), value))
                            })
                            .collect();
                        (resource.clone(), keys)
                    })
                    .collect()
            })
        })
        .collect()
}

fn parse_template_segment(segment: &str) -> Option<(&str, &str, &str)> {
    let (prefix, rest) = segment.split_once('{')?;
    let (field, suffix) = rest.split_once('}')?;
    let invalid = ['{', '}', '*', '?', '['];
    if field.is_empty()
        || prefix.contains(invalid)
        || field.contains(invalid)
        || suffix.contains(invalid)
    {
        return None;
    }
    Some((prefix, field, suffix))
}

fn scope_path(operation: &Operation, scopes: &assessment::ResourceScopes) -> String {
    operation
        .path
        .split('/')
        .map(|part| {
            let Some((prefix, field, suffix)) = parse_template_segment(part) else {
                return part.to_owned();
            };
            let values: BTreeSet<_> = operation
                .resources
                .iter()
                .flat_map(|(resource, identity)| {
                    identity.iter().filter_map(|(key, source)| {
                        let Identity::Argument { argument } = source else {
                            return None;
                        };
                        let argument = &operation.arguments[argument];
                        if argument.location != Location::Path || argument.field != field {
                            return None;
                        }
                        match scopes.get(resource)?.get(key)? {
                            Scope::Known { value } => Some(value.clone()),
                            _ => None,
                        }
                    })
                })
                .collect();
            if values.len() == 1 {
                format!("{prefix}{}{suffix}", values.into_iter().next().unwrap())
            } else {
                format!("{prefix}*{suffix}")
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn cells(operation: &Operation, patterns: &[String], bound: Option<&str>) -> (Vec<PathCell>, bool) {
    let template: Vec<_> = operation.path.trim_matches('/').split('/').collect();
    let params: BTreeMap<usize, (&str, &str, &str)> = template
        .iter()
        .enumerate()
        .filter_map(|(i, part)| parse_template_segment(part).map(|parsed| (i, parsed)))
        .collect();
    let mut pinned: BTreeMap<usize, (String, String)> = BTreeMap::new();
    let mut values: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    if let Some(bound) = bound {
        let parts: Vec<_> = bound.trim_matches('/').split('/').collect();
        if parts.len() != template.len() {
            return (Vec::new(), false);
        }
        for (i, (&tmpl, &actual)) in template.iter().zip(&parts).enumerate() {
            if let Some(&(prefix, _, suffix)) = params.get(&i) {
                let Some(stripped) = actual
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_suffix(suffix))
                else {
                    return (Vec::new(), false);
                };
                if stripped.is_empty() {
                    return (Vec::new(), false);
                }
                if stripped == "*" {
                    values.insert(i, BTreeSet::new());
                } else {
                    pinned.insert(i, (actual.to_owned(), stripped.to_owned()));
                }
            } else if tmpl != actual {
                return (Vec::new(), false);
            }
        }
        // When every path parameter is concretely pinned by the bound path,
        // the route covers a single literal path and needs no partitioning.
        if values.is_empty() {
            let mut args = BTreeMap::new();
            for (&i, (_, stripped)) in &pinned {
                let (_, field, _) = params[&i];
                if let Some((name, _)) = operation.arguments.iter().find(|(_, argument)| {
                    argument.location == Location::Path && argument.field == field
                }) {
                    args.insert(
                        name.clone(),
                        Scope::Known {
                            value: stripped.clone(),
                        },
                    );
                }
            }
            return (vec![(bound.into(), args)], false);
        }
    } else {
        for &i in params.keys() {
            values.insert(i, BTreeSet::new());
        }
    }
    let mut unknown = false;
    for pattern in patterns {
        let parts: Vec<_> = pattern.trim_matches('/').split('/').collect();
        let has_unsupported_partial_glob = parts.iter().enumerate().any(|(i, part)| {
            if !part.contains(['*', '?', '[']) || ["*", "**"].contains(part) {
                return false;
            }
            // A prefix or suffix wildcard like `*.git` or `sdk-*` is an exact
            // whole-parameter wildcard when aligned with a `{param}.git` or
            // `sdk-{param}` template segment of equal length.
            !(parts.len() == template.len()
                && params.get(&i).is_some_and(|(prefix, _, suffix)| {
                    (!prefix.is_empty() || !suffix.is_empty())
                        && *part == format!("{prefix}*{suffix}")
                }))
        });
        if has_unsupported_partial_glob {
            if !values.is_empty() {
                let prefix = pattern.split(['*', '?', '[']).next().unwrap_or("");
                let fixed = operation.path.split('{').next().unwrap_or("");
                unknown |= prefix.starts_with(fixed) || fixed.starts_with(prefix);
            }
            continue;
        }
        // Native whole-segment stars can span slashes. Expand those stars over
        // this operation's fixed number of segments before collecting literal
        // boundaries. The ordinary PDP still decides each resulting partition.
        for expanded in expand_pattern(&parts, template.len()) {
            let mut extracted = Vec::new();
            let mut matches_template = true;
            for (i, part) in expanded.into_iter().enumerate() {
                if let Some((pinned_segment, _)) = pinned.get(&i) {
                    let (prefix, _, suffix) = params[&i];
                    if part != "*"
                        && part != format!("{prefix}*{suffix}")
                        && part != *pinned_segment
                    {
                        matches_template = false;
                        break;
                    }
                } else if let Some(&(prefix, _, suffix)) = params.get(&i) {
                    if part == "*" || part == format!("{prefix}*{suffix}") {
                        continue;
                    }
                    let Some(stripped) = part
                        .strip_prefix(prefix)
                        .and_then(|rest| rest.strip_suffix(suffix))
                    else {
                        matches_template = false;
                        break;
                    };
                    if stripped.is_empty() {
                        matches_template = false;
                        break;
                    }
                    extracted.push((i, stripped.to_owned()));
                } else if part != "*" && part != template[i] {
                    matches_template = false;
                    break;
                }
            }
            if !matches_template {
                continue;
            }
            for (i, literal) in extracted {
                if let Some(values) = values.get_mut(&i) {
                    values.insert(literal);
                }
            }
        }
    }
    let mut base_parts: Vec<String> = template.iter().map(|part| (*part).to_owned()).collect();
    let mut base_args: BTreeMap<String, Scope> = BTreeMap::new();
    for (&i, (actual, stripped)) in &pinned {
        base_parts[i] = actual.clone();
        let (_, field, _) = params[&i];
        if let Some((name, _)) = operation
            .arguments
            .iter()
            .find(|(_, argument)| argument.location == Location::Path && argument.field == field)
        {
            base_args.insert(
                name.clone(),
                Scope::Known {
                    value: stripped.clone(),
                },
            );
        }
    }
    let mut rows = vec![(base_parts, base_args)];
    for (index, literals) in values {
        let (prefix, field, suffix) = params[&index];
        let mut other = "safeyolo-other".to_owned();
        while literals.contains(&other) {
            other.push('x');
        }
        let choices: Vec<_> = literals
            .iter()
            .map(|value| {
                (
                    format!("{prefix}{value}{suffix}"),
                    Scope::Known {
                        value: value.clone(),
                    },
                )
            })
            .chain(std::iter::once((
                format!("{prefix}{other}{suffix}"),
                if literals.is_empty() {
                    Scope::Unrestricted
                } else {
                    Scope::Except {
                        values: literals.clone(),
                    }
                },
            )))
            .collect();
        let argument = operation
            .arguments
            .iter()
            .find(|(_, argument)| argument.location == Location::Path && argument.field == field)
            .map(|(name, _)| name);
        rows = rows
            .into_iter()
            .flat_map(|(path, args)| {
                choices.iter().map(move |(value, scope)| {
                    let mut path = path.clone();
                    path[index] = value.clone();
                    let mut args = args.clone();
                    if let Some(argument) = argument {
                        args.insert(argument.clone(), scope.clone());
                    }
                    (path, args)
                })
            })
            .take(2049)
            .collect();
        if rows.len() > 2048 {
            rows.truncate(2048);
            unknown = true;
        }
    }
    (
        rows.into_iter()
            .map(|(parts, args)| (format!("/{}", parts.join("/")), args))
            .collect(),
        unknown,
    )
}

fn expand_pattern(parts: &[&str], width: usize) -> Vec<Vec<String>> {
    let Some((first, rest)) = parts.split_first() else {
        return if width == 0 {
            vec![Vec::new()]
        } else {
            Vec::new()
        };
    };
    if !["*", "**"].contains(first) {
        if width == 0 {
            return Vec::new();
        }
        return expand_pattern(rest, width - 1)
            .into_iter()
            .map(|mut tail| {
                tail.insert(0, (*first).into());
                tail
            })
            .collect();
    }
    let minimum = if *first == "**" && rest.is_empty() {
        0
    } else {
        1
    };
    (minimum..=width)
        .flat_map(|count| {
            expand_pattern(rest, width - count)
                .into_iter()
                .map(move |tail| {
                    std::iter::repeat_n("*".to_owned(), count)
                        .chain(tail)
                        .collect()
                })
        })
        .collect()
}

fn alternatives(
    policy: &Policy,
    service: &ServiceDefinition,
    model: &EffectModel,
    action: &Value,
    baseline: &[Permission],
) -> Result<Value, Error> {
    let mut output = Vec::new();
    for (id, alternative) in &model.alternatives {
        let current: Vec<_> = baseline
            .iter()
            .filter(|permission| !permission.proposed)
            .cloned()
            .collect();
        let mut permissions = current.clone();
        let mut steps = Vec::new();
        let mut actions = Vec::new();
        for (index, step) in alternative.steps.iter().enumerate() {
            let mapping = &model.enforcement[&step.enforcement];
            let operation = model.contract_operation(service, mapping)?;
            let modeled = &model.operations[&step.operation];
            let mut bindings = Map::new();
            for (argument, value) in &step.arguments {
                let argument = &modeled.arguments[argument];
                let constraint = match argument.location {
                    Location::Path => operation.request.path_params.get(&argument.field),
                    Location::Query => operation.request.query.allow.get(&argument.field),
                    Location::Body => operation.request.body.allow.get(&argument.field),
                };
                if let Some(check) = constraint
                    && !check.equals_var.is_empty()
                {
                    bindings.insert(check.equals_var.clone(), value.clone());
                }
            }
            let path = operation.resolved_path(&bindings);
            let contract_op_name = mapping.contract_operation_name().to_owned();
            let binding_conditions = service.capabilities[&mapping.capability]
                .contract
                .as_ref()
                .unwrap()
                .binding_errors(&bindings, std::slice::from_ref(&contract_op_name));
            // A recipe can leave an optional semantic argument's contract
            // binding unspecified. Report that prerequisite and assess the
            // full possible access, rather than failing the whole challenge or
            // claiming that an uninstantiated constraint excludes an effect.
            let ready = binding_conditions.is_empty();
            let path_arguments = path
                .as_deref()
                .and_then(|path| cells(modeled, &[], Some(path)).0.into_iter().next())
                .map_or_else(BTreeMap::new, |(_, arguments)| arguments);
            let permission = Permission {
                native_arguments: BTreeMap::new(),
                id: format!("alternative:{id}:{index}"),
                operation: step.operation.clone(),
                enforcement: ready.then(|| step.enforcement.clone()),
                bindings: if ready { bindings.clone() } else { Map::new() },
                path_arguments,
                unresolved: Vec::new(),
                proposed: true,
            };
            let required = model.assess(service, std::slice::from_ref(&permission))?;
            let decision = path.as_deref().map(|path| {
                policy.evaluate_gateway_request(GatewayRequest {
                    agent: action["agent"].as_str().unwrap_or(""),
                    service: &service.name,
                    capability: &mapping.capability,
                    method: &modeled.method,
                    path,
                })
            });
            let denied = decision.as_ref().is_some_and(|decision| {
                decision.matched_resource.is_some() && decision.effect != Effect::Allow
            });
            let available = current
                .iter()
                .filter(|have| have.operation == step.operation && have.unresolved.is_empty())
                .any(|have| {
                    model
                        .assess(service, std::slice::from_ref(have))
                        .is_ok_and(|have| {
                            scope_contains(&have.direct[0].scopes, &required.direct[0].scopes)
                                && required.direct[0]
                                    .effects
                                    .iter()
                                    .filter(|effect| effect.status == assessment::Match::Match)
                                    .all(|effect| {
                                        have.direct[0].effects.iter().any(|available| {
                                            available.effect == effect.effect
                                                && available.resource == effect.resource
                                                && available.status == assessment::Match::Match
                                        })
                                    })
                        })
                });
            steps.push(json!({"operation":step.operation,"capability":mapping.capability,"enforcement":step.enforcement,"method":modeled.method,"path":path,
                "required_bindings":bindings,"unverified_binding_conditions":binding_conditions,
                "access":if denied { "denied" } else if available { "available" } else { "requires_access" },"modeled_effects":required}));
            let mut step_action = action.clone();
            step_action["method"] = json!(modeled.method);
            step_action["path"] = json!(path);
            actions.push(step_action);
            permissions.push(permission);
        }
        let assessment = model.assess(service, &permissions)?;
        let decisions: Vec<_> = actions
            .iter()
            .enumerate()
            .map(|(index, action)| {
                let enables = assessment.enables_for(&[format!("alternative:{id}:{index}")].into());
                risk_decision(policy, service, action, &enables)
            })
            .collect();
        for (step, decision) in steps.iter_mut().zip(&decisions) {
            if !matches!(decision.effect, Effect::Allow | Effect::Prompt) {
                step["access"] = json!("denied");
            }
        }
        output.push(json!({"id":id,"required_access":steps,"assessment":assessment,"risk_policy":decisions,
            "prerequisites":alternative.prerequisites,"unverified_prerequisites":alternative.unverified_prerequisites,
            "goal_suitability":"Unverified. Permission availability does not establish that this recipe meets the operator's goal.",
            "limitations":alternative.limitations,"evidence":alternative.evidence}));
    }
    // Generated native alternatives are reviewed recipes, not flat gateway
    // permission claims. Challenge and operator/private review consume the
    // same prepared arguments and limitations from the adopted definition.
    if let Some(recipes) = service.raw["host_operation_guidance"]["alternatives"].as_object() {
        for (id, recipe) in recipes {
            let mut recipe = Value::Object(
                recipe
                    .as_object()
                    .ok_or("Adopted host alternative must be an object")?
                    .clone(),
            );
            recipe["id"] = json!(id);
            recipe["access"] = json!("unverified_native_authority");
            recipe["scope_limit"] = service.raw["host_operation_guidance"]["scope"].clone();
            output.push(recipe);
        }
    }
    Ok(json!(output))
}

fn scope_contains(have: &assessment::ResourceScopes, need: &assessment::ResourceScopes) -> bool {
    need.iter().all(|(resource, keys)| {
        keys.iter().all(|(key, need)| {
            have.get(resource)
                .and_then(|keys| keys.get(key))
                .is_some_and(|have| assessment::intersect(have, need).as_ref() == Some(need))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn compiled_policy(source: &str, yaml_sources: &[(&str, &str)]) -> Policy {
        let sources: Vec<(String, String)> = yaml_sources
            .iter()
            .map(|(name, body)| ((*name).into(), (*body).into()))
            .collect();
        let registry = Arc::new(crate::services::Registry::from_sources(&sources, &[]).unwrap());
        Policy::native_source(
            source,
            std::path::Path::new("/__test__/policy.toml"),
            Some(registry),
            1_700_000_000_000.0,
        )
        .unwrap()
    }

    #[test]
    fn github_whole_policy_projects_contract_and_route_capabilities_without_unresolved_gaps() {
        let github_yaml = include_str!("../../../../cli/src/safeyolo/services/github.yaml");
        let policy_toml = r#"
[hosts."*"]
egress = "deny"
[hosts."api.github.com"]
egress = "allow"
service = "github"

[agents.publisher]
agent_id = "ag-11111111111111111111111111111111"
[agents.publisher.services.github]
capability = "publish_candidate"
token = "gh-pat"
[[agents.publisher.contract_bindings]]
binding_id = "b-pub"
service = "github"
capability = "publish_candidate"
template = "github.publish_candidate.v1"
grantable_operations = ["publish_candidate"]
[agents.publisher.contract_bindings.bound_values]
owner = "octo"
repository = "app"

[agents.checks]
agent_id = "ag-22222222222222222222222222222222"
[agents.checks.services.github]
capability = "publish_checks"
token = "gh-pat"
[[agents.checks.contract_bindings]]
binding_id = "b-checks"
service = "github"
capability = "publish_checks"
template = "github.publish_checks.v1"
grantable_operations = ["create_check"]
[agents.checks.contract_bindings.bound_values]
owner = "octo"
repository = "app"
check_name = "SafeYolo CI"

[agents.evidence]
agent_id = "ag-44444444444444444444444444444444"
[agents.evidence.services.github]
capability = "record_evidence"
token = "gh-pat"
[[agents.evidence.contract_bindings]]
binding_id = "b-evidence"
service = "github"
capability = "record_evidence"
template = "github.record_evidence.v1"
grantable_operations = ["record_evidence"]
[agents.evidence.contract_bindings.bound_values]
owner = "octo"
repository = "app"

[agents.reader]
agent_id = "ag-55555555555555555555555555555555"
[agents.reader.services.github]
capability = "read_work"
token = "gh-pat"
"#;
        let policy = compiled_policy(policy_toml, &[("github.yaml", github_yaml)]);
        let report = whole_policy(&policy, &[]).unwrap();
        let entries = report.as_array().unwrap();

        let publisher = entries
            .iter()
            .find(|entry| entry["agent"] == "publisher" && entry["service"] == "github")
            .expect("publisher/github entry");
        assert_eq!(publisher["coverage"], "adopted_partial_model");
        assert_eq!(publisher["limitations"], json!([]));
        assert_eq!(publisher["model"]["unresolved_conditions"], json!([]));
        let pub_direct = publisher["model"]["direct"].as_array().unwrap();
        assert_eq!(pub_direct.len(), 1);
        assert_eq!(
            pub_direct[0]["permission"]["operation"],
            "publish_candidate"
        );
        assert_eq!(
            pub_direct[0]["possible_effects"],
            json!(["pull_request_opened"])
        );
        assert_eq!(
            pub_direct[0]["scopes"]["repository"],
            json!({
                "owner": {"kind": "known", "value": "octo"},
                "repository": {"kind": "known", "value": "app"}
            })
        );

        let checks = entries
            .iter()
            .find(|entry| entry["agent"] == "checks" && entry["service"] == "github")
            .expect("checks/github entry");
        assert_eq!(checks["limitations"], json!([]));
        assert_eq!(checks["model"]["unresolved_conditions"], json!([]));
        let check_direct = checks["model"]["direct"].as_array().unwrap();
        assert!(check_direct.iter().any(|entry| {
            entry["permission"]["operation"] == "create_check"
                && entry["possible_effects"] == json!(["check_run_published"])
                && entry["scopes"]["repository"]
                    == json!({
                        "owner": {"kind": "known", "value": "octo"},
                        "repository": {"kind": "known", "value": "app"}
                    })
        }));

        let evidence = entries
            .iter()
            .find(|entry| entry["agent"] == "evidence" && entry["service"] == "github")
            .expect("evidence/github entry");
        assert_eq!(evidence["limitations"], json!([]));
        assert_eq!(evidence["model"]["unresolved_conditions"], json!([]));
        let ev_direct = evidence["model"]["direct"].as_array().unwrap();
        assert_eq!(ev_direct.len(), 1);
        assert_eq!(ev_direct[0]["permission"]["enforcement"], "record_evidence");
        assert_eq!(ev_direct[0]["permission"]["operation"], "comment_issue");
        assert_eq!(ev_direct[0]["permission"]["unresolved"], json!([]));
        assert_eq!(
            ev_direct[0]["possible_effects"],
            json!(["issue_comment_posted"])
        );
        assert_eq!(
            ev_direct[0]["scopes"]["repository"],
            json!({
                "owner": {"kind": "known", "value": "octo"},
                "repository": {"kind": "known", "value": "app"}
            })
        );

        let reader = entries
            .iter()
            .find(|entry| entry["agent"] == "reader" && entry["service"] == "github")
            .expect("reader/github entry");
        assert_eq!(reader["limitations"], json!([]));
        assert_eq!(reader["model"]["unresolved_conditions"], json!([]));
        let reader_direct = reader["model"]["direct"].as_array().unwrap();
        assert!(reader_direct.iter().any(|entry| {
            entry["permission"]["operation"] == "read_pull"
                && entry["permission"]["enforcement"].is_null()
                && entry["scopes"]["repository"]["owner"] == json!({"kind": "unrestricted"})
        }));
        assert!(reader_direct.iter().any(|entry| {
            entry["permission"]["operation"] == "read_issue"
                && entry["permission"]["enforcement"].is_null()
                && entry["scopes"]["repository"]["owner"] == json!({"kind": "unrestricted"})
        }));
    }

    #[test]
    fn github_git_whole_policy_partitions_shipped_and_narrowed_routes_cleanly() {
        let shipped_yaml = include_str!("../../../../cli/src/safeyolo/services/github-git.yaml");
        let policy_toml = r#"
[hosts."*"]
egress = "deny"
[hosts."github.com"]
egress = "allow"
service = "github-git"

[agents.worker]
agent_id = "ag-33333333333333333333333333333333"
[agents.worker.services.github-git]
capability = "push"
token = "git-pat"
"#;
        // 1. Shipped wildcard routes `/*/*.git/git-upload-pack` and `/*/*.git/git-receive-pack`.
        let policy = compiled_policy(policy_toml, &[("github-git.yaml", shipped_yaml)]);
        let report = whole_policy(&policy, &[]).unwrap();
        let entry = &report.as_array().unwrap()[0];
        assert_eq!(entry["coverage"], "adopted_partial_model");
        assert_eq!(entry["limitations"], json!([]));
        assert_eq!(entry["model"]["unresolved_conditions"], json!([]));
        let direct = entry["model"]["direct"].as_array().unwrap();
        assert!(direct.iter().any(|d| {
            d["permission"]["operation"] == "fetch"
                && d["possible_effects"] == json!(["repository_read"])
                && d["scopes"]["repository"]["owner"] == json!({"kind": "unrestricted"})
                && d["scopes"]["repository"]["repository"] == json!({"kind": "unrestricted"})
        }));
        assert!(direct.iter().any(|d| {
            d["permission"]["operation"] == "push"
                && d["possible_effects"] == json!(["refs_changed"])
                && d["scopes"]["repository"]["owner"] == json!({"kind": "unrestricted"})
                && d["scopes"]["repository"]["repository"] == json!({"kind": "unrestricted"})
        }));

        // 2. Operator-narrowed `/owner/allowed.git/` routes extract exact known identity.
        let narrowed_yaml = shipped_yaml.replace("/*/*.git/", "/owner/allowed.git/");
        let narrowed_policy = compiled_policy(policy_toml, &[("github-git.yaml", &narrowed_yaml)]);
        let narrowed_report = whole_policy(&narrowed_policy, &[]).unwrap();
        let narrowed_entry = &narrowed_report.as_array().unwrap()[0];
        assert_eq!(narrowed_entry["limitations"], json!([]));
        assert_eq!(narrowed_entry["model"]["unresolved_conditions"], json!([]));
        let push = narrowed_entry["model"]["direct"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["permission"]["operation"] == "push")
            .expect("narrowed push");
        assert_eq!(
            push["scopes"]["repository"],
            json!({
                "owner": {"kind": "known", "value": "owner"},
                "repository": {"kind": "known", "value": "allowed"}
            })
        );

        // 3. Unsupported partial glob `/*/*-prod.git/git-receive-pack` still fails closed.
        let service = crate::services::ServiceDefinition::from_yaml(shipped_yaml).unwrap();
        let push_op = &service.effect_model.as_ref().unwrap().operations["push"];
        let (_, unknown) = cells(
            push_op,
            &["/*/*-prod.git/git-receive-pack".to_owned()],
            None,
        );
        assert!(
            unknown,
            "partial globs other than *<suffix> must fail closed"
        );
    }

    #[test]
    fn github_prepared_matches_bound_wildcard_candidates_and_enforces_risk_policy() {
        let github_yaml = include_str!("../../../../cli/src/safeyolo/services/github.yaml");
        let policy_toml = r#"
[hosts."*"]
egress = "deny"
[hosts."api.github.com"]
egress = "allow"
service = "github"

[agents.merger]
agent_id = "ag-66666666666666666666666666666666"
[agents.merger.services.github]
capability = "integrate_candidate"
token = "gh-pat"
[[agents.merger.contract_bindings]]
binding_id = "b-merge"
service = "github"
capability = "integrate_candidate"
template = "github.integrate_candidate.v1"
grantable_operations = ["integrate_candidate"]
[agents.merger.contract_bindings.bound_values]
owner = "octo"
repository = "app"

[agents.evidence]
agent_id = "ag-77777777777777777777777777777777"
[agents.evidence.services.github]
capability = "record_evidence"
token = "gh-pat"
[[agents.evidence.contract_bindings]]
binding_id = "b-evidence"
service = "github"
capability = "record_evidence"
template = "github.record_evidence.v1"
grantable_operations = ["record_evidence"]
[agents.evidence.contract_bindings.bound_values]
owner = "octo"
repository = "app"

[[risk]]
enables = ["pull_request_merged"]
decision = "deny"
"#;
        let policy = compiled_policy(policy_toml, &[("github.yaml", github_yaml)]);

        let merge_action = json!({
            "agent": "merger",
            "service": "github",
            "capability": "integrate_candidate",
            "binding_id": "b-merge",
            "method": "PUT",
            "path": "/repos/octo/app/pulls/42/merge",
            "account": "agent"
        });
        let merge_report = prepared(&policy, &merge_action, &[]).unwrap();
        assert_eq!(merge_report["unresolved_conditions"], json!([]));
        assert_eq!(merge_report["enables"], json!(["pull_request_merged"]));
        assert_eq!(merge_report["risk_policy"]["effect"], "deny");

        let evidence_action = json!({
            "agent": "evidence",
            "service": "github",
            "capability": "record_evidence",
            "binding_id": "b-evidence",
            "method": "POST",
            "path": "/repos/octo/app/issues/42/comments",
            "account": "agent"
        });
        let evidence_report = prepared(&policy, &evidence_action, &[]).unwrap();
        assert_eq!(evidence_report["unresolved_conditions"], json!([]));
        assert_eq!(evidence_report["enables"], json!(["issue_comment_posted"]));
        assert_eq!(evidence_report["risk_policy"]["effect"], "allow");
    }

    #[test]
    fn remaining_bundled_services_whole_policy_projects_without_unresolved_gaps() {
        let claude_yaml = include_str!("../../../../cli/src/safeyolo/services/claude.yaml");
        let codex_yaml = include_str!("../../../../cli/src/safeyolo/services/codex.yaml");
        let slack_yaml = include_str!("../../../../cli/src/safeyolo/services/slack.yaml");
        let gmail_yaml = include_str!("../../../../cli/src/safeyolo/services/gmail.yaml");
        let minifuse_yaml = include_str!("../../../../cli/src/safeyolo/services/minifuse.yaml");
        let policy_toml = r#"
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

[agents.claude_agent]
agent_id = "ag-10000000000000000000000000000001"
[agents.claude_agent.services.claude]
capability = "inference"
token = "claude-tok"

[agents.codex_agent]
agent_id = "ag-10000000000000000000000000000002"
[agents.codex_agent.services.codex]
capability = "inference"
token = "codex-tok"

[agents.slack_reader]
agent_id = "ag-10000000000000000000000000000003"
[agents.slack_reader.services.slack]
capability = "reader"
token = "slack-tok"

[agents.slack_poster]
agent_id = "ag-10000000000000000000000000000004"
[agents.slack_poster.services.slack]
capability = "poster"
token = "slack-tok"

[agents.gmail_contract]
agent_id = "ag-10000000000000000000000000000005"
[agents.gmail_contract.services.gmail]
capability = "read_messages"
token = "gmail-tok"
[[agents.gmail_contract.contract_bindings]]
binding_id = "b-gmail"
service = "gmail"
capability = "read_messages"
template = "gmail.read_messages.v1"
grantable_operations = ["list_messages"]
[agents.gmail_contract.contract_bindings.bound_values]
approved_category = "CATEGORY_PROMOTIONS"

[agents.gmail_labels]
agent_id = "ag-10000000000000000000000000000010"
[agents.gmail_labels.services.gmail]
capability = "manage_labels"
token = "gmail-tok"

[agents.gmail_search]
agent_id = "ag-10000000000000000000000000000011"
[agents.gmail_search.services.gmail]
capability = "search_headers"
token = "gmail-tok"

[agents.gmail_sender]
agent_id = "ag-10000000000000000000000000000006"
[agents.gmail_sender.services.gmail]
capability = "read_and_send"
token = "gmail-tok"

[agents.gmail_full]
agent_id = "ag-10000000000000000000000000000007"
[agents.gmail_full.services.gmail]
capability = "full_access"
token = "gmail-tok"

[agents.minifuse_reader]
agent_id = "ag-10000000000000000000000000000012"
[agents.minifuse_reader.services.minifuse]
capability = "reader"
token = "mf-tok"

[agents.minifuse_cat]
agent_id = "ag-10000000000000000000000000000008"
[agents.minifuse_cat.services.minifuse]
capability = "category_manager"
token = "mf-tok"
[[agents.minifuse_cat.contract_bindings]]
binding_id = "b-mf"
service = "minifuse"
capability = "category_manager"
template = "minifuse.category_manager.v1"
grantable_operations = ["list_feeds", "list_entries", "create_feed"]
[agents.minifuse_cat.contract_bindings.bound_values]
approved_category_id = 137

[agents.minifuse_writer]
agent_id = "ag-10000000000000000000000000000009"
[agents.minifuse_writer.services.minifuse]
capability = "writer"
token = "mf-tok"
"#;
        let policy = compiled_policy(
            policy_toml,
            &[
                ("claude.yaml", claude_yaml),
                ("codex.yaml", codex_yaml),
                ("slack.yaml", slack_yaml),
                ("gmail.yaml", gmail_yaml),
                ("minifuse.yaml", minifuse_yaml),
            ],
        );
        let report = whole_policy(&policy, &[]).unwrap();
        let entries = report.as_array().unwrap();
        assert_eq!(entries.len(), 12);

        let entry_for = |agent: &str, service: &str| {
            entries
                .iter()
                .find(|entry| entry["agent"] == agent && entry["service"] == service)
                .unwrap_or_else(|| panic!("missing {agent}/{service}"))
        };

        for entry in entries {
            assert_eq!(entry["coverage"], "adopted_partial_model", "{entry}");
            assert_eq!(entry["limitations"], json!([]), "{entry}");
            assert_eq!(
                entry["model"]["unresolved_conditions"],
                json!([]),
                "{entry}"
            );
        }

        // Claude covers all 6 routes including prefix wildcard `/api/eval/sdk-*`.
        let claude = entry_for("claude_agent", "claude");
        let claude_direct = claude["model"]["direct"].as_array().unwrap();
        let claude_ops: BTreeSet<&str> = claude_direct
            .iter()
            .map(|d| d["permission"]["operation"].as_str().unwrap())
            .collect();
        assert_eq!(
            claude_ops,
            BTreeSet::from([
                "count_tokens",
                "create_message",
                "evaluate_feature_flags",
                "read_bootstrap",
                "read_policy_limits",
                "read_settings",
            ])
        );
        assert!(claude_direct.iter().any(|d| {
            d["permission"]["operation"] == "evaluate_feature_flags"
                && d["persistent_effects"] == json!(["feature_flags_evaluated"])
        }));

        // Claude unsupported partial globs fail closed on parameterized ops,
        // while 0-parameter literal ops stay exact without spurious unknown.
        let claude_svc = crate::services::ServiceDefinition::from_yaml(claude_yaml).unwrap();
        let eval_op =
            &claude_svc.effect_model.as_ref().unwrap().operations["evaluate_feature_flags"];
        assert!(cells(eval_op, &["/api/eval/sdk-*-prod".to_owned()], None).1);
        assert!(cells(eval_op, &["/api/eval/s*".to_owned()], None).1);
        let (exact_cells, exact_unknown) =
            cells(eval_op, &["/api/eval/sdk-abc123".to_owned()], None);
        assert!(!exact_unknown);
        assert!(exact_cells.iter().any(|(path, args)| {
            path == "/api/eval/sdk-abc123"
                && args.get("path.sdk_key")
                    == Some(&Scope::Known {
                        value: "abc123".into(),
                    })
        }));
        let msg_op = &claude_svc.effect_model.as_ref().unwrap().operations["create_message"];
        assert!(
            !cells(msg_op, &["/v1/m*".to_owned()], None).1,
            "0-parameter literal operation should not report incomplete partition"
        );

        // Codex covers both response routes.
        let codex = entry_for("codex_agent", "codex");
        let codex_ops: BTreeSet<&str> = codex["model"]["direct"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["permission"]["operation"].as_str().unwrap())
            .collect();
        assert_eq!(
            codex_ops,
            BTreeSet::from(["compact_response", "create_response"])
        );

        // Slack reader vs poster composition rule.
        let slack_reader = entry_for("slack_reader", "slack");
        assert_eq!(
            slack_reader["model"]["rules"]["read_and_post_messages"]["overlap"],
            "excluded"
        );
        let slack_poster = entry_for("slack_poster", "slack");
        assert_eq!(
            slack_poster["model"]["rules"]["read_and_post_messages"]["overlap"],
            "same"
        );

        // Gmail manage_labels, search_headers, contract-bound read_messages, read_and_send, full_access.
        let gmail_labels = entry_for("gmail_labels", "gmail");
        assert_eq!(
            gmail_labels["model"]["rules"]["read_and_send_email"]["overlap"],
            "excluded"
        );
        assert!(
            gmail_labels["model"]["direct"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["possible_effects"] == json!(["labels_changed"]))
        );
        let gmail_search = entry_for("gmail_search", "gmail");
        assert_eq!(gmail_search["model"]["direct"].as_array().unwrap().len(), 1);
        assert_eq!(
            gmail_search["model"]["direct"][0]["possible_effects"],
            json!(["message_list_read"])
        );

        let gmail_contract = entry_for("gmail_contract", "gmail");
        let gmail_contract_direct = gmail_contract["model"]["direct"].as_array().unwrap();
        assert_eq!(gmail_contract_direct.len(), 1);
        assert_eq!(
            gmail_contract_direct[0]["permission"]["enforcement"],
            "read_messages_list_messages"
        );
        assert_eq!(
            gmail_contract_direct[0]["possible_effects"],
            json!(["message_list_read"])
        );
        assert_eq!(
            gmail_contract_direct[0]["scopes"]["mailbox"]["user"],
            json!({"kind": "unrestricted"})
        );
        assert_eq!(
            gmail_contract["model"]["rules"]["read_and_send_email"]["overlap"],
            "excluded"
        );
        // read_and_send permits POST /gmail/v1/users/me/messages/** which includes batchDelete.
        let gmail_sender = entry_for("gmail_sender", "gmail");
        assert_eq!(
            gmail_sender["model"]["rules"]["read_and_send_email"]["overlap"],
            "same"
        );
        assert_eq!(
            gmail_sender["model"]["rules"]["read_and_delete_email"]["overlap"],
            "same"
        );
        assert_eq!(
            gmail_sender["model"]["rules"]["send_and_alter_mail_routing"]["overlap"],
            "excluded"
        );
        let gmail_full = entry_for("gmail_full", "gmail");
        assert_eq!(
            gmail_full["model"]["rules"]["read_and_send_email"]["overlap"],
            "same"
        );
        assert_eq!(
            gmail_full["model"]["rules"]["read_and_delete_email"]["overlap"],
            "same"
        );
        assert_eq!(
            gmail_full["model"]["rules"]["send_and_alter_mail_routing"]["overlap"],
            "same"
        );

        // MiniFuse reader, contract-bound category_manager, and writer.
        let mf_reader = entry_for("minifuse_reader", "minifuse");
        assert_eq!(
            mf_reader["model"]["rules"]["feed_replace_or_delete"]["overlap"],
            "excluded"
        );
        assert_eq!(
            mf_reader["model"]["rules"]["feed_modify_and_delete"]["overlap"],
            "excluded"
        );

        let mf_cat = entry_for("minifuse_cat", "minifuse");
        let mf_cat_direct = mf_cat["model"]["direct"].as_array().unwrap();
        assert_eq!(mf_cat_direct.len(), 3);
        assert!(mf_cat_direct.iter().any(|d| {
            d["permission"]["operation"] == "list_category_feeds"
                && d["permission"]["enforcement"] == "category_manager_list_feeds"
                && d["scopes"]["category"]["category_id"]
                    == json!({"kind": "known", "value": "137"})
        }));
        assert!(mf_cat_direct.iter().any(|d| {
            d["permission"]["operation"] == "list_category_entries"
                && d["permission"]["enforcement"] == "category_manager_list_entries"
                && d["scopes"]["category"]["category_id"]
                    == json!({"kind": "known", "value": "137"})
        }));
        assert!(mf_cat_direct.iter().any(|d| {
            d["permission"]["operation"] == "create_feed"
                && d["permission"]["enforcement"] == "category_manager_create_feed"
                && d["scopes"]["feed"]["feed_id"] == json!({"kind": "unrestricted"})
        }));
        assert_eq!(
            mf_cat["model"]["rules"]["feed_replace_or_delete"]["overlap"],
            "excluded"
        );

        let mf_writer = entry_for("minifuse_writer", "minifuse");
        assert_eq!(
            mf_writer["model"]["rules"]["feed_replace_or_delete"]["overlap"],
            "same"
        );
        assert_eq!(
            mf_writer["model"]["rules"]["feed_modify_and_delete"]["overlap"],
            "same"
        );
    }

    #[test]
    fn remaining_bundled_services_prepared_matches_risky_and_wildcard_candidates() {
        let claude_yaml = include_str!("../../../../cli/src/safeyolo/services/claude.yaml");
        let slack_yaml = include_str!("../../../../cli/src/safeyolo/services/slack.yaml");
        let gmail_yaml = include_str!("../../../../cli/src/safeyolo/services/gmail.yaml");
        let minifuse_yaml = include_str!("../../../../cli/src/safeyolo/services/minifuse.yaml");
        let policy_toml = r#"
[hosts."*"]
egress = "deny"
[hosts."api.anthropic.com"]
egress = "allow"
service = "claude"
[hosts."slack.com"]
egress = "allow"
service = "slack"
[hosts."gmail.googleapis.com"]
egress = "allow"
service = "gmail"
[hosts."feeds.example"]
egress = "allow"
service = "minifuse"

[agents.claude_agent]
agent_id = "ag-20000000000000000000000000000001"
[agents.claude_agent.services.claude]
capability = "inference"
token = "claude-tok"

[agents.slack_reader]
agent_id = "ag-20000000000000000000000000000002"
[agents.slack_reader.services.slack]
capability = "reader"
token = "slack-tok"

[agents.gmail_sender]
agent_id = "ag-20000000000000000000000000000003"
[agents.gmail_sender.services.gmail]
capability = "read_and_send"
token = "gmail-tok"

[agents.minifuse_writer]
agent_id = "ag-20000000000000000000000000000004"
[agents.minifuse_writer.services.minifuse]
capability = "writer"
token = "mf-tok"

[[risk]]
enables = ["message_deleted"]
decision = "deny"

[[risk]]
enables = ["read_and_upload_files"]
decision = "deny"
"#;
        let policy = compiled_policy(
            policy_toml,
            &[
                ("claude.yaml", claude_yaml),
                ("slack.yaml", slack_yaml),
                ("gmail.yaml", gmail_yaml),
                ("minifuse.yaml", minifuse_yaml),
            ],
        );

        // Slack admin & user-admin prefix wildcards and file upload composition rule + [[risk]] deny.
        let slack_admin = prepared(
            &policy,
            &json!({
                "agent": "slack_reader",
                "service": "slack",
                "capability": "reader",
                "method": "POST",
                "path": "/api/admin.users.invite",
                "account": "bot"
            }),
            &[],
        )
        .unwrap();
        assert_eq!(slack_admin["unresolved_conditions"], json!([]));
        assert_eq!(slack_admin["enables"], json!(["workspace_admin_changed"]));

        let slack_user_admin = prepared(
            &policy,
            &json!({
                "agent": "slack_reader",
                "service": "slack",
                "capability": "reader",
                "method": "POST",
                "path": "/api/users.admin.invite",
                "account": "bot"
            }),
            &[],
        )
        .unwrap();
        assert_eq!(slack_user_admin["unresolved_conditions"], json!([]));
        assert_eq!(slack_user_admin["enables"], json!(["user_admin_changed"]));

        let slack_upload = prepared(
            &policy,
            &json!({
                "agent": "slack_reader",
                "service": "slack",
                "capability": "reader",
                "method": "POST",
                "path": "/api/files.upload",
                "account": "bot"
            }),
            &[],
        )
        .unwrap();
        assert_eq!(slack_upload["unresolved_conditions"], json!([]));
        assert_eq!(
            slack_upload["enables"],
            json!(["file_uploaded", "read_and_upload_files"])
        );
        assert_eq!(slack_upload["risk_policy"]["effect"], "deny");

        // Gmail batchDelete under read_and_send triggers message_deleted + read_and_delete_email + [[risk]] deny.
        let gmail_batch_delete = prepared(
            &policy,
            &json!({
                "agent": "gmail_sender",
                "service": "gmail",
                "capability": "read_and_send",
                "method": "POST",
                "path": "/gmail/v1/users/me/messages/batchDelete",
                "account": "owner"
            }),
            &[],
        )
        .unwrap();
        assert_eq!(gmail_batch_delete["unresolved_conditions"], json!([]));
        assert_eq!(
            gmail_batch_delete["enables"],
            json!(["message_deleted", "read_and_delete_email"])
        );
        assert_eq!(gmail_batch_delete["risk_policy"]["effect"], "deny");

        // MiniFuse delete_feed under writer triggers both feed lifecycle rules.
        let mf_delete = prepared(
            &policy,
            &json!({
                "agent": "minifuse_writer",
                "service": "minifuse",
                "capability": "writer",
                "method": "DELETE",
                "path": "/v1/feeds/42",
                "account": "feeds"
            }),
            &[],
        )
        .unwrap();
        assert_eq!(mf_delete["unresolved_conditions"], json!([]));
        assert_eq!(
            mf_delete["enables"],
            json!([
                "feed_deleted",
                "feed_modify_and_delete",
                "feed_replace_or_delete"
            ])
        );

        // Claude prefix-wildcard candidate matches evaluate_feature_flags cleanly.
        let claude_eval = prepared(
            &policy,
            &json!({
                "agent": "claude_agent",
                "service": "claude",
                "capability": "inference",
                "method": "POST",
                "path": "/api/eval/sdk-abc123",
                "account": "sub"
            }),
            &[],
        )
        .unwrap();
        assert_eq!(claude_eval["unresolved_conditions"], json!([]));
        assert_eq!(claude_eval["enables"], json!(["feature_flags_evaluated"]));
    }
}
