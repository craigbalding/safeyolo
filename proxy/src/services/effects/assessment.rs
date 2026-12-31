//! Deterministic evaluation of adopted semantics over host-derived permissions.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value};

use super::*;

pub type ResourceScopes = BTreeMap<String, BTreeMap<String, Scope>>;

/// No observed payload or agent rationale enters this input.
#[derive(Clone, Debug, Serialize)]
pub struct Permission {
    pub id: String,
    pub operation: String,
    pub enforcement: Option<String>,
    pub bindings: Map<String, Value>,
    pub path_arguments: BTreeMap<String, Scope>,
    /// Trusted native authority, including normalized defaults and omission.
    /// A submitted example or rationale must never populate this projection.
    pub native_arguments: BTreeMap<String, Vec<Option<Value>>>,
    pub unresolved: Vec<String>,
    pub proposed: bool,
}

impl Permission {
    pub fn example(id: String, example: &GrantExample) -> Self {
        Self {
            id,
            operation: example.operation.clone(),
            enforcement: example.enforcement.clone(),
            bindings: example.bindings.clone(),
            path_arguments: BTreeMap::new(),
            native_arguments: BTreeMap::new(),
            unresolved: Vec::new(),
            proposed: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    Match,
    NonMatch,
    Unresolved,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScopedEffect {
    pub effect: String,
    pub resource: String,
    pub status: Match,
}

#[derive(Clone, Debug, Serialize)]
pub struct DirectEffects {
    pub permission: Permission,
    pub method: String,
    pub path: String,
    pub coverage: Coverage,
    pub scopes: ResourceScopes,
    pub effects: Vec<ScopedEffect>,
    pub possible_effects: Vec<String>,
    pub excluded_effects: Vec<String>,
    pub unresolved_effects: Vec<String>,
    pub unresolved_conditions: Vec<String>,
    pub persistent_effects: Vec<String>,
    pub execution_authority: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Combination {
    pub status: Match,
    pub scope: BTreeMap<String, Scope>,
    pub contributing_permissions: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleAssessment {
    pub status: Match,
    pub resource: String,
    pub required_effects: Vec<String>,
    pub overlap: Overlap,
    pub consequence: String,
    pub explanation: String,
    pub combinations: Vec<Combination>,
    pub unverified_prerequisites: Vec<String>,
    pub gaps: Vec<String>,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Assessment {
    pub effect_definitions: BTreeMap<String, NamedEffect>,
    pub sources: BTreeMap<String, Source>,
    pub direct: Vec<DirectEffects>,
    pub rules: BTreeMap<String, RuleAssessment>,
    pub unresolved_conditions: Vec<String>,
    pub limitations: Vec<String>,
}

impl Assessment {
    /// Stable authored identifiers for the existing risk policy's `enables`.
    /// Unresolved combinations are reported separately, not asserted as matches.
    pub fn enables(&self) -> Vec<String> {
        self.enables_for(
            &self
                .direct
                .iter()
                .map(|direct| direct.permission.id.clone())
                .collect(),
        )
    }

    /// Only effects and combinations contributed by these permissions affect
    /// their risk decision. Unrelated authority is still reported in `direct`.
    pub fn enables_for(&self, permissions: &BTreeSet<String>) -> Vec<String> {
        self.direct
            .iter()
            .filter(|direct| permissions.contains(&direct.permission.id))
            .flat_map(|direct| direct.possible_effects.iter().cloned())
            .chain(
                self.rules
                    .iter()
                    .filter(|(_, rule)| {
                        rule.combinations.iter().any(|combination| {
                            combination.status == Match::Match
                                && !combination
                                    .contributing_permissions
                                    .is_disjoint(permissions)
                        })
                    })
                    .map(|(id, _)| id.clone()),
            )
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

impl EffectModel {
    pub fn assess(
        &self,
        service: &ServiceDefinition,
        permissions: &[Permission],
    ) -> Result<Assessment, Error> {
        let direct = permissions
            .iter()
            .map(|permission| self.direct(service, permission))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(self.assess_direct(direct))
    }

    /// Native retained-effect observations use the same composition evaluator.
    /// Callers supply host-derived scope; this method grants no authority.
    pub(crate) fn assess_direct(&self, mut direct: Vec<DirectEffects>) -> Assessment {
        direct.sort_by(|a, b| a.permission.id.cmp(&b.permission.id));
        let rules = self
            .rules
            .iter()
            .map(|(id, rule)| (id.clone(), self.assess_rule(rule, &direct)))
            .collect();
        let unresolved_conditions = direct
            .iter()
            .flat_map(|direct| direct.unresolved_conditions.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut limitations = self.gaps.clone();
        limitations.push("This intentionally partial model describes potential authority. No matching rule does not establish safety. Missing annotations remain unknown.".into());
        limitations.push("Upstream state, prior edits, job existence, runner permissions and actual execution are unverified. Expired or revoked modification access does not prove that prior edits were undone. Effects can persist after access ends; access expiry does not cancel an admitted operation.".into());
        Assessment {
            effect_definitions: self.effects.clone(),
            sources: self.sources.clone(),
            direct,
            rules,
            unresolved_conditions,
            limitations,
        }
    }

    fn direct(
        &self,
        service: &ServiceDefinition,
        permission: &Permission,
    ) -> Result<DirectEffects, Error> {
        let operation = reference(
            &self.operations,
            &permission.operation,
            "assessment operation",
        )?;
        let example = GrantExample {
            operation: permission.operation.clone(),
            enforcement: permission.enforcement.clone(),
            bindings: permission.bindings.clone(),
            observed_arguments: Map::new(),
        };
        let mut scopes = self.grant_scopes(service, &example)?;
        for (resource, identity) in &operation.resources {
            for (key, source) in identity {
                if let Identity::Argument { argument } = source
                    && let Some(scope) = permission.path_arguments.get(argument)
                {
                    scopes
                        .get_mut(resource)
                        .unwrap()
                        .insert(key.clone(), scope.clone());
                }
            }
        }
        let contract = permission
            .enforcement
            .as_ref()
            .map(|name| self.contract_operation(service, &self.enforcement[name]))
            .transpose()?;
        let mut result = DirectEffects {
            permission: permission.clone(),
            method: operation.method.clone(),
            path: operation.path.clone(),
            coverage: operation.coverage,
            scopes,
            effects: Vec::new(),
            possible_effects: Vec::new(),
            excluded_effects: Vec::new(),
            unresolved_effects: Vec::new(),
            unresolved_conditions: operation.gaps.clone(),
            persistent_effects: Vec::new(),
            execution_authority: operation.execution_authority.clone(),
        };
        result
            .unresolved_conditions
            .extend(permission.unresolved.clone());
        for scope in result.scopes.values().flat_map(|keys| keys.values()) {
            if let Scope::Unresolved { reason } = scope {
                result.unresolved_conditions.push(reason.clone());
            }
        }
        for effect in &operation.effects {
            let condition = possible(
                operation,
                contract,
                &permission.bindings,
                &permission.path_arguments,
                &permission.native_arguments,
                &effect.when,
            );
            let state = if !permission.unresolved.is_empty() && condition != Match::NonMatch {
                Match::Unresolved
            } else {
                condition
            };
            result.effects.push(ScopedEffect {
                effect: effect.effect.clone(),
                resource: effect.resource.clone(),
                status: state,
            });
            match state {
                Match::Match => result.possible_effects.push(effect.effect.clone()),
                Match::NonMatch => result.excluded_effects.push(effect.effect.clone()),
                Match::Unresolved => {
                    result.unresolved_effects.push(effect.effect.clone());
                    result.unresolved_conditions.push(format!(
                        "{}: condition for {} is unresolved",
                        permission.id, effect.effect
                    ));
                }
            }
            if state != Match::NonMatch && self.effects[&effect.effect].persists_after_access {
                result.persistent_effects.push(effect.effect.clone());
            }
        }
        Ok(result)
    }

    fn assess_rule(&self, rule: &Rule, direct: &[DirectEffects]) -> RuleAssessment {
        let RuleExpression::AllEffectsSameScope { resource, effects } = &rule.when;
        let choices: Vec<Vec<(&DirectEffects, bool)>> = effects
            .iter()
            .map(|effect| {
                direct
                    .iter()
                    .filter_map(|direct| {
                        let annotations: Vec<_> = direct
                            .effects
                            .iter()
                            .filter(|item| &item.effect == effect && &item.resource == resource)
                            .collect();
                        if annotations.iter().any(|item| item.status == Match::Match) {
                            Some((direct, false))
                        } else if annotations
                            .iter()
                            .any(|item| item.status == Match::Unresolved)
                        {
                            Some((direct, true))
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .collect();
        let mut combinations = Combinations {
            values: Vec::new(),
            remaining_work: 50_000,
        };
        combine(
            &choices,
            resource,
            0,
            BTreeMap::new(),
            BTreeSet::new(),
            false,
            &mut combinations,
        );
        let remaining_work = combinations.remaining_work;
        let combinations = combinations.values;
        let matched = combinations.iter().any(|item| item.status == Match::Match);
        let unresolved = remaining_work == 0
            || combinations
                .iter()
                .any(|item| item.status == Match::Unresolved)
            || (!matched
                && direct
                    .iter()
                    .any(|direct| direct.coverage == Coverage::Uncharacterised));
        let status = if matched {
            Match::Match
        } else if unresolved {
            Match::Unresolved
        } else {
            Match::NonMatch
        };
        let overlap = if matched {
            Overlap::Same
        } else if unresolved {
            Overlap::Unresolved
        } else if choices.iter().any(Vec::is_empty) {
            Overlap::Excluded
        } else {
            Overlap::Disjoint
        };
        RuleAssessment {
            status,
            resource: resource.clone(),
            required_effects: effects.clone(),
            overlap,
            consequence: rule.consequence.clone(),
            explanation: rule.explanation.clone(),
            combinations,
            unverified_prerequisites: rule.prerequisites.clone(),
            gaps: if remaining_work == 0 {
                let mut gaps = rule.gaps.clone();
                gaps.push(
                    "Composition work budget reached; further combinations are unknown.".into(),
                );
                gaps
            } else {
                rule.gaps.clone()
            },
            evidence: rule.evidence.clone(),
        }
    }

    /// Authoring examples are observations only. They never narrow `assess`.
    pub fn observed_effects(&self, example: &GrantExample) -> Vec<String> {
        let operation = &self.operations[&example.operation];
        operation
            .effects
            .iter()
            .filter(|effect| match &effect.when {
                Condition::Always => true,
                Condition::Present { argument } => {
                    example.observed_arguments.contains_key(argument)
                }
                Condition::Equals { argument, value } => {
                    example.observed_arguments.get(argument).or_else(|| {
                        match &operation.arguments[argument].omission {
                            Omission::Default { value } => Some(value),
                            _ => None,
                        }
                    }) == Some(value)
                }
            })
            .map(|effect| effect.effect.clone())
            .collect()
    }
}

fn possible(
    operation: &Operation,
    contract: Option<&ContractOperation>,
    bindings: &Map<String, Value>,
    path_arguments: &BTreeMap<String, Scope>,
    native_arguments: &BTreeMap<String, Vec<Option<Value>>>,
    condition: &Condition,
) -> Match {
    let (argument, expected) = match condition {
        Condition::Always => return Match::Match,
        Condition::Present { argument } => (argument, None),
        Condition::Equals { argument, value } => (argument, Some(value)),
    };
    let reference = argument;
    if let Some(choices) = native_arguments.get(reference) {
        return if choices.iter().any(|choice| {
            choice
                .as_ref()
                .is_some_and(|value| expected.is_none_or(|expected| value == expected))
        }) {
            Match::Match
        } else {
            Match::NonMatch
        };
    }
    let argument = &operation.arguments[argument];
    if argument.location == Location::Path {
        let Some(expected) = expected else {
            return Match::Match;
        };
        let value = expected.as_str().map(|value| Scope::Known {
            value: value.into(),
        });
        let scope = path_arguments
            .get(reference)
            .cloned()
            .or_else(|| {
                contract
                    .and_then(|op| op.request.path_params.get(&argument.field))
                    .and_then(|check| bindings.get(&check.equals_var))
                    .and_then(Value::as_str)
                    .map(|value| Scope::Known {
                        value: value.into(),
                    })
            })
            .unwrap_or(Scope::Unrestricted);
        return match value.and_then(|value| intersect(&scope, &value)) {
            None => Match::NonMatch,
            Some(Scope::Unresolved { .. }) => Match::Unresolved,
            _ => Match::Match,
        };
    }
    let constraints = contract
        .filter(|op| {
            argument.location != Location::Body
                || (["POST", "PUT", "PATCH"].contains(&op.request.method.as_str())
                    && op.request.transport.as_ref().is_none_or(|transport| {
                        transport.body_format != crate::contracts::BodyFormat::Opaque
                    }))
        })
        .map(|op| match argument.location {
            Location::Query => &op.request.query,
            Location::Body => &op.request.body,
            Location::Path => &op.request.query, // Path presence is handled below.
        });
    let supplied = if argument.location == Location::Path {
        true
    } else if argument.location == Location::Body
        && contract.is_some_and(|op| {
            op.request
                .transport
                .as_ref()
                .is_some_and(|transport| transport.require_no_body)
        })
    {
        false
    } else {
        constraints.is_none_or(|constraints| {
            !constraints.deny_unknown
                || constraints.allow.contains_key(&argument.field)
                || (argument.location == Location::Query && constraints.values.is_some())
        })
    };
    let supplied_matches = supplied
        && expected.is_none_or(|expected| {
            let check = constraints.and_then(|constraints| {
                constraints.allow.get(&argument.field).or_else(|| {
                    (argument.location == Location::Query)
                        .then_some(constraints.values.as_deref())
                        .flatten()
                })
            });
            check.is_none_or(|check| {
                if expected.is_null() && check.nullable {
                    return true;
                }
                if !check.equals_var.is_empty() && bindings.get(&check.equals_var) != Some(expected)
                {
                    return false;
                }
                if check.integer_range.len() == 2
                    && !expected.as_i64().is_some_and(|value| {
                        value >= check.integer_range[0] && value <= check.integer_range[1]
                    })
                {
                    return false;
                }
                if !check.choices.is_empty() && !check.choices.contains(expected) {
                    return false;
                }
                if !check.kind.is_empty() && !matches_constraint_type(&check.kind, expected) {
                    return false;
                }
                true
            })
        });
    if supplied_matches {
        return Match::Match;
    }
    if let Some(expected) = expected {
        match &argument.omission {
            Omission::Default { value } if value == expected => return Match::Match,
            Omission::Unresolved { .. } => return Match::Unresolved,
            _ => (),
        }
    }
    Match::NonMatch
}

fn matches_constraint_type(kind: &str, value: &Value) -> bool {
    match kind {
        "string" => value.is_string(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string_or_array" => {
            value.is_string()
                || value
                    .as_array()
                    .is_some_and(|items| items.iter().all(Value::is_string))
        }
        _ => true,
    }
}

/// Intersection of possible identities. Broad known authority includes a
/// concrete job; an unresolved upstream identity never becomes that job.
pub(crate) fn intersect(a: &Scope, b: &Scope) -> Option<Scope> {
    match (a, b) {
        (Scope::Values { values }, other) | (other, Scope::Values { values }) => {
            if let Scope::Unresolved { reason } = other {
                return Some(Scope::Unresolved {
                    reason: reason.clone(),
                });
            }
            let remaining: BTreeSet<_> = values
                .iter()
                .filter(|value| match other {
                    Scope::Known { value: known } => *value == known,
                    Scope::Values { values } => values.contains(*value),
                    Scope::Except { values } => !values.contains(*value),
                    _ => true,
                })
                .cloned()
                .collect();
            match remaining.len() {
                0 => None,
                1 => Some(Scope::Known {
                    value: remaining.into_iter().next().unwrap(),
                }),
                _ => Some(Scope::Values { values: remaining }),
            }
        }
        (Scope::Known { value: a }, Scope::Known { value: b }) if a != b => None,
        (Scope::Except { values }, Scope::Known { value })
        | (Scope::Known { value }, Scope::Except { values })
            if values.contains(value) =>
        {
            None
        }
        (Scope::Unresolved { reason }, _) | (_, Scope::Unresolved { reason }) => {
            Some(Scope::Unresolved {
                reason: reason.clone(),
            })
        }
        (Scope::Known { value }, _) | (_, Scope::Known { value }) => Some(Scope::Known {
            value: value.clone(),
        }),
        (Scope::Except { values: a }, Scope::Except { values: b }) => Some(Scope::Except {
            values: a.union(b).cloned().collect(),
        }),
        (Scope::Except { values }, _) | (_, Scope::Except { values }) => Some(Scope::Except {
            values: values.clone(),
        }),
        _ => Some(Scope::Unrestricted),
    }
}

struct Combinations {
    values: Vec<Combination>,
    remaining_work: usize,
}

fn combine(
    choices: &[Vec<(&DirectEffects, bool)>],
    resource: &str,
    index: usize,
    scope: BTreeMap<String, Scope>,
    permissions: BTreeSet<String>,
    unresolved: bool,
    output: &mut Combinations,
) {
    if output.remaining_work == 0 {
        return;
    }
    output.remaining_work -= 1;
    if index == choices.len() {
        output.values.push(Combination {
            status: if unresolved {
                Match::Unresolved
            } else {
                Match::Match
            },
            scope,
            contributing_permissions: permissions,
        });
        return;
    }
    for (direct, unknown) in &choices[index] {
        if output.remaining_work == 0 {
            break;
        }
        output.remaining_work -= 1;
        let mut next = scope.clone();
        let mut disjoint = false;
        for (key, value) in &direct.scopes[resource] {
            match next
                .get(key)
                .map_or_else(|| Some(value.clone()), |prior| intersect(prior, value))
            {
                Some(value) => {
                    next.insert(key.clone(), value);
                }
                None => {
                    disjoint = true;
                    break;
                }
            }
        }
        if disjoint {
            continue;
        }
        let unresolved = unresolved
            || *unknown
            || next
                .values()
                .any(|scope| matches!(scope, Scope::Unresolved { .. }));
        let mut permissions = permissions.clone();
        permissions.insert(direct.permission.id.clone());
        combine(
            choices,
            resource,
            index + 1,
            next,
            permissions,
            unresolved,
            output,
        );
    }
}
