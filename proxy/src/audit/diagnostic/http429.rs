//! Explain a prepared 429 using only scoped, projected facts and shipped guidance.
use serde_json::{Value, json};
use std::sync::LazyLock;

static RULES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("http429.json")).expect("shipped HTTP 429 rules")
});

fn local(decision: &Value) -> Value {
    let source = decision["source"].as_str().unwrap_or_default();
    let Some(guard) = RULES["guards"].get(source) else {
        return RULES["conflict"].clone();
    };
    let (kind, scope) = (&decision["budget_kind"], &decision["budget_scope"]);
    let mut result = if kind.is_null() || scope.is_null() {
        RULES["missing_budget"].clone()
    } else {
        let budget = &RULES["budgets"][kind.as_str().unwrap_or_default()]
            [scope.as_str().unwrap_or_default()];
        if budget.is_null()
            || !guard["kinds"]
                .as_array()
                .is_some_and(|kinds| kinds.contains(kind))
        {
            return RULES["conflict"].clone();
        }
        json!({"id":guard["id"], "budget_kind":kind, "budget_scope":scope,
            "conclusion":budget["conclusion"], "next":budget["next"]})
    };
    result["guard"] = guard["guard"].clone();
    result["conclusion"] = json!(format!(
        "{} {}",
        guard["conclusion"].as_str().unwrap(),
        result["conclusion"].as_str().unwrap()
    ));
    result
}

fn classify(flow: &Value, rows: &[&Value]) -> Value {
    let mut seen_flow = false;
    let mut budget = None;
    let mut progress = false;
    for &row in rows {
        match (row["source"].as_str(), row["finding"].as_str()) {
            (Some("traffic.flow"), _) => {
                if seen_flow
                    || !row["decision"].is_null()
                    || !row["stage"].is_null()
                    || !row["category"].is_null()
                {
                    return RULES["conflict"].clone();
                }
                seen_flow = true;
            }
            (Some("traffic.response_progress"), Some("progress")) => progress = true,
            (_, Some("budget")) if budget.is_none() && row["decision"] == "budget_exceeded" => {
                budget = Some(row);
            }
            _ => return RULES["conflict"].clone(),
        }
    }
    let Some(upstream) = flow.get("upstream_status") else {
        return RULES["unresolved"].clone();
    };
    if flow["finding"] == "upstream" && upstream.as_u64() == Some(429) && budget.is_none() {
        return RULES["upstream"].clone();
    }
    if flow["finding"] == "prepared" && upstream.is_null() && !progress {
        return budget.map_or_else(|| RULES["unresolved"].clone(), local);
    }
    RULES["conflict"].clone()
}

/// The caller groups one request and flags contradictory auxiliary records.
pub(super) fn evaluate(rows: &[&Value]) -> Option<Value> {
    let flow = rows
        .iter()
        .copied()
        .find(|row| row["source"] == "traffic.flow" && row["prepared_status"] == 429)?;
    let mut result = classify(flow, rows);
    result["service_recovery"] = json!(false);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared() -> Value {
        json!({"source":"traffic.flow","finding":"prepared","prepared_status":429,"upstream_status":null})
    }

    fn budget(guard: &str, kind: &str, scope: &str) -> Value {
        json!({"source":format!("security.{guard}_guard"),"finding":"budget",
               "decision":"budget_exceeded","budget_kind":kind,"budget_scope":scope})
    }

    #[test]
    fn guard_and_charged_budget_are_separate_facts() {
        let network: &[&str] = &["global", "destination", "destination_port"];
        for (guard, kind, scopes) in [
            ("network", "network_request", network),
            ("network", "network_connect", network),
            ("credential", "network_request", network),
            (
                "credential",
                "credential_use",
                &["destination_credential_type"],
            ),
        ] {
            for &scope in scopes {
                let result = evaluate(&[&budget(guard, kind, scope), &prepared()]).unwrap();
                assert_eq!(result["id"], format!("{guard}.budget"));
                assert_eq!(result["guard"], format!("{guard}_guard"));
                assert_eq!(result["budget_kind"], kind);
                assert_eq!(result["budget_scope"], scope);
                assert_eq!(result["service_recovery"], false);
                assert!(!result["next"].as_str().unwrap().is_empty());
                assert!(
                    result["conclusion"]
                        .as_str()
                        .unwrap()
                        .contains(&format!("{guard} guard"))
                );
            }
        }
    }

    #[test]
    fn missing_evidence_never_names_a_quota() {
        let flow = prepared();
        let mut old = budget("credential", "network_request", "global");
        old.as_object_mut().unwrap().remove("budget_scope");
        assert_eq!(evaluate(&[&flow]).unwrap()["id"], "unresolved.429");
        let result = evaluate(&[&flow, &old]).unwrap();
        assert_eq!(result["id"], "unresolved.429");
        assert_eq!(result["guard"], "credential_guard");
        assert!(result.get("budget_kind").is_none());
        let mut incomplete = flow;
        incomplete
            .as_object_mut()
            .unwrap()
            .remove("upstream_status");
        assert_eq!(
            evaluate(&[&incomplete, &budget("network", "network_request", "global")]).unwrap()["id"],
            "unresolved.429"
        );
        incomplete["prepared_status"] = json!(428);
        assert!(evaluate(&[&incomplete, &old]).is_none());
    }

    #[test]
    fn repeated_or_contradictory_evidence_cannot_select_a_rule() {
        let flow = prepared();
        let local = budget("network", "network_request", "global");
        let upstream = json!({"source":"traffic.flow","finding":"upstream","prepared_status":429,"upstream_status":429});
        let progress = json!({"source":"traffic.response_progress","finding":"progress"});
        let mut failure = upstream.clone();
        failure["finding"] = json!("failure");
        let mut denied = local.clone();
        denied["decision"] = json!("deny");
        assert_eq!(
            evaluate(&[&progress, &upstream]).unwrap()["id"],
            "upstream.429"
        );
        for rows in [
            vec![&failure],
            vec![&flow, &denied],
            vec![&flow, &flow, &local],
            vec![&flow, &local, &local],
            vec![&flow, &local, &progress],
            vec![&upstream, &local],
            vec![&upstream, &json!({"finding":"conflict"})],
            vec![
                &flow,
                &budget("network", "credential_use", "destination_credential_type"),
            ],
            vec![&flow, &budget("credential", "credential_use", "global")],
        ] {
            let result = evaluate(&rows).unwrap();
            assert_eq!(result["id"], "conflict.429");
            assert_eq!(result["service_recovery"], false);
        }
    }
}
