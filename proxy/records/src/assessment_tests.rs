use super::{assessment::*, *};

fn reference(id: &str) -> RecordRef {
    RecordRef {
        owner: "planning".into(),
        set: digest(b"fixture"),
        id: id.into(),
    }
}
fn profile() -> Profile {
    serde_json::from_value(json!({"rules":{"answer":{"rule":"answer honestly","accepted":["met","not_met","unverified"],"require_support":false}}})).unwrap()
}
fn assessment() -> Assessment {
    serde_json::from_value(json!({"context":reference("intent"),"profile":reference("profile"),"criteria":[{"id":"answer","disposition":"unverified","rule":"answer honestly","rationale":"The sources conflict","missing":["A decisive observation"]}],"review":{"disposition":"complete"}})).unwrap()
}
fn evaluate_with(
    profile: &Profile,
    assessment: &Assessment,
    resolve: impl FnMut(&RecordRef) -> Result<Option<Resolved>, Error>,
) -> Evaluation {
    evaluate(
        &reference("intent"),
        &reference("profile"),
        &["answer".into()],
        &[reference("source")],
        profile,
        &reference("assessment"),
        assessment,
        100,
        resolve,
        |_, _| Ok("current"),
    )
    .unwrap()
}
fn codes(result: &Evaluation) -> Vec<&str> {
    result.findings.iter().map(|f| f.code.as_str()).collect()
}

#[test]
fn coverage_outcome_and_selected_delivery_rules_stay_distinct() {
    let profile = profile();
    let mut assessment = assessment();
    let result = evaluate_with(&profile, &assessment, |_| Ok(None));
    assert!(result.accounted && result.eligible);
    assert_eq!(result.criteria[0].disposition, Disposition::Unverified);
    for disposition in [Disposition::Met, Disposition::NotMet] {
        assessment.criteria[0].disposition = disposition;
        assert!(evaluate_with(&profile, &assessment, |_| Ok(None)).eligible);
    }
    assessment.criteria.clear();
    let result = evaluate_with(&profile, &assessment, |_| Ok(None));
    assert!(!result.accounted && !result.eligible);
    assessment = self::assessment();
    assessment.criteria[0].disposition = Disposition::NotApplicable;
    assert!(
        codes(&evaluate_with(&profile, &assessment, |_| Ok(None)))
            .contains(&"unsupported_not_applicable")
    );
    assessment.profile = reference("weaker-profile");
    assert!(
        codes(&evaluate_with(&profile, &assessment, |_| Ok(None)))
            .contains(&"selected_contract_mismatch")
    );
    assert!(
        profile
            .validate(&["answer".into(), "omitted".into()])
            .is_err()
    );
}

#[test]
fn selected_contribution_rules_detect_overlap_mismatch_cycles_and_gaps() {
    let mut profile = profile();
    let rule = profile.rules.get_mut("answer").unwrap();
    rule.contributions = vec!["cost".into(), "capacity".into()];
    rule.dimensions.insert("date".into(), json!("Tuesday"));
    rule.disjoint = true;
    let mut assessment = assessment();
    assessment.contributions = serde_json::from_value(json!([
        {"id":"cost","criterion":"answer","output":{"room_id":"room","work_id":"one","target_generation":1,"target_ref":"artifact:one"},"rationale":"Cost contribution","dimensions":{"date":"Wednesday"},"portions":["same"],"depends_on":["capacity"]},
        {"id":"capacity","criterion":"answer","output":{"room_id":"room","work_id":"two","target_generation":1,"target_ref":"artifact:two"},"rationale":"Capacity contribution","dimensions":{"date":"Tuesday"},"portions":["same"],"depends_on":["cost","missing"]}
    ])).unwrap();
    let result = evaluate_with(&profile, &assessment, |_| Ok(None));
    for code in [
        "overlapping_contribution",
        "incompatible_contribution",
        "circular_contribution",
        "missing_contribution_dependency",
    ] {
        assert!(codes(&result).contains(&code));
    }
    assessment.contributions.pop();
    assert!(
        codes(&evaluate_with(&profile, &assessment, |_| Ok(None)))
            .contains(&"missing_contribution")
    );
}

#[test]
fn reliance_keeps_assumption_and_freshness_is_local_to_the_use() {
    let mut profile = profile();
    profile.premises = vec![RecordLink::Exact(reference("premise"))];
    profile.require_consequences = true;
    profile.require_resolution = true;
    profile.require_proceed_decision = true;
    let statement = json!({"text":"Capacity may be sufficient","basis_kind":"assumed","material":true,
        "consequences":"A larger venue may be needed","resolution_condition":"Measure capacity",
        "proceed_decision":reference("decision"),"dependencies":[{"reference":reference("source"),"part":"/text","mode":"freshness_bound","expires_at_ms":99,"selection":reference("source")}]});
    let resolve = |reference: &RecordRef| {
        Ok(Some(Resolved {
            record_type: if reference.id == "decision" {
                "safeyolo.decision/v1"
            } else {
                "safeyolo.claim/v1"
            }
            .into(),
            data: if reference.id == "premise" {
                statement.clone()
            } else {
                json!({"text":"Retained observation"})
            },
            reference_index_complete: true,
            edges: vec![],
            submitters: vec![Principal {
                kind: "agent".into(),
                id: "collector".into(),
            }],
            superseded: false,
        }))
    };
    let result = evaluate_with(&profile, &assessment(), resolve);
    assert!(!result.eligible);
    assert!(codes(&result).contains(&"expired_basis"));
    assert_eq!(result.premises[0]["basis_kind"], "assumed");
    assert_eq!(result.source_update_coverage, "unknown");
    let mut historical = statement;
    historical["dependencies"][0]["mode"] = json!("historical");
    historical["dependencies"][0]["selection"] = Value::Null;
    let result = evaluate_with(&profile, &assessment(), |reference| {
        Ok(Some(Resolved {
            record_type: if reference.id == "decision" {
                "safeyolo.decision/v1"
            } else {
                "safeyolo.claim/v1"
            }
            .into(),
            data: if reference.id == "premise" {
                historical.clone()
            } else {
                json!({"text":"Historical observation"})
            },
            reference_index_complete: true,
            edges: vec![],
            submitters: vec![Principal {
                kind: "agent".into(),
                id: "collector".into(),
            }],
            superseded: true,
        }))
    });
    assert!(result.eligible);
    assert!(!codes(&result).contains(&"potentially_superseded"));
}

#[test]
fn material_requirements_do_not_depend_on_the_asserted_basis_label() {
    let mut profile = profile();
    profile.premises = vec![RecordLink::Exact(reference("premise"))];
    profile.require_consequences = true;
    profile.require_resolution = true;
    profile.require_proceed_decision = true;
    for basis in [
        json!("observed"),
        json!("reported"),
        json!("inferred"),
        Value::Null,
    ] {
        let result = evaluate_with(&profile, &assessment(), |_| {
            Ok(Some(Resolved {
                record_type: "safeyolo.claim/v1".into(),
                data: json!({"text":"A material premise","basis_kind":basis,"material":true}),
                reference_index_complete: true,
                edges: vec![],
                submitters: vec![],
                superseded: false,
            }))
        });
        for code in [
            "missing_consequences",
            "missing_resolution_condition",
            "missing_proceed_decision",
        ] {
            assert!(codes(&result).contains(&code));
        }
        assert_eq!(result.premises[0]["basis_kind"], basis);
    }
}

#[test]
fn bounded_review_and_unknown_reference_coverage_cannot_approve() {
    let mut profile = profile();
    profile.max_records = 1;
    profile.premises = vec![
        RecordLink::Exact(reference("one")),
        RecordLink::Exact(reference("two")),
    ];
    let mut assessment = assessment();
    assessment.review.budget_exhausted = true;
    assessment.review.suggestions = vec!["Optional style improvement".into()];
    let result = evaluate_with(&profile, &assessment, |_| {
        Ok(Some(Resolved {
            record_type: "example.opaque/v1".into(),
            data: json!({}),
            reference_index_complete: false,
            edges: vec![],
            submitters: vec![],
            superseded: false,
        }))
    });
    for code in [
        "review_unresolved",
        "incomplete_reference_schema",
        "record_budget_exhausted",
    ] {
        assert!(codes(&result).contains(&code));
    }
    assert!(!result.eligible);
    profile.premises.clear();
    assessment.review.budget_exhausted = false;
    assert!(evaluate_with(&profile, &assessment, |_| Ok(None)).eligible);
}

#[test]
fn declared_domain_closure_preserves_optional_links_cycles_and_budgets() {
    for (relation, target, budget, expected) in [
        ("basis", Value::Null, 50, None),
        (
            "basis",
            json!(reference("missing")),
            50,
            Some("unavailable_basis"),
        ),
        (
            "depends_on",
            json!({"local":"root"}),
            50,
            Some("circular_basis"),
        ),
        (
            "source",
            json!({"local":"leaf"}),
            1,
            Some("record_budget_exhausted"),
        ),
        ("basis", json!({"local":"leaf"}), 50, None),
        ("used_by", json!(reference("missing")), 50, None),
        ("supersedes", json!(reference("missing")), 50, None),
    ] {
        let conn = super::tests::db();
        let bytes = json!({"schema":"safeyolo.record-set/v1",
            "reference_schemas":{"venue.analysis/v1":[{"pointer":"/a","relation":relation}],
                "venue.source/v1":[]},
            "records":[{"id":"root","type":"venue.analysis/v1","data":{"a":target}},
                {"id":"leaf","type":"venue.source/v1","data":{}}]})
        .to_string()
        .into_bytes();
        super::tests::retain(&conn, "planning", &bytes, "domain-closure");
        let root = super::tests::reference("planning", &bytes, "root");
        let mut profile = profile();
        profile.premises = vec![RecordLink::Exact(root)];
        profile.max_records = budget;
        let view = super::tests::view(&["planning"]);
        let result = evaluate_with(&profile, &assessment(), |reference| {
            match Store::new(&conn).assessment_record(&view, reference) {
                Ok(record) => Ok(Some(record)),
                Err(Error(404, _)) => Ok(None),
                Err(error) => Err(error),
            }
        });
        assert_eq!(
            result.eligible,
            expected.is_none(),
            "{relation}: {:?}",
            codes(&result)
        );
        if let Some(code) = expected {
            assert!(codes(&result).contains(&code), "{relation}");
        }
    }
}

#[test]
fn selective_affected_lookup_uses_the_custody_index_and_stable_pages() {
    let conn = super::tests::db();
    let source = super::tests::bytes(json!([super::tests::observation("source")]));
    super::tests::retain(&conn, "planning", &source, "source");
    let reference = super::tests::reference("planning", &source, "source");
    let data = super::tests::bytes(json!([
        {"id":"cost","type":"safeyolo.claim/v1","data":{"text":"Cost use","dependencies":[{"reference":reference,"part":"/cost"}]}},
        {"id":"capacity","type":"safeyolo.claim/v1","data":{"text":"Capacity use","dependencies":[{"reference":reference,"part":"/capacity"}]}}
    ]));
    super::tests::retain(&conn, "planning", &data, "uses");
    let view = super::tests::view(&["planning"]);
    let mut query = Query {
        kind: "affected".into(),
        reference: Some(reference),
        changed_parts: vec!["/cost/value".into()],
        limit: 1,
        ..Default::default()
    };
    let mut found = Vec::new();
    loop {
        let page = Store::new(&conn).query(&view, "planning", &query).unwrap();
        found.extend(page["items"].as_array().unwrap().iter().cloned());
        let Some(next) = page["next_after"].as_str() else {
            break;
        };
        query.after = next.into();
    }
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["source"]["id"], "cost");
    assert_eq!(found[0]["applicability"], "potentially_affected");
    assert!(!parts_overlap("/costing", "/cost"));
    assert!(parts_overlap("/cost/a~1b", "/cost"));
}
