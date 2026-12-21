use super::*;

fn record_set(outcome: &str) -> Value {
    json!({"schema":"safeyolo.record-set/v1","records":[{
        "id":"intent","type":"safeyolo.work-context/v1","data":{
            "outcome":outcome,"criteria":[{"id":"availability","requirement":"Assess availability for the selected date"}],
            "constraints":["Use the selected room"],"profile":{"local":"review"},"inputs":[]
        }
    }, {"id":"review","type":"planning.review-profile/v1","data":{"depth":"Assess material availability observations"}}]})
}

fn record(set: &Value) -> Value {
    json!(context::Input::from_bytes(
        "planning".into(),
        "intent".into(),
        set.to_string().as_bytes()
    ))
}

fn select_context(work: &Value, context: Value) -> Value {
    let mut value = input(work, "select_context");
    value["expected_context_generation"] = work["context_generation"].clone();
    value["context"] = context;
    value["reason"] = json!("Select the agreed current request");
    value
}

fn publication(work: &Value) -> Value {
    let mut value = input(work, "publish_output");
    value["expected_target_generation"] = work["target_generation"].clone();
    value["target_ref"] = json!("artifact:retained-booking-assessment");
    value["execution_outcome"] = json!("succeeded");
    value["summary"] = json!("Retained assessment reconciled against selected context");
    value
}

fn publish_context(conn: &mut Connection, work: &Value, op: &str) -> Value {
    let mut value = publication(work);
    value["expected_context_generation"] = work["context_generation"].clone();
    submit(conn, Actor::Agent("alice"), value, op).unwrap()["work"].clone()
}

#[test]
fn context_authority_exact_bytes_replay_and_clear_survive_reopen() {
    let (root, mut conn, work) = fixture_output();
    let selection = select_context(&work, record(&record_set("Assess the booking")));
    let before = counts(&conn);
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("alice"),
            selection.clone(),
            "worker-select"
        )
        .unwrap_err()
        .0,
        403
    );
    assert_eq!(counts(&conn), before);
    let saved = submit(
        &mut conn,
        Actor::Agent("carol"),
        selection.clone(),
        "select",
    )
    .unwrap();
    let work = &saved["work"];
    assert_eq!(work["context_generation"], 1);
    assert_eq!(work["selected_context"]["author"], principal("carol"));
    assert_eq!(work["state"], "claimed");
    assert_eq!(work["claim_generation"], 1);
    assert_eq!(work["external_ref"], Value::Null);
    drop(conn);
    let mut conn = db(&root);
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("carol"),
            selection.clone(),
            "select"
        )
        .unwrap(),
        saved
    );
    let mut changed = selection;
    changed["reason"] = json!("A different operation");
    assert_eq!(
        submit(&mut conn, Actor::Agent("carol"), changed, "select")
            .unwrap_err()
            .0,
        409
    );
    let cleared = submit(
        &mut conn,
        Actor::Agent("carol"),
        select_context(work, Value::Null),
        "clear",
    )
    .unwrap()["work"]
        .clone();
    assert_eq!(cleared["context_generation"], 2);
    assert!(cleared["selected_context"]["record"].is_null());
    assert_eq!(cleared["selected_context"]["author"], principal("carol"));
    assert_eq!(
        cleared["selected_context"]["reason"],
        "Select the agreed current request"
    );
    assert_eq!(
        read_at_version(
            &mut conn,
            "owned",
            Actor::Agent("carol"),
            work["work_id"].as_str().unwrap(),
            work["version"].as_i64().unwrap()
        )
        .unwrap()["selected_context"]["record"],
        work["selected_context"]["record"]
    );
    let mut omitted = select_context(&cleared, Value::Null);
    omitted.as_object_mut().unwrap().remove("context");
    assert!(serde_json::from_value::<Mutation>(omitted).is_err());
}

#[test]
fn selected_context_fences_publication_completion_and_current_acceptance() {
    let (_root, mut conn, work) = fixture_output();
    let check = request(&mut conn, &work, "review");
    let work = submit(
        &mut conn,
        Actor::Agent("carol"),
        requirements(&work, std::slice::from_ref(&check), &[]),
        "require",
    )
    .unwrap()["work"]
        .clone();
    answer(&mut conn, &check, "approve", "answer");
    let work = submit(
        &mut conn,
        Actor::Agent("bob"),
        decide(&work, "approve"),
        "accept",
    )
    .unwrap()["work"]
        .clone();
    assert_eq!(
        current_work(&mut conn, &work)["acceptance_status"]["state"],
        "accepted"
    );
    let old = work.clone();
    let work = submit(
        &mut conn,
        Actor::Agent("carol"),
        select_context(&work, record(&record_set("Assess the amended booking"))),
        "amend",
    )
    .unwrap()["work"]
        .clone();
    let current = current_work(&mut conn, &work);
    assert_eq!(current["acceptance_status"]["state"], "pending");
    assert_eq!(current["acceptance_status"]["reason"], "context_changed");
    assert_eq!(
        current["acceptance_status"]["decisions"][0]["stale_reason"],
        "context_changed"
    );
    assert_eq!(
        current["acceptance_status"]["obligations"][0]["status"],
        "stale_context"
    );
    assert_eq!(current["acceptance_status"]["context"]["generation"], 1);
    assert_eq!(
        current_work(&mut conn, &check)["review_status"]["subject_current"],
        false
    );
    let mut stale = publication(&old);
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("alice"),
            stale.clone(),
            "old-version"
        )
        .unwrap_err()
        .0,
        409
    );
    stale["expected_version"] = work["version"].clone();
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("alice"),
            stale.clone(),
            "omitted-context"
        )
        .unwrap_err()
        .0,
        409
    );
    stale["expected_context_generation"] = json!(0);
    assert_eq!(
        submit(&mut conn, Actor::Agent("alice"), stale, "old-context")
            .unwrap_err()
            .0,
        409
    );
    let mut decision = decide(&work, "approve");
    decision["expected_context_generation"] = json!(1);
    assert_eq!(
        submit(&mut conn, Actor::Agent("bob"), decision, "old-output")
            .unwrap_err()
            .0,
        409
    );
    let work = publish_context(&mut conn, &work, "reconciled-output");
    assert_eq!(work["output"]["context"]["generation"], 1);
    assert_eq!(
        current_work(&mut conn, &work)["acceptance_status"]["state"],
        "pending"
    );
    let check = request(&mut conn, &work, "current-review");
    assert_eq!(
        check["check"]["subject"]["context"],
        work["output"]["context"]
    );
    let work = submit(
        &mut conn,
        Actor::Agent("carol"),
        requirements(&work, std::slice::from_ref(&check), &[]),
        "current-requirements",
    )
    .unwrap()["work"]
        .clone();
    let mut decision = decide(&work, "approve");
    decision["expected_context_generation"] = json!(1);
    decision["summary"] = json!("Producer says the missing criterion is not applicable");
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("bob"),
            decision.clone(),
            "omit-required-check"
        )
        .unwrap_err()
        .0,
        409
    );
    answer(&mut conn, &check, "approve", "current-answer");
    let work =
        submit(&mut conn, Actor::Agent("bob"), decision, "current-accept").unwrap()["work"].clone();
    assert_eq!(
        current_work(&mut conn, &work)["acceptance_status"]["state"],
        "accepted"
    );
    let mut complete = input(&work, "complete");
    complete["expected_context_generation"] = json!(0);
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("alice"),
            complete.clone(),
            "stale-completion"
        )
        .unwrap_err()
        .0,
        409
    );
    complete["expected_context_generation"] = json!(1);
    let work =
        submit(&mut conn, Actor::Agent("alice"), complete, "complete").unwrap()["work"].clone();
    let work = submit(
        &mut conn,
        Actor::Agent("carol"),
        select_context(&work, record(&record_set("Assess a future date"))),
        "amend-done",
    )
    .unwrap()["work"]
        .clone();
    assert_eq!(work["state"], "done");
    assert_eq!(work["claim_generation"], old["claim_generation"]);
    assert!(
        !actions::for_source(
            &conn,
            "rm-owned",
            Actor::Agent("alice"),
            work["work_id"].as_str().unwrap()
        )
        .unwrap()
        .iter()
        .any(|a| a.kind == "execute_work")
    );
    assert!(
        !actions::for_source(
            &conn,
            "rm-owned",
            Actor::Agent("bob"),
            work["work_id"].as_str().unwrap()
        )
        .unwrap()
        .iter()
        .any(|a| a.kind == "decide_acceptance")
    );
    assert_eq!(
        outputs::list(
            &mut conn,
            "owned",
            Actor::Agent("carol"),
            work["work_id"].as_str().unwrap(),
            0,
            20
        )
        .unwrap()["items"][0]["output"]["context"]["generation"],
        0
    );
}

#[test]
fn context_amendment_retains_selected_challenges_with_their_exact_basis() {
    let (_root, mut conn, work) = fixture_output();
    let work = submit(
        &mut conn,
        Actor::Agent("carol"),
        select_context(&work, record(&record_set("Assess the booking"))),
        "select",
    )
    .unwrap()["work"]
        .clone();
    let work = publish_context(&mut conn, &work, "output");
    let challenge = submit(
        &mut conn,
        Actor::Agent("bob"),
        json!({
            "action":"raise_challenge", "subject":{"kind":"output", "work_id":work["work_id"],
            "target_generation":work["target_generation"]}, "assertion":"Availability is unproved",
            "grounds":"The selected date lacks an observation", "responder":principal("alice"),
            "deciders":[principal("bob")], "independent":true
        }),
        "challenge",
    )
    .unwrap()["work"]
        .clone();
    assert_eq!(
        challenge["challenge"]["subject"]["context"],
        work["output"]["context"]
    );
    let work = submit(
        &mut conn,
        Actor::Agent("carol"),
        requirements(&work, &[], std::slice::from_ref(&challenge)),
        "require-challenge",
    )
    .unwrap()["work"]
        .clone();
    let work = submit(
        &mut conn,
        Actor::Agent("carol"),
        select_context(&work, record(&record_set("Assess a new date"))),
        "amend",
    )
    .unwrap()["work"]
        .clone();
    let status = current_work(&mut conn, &work)["acceptance_status"].clone();
    assert_eq!(status["obligations"][0]["work_id"], challenge["work_id"]);
    assert_eq!(status["obligations"][0]["status"], "stale_context");
    let retained = current_work(&mut conn, &challenge);
    assert_eq!(retained["challenge"]["subject"]["context"]["generation"], 1);
    assert_eq!(retained["review_status"]["subject_current"], false);
}

#[test]
fn context_identity_and_criterion_contract_refuse_ambiguous_or_forged_inputs() {
    let (_root, mut conn, work) = fixture_output();
    let mut set = record_set("Assess a booking");
    let valid = record(&set);
    let mut tampered = valid.clone();
    tampered["reference"]["set"] = json!(format!("sha256:{}", "0".repeat(64)));
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("carol"),
            select_context(&work, tampered),
            "bad-digest"
        )
        .unwrap_err()
        .0,
        400
    );
    let criterion = set["records"][0]["data"]["criteria"][0].clone();
    set["records"][0]["data"]["criteria"]
        .as_array_mut()
        .unwrap()
        .push(criterion);
    assert_eq!(
        submit(
            &mut conn,
            Actor::Agent("carol"),
            select_context(&work, record(&set)),
            "duplicate-criterion"
        )
        .unwrap_err()
        .0,
        400
    );
    let mut value = select_context(&work, valid);
    value["author"] = principal("carol");
    assert!(serde_json::from_value::<Mutation>(value).is_err());
    let json = record_set("Exact bytes").to_string();
    let duplicate = json.replace(
        "\"outcome\":",
        "\"outcome\":\"Another request\",\"outcome\":",
    );
    assert!(
        context::Input::from_bytes("planning".into(), "intent".into(), duplicate.as_bytes())
            .context()
            .is_err()
    );
    let mut missing_local = record_set("Missing profile");
    missing_local["records"][0]["data"]["profile"] = json!({"local":"absent"});
    assert!(
        serde_json::from_value::<context::Input>(record(&missing_local))
            .unwrap()
            .context()
            .is_err()
    );
    let first = context::Input::from_bytes("planning".into(), "intent".into(), json.as_bytes());
    let spaced = context::Input::from_bytes(
        "planning".into(),
        "intent".into(),
        format!("{json}\n").as_bytes(),
    );
    assert_ne!(first.reference, spaced.reference);
    first.context().unwrap();
    spaced.context().unwrap();
}
