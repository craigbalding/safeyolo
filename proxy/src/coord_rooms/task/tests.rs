use super::*;
use crate::coord_rooms::{
    bootstrap, open,
    work::{self, Actor},
};
use rusqlite::Connection;

fn fixture() -> (tempfile::TempDir, Connection) {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let data = root.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("instance_id"), "owned-instance").unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        format!("data_dir={data:?}\n"),
    )
    .unwrap();
    bootstrap(root.path()).unwrap();
    let conn = open(root.path()).unwrap();
    conn.execute("INSERT INTO rooms VALUES ('rm-owned','owned',0)", [])
        .unwrap();
    for agent in ["alice", "bob"] {
        conn.execute(
            "INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at)
             VALUES ('rm-owned','agent',?1,'send,receive',1)",
            [agent],
        )
        .unwrap();
    }
    (root, conn)
}

fn apply(conn: &mut Connection, request: &Request) -> Result<Value, WorkError> {
    work::mutate(
        None,
        conn,
        &request.room,
        Actor::Operator,
        request.mutation()?,
        Some(&request.operation_id),
    )
}

fn run_agent(conn: &mut Connection, row: &Value, action: &str, extra: Value) -> Value {
    let mut body = json!({"action":action,"work_id":row["work_id"],"expected_version":row["version"],
        "expected_generation":row["claim_generation"]});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    work::mutate(
        None,
        conn,
        "owned",
        Actor::Agent("alice"),
        serde_json::from_value(body).unwrap(),
        None,
    )
    .unwrap()["work"]
        .clone()
}

fn task() -> Request {
    Request {
        room: "owned".into(),
        operation_id: uuid::Uuid::new_v4().to_string(),
        intent: Intent::Create {
            member: Member {
                id: "alice".into(),
                name: "Alice".into(),
            },
            title: "Check workshop availability".into(),
            details: "Keep both slots.\nReport the confirmed time.".into(),
        },
    }
}

fn decide(row: &Value, action: Decision, confirm_version: Option<i64>) -> Request {
    Request {
        room: "owned".into(),
        operation_id: uuid::Uuid::new_v4().to_string(),
        intent: Intent::Decide {
            work: Selection::from_work(row).unwrap(),
            decision: action,
            reason: "Resolve the request with the reviewed evidence".into(),
            member: Some(Member {
                id: "bob".into(),
                name: "Bob".into(),
            }),
            confirm_version,
        },
    }
}

#[test]
fn operator_task_creation_review_and_lost_replies() {
    let (_root, mut conn) = fixture();
    let request = task();
    let initial = apply(&mut conn, &request).unwrap();
    let original = &initial["work"];
    assert_eq!(original["operator_task"], true);
    assert_eq!(original["assignee"]["id"], "alice");
    assert_eq!(original["context_generation"], 1);
    let context = original["selected_context"]["record"]["record_set_base64"]
        .as_str()
        .unwrap();
    use base64::Engine as _;
    let record: Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(context)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        record["records"][0]["data"]["criteria"][0]["requirement"],
        "Keep both slots.\nReport the confirmed time."
    );

    let claimed = run_agent(&mut conn, original, "claim", json!({}));
    assert_eq!(apply(&mut conn, &request).unwrap(), initial);
    let mut changed_request = task();
    changed_request
        .operation_id
        .clone_from(&request.operation_id);
    if let Intent::Create { details, .. } = &mut changed_request.intent {
        details.push_str("\nA different request.");
    }
    assert_eq!(apply(&mut conn, &changed_request).unwrap_err().0, 409);
    assert_eq!(
        apply(&mut conn, &decide(&claimed, Decision::Reassign, None))
            .unwrap_err()
            .0,
        400
    );

    let published = run_agent(
        &mut conn,
        &claimed,
        "publish_output",
        json!({
            "expected_target_generation":claimed["target_generation"],
            "expected_context_generation":claimed["context_generation"],
            "target_ref":"artifact:confirmed-time", "execution_outcome":"succeeded",
            "summary":"Found the confirmed time.", "evidence_refs":["artifact:retained-confirmation"],
        }),
    );
    let done = run_agent(
        &mut conn,
        &published,
        "complete",
        json!({
            "expected_context_generation":published["context_generation"],
        }),
    );
    assert_eq!(
        apply(&mut conn, &decide(&published, Decision::Accept, None))
            .unwrap_err()
            .0,
        409
    );
    assert_eq!(
        apply(
            &mut conn,
            &decide(&claimed, Decision::Reassign, claimed["version"].as_i64())
        )
        .unwrap_err()
        .0,
        409
    );
    let review = decide(&done, Decision::Accept, None);
    let receipt = apply(&mut conn, &review).unwrap();
    assert_eq!(apply(&mut conn, &review).unwrap(), receipt);
    assert_eq!(
        receipt["work"]["acceptance_decisions"][0]["author"]["kind"],
        "operator"
    );
    assert_eq!(
        receipt["work"]["acceptance_decisions"][0]["verdict"],
        "approve"
    );
    assert_eq!(receipt["work"]["output"]["producer"]["id"], "alice");
    let count: i64 = conn
        .query_row("SELECT count(*) FROM coord_work", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn operator_task_invalid_context_rolls_back_create() {
    let (_root, mut conn) = fixture();
    let request = task();
    let mut mutation = request.mutation().unwrap();
    if let Mutation::Create {
        task_context: Some(context),
        ..
    } = &mut mutation
    {
        context.record_set_base64 = "wrong-bytes".into();
    }
    assert!(
        work::mutate(
            None,
            &mut conn,
            "owned",
            Actor::Operator,
            mutation,
            Some(&request.operation_id)
        )
        .is_err()
    );
    let count: i64 = conn
        .query_row("SELECT count(*) FROM coord_work", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert!(apply(&mut conn, &request).is_ok());
}

#[test]
fn operator_task_can_continue_and_reassign_the_reviewed_claim() {
    let (_root, mut conn) = fixture();
    let original = apply(&mut conn, &task()).unwrap();
    let claimed = run_agent(&mut conn, &original["work"], "claim", json!({}));
    let done = run_agent(
        &mut conn,
        &claimed,
        "complete",
        json!({
            "expected_context_generation":claimed["context_generation"],"short_result":"No time confirmed",
        }),
    );
    let continued =
        apply(&mut conn, &decide(&done, Decision::Continue, None)).unwrap()["work"].clone();
    assert_eq!(continued["claim_agent_id"], "alice");
    assert_eq!(
        continued["continuation"]["evidence_refs"][0],
        format!(
            "coord-work://rm-owned/{}@{}",
            done["work_id"].as_str().unwrap(),
            done["version"]
        )
    );
    let reassigned = apply(
        &mut conn,
        &decide(
            &continued,
            Decision::Reassign,
            continued["version"].as_i64(),
        ),
    )
    .unwrap();
    assert_eq!(reassigned["work"]["claim_agent_id"], "bob");
    assert_eq!(reassigned["work"]["claim_generation"], 3);
}
