use super::*;
use rusqlite::Connection;

pub(super) fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(SCHEMA).unwrap();
    conn
}
pub(super) fn view(owners: &[&str]) -> View {
    View {
        principal: Principal {
            kind: "agent".into(),
            id: "collector".into(),
        },
        owners: owners.iter().map(|s| (*s).into()).collect(),
        basis: "grant-1".into(),
    }
}
pub(super) fn bytes(records: Value) -> Vec<u8> {
    json!({"schema":"safeyolo.record-set/v1","reference_schemas":{"example.observation/v1":[]},"records":records}).to_string().into_bytes()
}
pub(super) fn observation(id: &str) -> Value {
    json!({"id":id,"type":"example.observation/v1","data":{"reported_author":"a reported source","value":42}})
}
pub(super) fn retain(conn: &Connection, owner: &str, bytes: &[u8], op: &str) -> Acquisition {
    let view = view(&[owner]);
    let receipt = Acquisition::new(
        owner.into(),
        digest(bytes),
        Collector {
            service: "test-custody".into(),
            instance: "instance".into(),
            principal: view.principal.clone(),
        },
        op.into(),
        123,
        Vec::new(),
    );
    Store::new(conn).retain(&view, bytes, &receipt).unwrap();
    receipt
}
pub(super) fn reference(owner: &str, bytes: &[u8], id: &str) -> RecordRef {
    RecordRef {
        owner: owner.into(),
        set: digest(bytes),
        id: id.into(),
    }
}

#[test]
fn exact_bytes_and_acquisitions_have_separate_identities() {
    let conn = db();
    let bytes = bytes(json!([observation("one")]));
    let first = retain(&conn, "public", &bytes, "op-1");
    let second = retain(&conn, "public", &bytes, "op-2");
    assert_ne!(first.receipt_id, second.receipt_id);
    assert_eq!(
        Store::new(&conn)
            .receipts(&view(&["public"]), "public", &digest(&bytes))
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM record_sets", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    let mut formatted = bytes.clone();
    formatted.push(b'\n');
    let third = retain(&conn, "public", &formatted, "op-3");
    assert_ne!(first.set, third.set);
    assert_eq!(
        Store::new(&conn)
            .bytes(&view(&["public"]), "public", &first.set)
            .unwrap(),
        bytes
    );
    assert!(
        conn.execute("UPDATE record_acquisitions SET document='{}'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM record_sets", []).is_err());
    assert_eq!(
        Store::new(&conn)
            .receipt(&view(&["public"]), &first.receipt_id)
            .unwrap()
            .collector
            .principal
            .id,
        "collector"
    );
    assert!(
        Store::new(&conn)
            .receipt(&view(&["private"]), &first.receipt_id)
            .is_err()
    );
}

#[test]
fn opaque_types_are_retained_without_claiming_complete_indexing() {
    let conn = db();
    let data = json!({"schema":"safeyolo.record-set/v1","records":[{"id":"unknown","type":"research.opaque/v3","data":{"anything":{"looks_like_a_ref":42}}}]}).to_string().into_bytes();
    retain(&conn, "public", &data, "opaque");
    let record = Store::new(&conn)
        .record(&view(&["public"]), &reference("public", &data, "unknown"))
        .unwrap();
    assert_eq!(record["reference_index_complete"], false);
    let closure = Store::new(&conn)
        .export(
            &view(&["public"]),
            vec![reference("public", &data, "unknown")],
            &ExportOptions::default(),
        )
        .unwrap();
    assert!(!closure.complete);
    assert_eq!(closure.gaps[0]["reason"], "unindexed_type");
    assert_eq!(closure.sets.len(), 1);
}

#[test]
fn declared_positions_and_envelope_links_resolve_locally() {
    let value = json!({
        "schema":"safeyolo.record-set/v1",
        "reference_schemas":{"research.finding/v1":[{"pointer":"/basis/*","relation":"depends_on"}]},
        "records":[
            {"id":"finding","type":"research.finding/v1","data":{"basis":[{"local":"source"}]},
             "references":[{"relation":"contradicts","target":{"local":"source"}}]},
            {"id":"source","type":"research.finding/v1","data":{}}
        ]
    });
    let bytes = value.to_string().into_bytes();
    let set = RecordSet::parse(&bytes).unwrap();
    let nodes = set.index("owner", &digest(&bytes)).unwrap();
    assert!(nodes.iter().all(|n| n.complete));
    assert_eq!(nodes[0].edges.len(), 2);
    assert_eq!(
        nodes[0].edges[0].target,
        reference("owner", &bytes, "source")
    );
    let mut bad = value;
    bad["records"][0]["data"]["basis"][0]["local"] = json!("absent");
    assert!(RecordSet::parse(bad.to_string().as_bytes()).is_err());
    let mut input = Input::from_bytes("owner".into(), "finding".into(), &bytes);
    input.reference.set = format!("sha256:{}", "0".repeat(64));
    assert!(input.parse().is_err());
}

#[test]
fn schema_pointers_preserve_literal_keys_and_reject_invalid_escapes() {
    let value = json!({
        "schema":"safeyolo.record-set/v1",
        "reference_schemas":{"research.finding/v1":[
            {"pointer":"/a~1b","relation":"slash"},
            {"pointer":"/x~0y","relation":"tilde"},
            {"pointer":"/a*b","relation":"literal"}]},
        "records":[{"id":"finding","type":"research.finding/v1",
            "data":{"a/b":{"local":"finding"},"x~y":{"local":"finding"},"a*b":{"local":"finding"}}}]
    });
    let bytes = value.to_string().into_bytes();
    assert_eq!(
        RecordSet::parse(&bytes)
            .unwrap()
            .index("owner", &digest(&bytes))
            .unwrap()[0]
            .edges
            .len(),
        3
    );
    for invalid in ["/dangling~", "/bad~2"] {
        let mut bad = value.clone();
        bad["reference_schemas"]["research.finding/v1"][0]["pointer"] = json!(invalid);
        assert!(RecordSet::parse(bad.to_string().as_bytes()).is_err());
    }
}

#[test]
fn snapshot_pages_keep_arrivals_out_and_access_changes_invalidate_cursor() {
    let conn = db();
    let original = bytes(json!([
        observation("one"),
        observation("two"),
        observation("three")
    ]));
    retain(&conn, "public", &original, "snapshot-1");
    let private = bytes(json!([observation("hidden")]));
    retain(&conn, "private", &private, "hidden");
    let store = Store::new(&conn);
    let mut query = Query {
        kind: "records".into(),
        limit: 1,
        ..Query::default()
    };
    let first = store.query(&view(&["public"]), "public", &query).unwrap();
    query.after = first["next_after"].as_str().unwrap().into();
    let newer = bytes(json!([observation("new")]));
    retain(&conn, "public", &newer, "snapshot-2");
    let mut ids = vec![
        first["items"][0]["reference"]["id"]
            .as_str()
            .unwrap()
            .to_string(),
    ];
    loop {
        let page = store.query(&view(&["public"]), "public", &query).unwrap();
        ids.push(
            page["items"][0]["reference"]["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        match page["next_after"].as_str() {
            Some(next) => query.after = next.into(),
            None => break,
        }
    }
    ids.sort();
    assert_eq!(ids, ["one", "three", "two"]);
    query.after = first["next_after"].as_str().unwrap().into();
    assert_eq!(
        store
            .query(&view(&["public", "private"]), "public", &query)
            .unwrap_err()
            .0,
        409
    );
    let mut changed = view(&["public"]);
    changed.basis = "grant-2".into();
    assert_eq!(store.query(&changed, "public", &query).unwrap_err().0, 409);
    assert!(!first.to_string().contains("hidden"));
    assert!(
        !String::from_utf8(STANDARD.decode(&query.after).unwrap())
            .unwrap()
            .contains("cutoff")
    );
}

#[test]
fn hidden_edges_and_missing_targets_do_not_look_like_complete_graphs() {
    let conn = db();
    let target = bytes(json!([observation("target")]));
    retain(&conn, "public", &target, "target");
    let hidden = bytes(
        json!([{"id":"hidden","type":"example.observation/v1","data":{},
        "references":[{"relation":"depends_on","target":reference("public",&target,"target")}]}]),
    );
    retain(&conn, "private", &hidden, "hidden-source");
    let store = Store::new(&conn);
    let query = Query {
        kind: "dependents".into(),
        reference: Some(reference("public", &target, "target")),
        ..Query::default()
    };
    let page = store.query(&view(&["public"]), "public", &query).unwrap();
    assert_eq!(page["items"], json!([]));
    assert_eq!(page["reference_index_complete"], true);
    let page = store
        .query(&view(&["public", "private"]), "public", &query)
        .unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let source = bytes(
        json!([{"id":"source","type":"example.observation/v1","data":{},
        "references":[{"relation":"depends_on","target":reference("private",&hidden,"hidden")}]}]),
    );
    retain(&conn, "public", &source, "source");
    let page = store
        .query(
            &view(&["public"]),
            "public",
            &Query {
                kind: "references".into(),
                reference: Some(reference("public", &source, "source")),
                ..Query::default()
            },
        )
        .unwrap();
    assert_eq!(page["items"], json!([]));
    assert_eq!(page["resolution_complete"], false);
    let closure = store
        .export(
            &view(&["public"]),
            vec![reference("public", &source, "source")],
            &ExportOptions::default(),
        )
        .unwrap();
    assert!(!closure.complete);
    assert!(closure.gaps.iter().any(|g| g["reason"] == "unavailable"));
    assert!(
        store
            .record(&view(&["public"]), &reference("private", &hidden, "hidden"))
            .is_err()
    );
}

#[test]
fn forks_cycles_export_bounds_and_rebuild_preserve_exact_results() {
    let conn = db();
    let first = bytes(json!([observation("source")]));
    retain(&conn, "public", &first, "first");
    let next = bytes(json!([
        {"id":"left","type":"example.observation/v1","data":{},"supersedes":[reference("public",&first,"source")],
         "references":[{"relation":"depends_on","target":{"local":"right"}}]},
        {"id":"right","type":"example.observation/v1","data":{},"supersedes":[reference("public",&first,"source")],
         "references":[{"relation":"depends_on","target":{"local":"left"}}]}
    ]));
    retain(&conn, "public", &next, "fork");
    let store = Store::new(&conn);
    let query = Query {
        kind: "revisions".into(),
        reference: Some(reference("public", &first, "source")),
        ..Query::default()
    };
    let before = store.query(&view(&["public"]), "public", &query).unwrap();
    assert_eq!(before["items"].as_array().unwrap().len(), 2);
    let full = store
        .export(
            &view(&["public"]),
            vec![reference("public", &next, "left")],
            &ExportOptions::default(),
        )
        .unwrap();
    assert!(full.complete);
    assert_eq!(full.sets.len(), 2);
    let bounded = store
        .export(
            &view(&["public"]),
            vec![reference("public", &next, "left")],
            &ExportOptions {
                max_sets: 1,
                ..ExportOptions::default()
            },
        )
        .unwrap();
    assert!(!bounded.complete);
    assert!(bounded.gaps.iter().any(|g| g["reason"] == "set_limit"));
    conn.execute("DELETE FROM record_edges", []).unwrap();
    conn.execute("DELETE FROM record_nodes", []).unwrap();
    assert_eq!(store.rebuild().unwrap(), 2);
    let after = store.query(&view(&["public"]), "public", &query).unwrap();
    assert_eq!(before["items"], after["items"]);
    assert_eq!(
        store
            .bytes(&view(&["public"]), "public", &digest(&next))
            .unwrap(),
        next
    );
}

#[test]
fn unpublished_snapshot_and_receipt_limits_are_explicit() {
    let conn = db();
    let one = bytes(json!([observation("one")]));
    retain(&conn, "public", &one, "one-1");
    retain(&conn, "public", &one, "one-2");
    let store = Store::new(&conn);
    let closure = store
        .export(
            &view(&["public"]),
            vec![reference("public", &one, "one")],
            &ExportOptions {
                max_receipts: 1,
                ..ExportOptions::default()
            },
        )
        .unwrap();
    assert!(closure.sets.is_empty());
    assert!(!closure.complete);
    assert_eq!(closure.gaps[0]["reason"], "receipt_limit");
    let query = Query {
        unpublished: true,
        ..Query::default()
    };
    assert_eq!(
        store.query(&view(&["public"]), "public", &query).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    store
        .published("public", &digest(&one), "work:one")
        .unwrap();
    assert_eq!(
        store.query(&view(&["public"]), "public", &query).unwrap()["items"],
        json!([])
    );
    let later = retain(&conn, "public", &one, "one-3");
    let receipts = store
        .query(
            &view(&["public"]),
            "public",
            &Query {
                kind: "receipts".into(),
                unpublished: true,
                ..Query::default()
            },
        )
        .unwrap();
    assert_eq!(receipts["items"].as_array().unwrap().len(), 1);
    assert_eq!(receipts["items"][0]["receipt_id"], later.receipt_id);
}

#[test]
fn record_ids_with_delimiters_have_distinct_cursor_positions() {
    let conn = db();
    let records = bytes(json!([
        observation("x"),
        observation("x\u{0}y"),
        observation("x:y"),
        observation(&"a".repeat(5000))
    ]));
    retain(&conn, "public", &records, "delimiter");
    let store = Store::new(&conn);
    let mut query = Query {
        kind: "records".into(),
        limit: 1,
        ..Query::default()
    };
    let mut found = BTreeSet::new();
    loop {
        let page = store.query(&view(&["public"]), "public", &query).unwrap();
        found.insert(
            page["items"][0]["reference"]["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        if let Some(after) = page["next_after"].as_str() {
            query.after = after.into()
        } else {
            break;
        }
    }
    assert_eq!(found.len(), 4);
}
