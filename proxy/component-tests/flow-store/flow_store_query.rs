//! Current native SQLite selections over synthetic records and fixed expectations.
//! Fixtures contain only synthetic data; authorization is an API caller concern.

use crate::{BodyInput, ErrorKind, FlowRecord, FlowStore, Settings};
use safeyolo_python_json::circuit_value::CircuitValue;
use serde_json::{Value, json};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../tests/flow_store_query_cases.json")).unwrap()
}

#[test]
fn five_query_methods_preserve_native_rows_filters_order_and_errors() {
    let fixture = fixture();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("flows.db");
    let store = FlowStore::open(&path, Settings::default()).unwrap();
    for record in fixture["records"].as_array().unwrap() {
        let mut metadata = record.as_object().unwrap().clone();
        let request = metadata.shift_remove("request_body").unwrap();
        let response = metadata.shift_remove("response_body").unwrap();
        let stored = store
            .record(
                FlowRecord {
                    metadata: &metadata,
                    request_body: Some(BodyInput::complete(request.as_str().unwrap().as_bytes())),
                    response_body: Some(BodyInput::complete(response.as_str().unwrap().as_bytes())),
                },
                1000,
            )
            .unwrap();
        assert!(!stored.response_fts_failed && !stored.request_fts_failed);
    }
    // Query-only setup: tags and an explicitly quarantined row. The records
    // supplied to record() above all have explicit evidence owners.
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection.execute("INSERT INTO flow_tags(flow_id,tag,value,created_at) VALUES(1,'review','',1000),(2,'review','one:two',1000)", []).unwrap();
    connection
        .execute("UPDATE flows SET evidence_owner=NULL WHERE id=8", [])
        .unwrap();
    drop(connection);

    for case in fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(fixture["typed_cases"].as_array().unwrap())
    {
        let filters = if let Some(raw) = case["filters_json"].as_str() {
            CircuitValue::parse_json(raw).unwrap()
        } else {
            CircuitValue::from(case["filters"].clone())
        };
        let filters = &filters;
        let result = match case["method"].as_str().unwrap() {
            "search_flows" => store.search_flows(filters),
            "get_endpoints" => store.get_endpoints(filters),
            "get_facets" => store.get_facets(filters),
            "search_bodies" => store.search_bodies(filters),
            "search_request_bodies" => store.search_request_bodies(filters),
            method => panic!("unknown fixture method {method}"),
        };
        let name = case["name"].as_str().unwrap();
        match case["error_kind"].as_str() {
            None => {
                let output = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                // Compact rendering tests insertion order too; Value's ordinary
                // map equality alone would miss reordered projected columns.
                assert_eq!(
                    serde_json::to_string(&output).unwrap(),
                    serde_json::to_string(&case["output"]).unwrap(),
                    "{name}"
                );
            }
            Some(kind) => {
                let error = result.expect_err(name);
                let expected = match kind {
                    "Value" => ErrorKind::Value,
                    "Type" => ErrorKind::Type,
                    "Attribute" => ErrorKind::Attribute,
                    "Overflow" => ErrorKind::Overflow,
                    "Operational" => ErrorKind::Operational,
                    "Programming" => ErrorKind::Programming,
                    "Integrity" => ErrorKind::Integrity,
                    other => panic!("unmapped contract error kind {other}"),
                };
                assert_eq!(error.kind(), expected, "{name}");
                if let Some(code) = case["validation_code"].as_str() {
                    assert_eq!(error.validation_details().unwrap()["code"], code, "{name}");
                } else {
                    assert_eq!(
                        error.validation_message(),
                        case["validation"].as_str(),
                        "{name}"
                    );
                }
                assert_eq!(error.to_string(), "flow query failed");
            }
        }
    }
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 32);
    assert_eq!(fixture["typed_cases"].as_array().unwrap().len(), 10);
    // Queries neither rewrite the authoritative owner nor repair unrelated
    // provenance; API direct-read authorization must inspect this NULL owner.
    let row = store.get_flow(8).unwrap().unwrap();
    assert_eq!(row["evidence_owner"], Value::Null);
    assert_eq!(row["agent_id"], "alice");
    drop(store);
    directory.close().unwrap();
}

#[test]
fn strict_normalization_does_not_become_lax_query_policy() {
    let directory = tempfile::tempdir().unwrap();
    let store = FlowStore::open(&directory.path().join("flows.db"), Settings::default()).unwrap();
    for (filters, message) in [
        (json!([]), "Search filters must be a JSON object"),
        (json!({"limit":0}), "limit must be at least 1"),
        (
            json!({"from_ts":2,"to_ts":1}),
            "from_ts must not exceed to_ts",
        ),
        (
            json!({"status_class":"1xx"}),
            "status_class must be one of: 2xx, 3xx, 4xx, 5xx",
        ),
        (
            json!({"limit":"1".repeat(4301)}),
            "limit must be an integer",
        ),
        (json!({"limit":"1__0"}), "limit must be an integer"),
    ] {
        assert_eq!(
            store
                .search_flows(&CircuitValue::from(filters))
                .unwrap_err()
                .validation_message(),
            Some(message)
        );
    }
    // Endpoint and body queries reject invalid inputs before SQLite binding.
    assert_eq!(
        store
            .get_endpoints(&CircuitValue::from(json!({"agent_id":[], "limit":"2"})))
            .unwrap_err()
            .validation_details()
            .unwrap()["code"],
        "invalid_type"
    );
    assert_eq!(
        store
            .search_bodies(&CircuitValue::from(json!({"query":["truthy"]})))
            .unwrap_err()
            .validation_details()
            .unwrap()["code"],
        "invalid_type"
    );
}

#[test]
fn context_queries_keep_expect_and_reject_unused_request_id() {
    let directory = tempfile::tempdir().unwrap();
    let store = FlowStore::open(&directory.path().join("flows.db"), Settings::default()).unwrap();
    for (request_id, owner, expect) in [
        ("req-11111111111111111111111111111111", "alice", "allow"),
        ("req-22222222222222222222222222222222", "alice", "deny"),
        ("req-33333333333333333333333333333333", "bob", "deny"),
    ] {
        let metadata = json!({
            "request_id": request_id,
            "ts_start": 1000,
            "engagement_id": "owned-run",
            "agent_id": owner,
            "evidence_owner": owner,
            "expect": expect,
            "flow_state": "complete",
            "host": "example.invalid",
            "path": "/same",
            "method": "GET",
            "status_code": 200,
            "request_content_type": "text/plain",
            "response_content_type": "text/plain"
        });
        store
            .record(
                FlowRecord {
                    metadata: metadata.as_object().unwrap(),
                    request_body: Some(BodyInput::complete(b"needle request")),
                    response_body: Some(BodyInput::complete(b"needle response")),
                },
                1000,
            )
            .unwrap();
    }

    let context = json!({"engagement_id":"owned-run","evidence_owner":"alice","expect":"deny"});
    let endpoints = store.get_endpoints(&context.clone().into()).unwrap();
    assert_eq!(endpoints.as_array().unwrap().len(), 1);
    assert_eq!(endpoints[0]["count"], 1);
    let mut body_filters = context.clone();
    body_filters["query"] = json!("needle");
    for result in [
        store.search_bodies(&body_filters.clone().into()).unwrap(),
        store
            .search_request_bodies(&body_filters.clone().into())
            .unwrap(),
    ] {
        assert_eq!(result.as_array().unwrap().len(), 1);
        assert_eq!(
            result[0]["request_id"],
            "req-22222222222222222222222222222222"
        );
    }
    let mut unused = context;
    unused["request_id"] = json!("req-synthetic");
    assert_eq!(
        store
            .get_endpoints(&unused.clone().into())
            .unwrap_err()
            .validation_details()
            .unwrap()["code"],
        "unknown_filter"
    );
    unused["query"] = json!("needle");
    for result in [
        store.search_bodies(&unused.clone().into()),
        store.search_request_bodies(&unused.into()),
    ] {
        assert_eq!(
            result.unwrap_err().validation_details().unwrap()["code"],
            "unknown_filter"
        );
    }
    assert_eq!(
        store
            .search_flows(&CircuitValue::from(json!({
                "evidence_owner": "alice",
                "expect": "deny",
                "request_id": "req-11111111111111111111111111111111"
            })))
            .unwrap(),
        json!([])
    );
    assert_eq!(
        store
            .get_facets(&CircuitValue::from(
                json!({"request_id":"req-11111111111111111111111111111111"})
            ))
            .unwrap_err()
            .validation_message(),
        Some("unknown facet filter(s): request_id")
    );
}

#[test]
fn paged_snippets_follow_each_body_index_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("flows.db");
    let fixture = fixture();
    let add = |store: &FlowStore,
               id: &str,
               owner: &str,
               request: Option<&[u8]>,
               response: Option<&[u8]>| {
        let mut metadata = fixture["records"][0].as_object().unwrap().clone();
        metadata.insert("request_id".into(), json!(id));
        metadata.insert("evidence_owner".into(), json!(owner));
        metadata.insert("ts_start".into(), json!(1000));
        store
            .record(
                FlowRecord {
                    metadata: &metadata,
                    request_body: request.map(BodyInput::complete),
                    response_body: response.map(BodyInput::complete),
                },
                1000,
            )
            .unwrap();
    };
    let store = FlowStore::open(&path, Settings::default()).unwrap();
    add(&store, "empty", "alice", None, None);
    add(
        &store,
        "request-only",
        "alice",
        Some(b"request needle"),
        None,
    );
    add(
        &store,
        "response-only",
        "alice",
        None,
        Some(b"response needle"),
    );
    drop(store);
    let store = FlowStore::open(&path, Settings::default()).unwrap();
    add(
        &store,
        "both",
        "alice",
        Some(b"both needle"),
        Some(b"both needle"),
    );
    add(
        &store,
        "private",
        "bob",
        Some(b"secret needle"),
        Some(b"secret needle"),
    );
    for (offset, request_id, response_id, request_snippet, response_snippet) in [
        (
            0,
            "both",
            "both",
            "both <mark>needle</mark>",
            "both <mark>needle</mark>",
        ),
        (
            1,
            "request-only",
            "response-only",
            "request <mark>needle</mark>",
            "response <mark>needle</mark>",
        ),
    ] {
        let filters = json!({"evidence_owner":"alice","engagement_id":"owned-run","query":"needle","limit":1,"offset":offset}).into();
        for (page, id, snippet) in [
            (
                store.search_request_bodies(&filters).unwrap(),
                request_id,
                request_snippet,
            ),
            (
                store.search_bodies(&filters).unwrap(),
                response_id,
                response_snippet,
            ),
        ] {
            assert_eq!(page.as_array().unwrap().len(), 1);
            assert_eq!(page[0]["request_id"], id);
            assert_eq!(page[0]["snippet"], snippet);
        }
    }
}
