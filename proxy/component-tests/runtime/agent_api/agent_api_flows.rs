//! Actual facade/store composition; only synthetic owned records and token files.
use crate::{
    agent_api::{self, Controls, PolicyState, Request, RequestBody},
    flow_store::{BodyInput, FlowRecord, FlowStore, Settings},
    network_guard::Identity,
    tasks::Registry,
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

const AUTH: &[u8] = b"Bearer synthetic-owned-flow-api";
struct Fixture {
    directory: tempfile::TempDir,
    token: PathBuf,
    store: Arc<FlowStore>,
}
impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let token = directory.path().join("agent_token");
        std::fs::write(&token, b"synthetic-owned-flow-api").unwrap();
        let store = Arc::new(
            FlowStore::open(&directory.path().join("flows.sqlite"), Settings::default()).unwrap(),
        );
        let source: Value =
            serde_json::from_str(include_str!("../../../tests/agent_api_flows_source.json"))
                .unwrap();
        for record in source["records"].as_array().unwrap() {
            store
                .record(
                    FlowRecord {
                        metadata: record["metadata"].as_object().unwrap(),
                        request_body: Some(BodyInput::complete(&unhex(
                            record["request_hex"].as_str().unwrap(),
                        ))),
                        response_body: Some(BodyInput::complete(&unhex(
                            record["response_hex"].as_str().unwrap(),
                        ))),
                    },
                    1000,
                )
                .unwrap();
        }
        rusqlite::Connection::open(directory.path().join("flows.sqlite"))
            .unwrap()
            .execute(
                "UPDATE flows SET evidence_owner=NULL,attribution_status='conflict' WHERE id=3",
                [],
            )
            .unwrap();
        Self {
            directory,
            token,
            store,
        }
    }
    async fn call<B: Body<Data = Bytes> + Unpin>(
        &self,
        request: Request<'_>,
        available: bool,
        body: &mut B,
        encoding: &[u8],
        length: Option<u64>,
    ) -> Result<agent_api::Outcome<'static>, B::Error> {
        agent_api::respond_with_body(
            request,
            &self.token,
            PolicyState::Unavailable,
            &Registry::default(),
            1000.,
            Controls {
                gateway: None,
                memory: None,
                traces: None,
                agents: None,
                audit: None,
                flows: available.then_some(&self.store),
                circuits: None,
                declarations: None,
                coord: None,
            },
            RequestBody {
                body,
                content_encoding: encoding,
                content_length: length,
                observation: None,
            },
        )
        .await
    }

    async fn call_json(
        &self,
        identity: Identity<'_>,
        method: &str,
        path: &str,
        input: &str,
    ) -> agent_api::Outcome<'static> {
        let mut content = Full::new(Bytes::copy_from_slice(input.as_bytes()));
        self.call(
            Request {
                method,
                path_and_query: path,
                identity,
                authorization: Some(AUTH),
                client_ip: Some("127.0.0.1"),
                request_id: "synthetic-flow-read",
            },
            true,
            &mut content,
            b"",
            None,
        )
        .await
        .unwrap()
    }
}
fn request(path: &str) -> Request<'_> {
    Request {
        method: "POST",
        path_and_query: path,
        authorization: Some(AUTH),
        identity: Identity::Resolved("alice"),
        client_ip: Some("127.0.0.1"),
        request_id: "synthetic-flow-read",
    }
}
fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|s| u8::from_str_radix(std::str::from_utf8(s).unwrap(), 16).unwrap())
        .collect()
}
fn body(outcome: &agent_api::Outcome<'_>) -> Value {
    serde_json::from_slice(&outcome.response.body_bytes()).unwrap()
}

#[tokio::test]
async fn actual_source_dispatch_and_body_projection() {
    let fixture = Fixture::new();
    let source: Value =
        serde_json::from_str(include_str!("../../../tests/agent_api_flows_source.json")).unwrap();
    for row in source["rows"].as_array().unwrap() {
        let name = row["name"].as_str().unwrap();
        let path = row["path"].as_str().unwrap();
        let mut content = Full::new(Bytes::from(unhex(row["input_hex"].as_str().unwrap())));
        let outcome = fixture
            .call(
                Request {
                    method: row["method"].as_str().unwrap(),
                    identity: row["identity"]
                        .as_str()
                        .map_or(Identity::Unavailable, Identity::Resolved),
                    authorization: (row["auth"] == "valid").then_some(AUTH),
                    ..request(path)
                },
                row["available"].as_bool().unwrap(),
                &mut content,
                row["content_encoding"].as_str().unwrap().as_bytes(),
                None,
            )
            .await
            .unwrap();
        if matches!(
            name,
            "endpoints_ignored_nan"
                | "endpoints_ignored_marker"
                | "integer_maximum"
                | "long_float"
                | "fts_nan_query"
                | "search_integer_conversion"
                | "integer_duplicate_conversion"
                | "integer_ignored_conversion"
        ) {
            assert_eq!(outcome.response.status, 400, "{name}");
            assert!(body(&outcome)["validation"]["code"].is_string(), "{name}");
            assert!(body(&outcome).get("flows").is_none(), "{name}");
            continue;
        }
        match name {
            "ownerless_source_defect" | "ownerless_body_source_defect" => {
                assert_eq!(row["status"], 200);
                assert_eq!(outcome.response.status, 404);
                assert_eq!(body(&outcome), json!({"error":"Flow not found"}));
            }
            "search_surrogate_query" => {
                assert_eq!(row["status"], 400);
                assert_eq!(outcome.response.status, 503);
                assert_eq!(
                    outcome.failure,
                    Some(agent_api::Failure::FlowReporting(
                        agent_api::FlowFailure::QueryCompatibility
                    ))
                );
            }
            "search_surrogate" => {
                assert_eq!(row["status"], 400);
                assert_eq!(outcome.response.status, 503);
                assert_eq!(
                    outcome.failure,
                    Some(agent_api::Failure::FlowReporting(
                        agent_api::FlowFailure::JsonCompatibility
                    ))
                );
            }
            "detail_oversized_digits" => {
                assert_eq!(row["exception"], "ValueError");
                assert_eq!(outcome.response.status, 503);
                assert_eq!(
                    outcome.failure,
                    Some(agent_api::Failure::FlowReporting(
                        agent_api::FlowFailure::DispatchInteger
                    ))
                );
            }
            "search_unknown" => {
                // #873 extends the valid-filter list without changing the
                // historical source fixture or any other error bytes.
                let expected = row["text"].as_str().unwrap().replace(
                    "request_header_contains, response_header_contains",
                    "request_header_contains, request_id, response_header_contains",
                );
                assert_eq!(outcome.response.status, 400);
                assert_eq!(
                    body(&outcome)["error"],
                    serde_json::from_str::<Value>(&expected).unwrap()["error"]
                );
            }
            "detail_invalid_trailing_separator"
            | "detail_percent_digits"
            | "detail_bad_suffix"
            | "post_only_get" => {
                assert_eq!(outcome.response.status, 404, "{name}");
                assert_eq!(body(&outcome)["error"], "Not Found");
                assert!(
                    body(&outcome)["endpoints"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("/api/flows/contract"))
                );
            }
            _ => {
                // #1150 added this nullable column to detail, search and FTS
                // projections. Keep the historical body and its exact order.
                let expected = row["text"]
                    .as_str()
                    .unwrap()
                    .replace(
                        "\"reason\": null, \"request_content_type\"",
                        "\"reason\": null, \"connection_json\": null, \"request_content_type\"",
                    )
                    .replace(
                        "\"flow_state\": \"complete\", \"snippet\"",
                        "\"flow_state\": \"complete\", \"connection_json\": null, \"snippet\"",
                    );
                assert_eq!(
                    u64::from(outcome.response.status),
                    row["status"].as_u64().unwrap(),
                    "{name}"
                );
                let expected: Value = serde_json::from_str(&expected).unwrap();
                let actual = body(&outcome);
                for (key, value) in expected.as_object().unwrap() {
                    assert_eq!(&actual[key], value, "{name}: {key}");
                }
            }
        }
        assert_eq!(outcome.policy_evaluations, 0, "{name}");
        if outcome.handler_owned {
            assert!(outcome.audit.is_none(), "{name}");
        }
    }
}

struct Frames {
    frames: VecDeque<Result<Frame<Bytes>, &'static str>>,
    polls: usize,
    forbidden: bool,
}
impl Body for Frames {
    type Data = Bytes;
    type Error = &'static str;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        assert!(
            !self.forbidden,
            "flow API polled before prerequisite or on a read-only route"
        );
        self.polls += 1;
        Poll::Ready(self.frames.pop_front())
    }
}
#[tokio::test]
async fn method_auth_store_and_direct_routes_do_not_poll_body() {
    let fixture = Fixture::new();
    for (method, path, auth, available, status) in [
        ("PUT", "/api/flows/search", None, true, 405),
        ("POST", "/api/flows/search", None, true, 401),
        ("POST", "/api/flows/search", Some(AUTH), false, 503),
        ("GET", "/api/flows/search", Some(AUTH), true, 200),
        ("POST", "/api/flows/1", Some(AUTH), true, 200),
        (
            "DELETE",
            "/api/flows/1/response-body",
            Some(AUTH),
            true,
            200,
        ),
        ("GET", "/api/flows/endpoints", Some(AUTH), true, 404),
    ] {
        let mut frames = Frames {
            frames: VecDeque::new(),
            polls: 0,
            forbidden: true,
        };
        let outcome = fixture
            .call(
                Request {
                    method,
                    authorization: auth,
                    ..request(path)
                },
                available,
                &mut frames,
                b"broken",
                Some(100),
            )
            .await
            .unwrap();
        assert_eq!(outcome.response.status, status, "{path}");
        assert_eq!(frames.polls, 0);
    }
}
#[tokio::test]
async fn body_transport_failure_is_not_a_query_or_local_json_reply() {
    let fixture = Fixture::new();
    for streamed in [false, true] {
        let mut frames = Frames {
            frames: VecDeque::from([
                Ok(Frame::data(Bytes::from_static(b"{}"))),
                Err("owned-body-failure"),
            ]),
            polls: 0,
            forbidden: false,
        };
        let result = fixture
            .call(
                request("/api/flows/search"),
                true,
                &mut frames,
                b"broken",
                streamed.then_some(20 * 1024 * 1024),
            )
            .await;
        assert!(matches!(result, Err("owned-body-failure")));
        assert_eq!(frames.polls, 2);
    }
}
#[tokio::test]
async fn exact_owner_precedes_body_decompression_and_malformed_storage_errors_are_categorical() {
    let fixture = Fixture::new();
    let connection =
        rusqlite::Connection::open(fixture.directory.path().join("flows.sqlite")).unwrap();
    connection.execute("UPDATE flows SET response_body_blob=x'0000',response_body_encoding='gzip' WHERE id IN(1,2,3)",[]).unwrap();
    for (id, identity, status, message) in [
        (
            1,
            Identity::Resolved("alice"),
            500,
            "Internal error: BadGzipFile",
        ),
        (1, Identity::Resolved("bob"), 404, "Flow not found"),
        (1, Identity::Unavailable, 404, "Flow not found"),
        (2, Identity::Resolved("alice"), 404, "Flow not found"),
        (3, Identity::Resolved("alice"), 404, "Flow not found"),
    ] {
        let mut content = Full::new(Bytes::new());
        let path = format!("/api/flows/{id}/response-body");
        let outcome = fixture
            .call(
                Request {
                    identity,
                    ..request(&path)
                },
                true,
                &mut content,
                b"",
                None,
            )
            .await
            .unwrap();
        assert_eq!(outcome.response.status, status);
        assert_eq!(body(&outcome), json!({"error":message}));
    }
    for (blob, class) in [
        (vec![0x1f, 0x8b], "EOFError"),
        (vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0, 7], "error"),
    ] {
        connection
            .execute("UPDATE flows SET response_body_blob=? WHERE id=1", [blob])
            .unwrap();
        let mut content = Full::new(Bytes::new());
        let outcome = fixture
            .call(
                request("/api/flows/1/response-body"),
                true,
                &mut content,
                b"",
                None,
            )
            .await
            .unwrap();
        assert_eq!(outcome.response.status, 500);
        assert_eq!(
            body(&outcome),
            json!({"error":format!("Internal error: {class}")})
        );
        assert!(!format!("{:?}", outcome.failure).contains("owned"));
    }
}

#[tokio::test]
async fn evidence_owner_is_the_single_scope_for_search_detail_body_and_tags() {
    let fixture = Fixture::new();

    // Collection reads inject the trusted ingress owner. A caller cannot widen
    // this scope by supplying evidence_owner in its query or body.
    for (identity, expected_ids) in [
        (Identity::Resolved("alice"), vec![1_i64, 4, 5]),
        (Identity::Resolved("bob"), vec![2_i64]),
    ] {
        let outcome = fixture
            .call_json(identity, "GET", "/api/flows/search?evidence_owner=bob", "")
            .await;
        assert_eq!(outcome.response.status, 200);
        let value = body(&outcome);
        let mut actual = value["flows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_i64().unwrap())
            .collect::<Vec<_>>();
        actual.sort_unstable();
        assert_eq!(actual, expected_ids);
    }
    let absent = fixture
        .call_json(Identity::Unavailable, "GET", "/api/flows/search", "")
        .await;
    assert_eq!(absent.response.status, 403);

    // Direct details use the same exact owner field. Record 3 retains a
    // legacy agent_id of alice but has no authoritative evidence_owner.
    for (identity, id, status) in [
        (Identity::Resolved("alice"), 1, 200),
        (Identity::Resolved("bob"), 1, 404),
        (Identity::Resolved("bob"), 2, 200),
        (Identity::Resolved("alice"), 2, 404),
        (Identity::Resolved("alice"), 3, 404),
        (Identity::Resolved("bob"), 3, 404),
    ] {
        let path = format!("/api/flows/{id}");
        let outcome = fixture.call_json(identity, "GET", &path, "").await;
        assert_eq!(outcome.response.status, status, "{identity:?} {path}");
    }

    // Valid owners can read their own bodies. Make every stored response body
    // malformed afterwards: a wrong owner and a quarantined row must still
    // return the indistinguishable 404 before decompression is attempted.
    for (identity, id) in [
        (Identity::Resolved("alice"), 1),
        (Identity::Resolved("bob"), 2),
    ] {
        let path = format!("/api/flows/{id}/response-body");
        let outcome = fixture.call_json(identity, "GET", &path, "").await;
        assert_eq!(outcome.response.status, 200, "{identity:?} {path}");
    }
    rusqlite::Connection::open(fixture.directory.path().join("flows.sqlite"))
        .unwrap()
        .execute(
            "UPDATE flows SET response_body_blob=x'0000',response_body_encoding='gzip' WHERE id IN(1,2,3)",
            [],
        )
        .unwrap();
    for (identity, id, status, message) in [
        (
            Identity::Resolved("alice"),
            1,
            500,
            "Internal error: BadGzipFile",
        ),
        (Identity::Resolved("bob"), 1, 404, "Flow not found"),
        (
            Identity::Resolved("bob"),
            2,
            500,
            "Internal error: BadGzipFile",
        ),
        (Identity::Resolved("alice"), 2, 404, "Flow not found"),
        (Identity::Resolved("alice"), 3, 404, "Flow not found"),
        (Identity::Resolved("bob"), 3, 404, "Flow not found"),
    ] {
        let path = format!("/api/flows/{id}/response-body");
        let outcome = fixture.call_json(identity, "GET", &path, "").await;
        assert_eq!(outcome.response.status, status, "{identity:?} {path}");
        assert_eq!(body(&outcome), json!({"error":message}));
    }

    // Tag mutations use the same owner preflight and never recover owner-null
    // evidence from legacy agent_id.
    for (identity, id, status) in [
        (Identity::Resolved("alice"), 1, 200),
        (Identity::Resolved("bob"), 1, 404),
        (Identity::Resolved("bob"), 2, 200),
        (Identity::Resolved("alice"), 2, 404),
        (Identity::Resolved("alice"), 3, 404),
        (Identity::Resolved("bob"), 3, 404),
    ] {
        let path = format!("/api/flows/{id}/tag");
        let outcome = fixture
            .call_json(
                identity,
                "POST",
                &path,
                r#"{"tag":"scope-proof","value":"ok"}"#,
            )
            .await;
        assert_eq!(outcome.response.status, status, "{identity:?} {path}");
    }
    assert_eq!(
        fixture.store.get_flow_tags(1).unwrap()[0]["tag"],
        "scope-proof"
    );
    assert_eq!(
        fixture.store.get_flow_tags(2).unwrap()[0]["tag"],
        "scope-proof"
    );
    assert!(
        fixture
            .store
            .get_flow_tags(3)
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
#[ignore = "requires pinned actual source Python environment"]
fn live_source_flow_facade_oracle() {
    let root = std::env::var_os("SAFEYOLO_SOURCE_ROOT")
        .unwrap_or_else(|| "/home/agent/safeyolo-rust-620".into());
    let python = std::env::var_os("SAFEYOLO_PYTHON").unwrap_or_else(|| "python".into());
    let status = std::process::Command::new(python)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/agent_api_flows_oracle.py"
        ))
        .arg("--check")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/agent_api_flows_source.json"
        ))
        .env("SAFEYOLO_SOURCE_ROOT", root)
        .status()
        .unwrap();
    assert!(status.success());
}

fn add_query_record(
    fixture: &Fixture,
    owner: &str,
    request_id: &str,
    ts: i64,
    method: &str,
    status: i64,
) {
    let metadata = json!({"request_id":request_id,"ts_start":ts,"engagement_id":"query-1693",
        "agent_id":owner,"evidence_owner":owner,"trusted_transport_identity":owner,
        "initiator":"unknown","attribution_status":"resolved","test":"query-contract",
        "host":"example.invalid","path":format!("/{request_id}"),"method":method,"status_code":status,
        "flow_state":"complete","request_content_type":"text/plain","response_content_type":"text/plain"});
    let result = fixture
        .store
        .record(
            FlowRecord {
                metadata: metadata.as_object().unwrap(),
                request_body: Some(BodyInput::complete(b"syntheticneedle request")),
                response_body: Some(BodyInput::complete(b"syntheticneedle response")),
            },
            // Gzip's capture clock is independent of the flow timestamp under test.
            1000,
        )
        .unwrap();
    assert!(!result.request_fts_failed && !result.response_fts_failed);
}

#[tokio::test]
async fn advertised_contract_filters_and_examples_use_the_actual_validator() {
    let fixture = Fixture::new();
    // Discovery needs neither a live store nor a request body, and adds no policy evaluation.
    let mut frames = Frames {
        frames: VecDeque::new(),
        polls: 0,
        forbidden: true,
    };
    let discovery = fixture
        .call(
            Request {
                method: "GET",
                ..request("/api/flows/contract")
            },
            false,
            &mut frames,
            b"broken",
            None,
        )
        .await
        .unwrap();
    assert_eq!(discovery.response.status, 200);
    assert_eq!(discovery.policy_evaluations, 0);
    assert_eq!(frames.polls, 0);
    let contract = body(&discovery);
    assert_eq!(contract["schema_version"], 1);
    assert_eq!(contract["operations"].as_array().unwrap().len(), 5);
    for op in contract["operations"].as_array().unwrap() {
        let path = op["path"].as_str().unwrap();
        let example = op["example"].clone();
        for filter in op["filters"].as_array().unwrap() {
            let mut input = example.clone();
            input[filter["name"].as_str().unwrap()] = filter["example"].clone();
            let reply = fixture
                .call_json(
                    Identity::Resolved("alice"),
                    "POST",
                    path,
                    &input.to_string(),
                )
                .await;
            assert_eq!(
                reply.response.status,
                200,
                "{path} {}: {}",
                filter["name"],
                body(&reply)
            );
        }
        let reply = fixture
            .call_json(
                Identity::Resolved("alice"),
                "POST",
                path,
                r#"{"not_a_filter":true}"#,
            )
            .await;
        assert_eq!(reply.response.status, 400);
        let error = body(&reply);
        assert_eq!(error["validation"]["code"], "unknown_filter");
        assert_eq!(error["validation"]["field"], "not_a_filter");
        let names: Vec<_> = op["filters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].clone())
            .collect();
        assert_eq!(error["validation"]["alternatives"], json!(names));
    }
}

#[tokio::test]
async fn query_validation_is_structured_without_echoing_sensitive_values() {
    let fixture = Fixture::new();
    for (input, code, field, value_type) in [
        (json!({"methd":"GET"}), "unknown_filter", "methd", "string"),
        (
            json!({"secret-search-marker.invalid":false}),
            "unknown_filter",
            "<unrecognized>",
            "boolean",
        ),
        (
            json!({"from_ts":"2026-11-29"}),
            "invalid_integer",
            "from_ts",
            "string",
        ),
        (json!({"offset":1.5}), "invalid_integer", "offset", "number"),
        (json!({"limit":true}), "invalid_integer", "limit", "boolean"),
        (json!({"limit":0}), "out_of_range", "limit", "integer"),
        (json!({"offset":-1}), "out_of_range", "offset", "integer"),
        (
            json!({"from_ts":"-9223372036854775809"}),
            "out_of_range",
            "from_ts",
            "string",
        ),
        (
            json!({"to_ts":"9223372036854775808"}),
            "out_of_range",
            "to_ts",
            "string",
        ),
        (
            json!({"status_class":"9xx"}),
            "invalid_enum",
            "status_class",
            "string",
        ),
        (
            json!({"from_ts":1001,"to_ts":1000}),
            "invalid_combination",
            "from_ts",
            "integer",
        ),
        (
            json!({"status_min":500,"status_max":200}),
            "invalid_combination",
            "status_min",
            "integer",
        ),
        (
            json!({"offset":"9223372036854775808"}),
            "out_of_range",
            "offset",
            "string",
        ),
        (
            json!({"q":["secret-search-marker"]}),
            "invalid_type",
            "q",
            "array",
        ),
    ] {
        let reply = fixture
            .call_json(
                Identity::Resolved("alice"),
                "POST",
                "/api/flows/search",
                &input.to_string(),
            )
            .await;
        assert_eq!(reply.response.status, 400);
        let error = body(&reply);
        assert_eq!(error["validation"]["code"], code);
        assert_eq!(error["validation"]["field"], field);
        assert_eq!(error["validation"]["value_type"], value_type);
        assert!(
            error["validation"]["expected"]
                .as_str()
                .is_some_and(|v| !v.is_empty())
        );
        assert!(error.get("flows").is_none());
        assert!(!error.to_string().contains("secret-search-marker"));
    }
    for path in ["/api/flows/body-search", "/api/flows/request-body-search"] {
        for (input, code, field) in [
            (json!({}), "required_filter", "engagement_id"),
            (
                json!({"engagement_id":"query-1693"}),
                "required_filter",
                "query",
            ),
            (
                json!({"engagement_id":"query-1693","query":"   "}),
                "invalid_value",
                "query",
            ),
        ] {
            let reply = fixture
                .call_json(
                    Identity::Resolved("alice"),
                    "POST",
                    path,
                    &input.to_string(),
                )
                .await;
            assert_eq!(reply.response.status, 400);
            assert_eq!(body(&reply)["validation"]["code"], code);
            assert_eq!(body(&reply)["validation"]["field"], field);
        }
    }
}

#[tokio::test]
async fn effective_query_matches_normalization_and_inclusive_millisecond_boundaries() {
    let fixture = Fixture::new();
    add_query_record(&fixture, "alice", "boundary-1000", 1000, "GET", 201);
    add_query_record(&fixture, "alice", "boundary-1001", 1001, "GET", 404);
    add_query_record(&fixture, "alice", "boundary-1002", 1002, "POST", 404);
    let post=fixture.call_json(Identity::Resolved("alice"),"POST","/api/flows/search",r#"{"engagement_id":"query-1693","method":"get","status_class":"4XX","from_ts":"1001","to_ts":1001,"limit":999}"#).await;
    assert_eq!(post.response.status, 200);
    let value = body(&post);
    assert_eq!(value["count"], 1); // returned rows; legacy readers need only these two fields
    assert_eq!(value["flows"][0]["request_id"], "boundary-1001");
    assert_eq!(value["flows"][0]["method"], "GET");
    assert_eq!(value["flows"][0]["status_code"], 404);
    assert_eq!(value["flows"][0]["path"], "/boundary-1001");
    assert!(value["flows"][0]["id"].is_i64());
    let effective = &value["effective_query"];
    assert_eq!(effective["filters"]["method"], "GET");
    assert_eq!(effective["filters"]["status_class"], "4xx");
    assert_eq!(effective["filters"]["from_ts"], 1001);
    assert_eq!(effective["filters"]["limit"], 500);
    assert_eq!(effective["limit_clamped"], true);
    assert_eq!(effective["defaulted_fields"], json!(["offset"]));
    let get=fixture.call_json(Identity::Resolved("alice"),"GET","/api/flows/search?engagement_id=query-1693&method=get&status_class=4XX&from_ts=1001&to_ts=1001&limit=999","").await;
    assert_eq!(body(&get), value);
    let defaults = fixture
        .call_json(Identity::Resolved("alice"), "GET", "/api/flows/search", "")
        .await;
    let defaults = body(&defaults);
    assert_eq!(defaults["effective_query"]["supplied_fields"], json!([]));
    assert_eq!(
        defaults["effective_query"]["defaulted_fields"],
        json!(["limit", "offset"])
    );
    assert_eq!(defaults["pagination"]["limit"], 50);
    assert_eq!(defaults["pagination"]["offset"], 0);
}

#[tokio::test]
async fn signed_timestamp_windows_include_both_boundaries() {
    let fixture = Fixture::new();
    for ts in [i64::MIN, -2, -1, 0, 1, i64::MAX] {
        add_query_record(&fixture, "alice", &format!("signed-{ts}"), ts, "GET", 200);
    }
    for (from_ts, to_ts, expected) in [
        (-1, 0, vec!["signed-0".to_string(), "signed--1".to_string()]),
        (i64::MIN, i64::MIN, vec![format!("signed-{}", i64::MIN)]),
        (i64::MAX, i64::MAX, vec![format!("signed-{}", i64::MAX)]),
    ] {
        let input = json!({"from_ts":from_ts.to_string(),"to_ts":to_ts});
        let post = fixture
            .call_json(
                Identity::Resolved("alice"),
                "POST",
                "/api/flows/search",
                &input.to_string(),
            )
            .await;
        assert_eq!(post.response.status, 200);
        let value = body(&post);
        let ids: Vec<_> = value["flows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|flow| flow["request_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, expected);
        assert_eq!(value["count"], expected.len());
        assert_eq!(value["effective_query"]["filters"]["from_ts"], from_ts);
        assert_eq!(value["effective_query"]["filters"]["to_ts"], to_ts);
        let get = fixture
            .call_json(
                Identity::Resolved("alice"),
                "GET",
                &format!("/api/flows/search?from_ts={from_ts}&to_ts={to_ts}"),
                "",
            )
            .await;
        assert_eq!(get.response.status, 200);
        assert_eq!(body(&get), value);
    }
}

#[tokio::test]
async fn every_paged_query_traverses_ties_without_omissions_or_duplicates() {
    let fixture = Fixture::new();
    for i in 0..6 {
        add_query_record(
            &fixture,
            "alice",
            &format!("page-{i}"),
            1000,
            "GET",
            200 + i,
        );
    }
    for path in [
        "/api/flows/search",
        "/api/flows/endpoints",
        "/api/flows/body-search",
        "/api/flows/request-body-search",
    ] {
        let mut filters = json!({"engagement_id":"query-1693","limit":2});
        if path.contains("body-search") {
            filters["query"] = json!("syntheticneedle");
        }
        let mut seen = std::collections::BTreeSet::new();
        for page in 0..3 {
            filters["offset"] = json!(page * 2);
            let reply = fixture
                .call_json(
                    Identity::Resolved("alice"),
                    "POST",
                    path,
                    &filters.to_string(),
                )
                .await;
            assert_eq!(reply.response.status, 200, "{path}: {}", body(&reply));
            let value = body(&reply);
            assert_eq!(value["count"], 2);
            assert_eq!(value["pagination"]["has_more"], page < 2);
            assert_eq!(
                value["pagination"]["next_offset"],
                if page < 2 {
                    json!((page + 1) * 2)
                } else {
                    Value::Null
                }
            );
            let rows = if path.ends_with("endpoints") {
                &value["endpoints"]
            } else {
                &value["flows"]
            };
            for row in rows.as_array().unwrap() {
                assert!(
                    seen.insert(row["path"].as_str().unwrap().to_owned()),
                    "{path}: duplicate"
                );
            }
        }
        assert_eq!(seen.len(), 6);
        let exhausted = fixture
            .call_json(Identity::Resolved("alice"), "POST", path, &{
                filters["offset"] = json!(6);
                filters.to_string()
            })
            .await;
        assert_eq!(body(&exhausted)["count"], 0);
        assert_eq!(body(&exhausted)["pagination"]["has_more"], false);
    }
}

#[tokio::test]
async fn empty_hints_are_passive_private_and_independent_of_other_principals() {
    let fixture = Fixture::new();
    add_query_record(&fixture, "alice", "own-record", 1000, "GET", 200);
    let queries = [
        (
            "/api/flows/search",
            json!({"q":"secret-search-marker","limit":1}),
        ),
        (
            "/api/flows/search",
            json!({"engagement_id":"query-1693","limit":1}),
        ),
        ("/api/flows/endpoints", json!({"engagement_id":"absent"})),
        ("/api/flows/facets", json!({"engagement_id":"absent"})),
        (
            "/api/flows/body-search",
            json!({"engagement_id":"query-1693","query":"secret-search-marker"}),
        ),
        (
            "/api/flows/request-body-search",
            json!({"engagement_id":"query-1693","query":"secret-search-marker"}),
        ),
    ];
    let mut before = Vec::new();
    for (path, filters) in &queries {
        let reply = fixture
            .call_json(
                Identity::Resolved("alice"),
                "POST",
                path,
                &filters.to_string(),
            )
            .await;
        assert_eq!(reply.response.status, 200);
        assert_eq!(reply.policy_evaluations, 0);
        assert!(reply.audit.is_none());
        before.push(body(&reply));
    }
    for i in 0..4 {
        add_query_record(
            &fixture,
            "bob",
            &format!("private-secret-{i}"),
            2000,
            "POST",
            403,
        );
    }
    let connection =
        rusqlite::Connection::open(fixture.directory.path().join("flows.sqlite")).unwrap();
    // Hold a writer exclusion lock. Any diagnostic write would now fail.
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    for ((path, filters), expected) in queries.iter().zip(&before) {
        let reply = fixture
            .call_json(
                Identity::Resolved("alice"),
                "POST",
                path,
                &filters.to_string(),
            )
            .await;
        let value = body(&reply);
        assert_eq!(&value, expected, "{path}");
        assert_eq!(reply.policy_evaluations, 0);
        assert!(reply.audit.is_none());
        let mut forged = filters.clone();
        forged["evidence_owner"] = json!("bob");
        let forged = fixture
            .call_json(
                Identity::Resolved("alice"),
                "POST",
                path,
                &forged.to_string(),
            )
            .await;
        assert_eq!(
            body(&forged),
            value,
            "{path}: supplied scope expanded access"
        );
        let mut diagnostics = value.clone();
        diagnostics.as_object_mut().unwrap().remove("flows");
        assert!(!diagnostics.to_string().contains("secret-search-marker"));
        assert!(!diagnostics.to_string().contains("private-secret"));
        let hints = value["hints"].as_array().unwrap();
        assert!(hints.len() <= 3);
        if !hints.is_empty() {
            assert_eq!(hints[0]["kind"], "observed");
            assert_eq!(hints[1]["kind"], "possible");
            assert_eq!(hints[2]["kind"], "unavailable");
            let example = &hints[1]["example"];
            let suggested = fixture
                .call_json(
                    Identity::Resolved("alice"),
                    example["method"].as_str().unwrap(),
                    example["path"].as_str().unwrap(),
                    &example["filters"].to_string(),
                )
                .await;
            assert_eq!(suggested.response.status, 200);
        }
    }
    connection.execute_batch("ROLLBACK").unwrap();
    assert!(
        fixture
            .store
            .get_flow_tags(1)
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Dropping the query table makes any hidden broader read observable. Discovery
    // remains available, while a real query stays a failure, never empty success.
    connection.execute_batch("DROP TABLE flows").unwrap();
    let error = fixture
        .call_json(Identity::Resolved("alice"), "GET", "/api/flows/search", "")
        .await;
    assert_eq!(error.response.status, 500);
    assert!(body(&error).get("flows").is_none());
    assert!(body(&error).get("hints").is_none());
    let discovery = fixture
        .call_json(
            Identity::Resolved("alice"),
            "GET",
            "/api/flows/contract",
            "",
        )
        .await;
    assert_eq!(discovery.response.status, 200);
}
