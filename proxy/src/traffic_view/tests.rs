use super::*;

fn view(max_flows: usize, max_bytes: usize) -> Arc<TrafficView> {
    Arc::new(TrafficView::new(max_flows, max_bytes))
}

fn begin(view: &Arc<TrafficView>, id: &str, agent: Option<&str>, started: f64) -> Arc<Exchange> {
    view.begin(RequestInfo {
        id: id.into(),
        connection_id: "owned-connection".into(),
        agent: agent.map(str::to_owned),
        method: "POST".into(),
        url: "https://owned.invalid/path?query=value".into(),
        headers: vec![
            ("X-Duplicate".into(), "first".into()),
            ("x-duplicate".into(), "second".into()),
        ],
        started,
    })
}

fn metadata(exchange: &Exchange, value: Value) {
    exchange.metadata(value.as_object().unwrap());
}

fn ids(view: &TrafficView) -> Vec<String> {
    view.flows().unwrap()["flows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().into())
        .collect()
}

#[test]
fn resource_ownership_distinguishes_variants_shared_references_and_spooled_bytes() {
    let view = view(20, 1024 * 1024);
    let a = begin(&view, "a", Some("alice"), 1.);
    let b = begin(&view, "b", Some("alice"), 1.);
    let c = begin(&view, "c", Some("bob"), 1.);
    let d = begin(&view, "d", Some("alice"), 1.);
    let e = begin(&view, "ws", Some("alice"), 1.);
    for exchange in [&a, &b, &d, &e] {
        exchange.resource_subject(&crate::host_runs::AgentRun {
            agent: "alice".into(),
            agent_id: "ag-alice".into(),
            run_id: "run-alice".into(),
        });
    }
    c.resource_subject(&crate::host_runs::AgentRun {
        agent: "bob".into(),
        agent_id: "ag-bob".into(),
        run_id: "run-bob".into(),
    });
    for exchange in [&a, &b, &d] {
        exchange.response_body(Some(b"private-payload"));
        exchange.finish_at(None, 2.);
    }
    c.response_body(Some(b"another-variant"));
    {
        let mut state = view.lock();
        let shared = match &state.rows["a"].response_body {
            Body::Bytes(b) => b.clone(),
            _ => panic!(),
        };
        state.rows["d"].response_body = Body::Bytes(shared);
    }
    e.websocket_start(2.);
    let spool = Arc::new(crate::websocket::MessageContent::from_file_for_test(
        b"spooled-private",
        15,
    ));
    e.websocket_message(
        crate::websocket::MessageType::Binary,
        false,
        2.,
        spool.clone(),
    );
    e.websocket_message(crate::websocket::MessageType::Binary, false, 3., spool);
    let report = view.resources(None, true);
    assert_eq!(report["http_logical_bytes"], 60);
    assert_eq!(report["http_owned_capacity_bytes"], 45);
    assert_eq!(report["websocket_logical_bytes"], 30);
    assert_eq!(report["websocket_owned_capacity_bytes"], 0);
    assert_eq!(report["websocket_disk_bytes"], 15);
    let alice_group = report["contributors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["agent"] == "alice")
        .unwrap();
    assert_eq!(alice_group["websocket_messages"], 2);
    assert_eq!(alice_group["websocket_logical_bytes"], 30);
    assert_eq!(report["completed_retained_flows"], 3);
    assert_eq!(report["active_flows"], 2);
    assert_eq!(report["duplicates"]["identical_separate_allocations"], 1);
    assert_eq!(report["duplicates"]["shared_references"], 1);
    assert_eq!(report["duplicates"]["distinct_variants"], 2);
    assert_eq!(
        report["duplicates"]["hypothetical_logical_savings_bytes"],
        15
    );
    let alice = view.resources(
        Some(&[ResourceSubject {
            agent_id: "ag-alice".into(),
            runs: vec![],
        }]),
        true,
    );
    assert_eq!(alice["flows"], 4);
    assert!(!alice.to_string().contains("bob"));
    assert!(!report.to_string().contains("private"));
    assert!(!report.to_string().contains("query=value"));
    assert_eq!(
        view.resources(
            Some(&[ResourceSubject {
                agent_id: "ag-new-alice".into(),
                runs: vec![]
            }]),
            false
        )["flows"],
        0
    );
    assert_eq!(
        view.resources(
            Some(&[ResourceSubject {
                agent_id: "ag-alice".into(),
                runs: vec!["wrong-run".into()]
            }]),
            false
        )["flows"],
        0
    );
    drop((a, b, c, d, e));
    view.configure(1, 1);
    let cleaned = view.resources(None, false);
    assert!(cleaned["settings"]["pruned_flows"].as_u64().unwrap() > 0);
}

#[test]
fn resource_collection_ranks_late_large_owners_and_releases_observed_payloads() {
    let view = view(2000, 16 * 1024 * 1024);
    let body = vec![b'x'; 8 * 1024];
    for index in 0..256 {
        let exchange = view.begin(RequestInfo {
            id: format!("small-{index}"),
            connection_id: "c".into(),
            agent: Some("alice".into()),
            method: "GET".into(),
            url: format!("https://small.invalid/{index}"),
            headers: vec![],
            started: 1.,
        });
        exchange.response_body(Some(&body));
        exchange.finish_at(None, 2.);
    }
    let large = view.begin(RequestInfo {
        id: "late-large".into(),
        connection_id: "c".into(),
        agent: Some("alice".into()),
        method: "GET".into(),
        url: "https://large.invalid/plugin-list".into(),
        headers: vec![],
        started: 1.,
    });
    large.response_body(Some(&vec![b'y'; 4 * 1024 * 1024]));
    large.finish_at(None, 2.);
    drop(large);
    let weak = {
        let state = view.lock();
        match &state.rows["late-large"].response_body {
            Body::Bytes(body) => Arc::downgrade(body),
            _ => panic!(),
        }
    };
    let started = std::time::Instant::now();
    let mut bytes = 0;
    for _ in 0..4 {
        let report = view.resources(None, true);
        assert_eq!(
            report["contributors"][0]["endpoint"],
            "large.invalid/plugin-list"
        );
        assert_eq!(report["contributors"].as_array().unwrap().len(), 128);
        assert_eq!(report["http_owned_capacity_bytes"], 6 * 1024 * 1024);
        assert!(!report.to_string().contains("data_base64"));
        bytes = report.to_string().len();
    }
    eprintln!(
        "resource pressure collection: 257 flows, 6 MiB payloads, four deep reports in {:?}, last document {} bytes",
        started.elapsed(),
        bytes
    );
    assert_eq!(
        weak.strong_count(),
        1,
        "diagnostic reads retained a payload reference"
    );
    view.configure(1, 1);
    assert!(weak.upgrade().is_none());
    assert_eq!(view.resources(None, false)["http_owned_capacity_bytes"], 0);
}

#[test]
fn pending_body_headers_early_response_and_late_request_remain_one_row() {
    let view = view(10, 1024);
    let exchange = begin(&view, "first", Some("alice"), 1.0);
    assert_eq!(view.detail("first").unwrap()["state"], "pending");
    assert_eq!(
        view.body("first", Side::Request).unwrap(),
        json!({"available":false,"size":0,"reason":"pending","data_base64":null})
    );
    assert!(view.detail("first").unwrap()["request_completed"].is_null());
    assert!(view.detail("first").unwrap()["response_head_observed"].is_null());
    assert_eq!(
        view.detail("first").unwrap()["request_headers"],
        json!([["X-Duplicate", "first"], ["x-duplicate", "second"]])
    );
    exchange.response_head(
        413,
        vec![
            ("X-Duplicate".into(), "ÿ".into()),
            ("X-Duplicate".into(), "two".into()),
        ],
    );
    exchange.response_body(None);
    exchange.finish_at(None, 3.0);
    assert_eq!(
        view.body("first", Side::Request).unwrap()["reason"],
        "pending"
    );
    exchange.request_headers(vec![("Content-Length".into(), "3".into())]);
    exchange.request_body(Some(&[0, 255, 10]));
    metadata(
        &exchange,
        json!({"agent":"forged","test_id":"owned-test","test_role":"client"}),
    );
    exchange.finish_at(Some("late failure must not replace terminal"), 5.0);
    let detail = view.detail("first").unwrap();
    assert_eq!(detail["state"], "complete");
    assert_eq!(detail["ended"], 3.0);
    assert_eq!(detail["error"], Value::Null);
    assert_eq!(detail["status"], 413);
    assert_eq!(detail["request_headers"], json!([["Content-Length", "3"]]));
    assert_eq!(
        detail["response_headers"],
        json!([["X-Duplicate", "ÿ"], ["X-Duplicate", "two"]])
    );
    assert_eq!(
        detail["metadata"],
        json!({"agent":"alice","test_id":"owned-test","test_role":"client"})
    );
    assert_eq!(
        view.body("first", Side::Request).unwrap(),
        json!({"available":true,"size":3,"reason":null,"data_base64":"AP8K"})
    );
    assert_eq!(
        view.body("first", Side::Response).unwrap()["reason"],
        "streamed_or_unavailable"
    );
    exchange.request_body(Some(&[]));
    assert_eq!(
        view.body("first", Side::Request).unwrap(),
        json!({"available":true,"size":0,"reason":null,"data_base64":""})
    );
    drop(exchange);
    assert_eq!(ids(&view), vec!["first"]);
    assert_eq!(view.detail("first").unwrap()["state"], "complete");

    let unfinished = begin(&view, "unfinished-request", Some("alice"), 4.);
    unfinished.finish(None);
    assert_eq!(
        view.body("unfinished-request", Side::Request).unwrap()["reason"],
        "pending"
    );
    drop(unfinished);
    assert_eq!(
        view.body("unfinished-request", Side::Request).unwrap()["reason"],
        "streamed_or_unavailable"
    );
}

#[test]
fn http_phase_timestamps_keep_body_boundaries_separate_from_exchange_end() {
    let view = view(10, 1024);
    let complete = begin(&view, "phase-complete", None, 10.0);
    let initial = view.detail("phase-complete").unwrap();
    for key in [
        "request_completed",
        "response_head_observed",
        "response_completed",
    ] {
        assert!(
            initial[key].is_null(),
            "{key} must be unavailable before observation"
        );
    }
    complete.request_body_at(Some(&[]), 11.0);
    complete.response_head_observed_at(
        204,
        None,
        vec![("x-phase".into(), "first".into())],
        None,
        12.0,
    );
    complete.response_head_observed_at(
        206,
        Some("HTTP/2.0"),
        vec![("x-phase".into(), "second".into())],
        Some(b"Partial"),
        15.0,
    );
    complete.response_body_complete_at(Some(&[]), 13.0);
    complete.finish_at(None, 14.0);
    let detail = view.detail("phase-complete").unwrap();
    assert_eq!(detail["request_completed"], 11.0);
    assert_eq!(detail["response_head_observed"], 12.0);
    assert_eq!(detail["status"], 206);
    assert_eq!(detail["response_headers"], json!([["x-phase", "second"]]));
    assert_eq!(detail["response_completed"], 13.0);
    assert_eq!(detail["ended"], 14.0);

    let failed = begin(&view, "phase-failed", None, 20.0);
    failed.response_head_observed_at(502, None, Vec::new(), None, 21.0);
    failed.response_body(None);
    failed.finish_at(Some("owned response error"), 22.0);
    let detail = view.detail("phase-failed").unwrap();
    assert_eq!(detail["response_head_observed"], 21.0);
    assert!(detail["request_completed"].is_null());
    assert!(detail["response_completed"].is_null());
    assert_eq!(detail["ended"], 22.0);

    let incomplete = begin(&view, "phase-incomplete", None, 30.0);
    drop(incomplete);
    let detail = view.detail("phase-incomplete").unwrap();
    assert!(detail["request_completed"].is_null());
    assert!(detail["response_head_observed"].is_null());
    assert!(detail["response_completed"].is_null());
    assert!(detail["ended"].is_number());
}

#[test]
fn upstream_connection_observations_keep_direct_peer_and_unavailable_parent_phases() {
    let view = view(10, 1024);
    let direct_v4 = begin(&view, "upstream-v4", None, 40.0);
    let mut v4 = UpstreamConnectionObservation::new(
        "upstream-direct-v4".into(),
        UpstreamRoute::Direct,
        Some(41.0),
    );
    v4.peer = Some("192.0.2.10:8443".parse().unwrap());
    v4.tcp_setup = Some(42.0);
    direct_v4.upstream_connection(v4);
    direct_v4.upstream_tls(43.0);
    direct_v4.upstream_tls(44.0);
    assert_eq!(
        view.detail("upstream-v4").unwrap()["upstream"],
        json!({
            "id":"upstream-direct-v4", "route":"direct", "peer":"192.0.2.10:8443",
            "started":41.0, "tcp_setup":42.0, "tls_setup":43.0
        })
    );

    let direct_v6 = begin(&view, "upstream-v6", None, 50.0);
    let mut v6 = UpstreamConnectionObservation::new(
        "upstream-direct-v6".into(),
        UpstreamRoute::Direct,
        Some(51.0),
    );
    v6.peer = Some("[2001:db8::10]:9443".parse().unwrap());
    v6.tcp_setup = Some(52.0);
    direct_v6.upstream_connection(v6);
    assert_eq!(
        view.detail("upstream-v6").unwrap()["upstream"]["peer"],
        "[2001:db8::10]:9443"
    );

    let parent = begin(&view, "upstream-parent", None, 60.0);
    let parent_observation = UpstreamConnectionObservation::new(
        "upstream-parent-route".into(),
        UpstreamRoute::Parent,
        None,
    );
    parent.upstream_connection(parent_observation);
    parent.upstream_tls(61.0);
    assert_eq!(
        view.detail("upstream-parent").unwrap()["upstream"],
        json!({
            "id":"upstream-parent-route", "route":"parent", "peer":null,
            "started":null, "tcp_setup":null, "tls_setup":61.0
        })
    );
}

#[test]
fn last_handle_cancellation_error_and_replaced_id_do_not_resurrect_rows() {
    let view = view(10, 1024);
    let first = begin(&view, "same", Some("alice"), 1.0);
    let first_copy = Arc::clone(&first);
    drop(first);
    assert_eq!(view.detail("same").unwrap()["state"], "pending");
    let replacement = begin(&view, "same", Some("bob"), 2.0);
    first_copy.request_body(Some(b"stale"));
    first_copy.finish_at(Some("stale"), 3.0);
    drop(first_copy);
    assert_eq!(view.detail("same").unwrap()["agent"], "bob");
    assert_eq!(view.detail("same").unwrap()["state"], "pending");
    replacement.response_head(502, Vec::new());
    replacement.finish_at(Some("owned transport failure"), 4.0);
    drop(replacement);
    assert_eq!(view.detail("same").unwrap()["state"], "error");
    assert_eq!(
        view.detail("same").unwrap()["error"],
        "owned transport failure"
    );
    let pending = begin(&view, "cancelled", None, 5.0);
    drop(pending);
    assert_eq!(view.detail("cancelled").unwrap()["state"], "incomplete");
    assert_eq!(view.detail("cancelled").unwrap()["error"], "cancelled");
    assert_eq!(
        view.body("cancelled", Side::Request).unwrap()["reason"],
        "streamed_or_unavailable"
    );
    assert_eq!(
        view.body("cancelled", Side::Response).unwrap()["reason"],
        "streamed_or_unavailable"
    );
    assert!(view.detail("cancelled").unwrap()["ended"].is_number());
    let survivor = begin(&view, "survivor", None, 6.0);
    let weak = Arc::downgrade(&view);
    drop(view);
    assert!(weak.upgrade().is_none());
    survivor.request_body(Some(b"no detached store"));
    drop(survivor);
}

#[test]
fn hidden_terminal_rows_evict_by_completion_then_id_and_active_handles_survive_targets() {
    let view = view(4, 100);
    let late_start = begin(&view, "a", Some("alice"), 30.0);
    let early_start = begin(&view, "b", Some("bob"), 1.0);
    let tied = begin(&view, "c", Some("bob"), 2.0);
    late_start.finish_at(None, 10.0);
    early_start.finish_at(None, 5.0);
    tied.finish_at(None, 5.0);
    drop((late_start, early_start, tied));
    view.set_scope(&json!({"agent":"alice"})).unwrap();
    view.configure(2, 100);
    assert!(view.detail("b").is_none());
    assert!(view.detail("c").is_some());
    assert_eq!(ids(&view), vec!["a"]);
    // Hidden rows are included in both count and byte pressure.
    let active = begin(&view, "active", Some("alice"), 40.0);
    active.request_body(Some(&[7; 200]));
    active.finish_at(None, 41.0);
    view.configure(1, 10);
    assert!(view.detail("a").is_none());
    assert!(view.detail("c").is_none());
    assert_eq!(view.body("active", Side::Request).unwrap()["size"], 200);
    // A live observer can still provide late request facts after response EOM.
    active.request_body(Some(b"late"));
    drop(active);
    assert!(view.detail("active").is_some());
    let too_big = begin(&view, "too-big", None, 50.0);
    too_big.response_body(Some(&[1; 20]));
    too_big.finish_at(None, 51.0);
    drop(too_big);
    assert!(view.detail("active").is_none());
    assert!(view.detail("too-big").is_none());
}

#[test]
fn scope_validation_clearing_truthiness_and_exact_display() {
    let view = view(10, 1024);
    let selected = view
        .set_scope(
            &json!({"agent":"a.b \"q\"","test_id":"x+y","intent":" ","role":"r","expect":"e"}),
        )
        .unwrap();
    assert_eq!(
        selected["effective_filter"],
        "~meta \"^agent:\\ a\\.b\\ \\\"q\\\"$\" & ~meta \"^test_id:\\ x\\+y$\" & ~meta \"^test_intent:\\ \\ $\" & ~meta \"^test_role:\\ r$\" & ~meta \"^test_expect:\\ e$\""
    );
    assert_eq!(selected["user_filter"], "");
    for (input, error) in [
        (json!([]), "request body must be a JSON object"),
        (json!({"z":0,"a":0}), "unknown scope field(s): a, z"),
        (
            json!({"agent":false,"unattributed":[0]}),
            "agent and unattributed are mutually exclusive",
        ),
        (
            json!({"agent":""}),
            "agent must be a non-empty string or null",
        ),
        (
            json!({"test_id":false}),
            "test_id must be a non-empty string or null",
        ),
    ] {
        assert_eq!(view.set_scope(&input).unwrap_err(), error);
        assert_eq!(view.scope(), selected);
    }
    for raw in [json!([0]), json!({"x":false}), json!("yes"), json!(1)] {
        let result = view.set_scope(&json!({"unattributed":raw})).unwrap();
        assert_eq!(result["unattributed"], raw);
        assert_eq!(result["agent"], Value::Null);
        assert_eq!(result["test_id"], Value::Null);
        assert_eq!(result["effective_filter"], "!(~meta ^agent:)");
    }
    for raw in [
        Value::Null,
        json!(false),
        json!(0),
        json!(-0.0),
        json!(""),
        json!([]),
        json!({}),
    ] {
        assert_eq!(
            view.set_scope(&json!({"unattributed":raw})).unwrap()["effective_filter"],
            ""
        );
    }
    assert_eq!(
        view.set_scope(&json!({})).unwrap(),
        json!({"agent":null,"unattributed":false,"test_id":null,"intent":null,"role":null,"expect":null,"user_filter":"","effective_filter":""})
    );
}

#[test]
fn scope_matches_source_default_multiline_metadata_and_facets_use_all_rows() {
    let view = view(10, 1024);
    let alice = begin(&view, "alice", Some("Alice"), 1.0);
    let bob = begin(&view, "bob", Some("Bob"), 2.0);
    let no_agent = begin(&view, "none", None, 3.0);
    metadata(
        &alice,
        json!({"test_id":"one","test_intent":"read","test_role":true,"test_expect":["ok",null]}),
    );
    metadata(
        &bob,
        json!({"test_id":"two","test_intent":"write","test_role":false,"test_expect":{"ok":true}}),
    );
    metadata(
        &no_agent,
        json!({"test_id":"none","test_intent":"line1\nagent: injected\nline3","test_role":null}),
    );
    view.set_scope(&json!({"agent":"alice"})).unwrap();
    assert_eq!(ids(&view), vec!["alice"]);
    // Facet narrowing uses typed equality, unlike case-insensitive view filters.
    assert_eq!(view.facets()["test_id"], json!([]));
    view.set_scope(&json!({"agent":"Alice","test_id":"one","role":"missing"}))
        .unwrap();
    assert!(ids(&view).is_empty());
    let facets = view.facets();
    assert_eq!(
        facets["agent"],
        json!([{"value":"Alice","count":1},{"value":"Bob","count":1}])
    );
    assert_eq!(facets["test_id"], json!([{"value":"one","count":1}]));
    assert_eq!(facets["test_role"], json!([{"value":"True","count":1}]));
    assert_eq!(
        facets["test_expect"],
        json!([{"value":"['ok', None]","count":1}])
    );
    view.set_scope(&json!({"unattributed":true})).unwrap();
    // FMeta sees a new metadata-looking line inside the string value.
    assert!(ids(&view).is_empty());
    assert_eq!(
        view.facets()["test_role"],
        json!([{"value":"False","count":1},{"value":"True","count":1}])
    );
    metadata(&no_agent, json!({"test_intent":"ordinary"}));
    assert_eq!(ids(&view), vec!["none"]);
    view.set_scope(&json!({})).unwrap();
    assert_eq!(ids(&view), vec!["none", "bob", "alice"]);
    assert_eq!(
        view.facets()["test_expect"],
        json!([{"value":"['ok', None]","count":1},{"value":"{'ok': True}","count":1}])
    );
}

#[test]
fn owned_wiping_replaces_sensitive_values_and_handles_deep_metadata_cleanup() {
    let view = view(1, 100);
    let exchange = begin(&view, "owned", Some("alice"), 1.0);
    metadata(&exchange, json!({"nested":{"old":"secret"}}));
    metadata(&exchange, json!({"nested":{"new":"replacement"}}));
    assert_eq!(
        view.detail("owned").unwrap()["metadata"]["nested"],
        json!({"new":"replacement"})
    );
    let mut headers = vec![("Authorization".into(), "owned-secret".into())];
    wipe_headers(&mut headers);
    assert!(headers.is_empty());
    let mut value = json!({"owned-secret-key":"owned-secret-value"});
    for index in 0..8192 {
        value = if index % 2 == 0 {
            Value::Array(vec![value])
        } else {
            let mut map = Map::new();
            map.insert("nested".into(), value);
            Value::Object(map)
        };
    }
    wipe_json(&mut value);
    assert_eq!(value, Value::Null);
    assert_eq!(
        python_text(&json!([true,false,null,1.0,1e-7,"a'b",{"key":"value"}])),
        "[True, False, None, 1.0, 1e-07, \"a'b\", {'key': 'value'}]"
    );
}

// Regenerate the pure source fixture with proxy/tests/traffic_scope_source.py.
// Six of eight rows compare scope fields, display, selected matches and facets.
// The two source lexer differences have a separate explicit native control.
#[test]
fn six_actual_source_scope_and_facet_rows() {
    let rows: Value =
        serde_json::from_str(include_str!("../../tests/traffic_scope_source.json")).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 8);
    let supported = rows.as_array().unwrap().iter().filter(|fixture| {
        !matches!(
            fixture["name"].as_str(),
            Some("literal_scope" | "newline_scope")
        )
    });
    for fixture in supported {
        let view = view(100, 1024);
        let mut handles = Vec::new();
        for (index, metadata) in fixture["metadata"].as_array().unwrap().iter().enumerate() {
            let id = index.to_string();
            handles.push(begin(
                &view,
                &id,
                metadata.get("agent").and_then(Value::as_str),
                index as f64,
            ));
            // Direct fixture state includes source agent:null (not emitted by
            // our trusted Option<String> producer); this exercises only the
            // shared view's source metadata projection, not producer parity.
            view.lock().rows.get_mut(&id).unwrap().metadata = metadata.clone();
        }
        assert_eq!(
            view.set_scope(&fixture["scope"]).unwrap(),
            fixture["stats"],
            "{}",
            fixture["name"]
        );
        let visible = ids(&view);
        let matched: Vec<_> = (0..handles.len())
            .map(|index| visible.contains(&index.to_string()))
            .collect();
        assert_eq!(json!(matched), fixture["matches"], "{}", fixture["name"]);
        assert_eq!(view.facets(), fixture["facets"], "{}", fixture["name"]);
    }
}

#[test]
fn native_literal_selector_behavior_is_explicitly_distinct_from_source_lexer() {
    let view = view(100, 1024);
    let literal = begin(&view, "literal", Some("a.b[0]\" x"), 1.0);
    let regex_like = begin(&view, "regex", Some("aXb0\" x"), 2.0);
    view.set_scope(&json!({"agent":"a.b[0]\" x"})).unwrap();
    assert_eq!(ids(&view), vec!["literal"]); // Source oracle returns only regex.
    metadata(&literal, json!({"test_id":"a\nb"}));
    metadata(&regex_like, json!({"test_id":"a"}));
    view.set_scope(&json!({"test_id":"a\nb"})).unwrap(); // Source OptionsError.
    assert_eq!(ids(&view), vec!["literal"]);
}

fn ws_content(bytes: &[u8]) -> Arc<crate::websocket::MessageContent> {
    Arc::new(crate::websocket::MessageContent::from_bytes_for_test(
        bytes.to_vec(),
    ))
}

fn ws_ids(view: &TrafficView, id: &str) -> Vec<u64> {
    view.websocket_messages(id).unwrap()["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["id"].as_u64().unwrap())
        .collect()
}

#[test]
fn websocket_session_promotes_handshake_keeps_pages_and_preserves_first_close() {
    use crate::websocket::MessageType;
    let view = view(10, 1 << 20);
    let exchange = begin(&view, "socket", Some("alice"), 1.0);
    exchange.response_head(101, vec![("Upgrade".into(), "websocket".into())]);
    exchange.finish_at(None, 2.0);
    exchange.websocket_start(3.0);
    assert_eq!(view.detail("socket").unwrap()["state"], "websocket_open");
    assert_eq!(view.detail("socket").unwrap()["ended"], Value::Null);
    assert_eq!(view.lock().rows["socket"].ended, Some(2.0));
    let first = exchange
        .websocket_message(MessageType::Text, true, 4.0, ws_content(b"hello"))
        .unwrap();
    let second = exchange
        .websocket_message(
            MessageType::Binary,
            false,
            5.0,
            ws_content(&[0, 255, 128, 1]),
        )
        .unwrap();
    assert_eq!((first, second), (0, 1));
    // This is a scanner disposition, not a successful wire-delivery assertion.
    exchange.websocket_message_dropped(first, true);
    exchange.websocket_start(99.0);
    let transcript = view.websocket_messages("socket").unwrap();
    assert_eq!(transcript["websocket"]["started"], 3.0);
    assert_eq!(
        transcript["websocket"]["messages_meta"],
        json!({"count":2,"contentLength":9,"timestamp_last":5.0})
    );
    assert_eq!(
        transcript["messages"],
        json!([
            {"id":0,"type":"text","from_client":true,"timestamp":4.0,"dropped":true,"injected":false,"body":{"available":true,"size":5,"reason":null}},
            {"id":1,"type":"binary","from_client":false,"timestamp":5.0,"dropped":false,"injected":false,"body":{"available":true,"size":4,"reason":null}}
        ])
    );
    assert_eq!(
        view.websocket_message_body("socket", second, 1, 2).unwrap(),
        json!({"available":true,"offset":1,"total_size":4,"size":2,"data_base64":"/4A=","end":false,"reason":null})
    );
    assert_eq!(
        view.websocket_message_body("socket", second, 3, 99)
            .unwrap(),
        json!({"available":true,"offset":3,"total_size":4,"size":1,"data_base64":"AQ==","end":true,"reason":null})
    );
    assert_eq!(
        view.websocket_message_body("socket", second, 99, 99)
            .unwrap(),
        json!({"available":true,"offset":4,"total_size":4,"size":0,"data_base64":"","end":true,"reason":null})
    );
    assert_eq!(
        view.websocket_message_body("socket", second, 0, 0).unwrap()["end"],
        false
    );
    exchange.websocket_end(7.0, Some(false), Some(1000), Some("peer reason"), None);
    exchange.websocket_cancel(8.0);
    exchange.websocket_end(9.0, None, Some(1011), None, Some("late failure"));
    exchange.websocket_message_dropped(second, true); // in-flight worker after close
    assert!(
        exchange
            .websocket_message(MessageType::Text, true, 10.0, ws_content(b"late"))
            .is_none()
    );
    let detail = view.detail("socket").unwrap();
    assert_eq!(detail["state"], "complete");
    assert_eq!(detail["ended"], 7.0);
    assert_eq!(detail["websocket"]["closed_by_client"], false);
    assert_eq!(detail["websocket"]["close_code"], 1000);
    assert_eq!(detail["websocket"]["close_reason"], "peer reason");
    assert_eq!(
        view.websocket_messages("socket").unwrap()["messages"][1]["dropped"],
        true
    );
    drop(exchange);
    assert_eq!(view.detail("socket").unwrap()["state"], "complete");
}

#[test]
fn websocket_cancel_is_immediate_with_late_handles_and_drop_is_fallback_only() {
    use crate::websocket::MessageType;
    let view = view(10, 100);
    let exchange = begin(&view, "cancel", None, 1.0);
    exchange.finish_at(None, 2.0);
    exchange.websocket_start(3.0);
    let worker = exchange.clone();
    let message = exchange
        .websocket_message(MessageType::Text, true, 4.0, ws_content(b"observed"))
        .unwrap();
    exchange.websocket_cancel(5.0);
    drop(exchange);
    assert_eq!(view.detail("cancel").unwrap()["state"], "incomplete");
    assert_eq!(view.detail("cancel").unwrap()["ended"], 5.0);
    worker.websocket_message_dropped(message, true);
    assert_eq!(
        view.websocket_messages("cancel").unwrap()["messages"][0]["dropped"],
        true
    );
    assert!(
        worker
            .websocket_message(MessageType::Text, true, 6.0, ws_content(b"late"))
            .is_none()
    );
    worker.websocket_end(7.0, Some(true), Some(1000), Some("late close"), None);
    drop(worker);
    assert_eq!(view.detail("cancel").unwrap()["ended"], 5.0);
    assert_eq!(
        view.detail("cancel").unwrap()["websocket"]["close_code"],
        Value::Null
    );
    let unclosed = begin(&view, "fallback", None, 8.0);
    unclosed.finish_at(None, 9.0);
    unclosed.websocket_start(10.0);
    drop(unclosed);
    assert_eq!(view.detail("fallback").unwrap()["state"], "incomplete");
    assert_eq!(
        view.detail("fallback").unwrap()["websocket"]["state"],
        "incomplete"
    );
}

#[test]
fn websocket_pressure_is_global_and_uses_timestamp_flow_id_then_position() {
    use crate::websocket::MessageType;
    let view = view(10, 1000);
    let a = begin(&view, "a", Some("hidden"), 1.0);
    let b = begin(&view, "b", Some("visible"), 2.0);
    for exchange in [&a, &b] {
        exchange.finish_at(None, 3.0);
        exchange.websocket_start(4.0);
    }
    for time in [5.0, 5.0, 9.0] {
        a.websocket_message(MessageType::Text, true, time, ws_content(b"aaaa"))
            .unwrap();
    }
    for time in [1.0, 5.0, 8.0] {
        b.websocket_message(MessageType::Binary, false, time, ws_content(b"bbbb"))
            .unwrap();
    }
    a.websocket_message_dropped(0, true);
    view.set_scope(&json!({"agent":"visible"})).unwrap();
    view.configure(1, 12);
    assert_eq!(ids(&view), vec!["b"]);
    assert!(view.detail("a").is_some()); // count target cannot evict open sessions
    assert_eq!(ws_ids(&view, "a"), vec![2]);
    assert_eq!(ws_ids(&view, "b"), vec![1, 2]);
    assert_eq!(
        view.websocket_messages("a").unwrap()["websocket"]["trimmed_messages"],
        2
    );
    assert_eq!(
        view.websocket_messages("b").unwrap()["websocket"]["trimmed_messages"],
        1
    );
    assert!(view.websocket_message_body("a", 0, 0, 4).is_none());
    assert_eq!(
        a.websocket_message(MessageType::Text, true, 10.0, ws_content(b"cccc")),
        Some(3)
    );
    assert_eq!(ws_ids(&view, "a"), vec![2, 3]);
    assert_eq!(ws_ids(&view, "b"), vec![2]);
}

#[test]
fn websocket_terminal_flows_precede_trimming_and_latest_empty_or_oversized_survives() {
    use crate::websocket::MessageType;
    let view = view(20, 1000);
    let open = begin(&view, "open", None, 1.0);
    open.websocket_start(2.0);
    let old = ws_content(b"old-body");
    let weak = Arc::downgrade(&old);
    open.websocket_message(MessageType::Text, true, 3.0, old)
        .unwrap();
    open.websocket_message(MessageType::Binary, false, 4.0, ws_content(b"new-body"))
        .unwrap();
    let terminal = begin(&view, "terminal", None, 5.0);
    terminal.response_body(Some(b"terminal"));
    terminal.finish_at(None, 6.0);
    drop(terminal);
    view.configure(20, 16);
    assert!(view.detail("terminal").is_none());
    assert_eq!(ws_ids(&view, "open"), vec![0, 1]); // terminal bytes paid target first
    assert!(weak.upgrade().is_some());
    view.configure(20, 8);
    assert_eq!(ws_ids(&view, "open"), vec![1]);
    assert!(weak.upgrade().is_none()); // view released the immutable content owner
    open.websocket_message(MessageType::Text, true, 7.0, ws_content(b""))
        .unwrap();
    open.websocket_message(MessageType::Text, true, 8.0, ws_content(b"large-newest"))
        .unwrap();
    view.configure(20, 1);
    assert_eq!(ws_ids(&view, "open"), vec![2, 3]); // empty older and final oversized both remain
    open.websocket_message(MessageType::Text, true, 9.0, ws_content(b""))
        .unwrap();
    assert_eq!(ws_ids(&view, "open"), vec![2, 4]); // final empty protects itself, frees former latest
    assert_eq!(
        view.websocket_messages("open").unwrap()["websocket"]["messages_meta"]["contentLength"],
        0
    );
}

#[test]
fn websocket_close_time_controls_whole_flow_eviction_and_retains_closed_messages() {
    use crate::websocket::MessageType;
    let view = view(10, 1000);
    let later_ws = begin(&view, "later-ws", None, 1.0);
    later_ws.finish_at(None, 2.0);
    later_ws.websocket_start(3.0);
    later_ws
        .websocket_message(MessageType::Text, true, 4.0, ws_content(b"one"))
        .unwrap();
    later_ws
        .websocket_message(MessageType::Text, true, 5.0, ws_content(b"two"))
        .unwrap();
    later_ws.websocket_end(30.0, None, Some(1006), None, Some("transport_error"));
    let earlier_http = begin(&view, "earlier-http", None, 10.0);
    earlier_http.finish_at(None, 20.0);
    drop((later_ws, earlier_http));
    view.configure(1, 1000);
    assert!(view.detail("earlier-http").is_none());
    assert_eq!(ws_ids(&view, "later-ws"), vec![0, 1]);
    assert_eq!(view.detail("later-ws").unwrap()["state"], "error");
    assert_eq!(view.detail("later-ws").unwrap()["error"], "transport_error");
    assert_eq!(
        view.detail("later-ws").unwrap()["websocket"]["close_reason"],
        Value::Null
    );
    view.configure(1, 1);
    assert!(view.detail("later-ws").is_none()); // closed transcript is evicted as a whole
}

#[test]
fn upgrade_rejection_preserves_the_observed_response_and_first_error() {
    for error in [
        "unexpected upstream protocol switch",
        "WebSocket upgrade owner unavailable",
    ] {
        let view = view(10, 1024);
        let exchange = begin(&view, "rejected", Some("alice"), 1.0);
        exchange.request_body(Some(&[]));
        exchange.response_head(
            101,
            vec![
                ("Upgrade".into(), "websocket".into()),
                ("X-Observed".into(), "first".into()),
                ("x-observed".into(), "second".into()),
            ],
        );
        exchange.response_body(Some(&[]));
        exchange.finish_at(None, 2.0);
        let mut expected = view.detail("rejected").unwrap();
        let body = view.body("rejected", Side::Response).unwrap();
        expected["state"] = json!("error");
        expected["error"] = json!(error);

        exchange.websocket_rejected(error);
        assert_eq!(view.detail("rejected").unwrap(), expected);
        assert_eq!(view.body("rejected", Side::Response).unwrap(), body);
        assert!(view.websocket_messages("rejected").is_none());

        exchange.websocket_rejected("second rejection");
        exchange.finish_at(None, 3.0);
        exchange.finish_at(Some("later transport failure"), 4.0);
        drop(exchange);
        assert_eq!(view.detail("rejected").unwrap(), expected);
        assert_eq!(view.body("rejected", Side::Response).unwrap(), body);
    }
}

#[test]
fn upgrade_rejection_does_not_replace_other_completion_owners() {
    let view = view(10, 1024);
    for (id, status, complete, error, websocket) in [
        ("ordinary", 200, true, None, false),
        ("first-error", 101, true, Some("first error"), false),
        ("pending", 101, false, None, false),
        ("open-websocket", 101, true, None, true),
    ] {
        let exchange = begin(&view, id, Some("alice"), 1.0);
        exchange.response_head(status, Vec::new());
        if complete {
            exchange.finish_at(error, 2.0);
        }
        if websocket {
            exchange.websocket_start(3.0);
        }
        let before = view.detail(id).unwrap();
        exchange.websocket_rejected("must not replace the owner");
        assert_eq!(view.detail(id).unwrap(), before, "{id}");
    }
}

#[test]
fn upgrade_rejection_from_actual_validation_remains_an_http_observation() {
    use crate::websocket::Handshake;

    for accept in ["s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "invalid"] {
        let view = view(10, 1024);
        let exchange = begin(&view, "validation", Some("alice"), 1.0);
        let mut request = hyper::Request::builder()
            .uri("http://owned.invalid/socket")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(())
            .unwrap();
        let handshake = Handshake::request(&mut request).unwrap();
        let response = hyper::Response::builder()
            .status(101)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", accept)
            .body(())
            .unwrap();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect();
        exchange.response_head(101, headers);
        exchange.response_body(Some(&[]));
        exchange.finish_at(None, 2.0);
        let mut expected = view.detail("validation").unwrap();
        match handshake.response(&response) {
            Ok(_) => assert_ne!(accept, "invalid"),
            Err(error) => {
                assert_eq!(accept, "invalid");
                let reason = error.to_string();
                exchange.websocket_rejected(&reason);
                expected["state"] = json!("error");
                expected["error"] = json!(reason);
            }
        }
        assert_eq!(view.detail("validation").unwrap(), expected);
        assert!(view.websocket_messages("validation").is_none());
    }
}

// Regenerate with proxy/tests/traffic_websocket_source.py. These comparisons
// cover pruning selection, independently of the native observation schedule.
#[test]
fn six_actual_source_websocket_retention_controls() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../tests/traffic_websocket_source.json")).unwrap();
    let rows = &fixture["rows"];
    use crate::websocket::MessageType;
    fn bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
    assert_eq!(rows.as_array().unwrap().len(), 6);
    for row in rows.as_array().unwrap() {
        let input = &row["input"];
        let view = view(100, 1 << 20);
        let mut open = Vec::new();
        for flow in input["flows"].as_array().unwrap() {
            let exchange = begin(&view, flow["id"].as_str().unwrap(), None, 1.0);
            if let Some(body) = flow.get("response").and_then(Value::as_str) {
                exchange.response_body(Some(&bytes(body)));
            }
            exchange.finish_at(None, flow["http_end"].as_f64().unwrap());
            if let Some(messages) = flow.get("messages").and_then(Value::as_array) {
                exchange.websocket_start(1.0);
                for message in messages {
                    let id = exchange
                        .websocket_message(
                            MessageType::Text,
                            true,
                            message["timestamp"].as_f64().unwrap(),
                            ws_content(&bytes(message["hex"].as_str().unwrap())),
                        )
                        .unwrap();
                    exchange.websocket_message_dropped(id, message["dropped"].as_bool().unwrap());
                }
                if let Some(ended) = flow["ws_end"].as_f64() {
                    exchange.websocket_end(ended, Some(true), Some(1000), Some(""), None);
                } else {
                    open.push(exchange);
                }
            }
        }
        view.configure(
            input["max_flows"].as_u64().unwrap() as usize,
            input["max_bytes"].as_u64().unwrap() as usize,
        );
        let retained: Vec<_> = view.lock().rows.keys().cloned().collect();
        let mut messages = Map::new();
        let mut trimmed = 0;
        for id in &retained {
            if let Some(transcript) = view.websocket_messages(id) {
                messages.insert(id.clone(), json!(ws_ids(&view, id)));
                trimmed += transcript["websocket"]["trimmed_messages"]
                    .as_u64()
                    .unwrap();
            }
        }
        let retained_bytes: u64 = view.lock().rows.values().map(Row::retained_bytes).sum();
        let pruned = input["flows"].as_array().unwrap().len() - retained.len();
        assert_eq!(
            json!({"retained":retained,"messages":messages,"retained_bytes":retained_bytes,"pruned":pruned,"trimmed":trimmed}),
            row["result"],
            "{}",
            input["name"]
        );
    }
}
