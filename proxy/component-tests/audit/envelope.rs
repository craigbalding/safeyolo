use super::*;

#[test]
fn cleanup_of_deep_typed_objects_and_arrays_uses_an_owned_worklist() {
    std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(|| {
            let mut value = CircuitValue::Other(Value::String("owned private fixture".into()));
            for depth in 0..10_000 {
                value = if depth % 2 == 0 {
                    CircuitValue::Array(vec![value])
                } else {
                    CircuitValue::Object([("owned private key".into(), value)].into())
                };
            }
            wipe(&mut value);
            assert!(value.as_object().unwrap().is_empty());
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn current_ordinary_families_round_trip_their_owned_fields() {
    for kind in [
        Kind::Security,
        Kind::Gateway,
        Kind::Traffic,
        Kind::Ops,
        Kind::Admin,
        Kind::Agent,
        Kind::Coord,
    ] {
        let mut event = Event::new(
            format!("{}.fixture", kind.as_str()),
            kind,
            Severity::Low,
            "owned fixture",
        );
        event.event_id = Some("event-1".into());
        event.request_id = Some("request-1".into());
        event.agent = Some("alice".into());
        event.decision = Some(Decision::RequireApproval);
        event.approval = Some(Approval {
            required: true,
            approval_type: ApprovalType::NetworkEgress,
            key: "owned-key".into(),
            target: "owned.invalid".into(),
            scope_hint: serde_json::json!({"host":"owned.invalid"}).into(),
        });
        event.details = serde_json::json!({"count":7,"attribution":{
            "evidence_owner":"forged", "trusted_transport_identity":"forged"}})
        .into();
        event.attribution = Some(Attribution {
            evidence_owner: Some("alice".into()),
            status: Some(AttributionStatus::Resolved),
            ..Default::default()
        });
        let legacy = event
            .envelope(OffsetDateTime::UNIX_EPOCH)
            .unwrap()
            .json()
            .unwrap();
        let record = event.record(OffsetDateTime::UNIX_EPOCH);
        assert!(
            matches!(record, Record::Encoded(_)),
            "ordinary typed producer objects must select direct JSON"
        );
        let bytes = record.encode().unwrap();
        let row = crate::parse_record(&bytes).unwrap();
        assert_eq!(row, legacy);
        assert_eq!(row["schema_version"], 2);
        assert_eq!(row["kind"], kind.as_str());
        assert_eq!(row["request_id"], "request-1");
        assert_eq!(row["decision"], "require_approval");
        assert_eq!(row["approval"]["scope_hint"]["host"], "owned.invalid");
        assert_eq!(row["details"]["count"], 7);
        assert_eq!(row["details"]["attribution"]["evidence_owner"], "alice");
        assert!(
            row["details"]["attribution"]
                .get("trusted_transport_identity")
                .is_none()
        );
        assert!(!crate::nsm::is_scoped(&row));
        for (pointer, value) in [
            ("/kind", serde_json::json!("invented")),
            ("/event", serde_json::json!("other.fixture")),
            ("/ts", serde_json::json!("not a timestamp")),
            ("/summary", serde_json::json!("")),
            ("/severity", serde_json::json!("invented")),
            ("/details", serde_json::json!([])),
            ("/agent", serde_json::json!(5)),
            ("/decision", serde_json::json!("invented")),
            ("/approval/required", serde_json::json!("yes")),
            ("/approval/approval_type", serde_json::json!("invented")),
            ("/approval/scope_hint", Value::Null),
        ] {
            let mut invalid = row.clone();
            *invalid.pointer_mut(pointer).unwrap() = value;
            assert!(
                crate::parse_record(&invalid.to_string()).is_err(),
                "{pointer}"
            );
        }
        let mut extra = row.clone();
        extra["payload"] = serde_json::json!("not an envelope field");
        assert!(crate::parse_record(&extra.to_string()).is_err());
        for version in [Value::Null, serde_json::json!(1), serde_json::json!(99)] {
            let mut invalid = row.clone();
            if version.is_null() {
                invalid.as_object_mut().unwrap().remove("schema_version");
            } else {
                invalid["schema_version"] = version;
            }
            assert!(crate::parse_record(&invalid.to_string()).is_err());
        }
    }
    for invalid in ["[]", "null", "42", "{}", "not json"] {
        assert!(crate::parse_record(invalid).is_err());
    }
}

#[test]
fn optional_event_id_and_timestamp_are_construction_time_fields() {
    let now = OffsetDateTime::parse(
        "2026-01-02T03:04:05+05:30",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let mut event = Event::new("ops.fixture", Kind::Ops, Severity::Medium, "fixture");
    event.event_id = Some("logical-event".into());
    let bytes = event.record(now).encode().unwrap();
    let value: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(value["ts"], "2026-01-02T03:04:05+05:30");
    assert_eq!(value["event_id"], "logical-event");
    assert!(!value.as_object().unwrap().contains_key("agent"));
    for (seconds, expected) in [(1, "+00:00"), (-1, "-00:00"), (61, "+00:01")] {
        let at = OffsetDateTime::UNIX_EPOCH
            .to_offset(time::UtcOffset::from_whole_seconds(seconds).unwrap());
        assert!(timestamp(at).ends_with(expected));
    }
}

#[test]
fn oversized_integer_fails_at_worker_encoding_after_model_construction() {
    let mut event = Event::new("ops.fixture", Kind::Ops, Severity::Medium, "fixture");
    event.details = CircuitValue::Object(IndexMap::from([(
        "n".into(),
        CircuitValue::Integer(format!("1{}", "0".repeat(4300)).parse().unwrap()),
    )]));
    let record = event.record(OffsetDateTime::UNIX_EPOCH);
    assert!(matches!(record.encode(), Err(Error(ErrorKind::Encoding))));
}

#[test]
fn fast_json_preserves_exact_large_integers_and_flow_edge_cases() {
    // 1. 30-digit exact integer (Legacy path) and >17-digit decimal (fast path)
    // must both preserve exact digits verbatim without lossy f64 conversion.
    let big_int = "123456789012345678901234567890";
    let raw_details: Value = serde_json::from_str(&format!(r#"{{"big":{big_int}}}"#)).unwrap();
    let mut event = Event::new("ops.big", Kind::Ops, Severity::Low, "big int");
    event.details = CircuitValue::Other(raw_details);
    let encoded = event
        .record_with_controls(OffsetDateTime::UNIX_EPOCH, false)
        .encode()
        .unwrap();
    assert!(
        encoded.contains(big_int),
        "exact 30-digit integer must be preserved verbatim, got: {}",
        encoded.as_str()
    );
    let precise_dec = "123456789012345678901234567890.5";
    let raw_dec: Value = serde_json::from_str(&format!(r#"{{"dec":{precise_dec}}}"#)).unwrap();
    let mut dec_event = Event::new("ops.dec", Kind::Ops, Severity::Low, "precise decimal");
    dec_event.details = CircuitValue::Other(raw_dec);
    let encoded_dec = dec_event
        .record_with_controls(OffsetDateTime::UNIX_EPOCH, false)
        .encode()
        .unwrap();
    assert!(
        encoded_dec.contains(&format!(r#""dec":{precise_dec}"#)),
        "exact >17-digit decimal must preserve verbatim token via compact fast path, got: {}",
        encoded_dec.as_str()
    );

    // 2. traffic.flow with raw sandbox_run, non-finite CircuitValue::Float ms,
    // and raw non-object details.attribution overridden by trusted event.attribution
    // must pass validate_traffic_flow_fast and parse_record identically to envelope().
    let mut flow = Event::new("traffic.flow", Kind::Traffic, Severity::Low, "GET / 200");
    flow.event_id = Some("ev-flow-1".into());
    flow.request_id = Some("req-flow-1".into());
    flow.agent = Some("alice".into());
    flow.attribution = Some(crate::Attribution {
        evidence_owner: Some("alice".into()),
        trusted_transport_identity: Some("alice".into()),
        initiator: Some(crate::Initiator::Unknown),
        status: Some(crate::AttributionStatus::Resolved),
        provenance: Some(CircuitValue::from_json_value(
            &serde_json::json!({"transport_source": "uds"}),
        )),
    });
    flow.details = CircuitValue::Object(IndexMap::from([
        (
            "instance_id".into(),
            CircuitValue::Other(Value::String("inst-1".into())),
        ),
        (
            "runtime_id".into(),
            CircuitValue::Other(Value::String("run-1".into())),
        ),
        (
            "client_connection_id".into(),
            CircuitValue::Other(Value::String("conn-1".into())),
        ),
        ("ms".into(), CircuitValue::Float(f64::NAN)),
        (
            "attribution".into(),
            CircuitValue::Other(Value::String("untrusted-scalar".into())),
        ),
        (
            "sandbox_run".into(),
            CircuitValue::from_json_value(&serde_json::json!({
                "agent": "alice",
                "agent_id": "ag-1111111111111111",
                "run_id": "0123456789abcdef0123456789abcdef"
            })),
        ),
    ]));
    assert!(
        matches!(crate::nsm::validate_traffic_flow_fast(&flow), Some(Ok(()))),
        "real sandbox_run + non-finite ms + trusted attribution override must hit fast validator"
    );
    let encoded_flow = flow
        .record_with_controls(OffsetDateTime::UNIX_EPOCH, false)
        .encode()
        .unwrap();
    assert!(
        encoded_flow.contains(r#""ms":null"#),
        "traffic.flow must use compact Record::Encoded fast path: {}",
        encoded_flow.as_str()
    );
    let parsed =
        crate::parse_record(&encoded_flow).expect("fast-encoded flow must pass parse_record");
    assert!(parsed["details"]["ms"].is_null());
    assert_eq!(parsed["details"]["attribution"]["evidence_owner"], "alice");
    assert_eq!(parsed["details"]["sandbox_run"]["agent"], "alice");
}
