use super::*;
use crate::Proxy;
use safeyolo_observations::observations::behaviour;
use std::sync::{Arc, atomic::Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{Duration, timeout},
};

const WAIT: Duration = Duration::from_secs(5);
fn identity() -> crate::ConnectionIdentity {
    crate::ConnectionIdentity {
        authorization_principal: None,
        policy_checks: Vec::new(),
        ingress_binding: None,
        agent_id: "alice".into(),
        run: None,
        connection_id: "conn-local".into(),
        source_id: None,
    }
}
pub(crate) fn sample(bus: &Arc<ObservationBus>) -> Observation {
    let identity = identity();
    Observation {
        packet: None,
        id: ObservationId {
            instance_id: bus.session().instance_id.clone(),
            runtime_id: bus.session().runtime_id.clone(),
            sequence: 0,
        },
        timestamp: Timestamp {
            wall_unix_ns: 0,
            monotonic_ns: 0,
        },
        timestamp_resolution: bus.session().timestamp_resolution,
        point: Point::AgentUds,
        layer: Layer::TransportStream,
        direction: Direction::ToProxy,
        transport: Transport::Unix,
        connection_id: identity.connection_id.clone(),
        request_id: None,
        protocol_stream_id: None,
        agent: Some(identity.agent_id.clone()),
        attribution: identity.audit_attribution(),
        input_span: None,
        parent_observation: None,
        transformed: false,
        stream_offset: Some(0),
        observed_length: Some(1),
        captured_length: 0,
        payload: None,
        state: State::Chunk,
    }
}
async fn receive(consumer: &mut Consumer) -> Arc<Record> {
    let future = consumer.recv();
    fn require_send<T: Send>(_: &T) {}
    require_send(&future);
    timeout(WAIT, future)
        .await
        .expect("observation delivery")
        .expect("open bus")
}
async fn drain(consumer: &mut Consumer, bus: &ObservationBus) -> Vec<Arc<Record>> {
    let last = bus.next_sequence() - 1;
    let mut records = Vec::new();
    while consumer.next_sequence() <= last {
        records.push(receive(consumer).await);
    }
    records
}
fn observations(records: &[Arc<Record>]) -> Vec<&Observation> {
    records
        .iter()
        .filter_map(|record| match record.as_ref() {
            Record::Observation(o) => Some(o.as_ref()),
            Record::Gap(_) => None,
        })
        .collect()
}

fn metric_series(
    document: &serde_json::Value,
    point: Point,
    direction: Direction,
) -> &serde_json::Value {
    document["series"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["point"] == serde_json::to_value(point).unwrap()
                && row["direction"] == serde_json::to_value(direction).unwrap()
        })
        .unwrap()
}

fn metric_total(document: &serde_json::Value, name: &str) -> u64 {
    document["series"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row[name].as_u64().unwrap())
        .sum()
}

fn assert_native_metrics(records: &[Arc<Record>], bus: &ObservationBus) {
    let mut canonical = behaviour::TransportMetrics::default();
    for record in records {
        canonical.record(record);
    }
    // These exact native timestamps and lengths must produce identical values
    // with or without capture subscribers and synthetic PCAP control records.
    assert_eq!(canonical.json(), bus.counters.json()["behaviour"]);
    let rendered = canonical.prometheus();
    for forbidden in [
        "request_id",
        "connection_id",
        "content_canary",
        "127.0.0.1",
        "localhost",
        "req-",
        "conn-",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "metric labels contain {forbidden}"
        );
    }
}

async fn native_exchange(
    patterns: &[bool],
    unavailable: bool,
    capture: bool,
) -> (Vec<Arc<Record>>, Vec<String>, Arc<ObservationBus>) {
    let directory = tempfile::tempdir().unwrap();
    let (origin, address) = crate::test_owned_endpoint::bind().await;
    let count = patterns.len();
    let server = tokio::spawn(async move {
        for _ in 0..count {
            let (mut socket, _) = origin.accept().await.unwrap();
            let request = crate::connection_events::tests::head(&mut socket).await;
            assert!(
                request
                    .windows(b"content_canary".len())
                    .any(|part| part == b"content_canary")
            );
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        }
    });
    let mut config = crate::connection_events::tests::config(directory.path());
    if unavailable || capture {
        config.native_settings = Some(crate::native_config::Settings {
            observations: if unavailable {
                Limits { items: 1, bytes: 1 }
            } else {
                Limits::default()
            },
            ..Default::default()
        });
        config.native_config_dir = Some(directory.path().to_owned());
        let data = config.data_dir();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("instance_id"),
            "sy-0123456789abcdef0123456789abcdef",
        )
        .unwrap();
    }
    if capture {
        config.native_settings.as_mut().unwrap().packet_capture = crate::packet_capture::Settings {
            file: Some(directory.path().join("capture.pcap")),
            payload_layers: vec![Layer::TransportStream],
            ..Default::default()
        };
    }
    let proxy = Proxy::start(config).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let bus = runtime
        .connection_events
        .as_ref()
        .unwrap()
        .observations
        .clone();
    assert!(
        runtime
            .metrics
            .get_prometheus(|| 0.)
            .unwrap()
            .contains("safeyolo_observation_chunks_total")
    );
    assert!(directory.path().join("ready").exists());
    let mut consumer = bus.subscribe(ConsumerKind::Metrics, Limits::default());
    let request = format!(
        "GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\nX-Test: content_canary\r\nConnection: close\r\n\r\n"
    );
    let mut records = Vec::new();
    let mut replies = Vec::new();
    for many in patterns {
        let mut client = UnixStream::connect(directory.path().join("alice.sock"))
            .await
            .unwrap();
        if *many {
            for (index, chunk) in request.as_bytes().chunks(7).enumerate() {
                if index != 0 {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                client.write_all(chunk).await.unwrap();
                loop {
                    let record = receive(&mut consumer).await;
                    let seen = matches!(record.as_ref(),Record::Observation(o) if o.point==Point::AgentUds && o.direction==Direction::ToProxy && o.state==State::Chunk);
                    records.push(record);
                    if seen {
                        break;
                    }
                }
            }
        } else {
            client.write_all(request.as_bytes()).await.unwrap();
        }
        let mut reply = String::new();
        timeout(WAIT, client.read_to_string(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert!(reply.ends_with("\r\n\r\nok"));
        replies.push(reply);
        drop(client);
        if !unavailable {
            records.extend(drain(&mut consumer, &bus).await);
        }
    }
    server.await.unwrap();
    proxy.shutdown().await;
    records.extend(drain(&mut consumer, &bus).await);
    if capture {
        let bytes = std::fs::read(directory.path().join("capture.pcap")).unwrap();
        assert!(
            bytes.len() > 24,
            "real compatibility file contains projected records"
        );
    }
    let text = serde_json::to_string(&records.iter().map(Arc::as_ref).collect::<Vec<_>>()).unwrap();
    assert!(!text.contains("content_canary"));
    assert!(
        !std::fs::read_to_string(directory.path().join("audit.jsonl"))
            .unwrap()
            .contains("content_canary")
    );
    assert!(!directory.path().join("unused.sqlite3").exists());
    if !capture {
        assert!(
            observations(&records)
                .iter()
                .all(|o| o.captured_length == 0)
        );
    } else {
        assert!(observations(&records).iter().any(|o| o.captured_length > 0));
    }
    (records, replies, bus)
}

#[tokio::test]
async fn native_receiver_chunks_preserve_offsets_and_application_result_without_payload() {
    let (all, replies, bus) = native_exchange(&[false, true], false, false).await;
    let rows = observations(&all);
    let heads: Vec<_> = rows
        .iter()
        .filter(|o| o.state == State::ParsedHead)
        .collect();
    assert_eq!(heads.len(), 2);
    let one:Vec<_>=all.iter().filter(|r| matches!(r.as_ref(),Record::Observation(o) if o.connection_id==heads[0].connection_id)).cloned().collect();
    let many:Vec<_>=all.iter().filter(|r| matches!(r.as_ref(),Record::Observation(o) if o.connection_id==heads[1].connection_id)).cloned().collect();
    for reply in replies {
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(reply.ends_with("\r\n\r\nok"));
    }
    let ingress = |records: &[Arc<Record>]| {
        observations(records)
            .into_iter()
            .filter(|o| {
                o.point == Point::AgentUds
                    && o.direction == Direction::ToProxy
                    && o.state == State::Chunk
            })
            .map(|o| (o.stream_offset.unwrap(), o.observed_length.unwrap()))
            .collect::<Vec<_>>()
    };
    let single = ingress(&one);
    let split = ingress(&many);
    assert_eq!(single.len(), 1);
    assert!(split.len() > 10);
    for chunks in [&single, &split] {
        let mut offset = 0;
        for (start, length) in chunks {
            assert_eq!(*start, offset);
            offset += length;
        }
        assert_eq!(offset, single[0].1);
    }
    for records in [&one, &many] {
        let rows = observations(records);
        let head = rows
            .iter()
            .find(|o| o.layer == Layer::ProtocolMessage && o.state == State::ParsedHead)
            .unwrap();
        let complete = rows
            .iter()
            .find(|o| o.layer == Layer::ApplicationContent && o.state == State::Complete)
            .unwrap();
        assert_eq!(complete.parent_observation.as_ref(), Some(&head.id));
        assert_eq!(head.request_id, complete.request_id);
        assert_eq!(complete.connection_id, head.connection_id);
        assert_eq!(head.agent.as_deref(), Some("alice"));
        let prefix = head.input_span.as_ref().unwrap();
        assert_eq!(prefix.layer, Layer::TransportStream);
        assert_eq!(prefix.end_offset, single[0].1);
        assert!(rows.iter().all(|o| o.id.runtime_id == head.id.runtime_id));
        assert_eq!(
            rows.iter()
                .filter(|o| o.layer == Layer::ApplicationContent && o.state == State::Complete)
                .count(),
            1
        );
    }
    let metrics = bus.counters.json()["behaviour"].clone();
    let ingress = metric_series(&metrics, Point::AgentUds, Direction::ToProxy);
    assert_eq!(ingress["observation_chunks_total"], 1 + split.len());
    assert_eq!(ingress["observation_bytes_total"], 2 * single[0].1);
    assert_eq!(
        ingress["observation_chunk_bytes"]["buckets"][0]["count"],
        split.len()
    );
    assert_eq!(ingress["chunks_per_application_message"]["count"], 2);
    assert_eq!(
        ingress["chunks_per_application_message"]["sum"],
        (1 + split.len()) as f64
    );
    assert_eq!(
        ingress["chunks_per_application_message"]["buckets"][0]["count"],
        1
    );
    assert_eq!(
        ingress["observation_inter_chunk_interval_seconds"]["count"],
        split.len() - 1
    );
    let timing = &ingress["observation_inter_chunk_interval_seconds"];
    assert_eq!(
        timing["buckets"][1]["count"], 0,
        "acknowledged native chunks are delayed by 25ms"
    );
    assert!(timing["sum"].as_f64().unwrap() >= 0.025 * (split.len() - 1) as f64);
    assert_eq!(metric_total(&metrics, "application_messages_total"), 2);
    let lifecycle = metric_series(&metrics, Point::AgentUds, Direction::Both);
    assert_eq!(lifecycle["connections_started_total"], 2);
    assert_eq!(lifecycle["connection_lifetime_seconds"]["count"], 2);
    assert_eq!(
        metric_total(&metrics, "partial_or_aborted_streams_total"),
        0
    );
    assert_eq!(metric_total(&metrics, "protocol_parse_failures_total"), 0);
    assert_eq!(
        metric_total(&metrics, "chunks_per_application_message_unavailable_total"),
        0
    );
    assert_native_metrics(&all, &bus);
}

#[tokio::test]
async fn native_traffic_completes_during_canonical_admission_loss() {
    let (records, _, bus) = native_exchange(&[false], true, false).await;
    assert!(observations(&records).is_empty());
    let mut next = 1;
    for record in &records {
        let Record::Gap(gap) = record.as_ref() else {
            panic!("missing canonical loss")
        };
        assert_eq!(gap.first_sequence, next);
        assert_eq!(gap.count, gap.last_sequence - gap.first_sequence + 1);
        assert!(matches!(
            gap.reason,
            LossReason::CanonicalAdmissionUnavailable
        ));
        next = gap.last_sequence + 1;
    }
    let metrics = bus.counters.json()["behaviour"].clone();
    assert_eq!(
        metrics["observation_loss_total"]["canonical_admission_unavailable"],
        next - 1
    );
    assert!(metrics["series"].as_array().unwrap().is_empty());
    assert_native_metrics(&records, &bus);
    assert_eq!(next, bus.next_sequence());
    assert!(
        bus.counters.json()["layers"]["transport_stream"]["observation_bus_dropped_total"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[tokio::test]
async fn native_partial_head_retains_input_and_eof_without_a_parsed_message() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(crate::connection_events::tests::config(directory.path()))
        .await
        .unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let bus = runtime
        .connection_events
        .as_ref()
        .unwrap()
        .observations
        .clone();
    let mut consumer = bus.subscribe(ConsumerKind::Metrics, Limits::default());
    let mut client = UnixStream::connect(directory.path().join("alice.sock"))
        .await
        .unwrap();
    client
        .write_all(b"GET http://incomplete.invalid/ HTTP/1.1\r\nHost: ")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    proxy.shutdown().await;
    let records = drain(&mut consumer, &bus).await;
    let rows = observations(&records);
    assert!(rows.iter().any(|o| o.point == Point::AgentUds
        && o.state == State::Chunk
        && o.observed_length.unwrap() > 0));
    assert!(
        rows.iter()
            .any(|o| o.point == Point::AgentUds && o.state == State::Eof)
    );
    assert!(
        !rows
            .iter()
            .any(|o| o.state == State::ParsedHead || o.state == State::Complete)
    );
    let metrics = bus.counters.json()["behaviour"].clone();
    assert_eq!(metric_total(&metrics, "application_messages_total"), 0);
    assert_eq!(metric_total(&metrics, "protocol_parse_failures_total"), 0);
    assert_eq!(
        metric_total(&metrics, "partial_or_aborted_streams_total"),
        1
    );
    assert_eq!(
        metric_series(&metrics, Point::AgentUds, Direction::ToProxy)["observation_bytes_total"],
        b"GET http://incomplete.invalid/ HTTP/1.1\r\nHost: ".len()
    );
    assert_native_metrics(&records, &bus);
}

#[tokio::test]
async fn native_parser_failure_and_aborted_body_preserve_bytes_without_successful_messages() {
    for case in ["invalid_head", "incomplete_body", "invalid_chunk"] {
        let directory = tempfile::tempdir().unwrap();
        let (_origin, address) = crate::test_owned_endpoint::bind().await;
        let proxy = Proxy::start(crate::connection_events::tests::config(directory.path()))
            .await
            .unwrap();
        let runtime = proxy.runtime.read().unwrap().clone();
        let bus = runtime
            .connection_events
            .as_ref()
            .unwrap()
            .observations
            .clone();
        let mut consumer = bus.subscribe(ConsumerKind::Metrics, Limits::default());
        let bytes = match case {
            "invalid_head" => "not an HTTP request\r\n\r\n".into(),
            "invalid_chunk" => format!(
                "POST http://{address}/ HTTP/1.1\r\nHost: {address}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZ\r\nabc\r\n0\r\n\r\n"
            ),
            _ => format!(
                "POST http://{address}/ HTTP/1.1\r\nHost: {address}\r\nContent-Length: 20\r\nConnection: close\r\n\r\nabc"
            ),
        };
        let mut client = UnixStream::connect(directory.path().join("alice.sock"))
            .await
            .unwrap();
        client.write_all(bytes.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        timeout(WAIT, client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        proxy.shutdown().await;
        let records = drain(&mut consumer, &bus).await;
        let metrics = bus.counters.json()["behaviour"].clone();
        assert_eq!(metric_total(&metrics, "application_messages_total"), 0);
        assert_eq!(
            metric_total(&metrics, "protocol_parse_failures_total"),
            u64::from(case != "incomplete_body"),
            "{case}"
        );
        if case == "incomplete_body" {
            assert!(metric_total(&metrics, "partial_or_aborted_streams_total") > 0);
        }
        let input = metric_series(&metrics, Point::AgentUds, Direction::ToProxy);
        assert_eq!(input["observation_bytes_total"], bytes.len());
        assert_eq!(input["chunks_per_application_message"]["count"], 0);
        assert!(
            observations(&records)
                .iter()
                .all(|o| o.captured_length == 0)
        );
        assert_native_metrics(&records, &bus);
    }
}

#[tokio::test]
async fn native_compat_capture_does_not_feed_behavioural_metrics() {
    let (records, _, bus) = native_exchange(&[false, true], false, true).await;
    assert!(
        bus.counters.sink_bytes[crate::packet_capture::Sink::File.index()].load(Ordering::Relaxed)
            > 0
    );
    assert_native_metrics(&records, &bus);
    let metrics = bus.counters.json()["behaviour"].clone();
    assert_eq!(metric_total(&metrics, "application_messages_total"), 2);
    assert_eq!(
        metric_total(&metrics, "partial_or_aborted_streams_total"),
        0
    );
    assert_eq!(
        metric_total(&metrics, "chunks_per_application_message_unavailable_total"),
        0
    );
}
