use super::*;
use crate::observations::{Observation, State};
use serde_json::{Value, json};
use tokio::time::timeout;
const WAIT: Duration = Duration::from_secs(5);

async fn receive(receiver: &mut Receiver) -> Delivery {
    timeout(WAIT, receiver.recv()).await.unwrap().unwrap()
}
fn packets(bytes: &[u8]) -> Vec<(u64, &[u8])> {
    assert_eq!(&bytes[..4], &0xa1b23c4du32.to_le_bytes());
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 1);
    let mut at = 24;
    let mut out = Vec::new();
    while at < bytes.len() {
        let seconds = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as u64;
        let ns = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as u64;
        let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
        assert_eq!(&bytes[at + 8..at + 12], &bytes[at + 12..at + 16]);
        at += 16;
        let frame = &bytes[at..at + len];
        assert_eq!(&frame[12..14], &[8, 0]);
        assert_eq!(&frame[0..3], &[2, 0x53, 0x59]);
        assert_eq!(&frame[6..9], &[2, 0x53, 0x59]);
        assert_eq!(&frame[26..29], &[192, 0, 2]);
        assert_eq!(&frame[30..33], &[198, 51, 100]);
        out.push((seconds * 1_000_000_000 + ns, frame));
        at += len;
    }
    assert_eq!(at, bytes.len());
    out
}
fn metadata(frame: &[u8]) -> Value {
    assert_eq!(frame[23], 17);
    let payload = &frame[42..];
    let prefix = b"SAFEYOLO-PCAP-COMPAT/1\n";
    assert!(payload.starts_with(prefix));
    serde_json::from_slice(&payload[prefix.len()..]).unwrap()
}
fn session(bytes: &[u8]) -> Value {
    metadata(packets(bytes)[0].1)["session"].clone()
}
pub(super) fn encode_session() -> crate::observations::Session {
    crate::observations::Session {
        instance_id: "instance".into(),
        runtime_id: "runtime".into(),
        sink_session_id: "session".into(),
        schema_version: 1,
        timestamp_resolution: crate::observations::Resolution {
            wall_ns: Some(1),
            monotonic_ns: Some(1),
        },
        first_sequence: 1,
    }
}
pub(super) fn observation() -> Observation {
    let bus = ObservationBus::new(
        "instance".into(),
        "runtime".into(),
        Limits::default(),
        Arc::default(),
    );
    let mut o = crate::observations::tests::sample(&bus);
    o.timestamp.wall_unix_ns = 1_234_567_890;
    o.timestamp.monotonic_ns = 123;
    o.id.sequence = 1;
    o
}
#[test]
fn compat_projection_is_deterministic_segmented_and_self_identifying() {
    let payload = (0..5001).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let mut o = observation();
    o.stream_offset = Some(9000);
    o.observed_length = Some(payload.len() as u64);
    o.captured_length = payload.len() as u64;
    o.payload = Some(payload.clone().into());
    let record = Record::Observation(Box::new(o));
    let encoded = compat::encode(&record, 64 * 1024).unwrap();
    assert_eq!(encoded, compat::encode(&record, 64 * 1024).unwrap());
    let mut file = compat::session(&encode_session(), "file", 64 * 1024).unwrap();
    file.extend_from_slice(&encoded);
    let rows = packets(&file);
    let info = metadata(rows[1].1);
    assert_eq!(info["source"]["observation_layer"], "transport_stream");
    assert_eq!(info["source"]["transport"], "unix");
    assert_eq!(info["compat_flow_id"].as_str().unwrap().len(), 64);
    assert!(!info.to_string().contains("payload\":"));
    let mut reassembled = Vec::new();
    for (i, (time, frame)) in rows[2..].iter().enumerate() {
        assert_eq!(*time, 1_234_567_890);
        assert_eq!(frame[23], 6);
        assert_eq!(
            u32::from_be_bytes(frame[38..42].try_into().unwrap()),
            9000 + (i * compat::PAYLOAD_BYTES) as u32
        );
        assert_eq!(frame[47] & 8, if i == 4 { 8 } else { 0 });
        reassembled.extend_from_slice(&frame[54..]);
    }
    assert_eq!(reassembled, payload);
    assert_eq!(rows.len(), 7);
    // A length too small for the complete source batch produces loss, never a
    // prefix falsely marked as a complete observed chunk.
    assert!(compat::encode(&record, 1000).is_err());
    let Record::Observation(source) = &record else {
        unreachable!()
    };
    let mut later = source.as_ref().clone();
    later.id.sequence = 2;
    later.timestamp.wall_unix_ns += 1;
    later.stream_offset = Some(14001);
    let later_record = Record::Observation(Box::new(later.clone()));
    let mut later_file = compat::session(&encode_session(), "file", 64 * 1024).unwrap();
    later_file.extend(compat::encode(&later_record, 64 * 1024).unwrap());
    assert_eq!(
        metadata(packets(&later_file)[1].1)["compat_flow_id"],
        info["compat_flow_id"]
    );
    later.direction = crate::observations::Direction::FromProxy;
    let mut reverse = compat::session(&encode_session(), "file", 64 * 1024).unwrap();
    reverse.extend(compat::encode(&Record::Observation(Box::new(later)), 64 * 1024).unwrap());
    assert_ne!(
        metadata(packets(&reverse)[1].1)["compat_flow_id"],
        info["compat_flow_id"]
    );
    let mut impossible = source.as_ref().clone();
    impossible.timestamp.wall_unix_ns = -1;
    assert!(compat::encode(&Record::Observation(Box::new(impossible)), 64 * 1024).is_err());
    let mut oversized = source.as_ref().clone();
    oversized.connection_id = "x".repeat(9000);
    assert!(compat::encode(&Record::Observation(Box::new(oversized)), 64 * 1024).is_err());
    let mut terminal = observation();
    terminal.state = State::HalfClose;
    terminal.stream_offset = Some(14001);
    let bytes = compat::encode(&Record::Observation(Box::new(terminal)), 64 * 1024).unwrap();
    file.truncate(file.len() - encoded.len());
    file.extend(bytes);
    assert_eq!(packets(&file).last().unwrap().1[47], 0x11);
}
#[test]
fn refused_profiles_remote_tcp_and_secret_config_remain_explicit() {
    let mut settings = Settings::default();
    assert!(settings.payload_layers.is_empty());
    assert!(!settings.active());
    assert!(Tcp::default().bind.ip().is_loopback());
    settings.tcp = Some(Tcp {
        bind: "0.0.0.0:46378".parse().unwrap(),
        insecure_remote: false,
    });
    assert!(
        settings
            .validate(true)
            .unwrap_err()
            .to_string()
            .contains("insecure_remote")
    );
    let mut mapped = settings.clone();
    mapped.tcp.as_mut().unwrap().bind = "[::ffff:127.0.0.1]:46378".parse().unwrap();
    mapped.validate(true).unwrap();
    mapped.tcp.as_mut().unwrap().bind = "[::ffff:192.0.2.1]:46378".parse().unwrap();
    assert!(mapped.validate(true).is_err());
    settings.tcp.as_mut().unwrap().insecure_remote = true;
    settings.validate(true).unwrap();
    settings.profile = Profile::Wire;
    assert_eq!(settings.unavailable(), Some("pcap_wire_disabled"));
    settings.profile = Profile::Pcapng;
    assert_eq!(settings.unavailable(), None);
    assert!(serde_json::from_value::<Settings>(json!({"secrets":true})).is_err());
}

#[tokio::test]
async fn a_gap_crossing_a_new_sink_starts_at_that_sessions_first_sequence() {
    let bus = ObservationBus::new(
        "instance".into(),
        "runtime".into(),
        Limits::default(),
        Arc::default(),
    );
    for _ in 0..3 {
        bus.emit(crate::observations::tests::sample(&bus));
    }
    let source = bus.subscribe(ConsumerKind::Capture, Limits::default());
    let capture = Capture {
        encoder: Encoder::Compat,
        secrets: None,
        secrets_token: zeroize::Zeroizing::new(String::new()),
        bus: Arc::downgrade(&bus),
        tcp_endpoint: None,
        session: source.session.clone(),
        settings: Settings::default(),
        sinks: Mutex::new(Vec::new()),
        counters: bus.counters.clone(),
        encoded_through: AtomicU64::new(3),
        progress: Notify::new(),
    };
    let mut receiver = capture.subscribe(Sink::Tcp).unwrap();
    let mut bytes = receive(&mut receiver).await.bytes.to_vec();
    assert_eq!(session(&bytes)["first_sequence"], 4);
    let record = Record::Gap(crate::observations::Gap {
        instance_id: "instance".into(),
        runtime_id: "runtime".into(),
        first_sequence: 1,
        last_sequence: 5,
        count: 5,
        reason: crate::observations::LossReason::CanonicalAdmissionUnavailable,
    });
    capture.dispatch(
        &record,
        Some(compat::encode(&record, 64 * 1024).unwrap().into()),
        None,
    );
    bytes.extend_from_slice(&receive(&mut receiver).await.bytes);
    let rows = packets(&bytes);
    let gap = metadata(rows.last().unwrap().1);
    assert_eq!(gap["first_sequence"], 4);
    assert_eq!(gap["last_sequence"], 5);
    assert_eq!(gap["count"], 2);
    assert_eq!(gap["reason"], "canonical_admission_unavailable");
}

#[tokio::test(start_paused = true)]
async fn encoder_shutdown_failure_names_the_active_sinks() {
    let bus = ObservationBus::new(
        "instance".into(),
        "runtime".into(),
        Limits::default(),
        Arc::default(),
    );
    let source = bus.subscribe(ConsumerKind::Capture, Limits::default());
    let capture = Arc::new(Capture {
        encoder: Encoder::Compat,
        secrets: None,
        secrets_token: zeroize::Zeroizing::new(String::new()),
        bus: Arc::downgrade(&bus),
        tcp_endpoint: None,
        session: source.session.clone(),
        settings: Settings::default(),
        sinks: Mutex::new(Vec::new()),
        counters: bus.counters.clone(),
        encoded_through: AtomicU64::new(0),
        progress: Notify::new(),
    });
    let _stdout = capture.subscribe(Sink::Stdout).unwrap();
    let _wss = capture.subscribe(Sink::Wss).unwrap();
    bus.emit(crate::observations::tests::sample(&bus));
    // The source queue has a real record, but its encoder is deliberately not
    // running. A bounded shutdown must attribute the failure to its consumers.
    let (stop, _) = watch::channel(false);
    Running {
        capture,
        stop,
        tasks: JoinSet::new(),
    }
    .stop()
    .await;
    let counters = bus.counters.json();
    assert_eq!(counters["sinks"]["stdout"]["sink_errors_total"], 1);
    assert_eq!(counters["sinks"]["wss"]["sink_errors_total"], 1);
    assert_eq!(counters["sinks"]["file"]["sink_errors_total"], 0);
    assert_eq!(counters["sinks"]["tcp"]["sink_errors_total"], 0);
}
