//! End-to-end tests for GET /admin/coord/rooms/<room>/work/wait and its
//! Commander / shutdown boundaries.

use super::*;
use crate::{Proxy, command_centre::devices, operator_events};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use safeyolo_coord_runtime::coord_rooms::{self, work};
use serde_json::{Value, json};
use std::time::Instant;
use tokio::net::{TcpStream, UnixStream};

async fn admin_req(
    port: u16,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let wire = if payload.is_empty() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\r\n"
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )
    };
    let (status, bytes) = super::stats_tests::exchange(stream, wire.as_bytes()).await;
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, parsed)
}

const AGENT_TOKEN: &str = "alice-watch-test-token";

async fn agent_req(socket: &Path, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let stream = UnixStream::connect(socket).await.unwrap();
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let wire = if payload.is_empty() {
        format!(
            "{method} http://_safeyolo.proxy.internal{path} HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "{method} http://_safeyolo.proxy.internal{path} HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )
    };
    let (status, bytes) = super::stats_tests::exchange(stream, wire.as_bytes()).await;
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, parsed)
}

fn setup_proxy_config(root: &Path) -> crate::Config {
    let data = root.join("data");
    std::fs::create_dir_all(&data).unwrap();
    for dir in ["logs", "services", "builtin-services"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(
        data.join("instance_id"),
        "sy-22222222222222222222222222222222",
    )
    .unwrap();
    std::fs::write(data.join("admin_token"), super::stats_tests::TOKEN).unwrap();
    std::fs::write(data.join("agent_token"), AGENT_TOKEN).unwrap();
    std::fs::write(
        root.join("policy.toml"),
        "[controls.network]\nenabled = false\n[agents.alice]\nagent_id = 'ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n",
    )
    .unwrap();
    std::fs::write(
        root.join("config.toml"),
        format!(
            "data_dir = {:?}\nadmin_port = 0\nflow_store_enabled = false\n[[listeners]]\nagent_id = 'alice'\nsocket_path = 'alice.sock'\n",
            data
        ),
    )
    .unwrap();
    coord_rooms::bootstrap(root).unwrap();
    let conn = coord_rooms::open(root).unwrap();
    conn.execute(
        "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-backlog', 'backlog', 1000)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO memberships(room_id, principal_kind, principal_id, permissions, granted_at) VALUES ('rm-backlog', 'agent', 'ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'send,receive', 1000)",
        [],
    )
    .unwrap();
    drop(conn);

    crate::native_config::read(&root.join("config.toml")).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_wait_wakes_on_admin_agent_and_cli_mutations_and_filters_work_id() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = setup_proxy_config(root);
    let proxy = Proxy::start(config.clone()).await.unwrap();
    let admin_port = proxy
        .runtime
        .read()
        .unwrap()
        .admin_address()
        .unwrap()
        .port();
    let alice_sock = root.join("alice.sock");

    // 1. Auth & validation fail closed.
    let (status, _) = admin_req(
        admin_port,
        "wrong-token",
        "GET",
        "/admin/coord/rooms/backlog/work/wait?timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 401);
    let (status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "POST",
        "/admin/coord/rooms/backlog/work/wait",
        Some(json!({})),
    )
    .await;
    assert_eq!(status, 501);
    let (status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?bogus=1",
        None,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=0&since=1",
        None,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/missing/work/wait?timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/bad%FFroom/work/wait?timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?timeout=-0",
        None,
    )
    .await;
    assert_eq!(status, 400);

    // 2. Empty immediate poll returns cursor 0; since > frontier preserves since.
    let (status, empty) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=0&timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 200, "{empty}");
    assert_eq!(empty["events"], json!([]));
    assert_eq!(empty["next_cursor"], 0);
    assert_eq!(empty["has_more"], false);

    let (status, ahead) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=99999&timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 200, "{ahead}");
    assert_eq!(ahead["events"], json!([]));
    assert_eq!(ahead["next_cursor"], 99999);
    assert_eq!(ahead["has_more"], false);

    // 3. Blocking wait woken promptly by Admin API POST /work.
    let started = Instant::now();
    let waiter = tokio::spawn(admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=0&timeout=15",
        None,
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (create_status, created) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "POST",
        "/admin/coord/rooms/backlog/work",
        Some(json!({"action": "create", "title": "admin created", "operation_id": "op-admin-1"})),
    )
    .await;
    assert_eq!(create_status, 200, "{created}");
    let w1 = created["work"]["work_id"].as_str().unwrap().to_owned();

    let (status, page1) = waiter.await.unwrap();
    assert_eq!(status, 200, "{page1}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "admin mutation must wake promptly"
    );
    assert_eq!(page1["events"].as_array().unwrap().len(), 1);
    assert_eq!(page1["events"][0]["work_id"], w1);
    assert_eq!(page1["events"][0]["version"], 1);
    assert_eq!(page1["events"][0]["operation_type"], "coord.work.create");
    let c1 = page1["next_cursor"].as_i64().unwrap();
    assert!(c1 >= 1);

    // 4. Blocking wait woken promptly by Agent API POST /api/coord/rooms/backlog/work.
    let started = Instant::now();
    let wait_path = format!("/admin/coord/rooms/backlog/work/wait?since={c1}&timeout=15");
    let waiter = tokio::spawn(async move {
        admin_req(
            admin_port,
            super::stats_tests::TOKEN,
            "GET",
            &wait_path,
            None,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (agent_status, claimed) = agent_req(
        &alice_sock,
        "POST",
        "/api/coord/rooms/backlog/work",
        Some(json!({
            "action": "claim",
            "work_id": w1,
            "expected_version": 1,
            "expected_generation": 0,
            "operation_id": "op-agent-claim"
        })),
    )
    .await;
    assert_eq!(agent_status, 200, "{claimed}");
    let (status, page2) = waiter.await.unwrap();
    assert_eq!(status, 200, "{page2}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "agent mutation must wake promptly"
    );
    assert_eq!(page2["events"].as_array().unwrap().len(), 1);
    assert_eq!(page2["events"][0]["work_id"], w1);
    assert_eq!(page2["events"][0]["version"], 2);
    assert_eq!(page2["events"][0]["state"], "claimed");
    let c2 = page2["next_cursor"].as_i64().unwrap();
    assert!(c2 > c1);

    // 5. Blocking wait with since=latest + work_id filter ignores unrelated work
    //    and wakes promptly on a direct CLI/SQLite mutation to the filtered work.
    let started = Instant::now();
    let wait_path =
        format!("/admin/coord/rooms/backlog/work/wait?since=latest&work_id={w1}&timeout=15");
    let waiter = tokio::spawn(async move {
        admin_req(
            admin_port,
            super::stats_tests::TOKEN,
            "GET",
            &wait_path,
            None,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    // Unrelated Work commit via direct SQLite (simulating CLI process).
    let root_owned = root.to_owned();
    let w1_owned = w1.clone();
    tokio::task::spawn_blocking(move || {
        let mut conn = coord_rooms::open(&root_owned).unwrap();
        let unrelated: work::Mutation =
            serde_json::from_value(json!({"action": "create", "title": "other work"})).unwrap();
        work::mutate(
            None,
            &mut conn,
            "backlog",
            work::Actor::Operator,
            unrelated,
            Some("op-cli-other"),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(120));
        let complete: work::Mutation = serde_json::from_value(json!({
            "action": "complete",
            "work_id": w1_owned,
            "expected_version": 2,
            "expected_generation": 1,
            "short_result": "cli completed"
        }))
        .unwrap();
        work::mutate(
            None,
            &mut conn,
            "backlog",
            work::Actor::Operator,
            complete,
            Some("op-cli-complete"),
        )
        .unwrap();
    })
    .await
    .unwrap();

    let (status, page3) = waiter.await.unwrap();
    assert_eq!(status, 200, "{page3}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "CLI SQLite mutation must wake promptly"
    );
    assert_eq!(page3["events"].as_array().unwrap().len(), 1);
    assert_eq!(page3["events"][0]["work_id"], w1);
    assert_eq!(page3["events"][0]["version"], 3);
    assert_eq!(page3["events"][0]["state"], "done");
    let c3 = page3["next_cursor"].as_i64().unwrap();
    assert!(c3 > c2);

    // 5b. Filtered wait that expires on timeout while an unrelated commit lands
    //     returns events: [] with next_cursor advanced past the unrelated commit.
    let wait_path =
        format!("/admin/coord/rooms/backlog/work/wait?since={c3}&work_id={w1}&timeout=0.4");
    let waiter = tokio::spawn(async move {
        admin_req(
            admin_port,
            super::stats_tests::TOKEN,
            "GET",
            &wait_path,
            None,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (unrelated_status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "POST",
        "/admin/coord/rooms/backlog/work",
        Some(json!({
            "action": "create",
            "title": "unrelated during filtered timeout",
            "operation_id": "op-unrelated-timeout"
        })),
    )
    .await;
    assert_eq!(unrelated_status, 200);
    let (status, page_timeout) = waiter.await.unwrap();
    assert_eq!(status, 200, "{page_timeout}");
    assert_eq!(page_timeout["events"], json!([]));
    let c4 = page_timeout["next_cursor"].as_i64().unwrap();
    assert!(
        c4 > c3,
        "filtered timeout must advance next_cursor past unrelated commit: c3={c3}, c4={c4}"
    );

    // 6. Real CLI path (watch_cli::run_with_writer) talks to the live Admin API
    //    and emits verified human & JSON output for replay, empty filter, and errors.
    let cfg_path = root.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!("admin_port = {admin_port}\nadmin_api_token_file = \"data/admin_token\"\n"),
    )
    .unwrap();

    let mut out = Vec::new();
    coord_rooms::watch_cli::run_with_writer(
        &cfg_path,
        &[
            "backlog".into(),
            "--since".into(),
            "0".into(),
            "--work-id".into(),
            w1.clone(),
            "--timeout".into(),
            "0".into(),
            "--once".into(),
        ],
        false,
        &mut out,
    )
    .await
    .unwrap();
    let human = String::from_utf8(out).unwrap();
    assert!(human.contains(&w1), "human replay missing work_id: {human}");
    assert!(
        human.contains("coord.work.create"),
        "human replay missing create op: {human}"
    );
    assert!(
        human.contains("coord.work.complete"),
        "human replay missing complete op: {human}"
    );

    let mut out = Vec::new();
    coord_rooms::watch_cli::run_with_writer(
        &cfg_path,
        &[
            "backlog".into(),
            "--since".into(),
            "0".into(),
            "--work-id".into(),
            w1.clone(),
            "--timeout".into(),
            "0".into(),
            "--once".into(),
        ],
        true,
        &mut out,
    )
    .await
    .unwrap();
    let parsed_json: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed_json["room_name"], "backlog");
    assert_eq!(parsed_json["events"].as_array().unwrap().len(), 3);
    assert_eq!(parsed_json["next_cursor"], c4);

    let mut out = Vec::new();
    coord_rooms::watch_cli::run_with_writer(
        &cfg_path,
        &[
            "backlog".into(),
            "--since".into(),
            c4.to_string(),
            "--work-id".into(),
            w1.clone(),
            "--timeout".into(),
            "0".into(),
            "--once".into(),
        ],
        false,
        &mut out,
    )
    .await
    .unwrap();
    let empty_human = String::from_utf8(out).unwrap();
    assert!(
        empty_human.contains(&format!("for {w1}")),
        "empty filtered human message must name work_id: {empty_human}"
    );

    let mut out = Vec::new();
    let err = coord_rooms::watch_cli::run_with_writer(
        &cfg_path,
        &[
            "missing-room".into(),
            "--since".into(),
            "7".into(),
            "--timeout".into(),
            "0".into(),
            "--once".into(),
        ],
        true,
        &mut out,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("--since 7"),
        "CLI error must include resume cursor guidance: {err}"
    );
    let err_json: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["room_name"], "missing-room");
    assert_eq!(err_json["since"], "7");
    assert!(err_json["error"].as_str().unwrap().contains("--since 7"));

    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_wait_excluded_from_commander_events_only_and_operator_events() {
    // Regression: /admin/events filter must keep excluding coord.work_* for mobile battery.
    for action in [
        "create",
        "claim",
        "complete",
        "cancel",
        "publish_output",
        "attest",
    ] {
        let event = json!({
            "schema_version": 2,
            "event": format!("coord.work_{action}"),
            "kind": "coord",
            "severity": "low",
            "summary": "Coord work changed",
            "addon": "coord",
            "details": {"room_id": "rm-backlog", "object_id": "work-1", "version": 1}
        });
        assert!(
            !operator_events::is_operator_event(&event),
            "coord.work_{action} must remain excluded from /admin/events"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut config = setup_proxy_config(root);
    let proxy = Proxy::start(config.clone()).await.unwrap();
    let data = config.data_dir();
    let instance = "sy-22222222222222222222222222222222";

    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let events_port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let mut settings = crate::native_config::Settings::default();
    settings.command_centre.enabled = true;
    settings.command_centre.share = "tailnet".into();
    settings.command_centre.events_port = events_port;
    config.native_settings = Some(settings);

    let listener = Prepared::bind(&config)
        .await
        .unwrap()
        .unwrap()
        .start(proxy.runtime.clone(), crate::admin_api::route);

    // Pair a Commander mobile device session.
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let sign = |msg: &str| URL_SAFE_NO_PAD.encode(key.sign(&rng, msg.as_bytes()).unwrap());
    let invite = devices::invite(&data).unwrap();
    let pair = json!({
        "instance_id": instance,
        "invite": invite.as_str(),
        "public_key": URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        "signature": sign(&format!("safeyolo-commander-pair/v1\n{instance}\n{}", invite.as_str()))
    });
    let (status, paired) =
        admin_req(events_port, "", "POST", "/admin/commander/pair", Some(pair)).await;
    assert_eq!(status, 200, "{paired}");
    let device_id = paired["device_id"].as_str().unwrap();
    let (status, challenge) = admin_req(
        events_port,
        "",
        "POST",
        "/admin/commander/challenge",
        Some(json!({"instance_id": instance, "device_id": device_id})),
    )
    .await;
    assert_eq!(status, 200);
    let ch = challenge["challenge"].as_str().unwrap();
    let (status, sess) = admin_req(
        events_port,
        "",
        "POST",
        "/admin/commander/session",
        Some(json!({
            "instance_id": instance,
            "device_id": device_id,
            "challenge": ch,
            "signature": sign(&format!("safeyolo-commander-session/v1\n{instance}\n{device_id}\n{ch}"))
        })),
    )
    .await;
    assert_eq!(status, 200);
    let session_token = sess["session"].as_str().unwrap();

    // Commander's events_only listener must reject /admin/coord/rooms/backlog/work/wait
    // for both paired device sessions AND admin tokens.
    let (status, _) = admin_req(
        events_port,
        session_token,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?timeout=0",
        None,
    )
    .await;
    assert_ne!(
        status, 200,
        "Commander session must never access /work/wait"
    );
    assert!(
        matches!(status, 401 | 403 | 404),
        "unexpected status {status}"
    );

    let (status, _) = admin_req(
        events_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?timeout=0",
        None,
    )
    .await;
    assert_ne!(
        status, 200,
        "events_only listener must never expose /work/wait"
    );
    assert!(
        matches!(status, 401 | 403 | 404),
        "unexpected status {status}"
    );

    listener.stop().await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_shutdown_cancels_in_flight_work_wait_without_hanging() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = setup_proxy_config(root);
    let proxy = Proxy::start(config).await.unwrap();
    let admin_port = proxy
        .runtime
        .read()
        .unwrap()
        .admin_address()
        .unwrap()
        .port();

    let waiter = tokio::spawn(admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=0&timeout=60",
        None,
    ));
    tokio::time::sleep(Duration::from_millis(120)).await;

    let stop_started = Instant::now();
    proxy.shutdown().await;
    assert!(
        stop_started.elapsed() < Duration::from_secs(5),
        "proxy shutdown hung waiting for /work/wait: {:?}",
        stop_started.elapsed()
    );
    let (status, body) = waiter.await.unwrap();
    assert_eq!(
        status, 503,
        "expected 503 on shutdown, got {status}: {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_config_file_without_config_toml_works_for_wait_and_cli() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = setup_proxy_config(root);
    // Seed a Work item before removing config.toml, then keep only custom.toml
    // so any hidden dependency on <root>/config.toml in /work/wait or watch_cli
    // fails loudly.
    {
        let mut conn = coord_rooms::open(root).unwrap();
        let create: work::Mutation = serde_json::from_value(json!({
            "action": "create",
            "title": "custom config work"
        }))
        .unwrap();
        work::mutate(
            None,
            &mut conn,
            "backlog",
            work::Actor::Operator,
            create,
            Some("op-custom"),
        )
        .unwrap();
    }
    let custom = root.join("custom.toml");
    std::fs::rename(root.join("config.toml"), &custom).unwrap();
    assert!(!root.join("config.toml").exists());

    let proxy = Proxy::start(config).await.unwrap();
    let admin_port = proxy
        .runtime
        .read()
        .unwrap()
        .admin_address()
        .unwrap()
        .port();

    let (status, page) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=0&timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["events"].as_array().unwrap().len(), 1);

    std::fs::write(
        &custom,
        format!("admin_port = {admin_port}\nadmin_api_token_file = \"data/admin_token\"\n"),
    )
    .unwrap();
    let mut out = Vec::new();
    coord_rooms::watch_cli::run_with_writer(
        &custom,
        &[
            "backlog".into(),
            "--since".into(),
            "0".into(),
            "--timeout".into(),
            "0".into(),
            "--once".into(),
        ],
        true,
        &mut out,
    )
    .await
    .unwrap();
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["events"].as_array().unwrap().len(), 1);

    let mut out = Vec::new();
    let err = coord_rooms::watch_cli::run_with_writer(
        &custom,
        &[
            "missing".into(),
            "--since".into(),
            "latest".into(),
            "--timeout".into(),
            "0".into(),
            "--once".into(),
        ],
        false,
        &mut out,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("--config"),
        "custom config error must reference --config: {err}"
    );
    assert!(
        err.contains("Retry:") && !err.contains("without skipping"),
        "latest error must say Retry without claiming lossless resume: {err}"
    );

    proxy.shutdown().await;
}

#[test]
fn cli_spec_resolves_and_parses_coord_work_watch() {
    let words = [
        "coord", "work", "watch", "backlog", "--since", "0", "--once", "--json",
    ];
    let (command, consumed) = crate::cli_spec::resolve(&words).expect("resolve coord work watch");
    assert_eq!(consumed, 3);
    assert_eq!(command.handler, crate::cli_spec::Handler::CoordWorkWatch);
    let rest: Vec<std::ffi::OsString> = words[consumed..]
        .iter()
        .map(std::ffi::OsString::from)
        .collect();
    let (parsed, json_flag) = command.parse(&rest, false).expect("parse options");
    assert!(json_flag);
    assert_eq!(
        parsed,
        vec![
            std::ffi::OsString::from("backlog"),
            std::ffi::OsString::from("--since"),
            std::ffi::OsString::from("0"),
            std::ffi::OsString::from("--once"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_wait_enforces_concurrent_watcher_limit_and_releases_permits() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = setup_proxy_config(root);
    let proxy = Proxy::start(config).await.unwrap();
    let admin_port = proxy
        .runtime
        .read()
        .unwrap()
        .admin_address()
        .unwrap()
        .port();

    // Signed zero cursor is rejected with 400.
    let (status, _) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=-0&timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 400);

    // Exhaust all 64 concurrent watcher permits, verify the 65th gets 503,
    // release one permit, and verify the next watcher succeeds with 200.
    let owner = safeyolo_coord_runtime::coord_client(&proxy.runtime.read().unwrap()).owner();
    let mut permits = Vec::new();
    while let Some(permit) = owner.try_acquire_work_watch() {
        permits.push(permit);
    }
    assert_eq!(permits.len(), 64);

    let (status, body) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=0&timeout=0",
        None,
    )
    .await;
    assert_eq!(status, 503, "65th concurrent watcher must get 503: {body}");

    permits.pop();
    let (status, body) = admin_req(
        admin_port,
        super::stats_tests::TOKEN,
        "GET",
        "/admin/coord/rooms/backlog/work/wait?since=0&timeout=0",
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "watcher must succeed after permit release: {body}"
    );

    drop(permits);
    proxy.shutdown().await;
}
