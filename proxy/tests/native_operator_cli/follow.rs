//! A real operator and an ordinary sandbox exchange, without TestContext.
use super::{configure, operator_pty, shared_approval_fixture::Fixture};
use serde_json::Value;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    net::UnixStream,
    process::{Child, ChildStdout, Command},
    time::timeout,
};

async fn next(lines: &mut Lines<BufReader<ChildStdout>>) -> Value {
    let line = timeout(Duration::from_secs(8), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    serde_json::from_str(&line).unwrap()
}

async fn start(root: &Path) -> (Child, Lines<BufReader<ChildStdout>>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .arg("--instance-dir")
        .arg(root)
        .args([
            "traffic",
            "follow",
            "--agent",
            "worker",
            "--headers",
            "--body",
            "--json",
        ])
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(next(&mut lines).await["event"], "ready");
    (child, lines)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_delivers_sse_before_completion_and_scopes_headers_and_bodies() {
    let fixture = Fixture::new().await;
    configure(&fixture);
    let id = fixture.selected().await;
    assert_eq!(fixture.prepare(&id, "local test origin").await.status, 202);
    assert_eq!(fixture.resolve(&id, "approve").await.status, 200);
    let root = fixture.root.path();
    // A downstream consumer can stop immediately after the subscription opens,
    // before there are any requests to trigger another write.
    let (mut piped, reader) = start(root).await;
    drop(reader);
    assert!(
        timeout(Duration::from_secs(3), piped.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let (mut child, mut lines) = start(root).await;
    let human = operator_pty::Terminal::start(
        root,
        &[
            "traffic",
            "follow",
            "--agent",
            "worker",
            "--headers",
            "--body",
        ],
    );
    human.until(0, "Ctrl-C to stop.").await;

    // This local refusal also produces a response body in the helper scope.
    assert_eq!(fixture.network("helper", fixture.address).await.status, 428);
    let mut sandbox = UnixStream::connect(root.join("worker.sock")).await.unwrap();
    let addr = fixture.address;
    sandbox.write_all(format!("POST http://{addr}/events HTTP/1.1\r\nHost: {addr}\r\nX-Codex-Beta-Features: fixture-a,fixture-b\r\nX-Repeat: one\r\nX-Repeat: two\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes()).await.unwrap();
    let (mut upstream, _) = timeout(Duration::from_secs(5), fixture.origin.accept())
        .await
        .unwrap()
        .unwrap();
    let _ = super::read_http_head(&mut upstream).await;
    upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: first\n\n").await.unwrap();
    let request = next(&mut lines).await;
    assert_eq!(
        request["host"],
        addr.to_string()
            .parse::<hyper::http::uri::Authority>()
            .unwrap()
            .host()
    );
    assert_eq!(request["method"], "POST");
    let repeated: Vec<_> = request["headers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pair| pair[0].as_str().unwrap().eq_ignore_ascii_case("x-repeat"))
        .map(|pair| &pair[1])
        .collect();
    assert_eq!(repeated, ["one", "two"]);
    let upload = next(&mut lines).await;
    assert_eq!(upload["side"], "request");
    assert_eq!(upload["data_base64"], "e30=");
    let response = next(&mut lines).await;
    assert_eq!(response["status"], 200);
    let data = next(&mut lines).await;
    assert_eq!(data["side"], "response");
    assert_eq!(data["data_base64"], "ZGF0YTogZmlyc3QKCg==");
    for event in [&request, &upload, &response, &data] {
        assert_eq!(event["agent"], "worker");
        assert_eq!(event["id"], request["id"]);
        println!("{event}");
    }
    let display = human.until(0, "data: first").await;
    println!("{display}");
    assert!(display.contains("< HTTP 200"));
    assert!(!display.contains("helper"));

    upstream.shutdown().await.unwrap();
    drop(upstream);
    assert_eq!(
        unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) },
        0
    );
    assert!(
        timeout(Duration::from_secs(3), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    drop(human);
    drop(sandbox);
    fixture.stop().await;
}
