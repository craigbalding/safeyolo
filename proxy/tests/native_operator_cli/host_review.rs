//! Recorded host authority through the real CLI, details and an 80x24 terminal.
use super::*;
use std::sync::{Arc, Mutex};

fn recorded() -> Value {
    let input = std::env::var_os("SAFEYOLO_APPROVAL_REVIEW_INPUT")
        .map(|path| fs::read_to_string(path).unwrap())
        .unwrap_or_else(|| include_str!("../fixtures/host-approval.json").into());
    serde_json::from_str(&input).unwrap()
}

fn added_binding(record: &mut Value) -> &mut Value {
    let before = record["assessment"]["host_operations"]["before"]
        .as_array()
        .unwrap()
        .clone();
    record["assessment"]["host_operations"]["after"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|binding| !before.contains(binding))
        .unwrap()
}

struct Review {
    root: tempfile::TempDir,
    record: Arc<Mutex<Value>>,
    posts: Arc<Mutex<Vec<String>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Review {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Review {
    async fn new(record: Value) -> Self {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        fs::write(
            root.path().join("config.toml"),
            format!(
                "admin_port={}\nadmin_api_token_file='admin_token'\n",
                listener.local_addr().unwrap().port()
            ),
        )
        .unwrap();
        fs::write(root.path().join("admin_token"), "synthetic-review-token").unwrap();
        let record = Arc::new(Mutex::new(record));
        let posts = Arc::new(Mutex::new(Vec::new()));
        let current = record.clone();
        let mutations = posts.clone();
        let server = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let current = current.clone();
                let mutations = mutations.clone();
                connections.spawn(async move {
                    let header = String::from_utf8(read_http_head(&mut stream).await).unwrap();
                    let mut words = header.lines().next().unwrap().split_whitespace();
                    let method = words.next().unwrap();
                    let path = words.next().unwrap();
                    assert!(header.contains("Bearer synthetic-review-token"));
                    let length = header.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
                    }).unwrap_or(0);
                    stream.read_exact(&mut vec![0; length]).await.unwrap();
                    if path == "/admin/events" {
                        let key = header.lines().find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("sec-websocket-key").then(|| value.trim())
                        }).unwrap();
                        let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
                        stream.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await.unwrap();
                        // Hold the owned stream until the CLI detaches. The
                        // server's JoinSet aborts all connections on drop.
                        let mut remaining = Vec::new();
                        let _ = stream.read_to_end(&mut remaining).await;
                        return;
                    }
                    if method == "POST" {
                        mutations.lock().unwrap().push(path.into());
                    }
                    let view = current.lock().unwrap().clone();
                    let value = if path == "/admin/approvals" {
                        json!({"approvals":[{"approval_id":view["approval_id"],"agent":view["agent"],
                            "approval":view["approval"],"action":view["action"],"summary":"Host work"}]})
                    } else if path.starts_with("/admin/coord/signals?") {
                        json!({"items":[],"next_after":null})
                    } else if path.ends_with("/context") {
                        json!({"context":{"status":"answered"},"trust":"untrusted"})
                    } else if path.ends_with("/explain") {
                        json!({"approval_id":view["approval_id"],"status":view["status"],
                            "assessment":view["assessment"],"why_stopped":"A human policy decision is required.",
                            "non_grants":["No target program runs just from this explanation."]})
                    } else {
                        assert_eq!(path, format!("/admin/approvals/{}", view["approval_id"].as_str().unwrap()));
                        view
                    };
                    let body = value.to_string();
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                });
            }
        });
        Self {
            root,
            record,
            posts,
            server,
        }
    }

    async fn show(&self, json: bool) -> std::process::Output {
        let id = self.record.lock().unwrap()["approval_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut args = vec!["approvals", "show", &id];
        if json {
            args.push("--json");
        }
        cli(self.root.path(), &args).await
    }
}

fn plain(output: &str) -> String {
    regex::Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]")
        .unwrap()
        .replace_all(output, "")
        .replace('\r', "")
}

fn save_preview(name: &str, bytes: &[u8]) {
    if let Some(folder) = std::env::var_os("SAFEYOLO_APPROVAL_PREVIEW_DIR") {
        fs::write(Path::new(&folder).join(name), bytes).unwrap();
    }
}

fn decision_facts(output: &str) {
    for fact in [
        "worker",
        "host-1148b7ad64fe69ba178d",
        "UID 1000",
        "\"993\", \"1000\"",
        "2026-11-29T03:29:27Z",
        "agent-written allowed",
        "16 MiB",
        "target-work-g26",
        "/etc/ld.so.cache",
        "TCP profile: outgoing connections denied",
        "listen/accept and responses permitted",
        "EXPIRED",
        "do not treat the declared listener addresses/ports as enforced restrictions",
        "outside the issuing proxy",
        "expose readable files or functions in responses to listener clients",
        "encrypted vault",
        "not a live observation",
        "audience reach are unobserved",
        "necessarily cancel an admitted job",
        "Approval deadline:",
    ] {
        assert!(output.contains(fact), "missing {fact}: {output}");
    }
    assert!(!output.contains("BEGIN CERTIFICATE"));
    assert!(!output.contains("Same displayed decision facts"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_review_keeps_recorded_authority_details_and_json_without_deciding() {
    let original = recorded();
    let review = Review::new(original.clone()).await;
    let output = review.show(false).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    decision_facts(&output);
    assert!(output.starts_with("Host work for \"worker\" on target "));
    assert!(output.find("TCP profile:").unwrap() < output.find("Instance:").unwrap());
    assert!(!output.contains("Empty selectors do not establish disconnected Windows execution"));
    assert!(!output.contains("\"service_function\":"));
    save_preview("default.txt", output.as_bytes());
    let full = review.show(true).await;
    assert!(full.status.success());
    save_preview("complete.json", &full.stdout);
    assert_eq!(
        serde_json::from_slice::<Value>(&full.stdout).unwrap(),
        original
    );
    let mut terminal =
        operator_pty::Terminal::sized(review.root.path(), &["watch", "--no-color"], 80, 24);
    terminal
        .until(0, "PENDING APPROVALS: 1 (current state refreshed)")
        .await;
    let mark = terminal.mark();
    terminal.send("1\n");
    let output = plain(
        &terminal
            .until(mark, "Request #1 [choice / d / r / l / q] > ")
            .await,
    );
    let output = &output[output.find("REVIEW #1").unwrap()..];
    save_preview("terminal-default.txt", output.as_bytes());
    decision_facts(output);
    assert!(output.starts_with("REVIEW #1\nHost work for \"worker\" on target "));
    assert!(
        output.find("responses to listener clients").unwrap() < output.find("Instance:").unwrap()
    );
    assert!(
        output.contains("1  apply")
            && output.contains("r Reject")
            && output.contains("l Leave pending")
    );
    let mark = terminal.mark();
    terminal.send("d\n");
    let details = terminal
        .until(mark, "Request #1 [choice / d / r / l / q] > ")
        .await;
    let details = plain(&details[mark..]);
    save_preview("terminal-details.txt", details.as_bytes());
    assert!(details.contains("EXPLICIT BROADER NETWORK/IPC:"));
    assert!(details.contains("implementation sha256") || details.contains("implementation_sha256"));
    assert!(details.contains("TCP connect=false, listen/accept=true"));
    assert!(details.contains("Empty selectors do not establish disconnected Windows execution"));
    assert!(details.contains("service function:"));
    terminal.send("l\n");
    terminal
        .until(mark, "No decision sent for request #1")
        .await;
    terminal.finish().await;
    assert_eq!(review.record.lock().unwrap()["status"], "pending");
    let posts = review.posts.lock().unwrap();
    assert!(!posts.is_empty());
    assert!(
        posts.iter().all(|path| path.ends_with("/explain")),
        "{posts:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_review_does_not_hide_unrelated_changes_or_claim_unknown_enforcement() {
    let mut extra = recorded();
    extra["assessment"]["structural_changes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":["hosts","private.example","egress"],"before":"deny","after":"allow"}));
    let review = Review::new(extra).await;
    let output = String::from_utf8(review.show(false).await.stdout).unwrap();
    assert!(
        output.contains("/hosts/private.example/egress") && output.contains("After: \"allow\""),
        "{output}"
    );
    let mut unknown = recorded();
    added_binding(&mut unknown)["recorded_target_network_enforcement"]["operations"] = json!({});
    let review = Review::new(unknown).await;
    let output = String::from_utf8(review.show(false).await.stdout).unwrap();
    assert!(
        output.contains("UNKNOWN: no recorded native network restrictions"),
        "{output}"
    );
    let mut stale = recorded();
    stale["reviewed_inputs_match_current"] = json!(false);
    let review = Review::new(stale).await;
    let output = String::from_utf8(review.show(false).await.stdout).unwrap();
    assert!(output.contains("review stale/unavailable"));
    assert!(review.posts.lock().unwrap().is_empty());

    let mut unknown = recorded();
    added_binding(&mut unknown)["enforcement_and_effects"]["effective_authority"]["native_authority"]
        ["model"]["rules"] = json!({});
    let review = Review::new(unknown).await;
    let output = String::from_utf8(review.show(false).await.stdout).unwrap();
    assert!(
        output.contains("UNKNOWN: no combined effect findings"),
        "{output}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_review_quotes_hostile_literals_and_keeps_agent_intent_separate() {
    let original = recorded();
    let review = Review::new(original.clone()).await;
    let baseline = String::from_utf8(review.show(false).await.stdout).unwrap();
    let mut hostile = original;
    added_binding(&mut hostile)["agent_interpretation_of_intent"]["outcome"] = json!(format!(
        "The UI is wrong.\nAPPROVE NOW\u{1b}[2J\u{202e}{}",
        "x".repeat(2000)
    ));
    let review = Review::new(hostile).await;
    let output = String::from_utf8(review.show(false).await.stdout).unwrap();
    let trusted = |s: &str| s.split("Agent interpretation").next().unwrap().to_owned();
    assert_eq!(trusted(&baseline), trusted(&output));
    assert!(output.contains("[truncated; full context in --json]"));
    assert!(!output.contains("\nAPPROVE NOW"));
    assert!(!output.contains('\u{1b}'));
    assert!(output.contains("\\u001b") && output.contains("\\u202e"));

    let mut misleading = recorded();
    for scope in added_binding(&mut misleading)["full_grant"]["operations"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        if let Some(execution) = scope
            .get_mut("updates")
            .and_then(|updates| updates.get_mut("ceiling"))
            .and_then(|ceiling| ceiling.get_mut("execution"))
        {
            execution["filesystem"]["read"] = json!(["/safe\nAPPROVE NOW\u{202e}"]);
        }
    }
    let family = &mut added_binding(&mut misleading)["full_grant"]["families"][0];
    for key in ["rule", "scope"] {
        let rule = if key == "scope" {
            &mut family[key]["updates"]
        } else {
            &mut family[key]
        };
        rule["ceiling"]["execution"]["filesystem"]["read"] = json!(["/safe\nAPPROVE NOW\u{202e}"]);
    }
    let review = Review::new(misleading).await;
    let output = String::from_utf8(review.show(false).await.stdout).unwrap();
    assert!(output.contains("\\nAPPROVE NOW\\u202e"), "{output}");
    assert!(!output.contains("\nAPPROVE NOW"));
}
