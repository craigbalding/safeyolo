//! Installed CLI and live native proxy controls. The local HTTP forward proxy
//! supplies feed bytes and records sinkhole traffic; it never visits a target.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[path = "support/operator_pty.rs"]
mod operator_pty;

struct Origin {
    address: String,
    responses: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    held: Arc<AtomicBool>,
    conditional: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Origin {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let responses: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::default();
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let held = Arc::new(AtomicBool::new(false));
        let conditional = Arc::new(AtomicBool::new(false));
        let worker_held = held.clone();
        let worker_conditional = conditional.clone();
        let (worker_responses, worker_requests, worker_stop) =
            (responses.clone(), requests.clone(), stop.clone());
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(stream) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("fixture accept: {error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") && request.len() < 65536 {
                    let mut byte = [0];
                    if stream.read_exact(&mut byte).is_err() {
                        break;
                    }
                    request.push(byte[0]);
                }
                let request = String::from_utf8_lossy(&request).to_string();
                let destination = request.split_whitespace().nth(1).unwrap_or("").to_owned();
                worker_requests.lock().unwrap().push(request.clone());
                while worker_held.load(Ordering::Acquire) && !worker_stop.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(5));
                }
                let mut reply = worker_responses
                    .lock()
                    .unwrap()
                    .get(&destination)
                    .cloned()
                    .unwrap_or_else(|| {
                        if destination.starts_with("http://feeds.test/") {
                            response(503, "text/plain", b"outage\n", "")
                        } else {
                            response(200, "text/plain", b"sinkhole\n", "")
                        }
                    });
                if worker_conditional.load(Ordering::Acquire) {
                    let headers = String::from_utf8_lossy(&reply);
                    let unchanged = [
                        ("ETag: ", "If-None-Match: "),
                        ("Last-Modified: ", "If-Modified-Since: "),
                    ]
                    .into_iter()
                    .any(|(provided, conditional)| {
                        headers
                            .lines()
                            .find_map(|line| line.strip_prefix(provided))
                            .is_some_and(|value| {
                                request
                                    .lines()
                                    .any(|line| line.strip_prefix(conditional) == Some(value))
                            })
                    });
                    if unchanged {
                        reply = response(304, "text/plain", b"", "");
                    }
                }
                let _ = stream.write_all(&reply);
            }
        });
        Self {
            address,
            responses,
            requests,
            stop,
            held,
            conditional,
            worker: Some(worker),
        }
    }
    fn reply(&self, endpoint: &str, bytes: Vec<u8>) {
        self.responses
            .lock()
            .unwrap()
            .insert(endpoint.into(), bytes);
    }
    fn feed(&self, body: &[u8], etag: &str) {
        self.reply(
            ENDPOINT,
            response(200, "text/plain", body, &format!("ETag: {etag}\r\n")),
        );
    }
    fn feed_requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.contains("http://feeds.test/"))
            .cloned()
            .collect()
    }
}
impl Drop for Origin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
    }
}
fn response(status: u16, content_type: &str, body: &[u8], headers: &str) -> Vec<u8> {
    let mut result=format!("HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",body.len()).into_bytes();
    result.extend_from_slice(body);
    result
}
const ENDPOINT: &str = "http://feeds.test/private-test-key/list?token=synthetic-query-secret";
const FIRST: &[u8] = b"a.test\nb.test\nc.test\nd.test\n";
const SECOND: &[u8] = b"b.test\nc.test\nd.test\ne.test\n";

fn cli_executable() -> PathBuf {
    std::env::var_os("SAFEYOLO_NATIVE_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_safeyolo").into())
}

fn proxy_executable() -> PathBuf {
    std::env::var_os("SAFEYOLO_NATIVE_PROXY_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_safeyolo-proxy").into())
}

struct Instance {
    root: PathBuf,
    proxy: String,
}
impl Instance {
    fn new(root: &Path, origin: &Origin) -> Self {
        let instance = Self {
            root: root.to_owned(),
            proxy: origin.address.clone(),
        };
        let output = instance.cli(&["init"]);
        successful(&output);
        fs::create_dir_all(root.join("bin")).unwrap();
        symlink(cli_executable(), root.join("bin/safeyolo")).unwrap();
        symlink(proxy_executable(), root.join("bin/safeyolo-proxy")).unwrap();
        fs::write(root.join("config.toml"),format!("admin_port=0\nflow_store_enabled=false\nparent_proxy={}\n[[listeners]]\nagent_id='alice'\nsocket_path='traffic.sock'\n",json!(origin.address))).unwrap();
        instance
    }
    fn command(&self, args: &[&str]) -> Command {
        let executable = if self.root.join("bin/safeyolo").exists() {
            self.root.join("bin/safeyolo")
        } else {
            cli_executable()
        };
        let mut command = Command::new(executable);
        command
            .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
            .arg("--instance-dir")
            .arg(&self.root)
            .arg("--json")
            .args(args)
            .env("http_proxy", &self.proxy)
            .env("https_proxy", &self.proxy)
            .env("HTTP_PROXY", &self.proxy)
            .env("HTTPS_PROXY", &self.proxy);
        command
    }
    fn cli(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let result = self.cli(args);
        successful(&result);
        serde_json::from_slice(&result.stdout).unwrap()
    }
    fn configure(&self, overrides: Value) -> Output {
        let mut config = json!({"endpoint":ENDPOINT,"format":"domains","scope":"hostname",
            "cadence_seconds":2,"max_age_seconds":20,"timeout_seconds":3,"max_bytes":256,
            "min_entries":2,"max_entries":20,"max_change_percent":60,"retry_seconds":4,
            "max_retry_seconds":8,"on_stale":"deny","on_unavailable":"deny"});
        for (key, value) in overrides.as_object().unwrap() {
            config[key] = value.clone();
        }
        let input = self.root.join("source-input.toml");
        fs::write(
            &input,
            toml::to_string(&BTreeMap::from([(
                "sources",
                BTreeMap::from([(
                    "test",
                    serde_json::from_value::<safeyolo_proxy::policy_feeds::Source>(config).unwrap(),
                )]),
            )]))
            .unwrap(),
        )
        .unwrap();
        self.cli(&["policy", "feeds", "configure", input.to_str().unwrap()])
    }
    fn source_status(&self) -> Value {
        self.json(&["policy", "feeds", "status"])["sources"]["test"].clone()
    }
    fn snapshot(&self) -> Vec<u8> {
        fs::read(self.root.join("data/policy-feeds/test/accepted.json")).unwrap()
    }
    fn request(&self, host: &str) -> u16 {
        self.request_body(host, None)
    }
    fn request_body(&self, host: &str, body: Option<&str>) -> u16 {
        let mut stream = UnixStream::connect(self.root.join("traffic.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(stream, "{} http://{host}/ HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            if body.is_some() { "POST" } else { "GET" }, body.unwrap_or_default().len(), body.unwrap_or_default())
        .unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        String::from_utf8_lossy(&bytes)
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    }
    fn wait_for(&self, description: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(16);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "timed out: {description}; status={}",
                self.source_status()
            );
            thread::sleep(Duration::from_millis(100));
        }
    }
    fn apply(&self) {
        let candidate = self.root.join("candidate.toml");
        fs::write(&candidate,"[lists]\nbad = {feed='test'}\n[hosts]\n'*' = {egress='allow',unknown_creds='allow'}\n'$bad' = {egress='deny'}\n").unwrap();
        successful(&self.cli(&["policy", "apply", candidate.to_str().unwrap()]));
    }
}
impl Drop for Instance {
    fn drop(&mut self) {
        let _ = self.cli(&["stop"]);
    }
}
fn successful(output: &Output) {
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn policy_setup_activates_selected_network_and_content_through_the_real_proxy() {
    let origin = Origin::new();
    origin.feed(FIRST, "\"setup\"");
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("instance"), &origin);
    let path = instance.root.join("policy.toml");
    let mut existing = fs::read_to_string(&path).unwrap();
    existing.push_str("\n[hosts.'registry.npmjs.org']\negress='deny'\n");
    fs::write(&path, existing).unwrap();
    successful(&instance.configure(json!({"cadence_seconds":86400})));
    instance.json(&["start"]);
    let selected = instance.json(&[
        "policy",
        "setup",
        "--network",
        "recommended",
        "--feed",
        "test",
        "--content",
        "secrets-pii",
        "--apply",
    ]);
    assert_eq!(selected["activation"], "active");
    assert_eq!(selected["feed_status"]["stale"], false);
    assert_eq!(instance.request("a.test"), 403);
    assert_eq!(instance.request("legitimate.test"), 200);
    let before = origin.requests.lock().unwrap().len();
    assert_eq!(
        instance.request_body(
            "legitimate.test",
            Some(concat!("-----BEGIN ", "PRIVATE KEY-----"))
        ),
        403
    );
    assert_eq!(
        origin.requests.lock().unwrap().len(),
        before,
        "blocked content reached the upstream"
    );
    assert_eq!(
        instance.request_body("legitimate.test", Some("alice@example.test")),
        200,
        "PII detection must remain log-only"
    );
    let state = instance.json(&["policy", "show"]);
    assert_eq!(state["effective"]["budget"], 12000);
    assert_eq!(
        state["effective"]["controls"]["credentials"]["enabled"],
        true
    );
    let strict = instance.json(&[
        "policy",
        "setup",
        "--network",
        "allowlist",
        "--content",
        "keep",
        "--apply",
    ]);
    assert_eq!(strict["activation"], "active");
    assert_eq!(instance.request("api.openai.com"), 200);
    assert_eq!(
        instance.request("registry.npmjs.org"),
        403,
        "starter replaced an explicit operator denial"
    );
    assert_eq!(instance.request("legitimate.test"), 403);
    let custom = instance.root.join("private-patterns.toml");
    fs::write(
        &custom,
        "keywords=['launch-code[42]']\n# Matches launch-code[42]; does not match launch-code442.\n",
    )
    .unwrap();
    instance.json(&[
        "policy",
        "setup",
        "--network",
        "unrestricted",
        "--content",
        "custom",
        "--patterns",
        custom.to_str().unwrap(),
        "--apply",
    ]);
    assert_eq!(
        instance.request_body("legitimate.test", Some("launch-code[42]")),
        403
    );
    assert_eq!(
        instance.request_body("legitimate.test", Some("launch-code442")),
        200
    );
    assert_eq!(
        instance.request("a.test"),
        200,
        "explicit unrestricted choice retained a setup deny rule"
    );
    // Reopening the same choices does not duplicate or replace custom rules.
    instance.json(&[
        "policy",
        "setup",
        "--network",
        "keep",
        "--content",
        "custom",
        "--patterns",
        custom.to_str().unwrap(),
        "--apply",
    ]);
    assert_eq!(
        instance.json(&["policy", "show"])["effective"]["scan_patterns"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn policy_setup_preview_unattended_and_failed_acquisition_preserve_policy() {
    let origin = Origin::new();
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("instance"), &origin);
    let saved = fs::read(instance.root.join("policy.toml")).unwrap();
    let incomplete = instance.cli(&["policy", "setup"]);
    assert!(!incomplete.status.success());
    assert!(String::from_utf8_lossy(&incomplete.stderr).contains("explicit --network"));
    let preview = instance.json(&[
        "policy",
        "setup",
        "--network",
        "recommended",
        "--content",
        "secrets",
        "--preview",
    ]);
    assert_eq!(preview["activation"], "preview only");
    assert!(!instance.root.join("policy-feeds.toml").exists());
    assert!(
        !instance
            .cli(&[
                "policy",
                "setup",
                "--network",
                "keep",
                "--content",
                "none",
                "--apply"
            ])
            .status
            .success()
    );
    assert!(!instance.configure(json!({})).status.success());
    let failed = instance.cli(&[
        "policy",
        "setup",
        "--network",
        "recommended",
        "--feed",
        "test",
        "--content",
        "none",
        "--apply",
    ]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("policy choices were not applied"));
    assert_eq!(fs::read(instance.root.join("policy.toml")).unwrap(), saved);
    // A prior accepted snapshot does not make expired evidence usable.
    origin.feed(FIRST, "\"setup-stale\"");
    successful(&instance.configure(json!({"max_age_seconds":1,"cadence_seconds":86400})));
    thread::sleep(Duration::from_millis(1200));
    origin.reply(ENDPOINT, response(503, "text/plain", b"outage", ""));
    assert!(
        !instance
            .cli(&[
                "policy",
                "setup",
                "--network",
                "recommended",
                "--feed",
                "test",
                "--content",
                "none",
                "--apply"
            ])
            .status
            .success()
    );
    assert_eq!(fs::read(instance.root.join("policy.toml")).unwrap(), saved);
}

#[tokio::test]
async fn policy_setup_terminal_reviews_cancels_and_applies_the_same_choices() {
    let origin = Origin::new();
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("instance"), &origin);
    instance.json(&["start"]);
    let saved = fs::read(instance.root.join("policy.toml")).unwrap();
    let mut cancelled = operator_pty::Terminal::start(&instance.root, &["policy", "setup"]);
    cancelled.until(0, "Network choice").await;
    cancelled.send("q\n");
    cancelled.wait_success().await;
    assert_eq!(fs::read(instance.root.join("policy.toml")).unwrap(), saved);
    let mut raced = operator_pty::Terminal::start(&instance.root, &["policy", "setup"]);
    raced.until(0, "Network choice").await;
    raced.send("3\n");
    raced.until(0, "Content choice").await;
    raced.send("2\n");
    raced.until(0, "Apply these choices").await;
    let concurrent = format!(
        "{}\n# Concurrent operator edit.\n",
        String::from_utf8_lossy(&saved)
    );
    fs::write(instance.root.join("policy.toml"), &concurrent).unwrap();
    raced.send("a\n");
    raced.until(0, "changed during review").await;
    raced.wait_exit(1).await;
    assert_eq!(
        fs::read_to_string(instance.root.join("policy.toml")).unwrap(),
        concurrent
    );
    let mut terminal = operator_pty::Terminal::start(&instance.root, &["policy", "setup"]);
    terminal.until(0, "Network choice").await;
    terminal.send("3\n");
    terminal.until(0, "Content choice").await;
    terminal.send("3\n");
    terminal.until(0, "Apply these choices").await;
    let text = terminal.output();
    assert!(text.contains("PII stays log-only"), "{text}");
    assert!(
        text.contains("credential protection stays separate"),
        "{text}"
    );
    let after = terminal.mark();
    terminal.send("d\n");
    terminal.until(after, "secrets").await;
    terminal.send("a\n");
    terminal.until(after, "choices are active").await;
    terminal.wait_success().await;
    assert_eq!(
        instance.request_body(
            "legitimate.test",
            Some(concat!("-----BEGIN ", "PRIVATE KEY-----"))
        ),
        403
    );
    assert_eq!(
        instance.request_body("legitimate.test", Some("alice@example.test")),
        200
    );
    origin.feed(FIRST, "\"source-review\"");
    successful(&instance.configure(json!({"cadence_seconds":86400})));
    let before_source = fs::read(instance.root.join("policy.toml")).unwrap();
    let mut source_review = operator_pty::Terminal::start(
        &instance.root,
        &[
            "policy",
            "setup",
            "--network",
            "recommended",
            "--feed",
            "test",
            "--content",
            "keep",
        ],
    );
    source_review.until(0, "Apply these choices").await;
    let source_path = instance.root.join("policy-feeds.toml");
    let mut changed_source: toml_edit::DocumentMut =
        fs::read_to_string(&source_path).unwrap().parse().unwrap();
    changed_source["sources"]["test"]["scope"] = toml_edit::value("domain_suffix");
    fs::write(&source_path, changed_source.to_string()).unwrap();
    source_review.send("a\n");
    source_review.until(0, "source changed during review").await;
    source_review.wait_exit(1).await;
    assert_eq!(
        fs::read(instance.root.join("policy.toml")).unwrap(),
        before_source
    );
}

#[test]
fn assessment_keeps_adopted_feed_scope_and_expiry_without_reloading_its_path() {
    use safeyolo_proxy::{
        policy::{Policy, capabilities},
        services::effects::policy::{Candidate, assess},
    };
    let origin = Origin::new();
    origin.feed(FIRST, "\"one\"");
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    successful(
        &instance.configure(
            json!({"scope":"domain_suffix","cadence_seconds":86400,"max_age_seconds":3}),
        ),
    );
    let source = "[lists]\nselected={feed='test'}\n[hosts.'*']\negress='allow'\n[hosts.'$selected']\negress='deny'\n";
    let path = instance.root.join("policy.toml");
    fs::write(&path, source).unwrap();
    let policy = Policy::from_native_path(&path).unwrap();
    let run=serde_json::from_value(json!({"agent":"worker","agent_id":"ag-11111111111111111111111111111111","run_id":"11111111111111111111111111111111"})).unwrap();
    let snapshot = policy
        .full_snapshot(source, &path, "sy-fixture", &run)
        .unwrap();
    let input:Candidate=serde_json::from_value(json!({"snapshot_request_id":"req-fixture","source":source,"definition_version":capabilities::discover()["definition_version"]})).unwrap();
    fs::remove_file(instance.root.join("data/policy-feeds/test/accepted.json")).unwrap();
    let acquisitions = origin.feed_requests().len();
    let initial = assess(&snapshot, &input, None, &[]).unwrap();
    assert_eq!(initial["valid"], true);
    thread::sleep(Duration::from_millis(3100));
    let stale = assess(&snapshot, &input, None, &[]).unwrap();
    assert!(
        stale["network"]["cases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["before"]["effect"] == "deny"
                && row["before"]["matched_resource"] == "$selected")
    );
    assert_ne!(initial["assessment_id"], stale["assessment_id"]);
    assert_eq!(
        origin.feed_requests().len(),
        acquisitions,
        "assessment fetched its captured dependency"
    );
}

#[test]
fn installed_refresh_preserves_literal_initial_and_redirect_endpoints() {
    let origin = Origin::new();
    let temporary = tempfile::tempdir().unwrap();
    for (index, (endpoint, redirect)) in [
        ("http://feeds.test/plain", None),
        ("http://feeds.test/a[1-2]", None),
        ("http://feeds.test/{one,two}", None),
        ("http://feeds.test/query?part=[1-2]", None),
        (
            "http://feeds.test/start",
            Some("http://feeds.test/final[1-2]"),
        ),
        (
            "http://feeds.test/start",
            Some("http://feeds.test/final?part={one,two}"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let instance = Instance::new(&temporary.path().join(index.to_string()), &origin);
        let expected = if let Some(target) = redirect {
            origin.reply(
                endpoint,
                response(302, "text/plain", b"", &format!("Location: {target}\r\n")),
            );
            origin.reply(target, response(200, "text/plain", FIRST, ""));
            vec![endpoint, target]
        } else {
            origin.reply(endpoint, response(200, "text/plain", FIRST, ""));
            vec![endpoint]
        };
        let before = origin.feed_requests().len();
        let output = instance.configure(json!({
            "endpoint":endpoint,
            "redirect_endpoints":redirect.into_iter().collect::<Vec<_>>()
        }));
        let requests = origin.feed_requests();
        let destinations: Vec<_> = requests[before..]
            .iter()
            .map(|request| request.split_whitespace().nth(1).unwrap())
            .collect();
        assert_eq!(destinations, expected, "acquisition expanded {endpoint}");
        successful(&output);
        assert_eq!(instance.source_status()["snapshot"]["entries"], 4);
    }
}

#[test]
fn installed_refresh_after_rollback_recovers_unchanged_provider_membership() {
    let origin = Origin::new();
    origin.conditional.store(true, Ordering::Release);
    origin.reply(
        ENDPOINT,
        response(
            200,
            "text/plain",
            FIRST,
            "ETag: \"one\"\r\nLast-Modified: Thu, 12 Nov 2026 10:00:00 GMT\r\n",
        ),
    );
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    successful(&instance.configure(json!({
        "cadence_seconds": 86400,
        "max_age_seconds": 8,
    })));
    let initial = instance.source_status();
    origin.reply(
        ENDPOINT,
        response(
            200,
            "text/plain",
            SECOND,
            "ETag: \"two\"\r\nLast-Modified: Fri, 13 Nov 2026 10:00:00 GMT\r\n",
        ),
    );
    instance.json(&["policy", "feeds", "refresh", "test"]);
    let second = instance.snapshot();
    instance.json(&["policy", "feeds", "refresh", "test"]);
    assert_eq!(instance.snapshot(), second, "304 replaced accepted bytes");
    assert!(
        origin
            .feed_requests()
            .last()
            .unwrap()
            .contains("If-None-Match: \"two\"")
    );
    assert!(
        origin
            .feed_requests()
            .last()
            .unwrap()
            .contains("If-Modified-Since: Fri, 13 Nov 2026 10:00:00 GMT")
    );
    let before_rollback = instance.source_status();
    instance.json(&["start"]);
    instance.apply();
    assert_eq!(instance.request("ordinary.test"), 200);
    assert_eq!(instance.request("e.test"), 403);
    instance.wait_for("second snapshot expiry", || {
        instance.source_status()["stale"] == true
    });
    assert_eq!(instance.request("ordinary.test"), 403);

    let rolled_back =
        instance.json(&["policy", "feeds", "rollback", "test"])["sources"]["test"].clone();
    assert_eq!(rolled_back["snapshot"], initial["snapshot"]);
    for field in [
        "next_refresh",
        "last_attempt",
        "last_success",
        "last_failure",
        "consecutive_failures",
    ] {
        assert_eq!(
            rolled_back[field], before_rollback[field],
            "rollback changed {field}"
        );
    }

    // The provider is still on version two. Sending its validators here would
    // return 304 and leave the rolled-back exclusions in place.
    let recovered =
        instance.json(&["policy", "feeds", "refresh", "test"])["sources"]["test"].clone();
    let recovered_snapshot: Value = serde_json::from_slice(&instance.snapshot()).unwrap();
    assert_eq!(
        recovered_snapshot["entries"],
        json!(["b.test", "c.test", "d.test", "e.test"])
    );
    assert_eq!(
        recovered["snapshot"]["source_sha256"],
        before_rollback["snapshot"]["source_sha256"]
    );
    assert!(recovered["last_failure"].is_null());
    assert_eq!(recovered["consecutive_failures"], 0);
    assert_eq!(
        recovered["snapshot"]["evidence_first_observed_at"],
        before_rollback["snapshot"]["evidence_first_observed_at"],
        "refetch renewed retained membership's evidence age"
    );
    assert!(recovered["stale"].as_bool().unwrap());
    for field in ["acquired_at", "validated_at"] {
        assert!(
            recovered["snapshot"][field].as_u64().unwrap()
                > before_rollback["snapshot"][field].as_u64().unwrap(),
            "refetch did not update {field}"
        );
    }
    instance.apply();
    assert_eq!(instance.request("ordinary.test"), 403);
    let request = origin.feed_requests().last().unwrap().clone();
    assert!(!request.contains("If-None-Match:"));
    assert!(!request.contains("If-Modified-Since:"));

    // Once the selected membership has been fetched, conditional requests work again.
    let accepted = instance.snapshot();
    instance.json(&["policy", "feeds", "refresh", "test"]);
    assert_eq!(instance.snapshot(), accepted);
    let request = origin.feed_requests().last().unwrap().clone();
    assert!(request.contains("If-None-Match: \"two\""));
    assert!(request.contains("If-Modified-Since: Fri, 13 Nov 2026 10:00:00 GMT"));

    // Previously unseen membership is new evidence and can recover stale policy.
    origin.feed(b"c.test\nd.test\ne.test\nf.test\n", "\"three\"");
    let changed = instance.json(&["policy", "feeds", "refresh", "test"])["sources"]["test"].clone();
    assert_eq!(
        changed["snapshot"]["evidence_first_observed_at"],
        changed["snapshot"]["acquired_at"]
    );
    assert_eq!(changed["stale"], false);
    instance.apply();
    assert_eq!(instance.request("ordinary.test"), 200);
    assert_eq!(instance.request("f.test"), 403);
}

#[test]
fn installed_setup_refresh_retention_expiry_restart_rollback_and_recovery() {
    let origin = Origin::new();
    origin.feed(FIRST, "\"one\"");
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    successful(&instance.configure(json!({})));
    let initial = instance.source_status();
    assert!(initial["snapshot"]["version"].is_string());
    assert_eq!(
        fs::metadata(instance.root.join("policy-feeds.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    instance.json(&["start"]);
    instance.apply();
    assert_eq!(instance.request("a.test"), 403);
    assert_eq!(instance.request("A.TEST"), 403);
    assert_eq!(instance.request("a.test."), 403);
    assert_eq!(instance.request("e.test"), 200);

    // A conditional success leaves evidence age and version untouched.
    origin.reply(
        ENDPOINT,
        response(304, "text/plain", b"", "ETag: \"one\"\r\n"),
    );
    let requests = origin.feed_requests().len();
    instance.wait_for("automatic conditional fetch", || {
        origin.feed_requests().len() > requests
    });
    assert!(
        origin
            .feed_requests()
            .last()
            .unwrap()
            .contains("If-None-Match: \"one\"")
    );
    assert_eq!(instance.source_status()["snapshot"], initial["snapshot"]);

    origin.feed(SECOND, "\"two\"");
    instance.wait_for("changed membership activated", || {
        instance.request("a.test") == 200 && instance.request("e.test") == 403
    });
    let second = instance.snapshot();
    let active = instance.json(&["policy", "show"]);
    assert_eq!(
        active["list_files"]["bad"]["active_snapshot"]["source_sha256"],
        instance.source_status()["snapshot"]["source_sha256"]
    );
    assert_eq!(active["list_files"]["bad"]["saved_matches_active"], true);

    // Rejected bytes do not change data or create repeated requests/approvals.
    origin.reply(
        ENDPOINT,
        response(200, "text/html", b"<html>sign in</html>\n", ""),
    );
    instance.wait_for("failed refresh recorded", || {
        instance.source_status()["last_failure"]
            .as_str()
            .is_some_and(|error| error.contains("content type"))
    });
    assert_eq!(instance.snapshot(), second);
    assert_eq!(instance.request("e.test"), 403);
    let failed = instance.source_status();
    let count = origin.feed_requests().len();
    instance.json(&["stop"]);
    instance.json(&["start"]);
    thread::sleep(Duration::from_millis(350));
    assert_eq!(
        origin.feed_requests().len(),
        count,
        "restart reset the retry deadline"
    );
    assert_eq!(
        instance.source_status()["next_refresh"],
        failed["next_refresh"]
    );
    assert_eq!(instance.request("e.test"), 403);

    // Rollback keeps original acquisition time and the current retry schedule.
    instance.json(&["policy", "feeds", "rollback", "test"]);
    instance.wait_for("rollback activated", || {
        instance.request("a.test") == 403 && instance.request("e.test") == 200
    });
    assert_eq!(instance.source_status()["snapshot"], initial["snapshot"]);
    assert_eq!(
        instance.source_status()["next_refresh"],
        failed["next_refresh"]
    );

    // Choose an explicit shorter usable age; old evidence must then deny all
    // governed traffic without waiting for a successful reload or an approval.
    let output = instance.configure(json!({"max_age_seconds":1}));
    assert!(!output.status.success());
    instance.wait_for("expiry denies unknown members", || {
        instance.request("ordinary.test") == 403
    });
    assert_eq!(instance.request("a.test"), 403);
    assert!(instance.source_status()["stale"].as_bool().unwrap());

    // Different accepted bytes recover automatically after the bounded retry.
    origin.feed(b"b.test\nc.test\nd.test\nf.test\n", "\"three\"");
    // Set a useful age before recovery so this test can inspect activated data.
    successful(&instance.configure(json!({"max_age_seconds":20})));
    instance.wait_for("recovery activated", || {
        instance.request("f.test") == 403 && instance.request("ordinary.test") == 200
    });
    let summary = instance.source_status();
    assert!(summary["last_failure"].is_null());
    assert_eq!(summary["consecutive_failures"], 0);
    for visible in [
        summary.to_string(),
        instance.json(&["policy", "show"]).to_string(),
        fs::read_to_string(instance.root.join("logs/proxy.log")).unwrap(),
    ] {
        assert!(!visible.contains("private-test-key"));
        assert!(!visible.contains("synthetic-query-secret"));
    }
    assert!(
        !origin
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request.starts_with("GET http://f.test/"))
    );
    println!(
        "installed CLI: first snapshot, automatic conditional/change updates, rejection retention, persisted retry, restart, rollback, expiry, recovery and redaction passed"
    );
}

#[test]
fn installed_download_validation_and_adopted_redirect_boundaries() {
    let origin = Origin::new();
    origin.feed(FIRST, "\"one\"");
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    for name in ["hagezi", "stevenblack"] {
        let example = instance.cli(&["policy", "feeds", "example", name]);
        successful(&example);
        let parsed: toml::Value =
            toml::from_str(std::str::from_utf8(&example.stdout).unwrap()).unwrap();
        assert!(
            parsed["sources"][name]["endpoint"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );
    }
    successful(&instance.configure(json!({})));
    let accepted = instance.snapshot();
    thread::sleep(Duration::from_secs(1));
    instance.json(&["policy", "feeds", "refresh", "test"]);
    assert_eq!(
        instance.snapshot(),
        accepted,
        "unchanged HTTP 200 renewed evidence"
    );
    origin.feed(
        b"# changed wrapper, unchanged evidence\na.test\nb.test\nc.test\nd.test\n",
        "\"wrapper\"",
    );
    instance.json(&["policy", "feeds", "refresh", "test"]);
    let wrapped: Value = serde_json::from_slice(&instance.snapshot()).unwrap();
    let original: Value = serde_json::from_slice(&accepted).unwrap();
    assert_eq!(
        wrapped["evidence_first_observed_at"],
        original["evidence_first_observed_at"]
    );
    let accepted = instance.snapshot();
    for (index, (name, reply)) in [
        (
            "HTML",
            response(200, "text/plain", b"<html>login</html>\n", ""),
        ),
        ("empty", response(200, "text/plain", b"# no entries\n", "")),
        (
            "truncated",
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\na.test\nb.test\n".to_vec(),
        ),
        ("oversize", response(200, "text/plain", &[b'x'; 257], "")),
        (
            "streaming oversize",
            [
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".as_slice(),
                &[b'x'; 257],
            ]
            .concat(),
        ),
        (
            "churn",
            response(200, "text/plain", b"new.test\nunrelated.test\n", ""),
        ),
        (
            "URL",
            response(
                200,
                "text/plain",
                b"https://shared.test/one\nhttps://shared.test/two\n",
                "",
            ),
        ),
        (
            "redirect",
            response(
                302,
                "text/plain",
                b"",
                "Location: http://unadopted.test/private\r\n",
            ),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        origin.reply(ENDPOINT, reply);
        let output = instance.cli(&["policy", "feeds", "refresh", "test"]);
        assert!(!output.status.success(), "accepted {name}");
        assert_eq!(
            instance.snapshot(),
            accepted,
            "replaced accepted data for {name}"
        );
        let status = instance.source_status();
        assert!(status["last_failure"].is_string());
        let delay =
            status["next_refresh"].as_u64().unwrap() - status["last_attempt"].as_u64().unwrap();
        let expected = if index == 0 { 4 } else { 8 };
        assert!(
            (expected..=expected + 4).contains(&delay),
            "retry delay {delay} after {name}"
        );
    }
    assert!(
        !origin
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request.contains("unadopted.test"))
    );
    let target = "http://feeds.test/adopted-final";
    origin.reply(
        ENDPOINT,
        response(302, "text/plain", b"", &format!("Location: {target}\r\n")),
    );
    origin.reply(
        target,
        response(200, "text/plain", SECOND, "ETag: \"two\"\r\n"),
    );
    successful(&instance.configure(json!({"redirect_endpoints":[target]})));
    assert_eq!(instance.source_status()["snapshot"]["entries"], 4);
    assert!(
        origin
            .feed_requests()
            .iter()
            .any(|request| request.contains(target))
    );
    println!(
        "installed acquisition: HTML, empty, truncation, size, churn, URL scope and redirect rejection retained accepted bytes; adopted redirect succeeded"
    );
}

#[test]
fn installed_first_start_failure_recovers_automatically_without_approvals() {
    let origin = Origin::new();
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    assert!(!instance.configure(json!({})).status.success());
    let first = instance.source_status();
    assert!(first["snapshot"].is_null());
    assert!(first["last_failure"].as_str().unwrap().contains("503"));
    instance.json(&["start"]);
    instance.apply();
    for _ in 0..3 {
        assert_eq!(instance.request("ordinary.test"), 403);
    }
    let approvals = instance.json(&["approvals", "list", "--json"]);
    assert!(
        !approvals.to_string().contains("pending"),
        "feed failure created approvals: {approvals}"
    );
    origin.feed(FIRST, "\"first\"");
    instance.wait_for("first usable snapshot after source recovery", || {
        instance.request("a.test") == 403 && instance.request("ordinary.test") == 200
    });
    assert!(instance.source_status()["snapshot"]["version"].is_string());
    println!(
        "installed first-start outage: proxy started fail closed, no approvals, automatic first snapshot recovered enforcement"
    );
}

#[test]
fn installed_named_feed_only_fallback_refresh_preview_restart_and_rollback() {
    let origin = Origin::new();
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    let policy_root = instance.root.join("selected-policy");
    fs::create_dir(&policy_root).unwrap();
    fs::rename(
        instance.root.join("policy.toml"),
        policy_root.join("active.toml"),
    )
    .unwrap();
    let config = instance.root.join("config.toml");
    fs::write(
        &config,
        format!(
            "policy_file='selected-policy/active.toml'\n{}",
            fs::read_to_string(&config).unwrap()
        ),
    )
    .unwrap();
    assert!(
        !instance
            .configure(json!({"on_stale":"retain","max_age_seconds":60}))
            .status
            .success()
    );
    instance.json(&["start"]);
    // This external candidate resolves its adopted feed in the selected policy
    // directory, while preserving existing candidate-relative file semantics.
    let candidate = temporary.path().join("named-candidate.toml");
    fs::write(
        &candidate,
        r#"
[hosts.'*']
egress='allow'
unknown_creds='allow'
[checks.threat]
source_id='selected-threats'
meaning='positive means membership in this selected threat list'
subject='hostname'
result_type='finding'
influences=['advisory']
implementation_version='feed-membership-1'
configuration_version='test-1'
max_age_seconds=60
source={kind='feed',name='test'}
[[check_rules]]
name='research-warning'
host='*.test'
stage='request'
influence='advisory'
priority=0
required=true
when={op='finding',check='threat'}
on_match='deny'
on_unavailable='approval'
"#,
    )
    .unwrap();
    successful(&instance.cli(&["policy", "check", candidate.to_str().unwrap()]));
    successful(&instance.cli(&["policy", "apply", candidate.to_str().unwrap()]));
    for _ in 0..3 {
        assert_eq!(instance.request("a.test"), 428);
    }
    assert_eq!(instance.request("outside.invalid"), 200);
    assert!(
        !instance
            .json(&["approvals", "list", "--json"])
            .to_string()
            .contains("pending")
    );
    origin.feed(FIRST, "\"named-A\"");
    instance.wait_for("named-only first snapshot recovery", || {
        instance.request("a.test") == 403 && instance.request("e.test") == 200
    });
    let first = instance.source_status()["snapshot"].clone();
    assert!(
        instance.json(&["policy", "show"])["list_files"]
            .as_object()
            .is_none_or(|lists| lists.is_empty())
    );
    // Reuse both membership outcomes before automatic replacement.
    for host in ["a.test", "e.test"] {
        assert_eq!(
            instance.request(host),
            if host == "a.test" { 403 } else { 200 }
        );
    }
    origin.feed(SECOND, "\"named-B\"");
    instance.wait_for("named-only automatic A to B replacement", || {
        instance.request("a.test") == 200 && instance.request("e.test") == 403
    });
    successful(
        &instance
            .configure(json!({"on_stale":"retain","cadence_seconds":86400,"max_age_seconds":60})),
    );
    let second = fs::read(policy_root.join("data/policy-feeds/test/accepted.json")).unwrap();
    instance.wait_for("named source configuration activated", || {
        instance.json(&["policy", "show"])["feed_sources"]["test"]["saved_matches_active"] == true
    });
    let active = instance.json(&["policy", "show"]);
    assert_eq!(
        active["feed_sources"]["test"]["active_snapshot"],
        instance.source_status()["snapshot"]
    );
    assert_eq!(active["feed_sources"]["test"]["saved_matches_active"], true);
    let mut last_preview = Value::Null;
    for (host, action, status) in [("a.test", "allow", 200), ("e.test", "deny", 403)] {
        let request = instance.root.join("request.json");
        fs::write(&request,serde_json::to_vec(&json!({"agent":"alice","host":host,"port":80,"scheme":"http","method":"GET","path":"/"})).unwrap()).unwrap();
        let before = origin.requests.lock().unwrap().len();
        let preview = instance.json(&[
            "policy",
            "evaluate",
            candidate.to_str().unwrap(),
            request.to_str().unwrap(),
        ]);
        assert_eq!(preview["result"]["action"], action, "{preview}");
        let evidence = &preview["result"]["stages"][1]["evidence"]["threat"];
        assert_eq!(
            evidence["result"]["source"]["source_observed_at_ms"],
            Value::Null
        );
        assert_eq!(
            evidence["feed_version"]["snapshot_version"],
            instance.source_status()["snapshot"]["version"]
        );
        assert_eq!(
            origin.requests.lock().unwrap().len(),
            before,
            "offline preview contacted a source or destination"
        );
        assert_eq!(instance.request(host), status);
        if status == 403 {
            let requests = origin.requests.lock().unwrap();
            let additional = &requests[before..];
            assert!(
                !additional
                    .iter()
                    .any(|request| request.starts_with(&format!("GET http://{host}/ "))),
                "denied HTTP operation reached upstream: {additional:?}"
            );
            println!(
                "denied request observation: {} parent transport records, {} HTTP requests",
                additional.len(),
                additional
                    .iter()
                    .filter(|request| !request.is_empty())
                    .count()
            );
        }
        last_preview = preview;
    }

    origin.reply(
        ENDPOINT,
        response(200, "text/html", b"<html>sign in</html>\n", ""),
    );
    assert!(
        !instance
            .cli(&["policy", "feeds", "refresh", "test"])
            .status
            .success()
    );
    assert_eq!(
        fs::read(policy_root.join("data/policy-feeds/test/accepted.json")).unwrap(),
        second
    );
    assert_eq!(instance.request("a.test"), 200);
    assert_eq!(instance.request("e.test"), 403);
    let retry = instance.source_status()["next_refresh"].clone();
    instance.json(&["stop"]);
    instance.json(&["start"]);
    assert_eq!(instance.source_status()["next_refresh"], retry);
    assert_eq!(instance.request("e.test"), 403);
    instance.json(&["policy", "feeds", "rollback", "test"]);
    instance.wait_for("named-only rollback", || {
        instance.request("a.test") == 403 && instance.request("e.test") == 200
    });
    assert_eq!(instance.source_status()["snapshot"], first);
    assert!(
        !instance
            .configure(json!({"on_stale":"retain","cadence_seconds":86400,"max_age_seconds":1}))
            .status
            .success()
    );
    instance.wait_for(
        "named fallback overrides local-list retain semantics",
        || instance.request("a.test") == 428 && instance.request("e.test") == 428,
    );
    assert_eq!(instance.request("outside.invalid"), 200);
    assert_eq!(instance.source_status()["stale"], true);
    instance.json(&["stop"]);
    instance.json(&["start"]);
    assert_eq!(instance.request("a.test"), 428);
    assert_eq!(instance.request("e.test"), 428);
    origin.feed(b"b.test\nc.test\nd.test\nf.test\n", "\"named-C\"");
    successful(
        &instance
            .configure(json!({"on_stale":"retain","cadence_seconds":86400,"max_age_seconds":60})),
    );
    instance.wait_for("named-only recovery", || {
        instance.request("f.test") == 403 && instance.request("a.test") == 200
    });
    assert!(
        !instance
            .json(&["approvals", "list", "--json"])
            .to_string()
            .contains("pending")
    );
    for output in [
        last_preview.to_string(),
        instance.json(&["policy", "show"]).to_string(),
        fs::read_to_string(instance.root.join("logs/proxy.log")).unwrap(),
    ] {
        assert!(!output.contains("private-test-key"));
        assert!(!output.contains("synthetic-query-secret"));
    }
    println!(
        "installed named-only feed: selected policy context, first failure/recovery, automatic A/B change, cache replacement, offline preview/live agreement, rejection retention, restart, rollback, expiry fallback, no approval storm, recovery and upstream effects passed"
    );
}

#[test]
fn pending_acquisition_rechecks_source_adoption_and_retains_interrupted_schedule() {
    let origin = Origin::new();
    origin.feed(FIRST, "\"one\"");
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    let target = "http://feeds.test/adopted-final";
    successful(&instance.configure(
        json!({"redirect_endpoints":[target],"retry_seconds":15,"max_retry_seconds":30}),
    ));
    let accepted = instance.snapshot();
    origin.reply(
        ENDPOINT,
        response(302, "text/plain", b"", &format!("Location: {target}\r\n")),
    );
    origin.reply(target, response(200, "text/plain", SECOND, ""));
    origin.held.store(true, Ordering::Release);
    let count = origin.feed_requests().len();
    let mut child = instance
        .command(&["policy", "feeds", "refresh", "test"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    instance.wait_for("pending source request", || {
        origin.feed_requests().len() > count
    });
    #[cfg(target_os = "linux")]
    {
        let mut children = std::collections::BTreeSet::new();
        for task in fs::read_dir(format!("/proc/{}/task", child.id())).unwrap() {
            let path = task.unwrap().path().join("children");
            for id in fs::read_to_string(path).unwrap().split_whitespace() {
                children.insert(id.to_owned());
            }
        }
        assert!(
            !children.is_empty(),
            "pending acquisition has no transport child"
        );
        for id in children {
            let argv = fs::read(format!("/proc/{id}/cmdline")).unwrap();
            let argv = String::from_utf8_lossy(&argv);
            assert!(!argv.contains("private-test-key"));
            assert!(!argv.contains("synthetic-query-secret"));
        }
    }
    // Configure is allowed to save while the old read is pending. It cannot
    // start a competing writer or grant the removed redirect destination.
    successful(
        &instance
            .configure(json!({"redirect_endpoints":[],"retry_seconds":15,"max_retry_seconds":30})),
    );
    origin.held.store(false, Ordering::Release);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(instance.snapshot(), accepted);
    assert!(
        !origin
            .feed_requests()
            .iter()
            .any(|request| request.contains(target))
    );

    origin.feed(FIRST, "\"one\"");
    instance.json(&["policy", "feeds", "refresh", "test"]);
    let current = instance.snapshot();
    origin.held.store(true, Ordering::Release);
    let count = origin.feed_requests().len();
    child = instance
        .command(&["policy", "feeds", "refresh", "test"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    instance.wait_for("request before interruption", || {
        origin.feed_requests().len() > count
    });
    let pending = instance.source_status();
    assert_eq!(pending["attempt_pending_or_interrupted"], true);
    child.kill().unwrap();
    child.wait().unwrap();
    origin.held.store(false, Ordering::Release);
    assert_eq!(instance.snapshot(), current);
    assert_eq!(
        instance.source_status()["next_refresh"],
        pending["next_refresh"]
    );
    instance.json(&["start"]);
    thread::sleep(Duration::from_millis(350));
    assert_eq!(
        origin.feed_requests().len(),
        count + 1,
        "restart replayed an interrupted acquisition before its deadline"
    );
    println!(
        "pending acquisition: changed adoption prevented redirect/publication; interruption retained accepted bytes and the reserved retry deadline"
    );
}

#[test]
fn feed_setup_and_candidate_check_keep_the_selected_policy_directory() {
    let origin = Origin::new();
    origin.feed(FIRST, "\"one\"");
    let temporary = tempfile::tempdir().unwrap();
    let instance = Instance::new(&temporary.path().join("i"), &origin);
    let config = instance.root.join("config.toml");
    let initial = fs::read_to_string(&config).unwrap();
    fs::write(&config, "invalid config\n").unwrap();
    successful(&instance.cli(&["policy", "feeds", "--help"]));
    successful(&instance.cli(&["policy", "feeds", "example", "hagezi"]));
    let directory = instance.root.join("policy");
    fs::create_dir(&directory).unwrap();
    fs::rename(
        instance.root.join("policy.toml"),
        directory.join("current.toml"),
    )
    .unwrap();
    fs::write(
        &config,
        format!("policy_file='policy/current.toml'\n{initial}"),
    )
    .unwrap();
    successful(&instance.configure(json!({})));
    assert_eq!(
        instance.json(&["policy", "feeds", "status"])["policy_directory"],
        json!(directory)
    );
    assert!(directory.join("policy-feeds.toml").is_file());
    assert!(!instance.root.join("policy-feeds.toml").exists());
    let candidate = temporary.path().join("outside-candidate.toml");
    fs::write(temporary.path().join("local-hosts.txt"), "local.test\n").unwrap();
    fs::write(
        &candidate,
        "[lists]\nbad={feed='test'}\nlocal='local-hosts.txt'\n[hosts]\n'$bad'={egress='deny'}\n'$local'={egress='deny'}\n",
    )
    .unwrap();
    successful(&instance.cli(&["policy", "check", candidate.to_str().unwrap()]));
    println!(
        "selected context: custom policy_file owns feed configuration/snapshots and external candidate feed resolution; help stays readable with invalid runtime configuration"
    );
}
