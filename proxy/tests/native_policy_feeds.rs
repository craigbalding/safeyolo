//! Captured-policy assessment owns private snapshot assertions.
//! External setup/feed journeys live in tests/proxy_contracts/test_native_policy_feeds.py.
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::{fs::symlink, net::UnixStream},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

#[path = "support/operator_pty.rs"]
mod operator_pty;

struct Origin {
    address: String,
    responses: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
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
                let reply = worker_responses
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
                let _ = stream.write_all(&reply);
            }
        });
        Self {
            address,
            responses,
            requests,
            stop,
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
