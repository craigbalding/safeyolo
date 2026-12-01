//! Captured-policy assessment owns private snapshot assertions.
//! External setup/feed journeys live in tests/proxy_contracts/test_native_policy_feeds.py.
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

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
