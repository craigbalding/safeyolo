//! Shared controlled runtime setup for delegated approval tests.
use crate::shared_approval_fixture::*;
use serde_json::{Value, json};
use std::{fs, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

pub(crate) const PEER_ID: &str = "ag-33333333333333333333333333333333";

pub(crate) struct Backend(pub(crate) std::process::Child);
impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub(crate) fn runs(fixture: &Fixture) -> std::process::Child {
    bound_runs(
        fixture,
        "0123456789abcdef0123456789abcdef",
        &[
            ("worker", WORKER_ID),
            ("helper", HELPER_ID),
            ("peer", PEER_ID),
        ],
    )
}
#[path = "runsc_cmdline.rs"]
mod runsc_cmdline;

pub(crate) fn bound_runs(
    fixture: &Fixture,
    generation: &str,
    agents: &[(&str, &str)],
) -> std::process::Child {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    // Resolve the installed runtime before selecting the synthetic backend name.
    let selected = std::process::Command::new("python3")
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    assert!(selected.status.success());
    let python = std::str::from_utf8(&selected.stdout).unwrap().trim();
    let runsc_root = runsc_cmdline::runsc_root_for(fixture.root.path());
    let mut command = std::process::Command::new(python);
    command
        .arg0("runsc-sandbox")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .args([
            "-c",
            "import time; time.sleep(300)",
            "boot",
            &format!("safeyolo-{generation}"),
            "--root",
        ])
        .arg(&runsc_root);
    struct SpawnGuard(Option<std::process::Child>);
    impl Drop for SpawnGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let mut guard = SpawnGuard(Some(command.spawn().unwrap()));
    let backend = guard.0.as_mut().unwrap();
    runsc_cmdline::wait_for_runsc_cmdline(backend, generation, &runsc_root);
    let pid = backend.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let birth = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let token = format!(
        "linux:{}:{pid}:{birth}",
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
    );
    for (name, id) in agents {
        let directory = fixture.root.path().join("agents").join(name);
        fs::create_dir_all(directory.join("config-share")).unwrap();
        fs::write(directory.join("runtime.json"),json!({"name":name,"agent_id":id,"run_id":generation,"state":"running","backend_pid":pid,"backend_token":token}).to_string()).unwrap();
        fs::write(
            directory.join("config-share/host-launch-context.json"),
            json!({"agent_id":id,"generation":generation}).to_string(),
        )
        .unwrap();
    }
    guard.0.take().unwrap()
}
pub(crate) fn proposal(fixture: &Fixture) -> Value {
    json!({"expected_revision":null,"delegation":{
        "reviewers":[{"name":"helper","agent_id":HELPER_ID},{"name":"peer","agent_id":PEER_ID}],
        "beneficiaries":[{"name":"worker","agent_id":WORKER_ID}],
        "scopes":[{"type":"network_egress","host":fixture.address.ip().to_string(),"ports":[fixture.address.port()],"all_ports":false,"actions":["request"]}],
        "expires_at":null,"grant_seconds":null,"gateway_once":true,"acknowledgment":null}})
}
pub(crate) async fn delegate(fixture: &Fixture, mut input: Value) -> (Value, String) {
    let preview = fixture
        .admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(input.clone()),
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.json());
    let revision = preview.json()["revision"].as_str().unwrap().to_owned();
    input["delegation"] = preview.json()["after"].clone();
    input["delegation"]["acknowledgment"] = json!(revision);
    input["authority"] = preview.json()["authority"].clone();
    let applied = fixture
        .admin(
            "POST",
            "/admin/approval-delegations/local/apply",
            Some(input.clone()),
        )
        .await;
    assert_eq!(applied.status, 200, "{}", applied.json());
    (input, revision)
}

pub(crate) async fn decide(
    f: &Fixture,
    reviewer: &str,
    id: &str,
    decision: &str,
    option: &str,
) -> Reply {
    f.agent(
        reviewer,
        "POST",
        &format!("/approvals/{id}/resolve"),
        Some(json!({"delegation":"local","decision":decision,"option":option})),
    )
    .await
}
pub(crate) async fn origin(listener: Arc<tokio::net::TcpListener>) -> Vec<u8> {
    origin_with_status(listener, 200).await
}
pub(crate) async fn origin_with_status(
    listener: Arc<tokio::net::TcpListener>,
    status: u16,
) -> Vec<u8> {
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut bytes = vec![];
    while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut buffer = [0; 2048];
        let n = stream.read(&mut buffer).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buffer[..n]);
    }
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    bytes
}
pub(crate) async fn no_origin(f: &Fixture) {
    assert!(
        timeout(Duration::from_millis(30), f.origin.accept())
            .await
            .is_err(),
        "forbidden origin effect"
    );
}

pub(crate) async fn assert_grant_readback(
    f: &Fixture,
    id: &str,
    option: &str,
    active: bool,
) -> Value {
    let canonical = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(canonical["status"], "approved", "{canonical}");
    assert_eq!(canonical["grant_active"], active, "{canonical}");
    let before = f.source();
    let repeated = decide(f, "peer", id, "approve", option).await;
    assert_eq!(repeated.status, 200, "{}", repeated.json());
    assert_eq!(repeated.json()["status"], "approved");
    assert_eq!(repeated.json()["grant_active"], active);
    assert_eq!(
        f.source(),
        before,
        "terminal resolution issued access again"
    );
    canonical
}
