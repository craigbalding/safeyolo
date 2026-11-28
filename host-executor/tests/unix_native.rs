#![cfg(unix)]
//! Run explicitly on native macOS, or Linux with an owned cgroup v2 delegation.
//! The developer fixture compiles its C probe; installed executor operation
//! itself needs neither a compiler nor Python.
use base64::{Engine, engine::general_purpose::STANDARD};
mod common;
#[cfg(target_os = "linux")]
#[path = "unix_native/linux_lifecycle.rs"]
mod linux_lifecycle;
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
#[cfg(target_os = "linux")]
use safeyolo_host_executor::linux::LinuxRuntime;
#[cfg(target_os = "macos")]
use safeyolo_host_executor::macos::MacRuntime;
use safeyolo_host_executor::{server::Configuration, *};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn hash(path: &Path) -> String {
    ring::digest::digest(&ring::digest::SHA256, &fs::read(path).unwrap())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Fixture {
    root: PathBuf,
    #[cfg(target_os = "linux")]
    cgroup: PathBuf,
    server: Child,
    ipc_listener: std::os::unix::net::UnixListener,
    network_listener: TcpListener,
    target: Target,
    key: Ed25519KeyPair,
    counter: u64,
}
impl Fixture {
    fn assert_no_side_effects(&self) {
        assert_eq!(
            fs::read(self.root.join("allowed")).unwrap(),
            b"read permitted"
        );
        assert_eq!(
            fs::read(self.root.join("forbidden")).unwrap(),
            b"read refused"
        );
        assert!(!self.root.join("forbidden.written").exists());
        // Check the receiver queues independently of the workload's output.
        // Then prove both receivers still work from the host. Each fixture
        // checks and drains these positive controls before any workload runs.
        self.network_listener.set_nonblocking(true).unwrap();
        self.ipc_listener.set_nonblocking(true).unwrap();
        assert_eq!(
            self.network_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            self.ipc_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let _tcp = TcpStream::connect(self.network_listener.local_addr().unwrap()).unwrap();
        let (_, peer) = accept_positive_connection(|| self.network_listener.accept());
        assert_eq!(peer, _tcp.local_addr().unwrap());
        let _ipc = UnixStream::connect(self.root.join("forbidden.socket")).unwrap();
        accept_positive_connection(|| self.ipc_listener.accept());
        eprintln!(
            "independent host observer: files unchanged, forbidden write absent, TCP/IPC queues empty, both live positive controls received"
        );
    }
    fn call_bytes(&self, verb: Verb, body: &[u8]) -> Response {
        call_bytes(&self.root, verb, body)
    }
    fn signed(&mut self, action: Action) -> Vec<u8> {
        self.signed_with_grant("grant", action)
    }
    fn signed_with_grant(&mut self, grant_id: &str, action: Action) -> Vec<u8> {
        self.counter += 1;
        let request = Request {
            version: VERSION.into(),
            required_features: FEATURES.iter().map(|s| s.to_string()).collect(),
            request_id: format!("request-{}", self.counter),
            target_id: self.target.target_id.clone(),
            issuer_id: "issuer".into(),
            grant_id: grant_id.into(),
            principal: self.target.issuers["issuer"].authority.grants[grant_id]
                .principal
                .clone(),
            expires_at: self.target.issuers["issuer"].authority.valid_until,
            expected: Some(
                self.target
                    .request_revisions("issuer", grant_id, &action)
                    .unwrap(),
            ),
            action,
            untrusted_rationale: "fixture".into(),
        };
        serde_json::to_vec(&SignedRequest::sign(request, "key".into(), &self.key)).unwrap()
    }
    fn call(&mut self, action: Action) -> Response {
        let verb = action.verb();
        let bytes = self.signed(action);
        self.call_bytes(verb, &bytes)
    }
    fn call_with_grant(&mut self, grant_id: &str, action: Action) -> Response {
        let verb = action.verb();
        let bytes = self.signed_with_grant(grant_id, action);
        self.call_bytes(verb, &bytes)
    }
    fn invocation(&self, mode: &str) -> Invocation {
        let operation = &self.target.package.operations[mode];
        Invocation {
            operation_id: mode.into(),
            resource_id: "fixture".into(),
            operation_sha256: self.target.package.operation_sha256(mode).unwrap(),
            implementation_sha256: operation.implementation_sha256(),
            arguments: BTreeMap::new(),
            expected_assessment_sha256: None,
        }
    }
    fn invoke(&mut self, mode: &str) -> (Receipt, Vec<u8>) {
        let invocation = self.invocation(mode);
        let response = self.call(Action::Propose { invocation });
        let Response::Proposal { prepared, .. } = response else {
            panic!("{mode} proposal refused: {response:?}")
        };
        let bytes = self.signed(Action::Invoke {
            invocation: prepared.invocation,
        });
        let response = self.call_bytes(Verb::Invoke, &bytes);
        let Response::Job { receipt } = response else {
            panic!("{mode} invoke refused: {response:?}")
        };
        (*receipt, bytes)
    }
    fn job(&mut self, id: &str) -> Receipt {
        let Response::Job { receipt } = self.call(Action::Job { job_id: id.into() }) else {
            panic!("job refused")
        };
        *receipt
    }
    fn terminal(&mut self, id: &str) -> Receipt {
        self.terminal_with_timeout(id, Duration::from_secs(15))
    }
    fn terminal_with_timeout(&mut self, id: &str, timeout: Duration) -> Receipt {
        self.terminal_with_grant("grant", id, timeout)
    }
    fn terminal_with_grant(&mut self, grant_id: &str, id: &str, timeout: Duration) -> Receipt {
        let deadline = Instant::now() + timeout;
        loop {
            let response = self.call_with_grant(grant_id, Action::Job { job_id: id.into() });
            let Response::Job { receipt } = response else {
                panic!("job refused for {grant_id}: {response:?}")
            };
            if receipt.state.terminal() {
                return *receipt;
            }
            assert!(Instant::now() < deadline, "job did not settle: {receipt:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn restart(&mut self) {
        self.server.kill().unwrap();
        self.server.wait().unwrap();
        self.server = start(&self.root);
    }
    fn assert_file_result(&mut self, job_id: &str, path: &Path, expected: &[u8]) {
        let request = |offset, max_bytes, expected_file_revision| Action::File {
            job_id: job_id.into(),
            path: path.to_str().unwrap().into(),
            offset,
            max_bytes,
            expected_file_revision,
        };
        let Response::File {
            data_base64,
            file_revision,
            total_bytes,
            eof,
            ..
        } = self.call(request(0, 7, None))
        else {
            panic!("selected file result")
        };
        assert_eq!(STANDARD.decode(data_base64).unwrap(), expected[..7]);
        assert_eq!(total_bytes, expected.len() as u64);
        assert!(!eof);
        self.restart();
        let Response::File {
            data_base64, eof, ..
        } = self.call(request(7, 4096, Some(file_revision.clone())))
        else {
            panic!("file result after restart")
        };
        assert_eq!(STANDARD.decode(data_base64).unwrap(), expected[7..]);
        assert!(eof);
        assert!(
            matches!(self.call(request(0, 4096, Some("stale".into()))), Response::Refused { refusal } if refusal.code == RefusalCode::Stale)
        );
        for denied in [
            self.root.join("forbidden"),
            path.parent().unwrap().join("escape"),
        ] {
            let response = self.call(Action::File {
                job_id: job_id.into(),
                path: denied.to_str().unwrap().into(),
                offset: 0,
                max_bytes: 4096,
                expected_file_revision: None,
            });
            assert!(matches!(response, Response::Refused { .. }), "{response:?}");
        }
        eprintln!(
            "selected file {} read in two signed chunks across restart; stale cursor, outside path and symlink refused",
            path.display()
        );
    }
    fn check_file_results(&self) {
        let check = Command::new(executor())
            .arg("check")
            .arg("--config")
            .arg(self.root.join("target.json"))
            .arg("--state")
            .arg(self.root.join("state"))
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "{}",
            String::from_utf8_lossy(&check.stderr)
        );
        let text = String::from_utf8(check.stdout).unwrap();
        assert!(
            text.contains("file retrieval paths")
                && text.contains("requires the issuer's file verb")
        );
        eprintln!("human target check: {text}");
    }
}

fn accept_positive_connection<T>(mut accept: impl FnMut() -> std::io::Result<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match accept() {
            Ok(connection) => return connection,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("host positive connection unavailable: {error}"),
        }
    }
}

#[test]
fn host_receiver_positive_control_waits_for_readiness() {
    let receiver = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    receiver.set_nonblocking(true).unwrap();
    assert_eq!(
        receiver.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let address = receiver.local_addr().unwrap();
    std::thread::scope(|scope| {
        let sender = scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap()
        });
        let (_, peer) = accept_positive_connection(|| receiver.accept());
        assert_eq!(peer, sender.join().unwrap().local_addr().unwrap());
    });
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        #[cfg(target_os = "linux")]
        {
            if let Ok(children) = fs::read_dir(&self.cgroup) {
                for child in children.flatten() {
                    if child.file_type().is_ok_and(|t| t.is_dir()) {
                        let _ = fs::write(child.path().join("cgroup.kill"), b"1");
                        let _ = fs::remove_dir(child.path());
                    }
                }
            }
            let _ = fs::remove_dir(&self.cgroup);
        }
        // Keep reached diagnostics/configuration on failure for native review.
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.root);
        } else {
            eprintln!("retained native fixture {}", self.root.display());
        }
    }
}

fn executor() -> PathBuf {
    std::env::var_os("SAFEYOLO_HOST_EXECUTOR_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_safeyolo-host-executor").into())
        .into()
}

fn call_bytes(root: &Path, verb: Verb, body: &[u8]) -> Response {
    let mut stream = UnixStream::connect(root.join("state/control.sock")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST {} HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        verb.path(),
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    serde_json::from_slice(&response[end..]).unwrap()
}

#[test]
#[ignore = "requires a native host; Linux needs bubblewrap and an owned memory/pids delegation"]
fn installed_enrolment_runs_inspection_and_staging_and_recovers_preparation() {
    let mut random = [0u8; 16];
    SystemRandom::new().fill(&mut random).unwrap();
    let target = format!("enrol-{:032x}", u128::from_le_bytes(random));
    let root = std::env::temp_dir().join(&target);
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let root = root.canonicalize().unwrap();
    let control = root.join("control");
    // This fixture key has no issuing-instance binding. The witness covers
    // target preparation and signed native work, not human commissioning.
    let key = Ed25519KeyPair::from_seed_unchecked(&[43; 32]).unwrap();
    let (read_paths, broader) = if cfg!(target_os = "macos") {
        (
            vec!["/bin", "/usr/lib", "/System/Library"],
            vec!["memory", "processes", "executor_restart", "network_ipc"],
        )
    } else {
        (
            vec!["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"],
            vec!["network_ipc"],
        )
    };
    let request = serde_json::json!({
        "operation_id":format!("req-{:032x}", u128::from_le_bytes(random)),
        "target_id":target,"issuer_id":"bootstrap-fixture","key_id":"task",
        "public_key":STANDARD.encode(key.public_key().as_ref()),
        "principal":{"run":{"agent":"fixture","agent_id":"ag-fixture","run_id":"1".repeat(32)},"task_id":"bootstrap"},
        "task_revision":"a".repeat(64),"not_before":now()-1,"expires_at":now()+300,
        "plan":{"intent":{"outcome":"Qualify native task preparation","service_function":null,
            "audience":null,"data_and_functions":null,"authentication":null,"lifetime":"Five minutes"},
            "hostname":"127.0.0.1","control_listen":"127.0.0.1:18444","root":root.join("workload"),
            "read_paths":read_paths,
            "network":{"destinations":[],"listeners":[{"address":"127.0.0.1","port":0,"transport":"tcp"}],"ipc":[]},"broader":broader,
            "execution_limits":{"timeout_seconds":10,"output_bytes":1024,"memory_bytes":67108864,"processes":8},
            "budgets":{"calls":10,"concurrent":1,"timeout_seconds":10,"output_bytes":1024},
            "duration_seconds":301,"allow_agent_code":true,"allow_run_refresh":true,
            "executable_bytes":16777216,"dependency_bytes":16777216}
    });
    let prepare = |request: &serde_json::Value, directory: &Path| {
        Command::new(executor())
            .args(["enrol", "--request-base64"])
            .arg(STANDARD.encode(serde_json::to_vec(request).unwrap()))
            .arg("--directory")
            .arg(directory)
            .output()
            .unwrap()
    };
    let first = prepare(&request, &control);
    assert!(
        first.status.success(),
        "retained {}: {}",
        root.display(),
        String::from_utf8_lossy(&first.stderr)
    );
    let enrolled: enrolment::Enrolment = serde_json::from_slice(&first.stdout).unwrap();
    enrolled.validate().unwrap();
    #[cfg(target_os = "macos")]
    {
        let mut without_broader = request.clone();
        without_broader["plan"]["broader"]
            .as_array_mut()
            .unwrap()
            .retain(|bound| bound != "processes");
        let result = prepare(&without_broader, &root.join("without-broader"));
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let narrower: enrolment::Enrolment = serde_json::from_slice(&result.stdout).unwrap();
        narrower.validate().unwrap();
        let facts = &narrower.network_enforcement["task:*"];
        assert!(
            facts
                .iter()
                .any(|fact| fact.contains("UNSUPPORTED DESCENDANT BOUND"))
        );
        assert!(
            !facts
                .iter()
                .any(|fact| fact.contains("EXPLICIT BROADER PROCESSES"))
        );
    }
    let checked = Command::new(executor())
        .args(["check", "--config"])
        .arg(&enrolled.configuration)
        .arg("--state")
        .arg(&enrolled.state)
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let mut settings: server::Configuration =
        serde_json::from_slice(&fs::read(&enrolled.configuration).unwrap()).unwrap();
    let helper = &enrolled.target.package.operations["endpoint-inspect"];
    assert_eq!(
        enrolled.target.package.operations["task:inspect"]
            .execution
            .resources
            .processes,
        if cfg!(target_os = "macos") { 1 } else { 8 }
    );
    assert!(
        !enrolled.target.package.operations["task:inspect"]
            .execution
            .broader
            .contains(&BroaderBound::Processes)
    );
    assert_eq!(
        enrolled.target.families[0]
            .rule
            .ceiling
            .execution
            .resources
            .processes,
        8
    );
    #[cfg(target_os = "macos")]
    assert!(
        enrolled.network_enforcement["task:*"]
            .iter()
            .any(|fact| fact.contains("escaped descendants may outlive"))
    );
    assert!(
        helper.execution.filesystem.read.is_empty() && helper.execution.filesystem.write.is_empty()
    );
    assert!(helper.execution.network.listener_handoff.is_none());
    assert!(
        enrolled.target.ceiling["endpoint-inspect"]
            .updates
            .is_none()
    );
    assert!(
        enrolled.network_enforcement["task:inspect"]
            .iter()
            .any(|fact| fact.contains("EXPLICIT BROADER"))
    );
    assert!(
        enrolled.network_enforcement["endpoint-inspect"]
            .iter()
            .any(|fact| fact.contains("typed"))
    );
    #[cfg(target_os = "linux")]
    {
        let NativeRuntime::Linux(runtime) = &settings.native;
        let controllers =
            fs::read_to_string(runtime.cgroup.join("cgroup.subtree_control")).unwrap();
        assert!(controllers.split_whitespace().any(|name| name == "memory"));
        assert!(controllers.split_whitespace().any(|name| name == "pids"));
    }
    let again = prepare(&request, &control);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert_eq!(first.stdout, again.stdout);
    let mut changed = request;
    changed["plan"]["duration_seconds"] = serde_json::json!(600);
    let refused = prepare(&changed, &control);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("another enrolment request"));

    // Reuse the fixture's private signed transport for this native shell
    // regression. Remote TLS and human commissioning need their own proof.
    settings.https = None;
    fs::write(
        &enrolled.configuration,
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    struct StopServer(Child);
    impl Drop for StopServer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let server = StopServer(start(&control));
    let mut counter = 0;
    let mut call = |target: &Target, action: Action| {
        counter += 1;
        let issuer = &enrolled.request.issuer_id;
        let verb = action.verb();
        let signed = SignedRequest::sign(
            Request {
                version: VERSION.into(),
                required_features: Vec::new(),
                request_id: format!("bootstrap-{counter}"),
                target_id: target.target_id.clone(),
                issuer_id: issuer.clone(),
                grant_id: "task".into(),
                principal: enrolled.request.principal.clone(),
                expires_at: enrolled.request.expires_at,
                expected: Some(target.request_revisions(issuer, "task", &action).unwrap()),
                action,
                untrusted_rationale: "native enrolment regression".into(),
            },
            enrolled.request.key_id.clone(),
            &key,
        );
        call_bytes(&control, verb, &serde_json::to_vec(&signed).unwrap())
    };
    let run = |call: &mut dyn FnMut(&Target, Action) -> Response, target: &Target, id: &str| {
        let operation = &target.package.operations[id];
        let invocation = Invocation {
            operation_id: id.into(),
            resource_id: "task:workspace".into(),
            operation_sha256: target.package.operation_sha256(id).unwrap(),
            implementation_sha256: operation.implementation_sha256(),
            arguments: BTreeMap::new(),
            expected_assessment_sha256: None,
        };
        let Response::Proposal { prepared, .. } = call(target, Action::Propose { invocation })
        else {
            panic!("task proposal");
        };
        let Response::Job { receipt } = call(
            target,
            Action::Invoke {
                invocation: prepared.invocation,
            },
        ) else {
            panic!("task invocation");
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let Response::Job { receipt } = call(
                target,
                Action::Job {
                    job_id: receipt.job_id.clone(),
                },
            ) else {
                panic!("task receipt");
            };
            if receipt.state.terminal() {
                let uncertain_tree =
                    cfg!(target_os = "macos") && operation.execution.resources.processes > 1;
                assert_eq!(
                    receipt.state,
                    if uncertain_tree {
                        JobState::Uncertain
                    } else {
                        JobState::Completed
                    },
                    "{receipt:?}"
                );
                assert_eq!(
                    receipt.native.as_ref().unwrap().exit_code,
                    Some(0),
                    "{receipt:?}"
                );
                assert_eq!(
                    receipt.native.as_ref().unwrap().processes_stopped,
                    !uncertain_tree
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "task did not settle: {receipt:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    run(&mut call, &settings.target, "task:inspect");
    let shell = &enrolled.target.package.operations["task:inspect"].execution;
    let expected_shell = fs::canonicalize(if cfg!(target_os = "macos") {
        "/bin/bash"
    } else {
        "/bin/sh"
    })
    .unwrap();
    assert_eq!(Path::new(&shell.executable), expected_shell);
    assert_eq!(shell.executable_sha256, hash(&expected_shell));

    // Match the helper's built-in printf recipe, including binary bytes and
    // a space in the destination. Staging inherits no service listener.
    let output = enrolled.request.plan.root.join("staged bytes");
    let mut stage = enrolled.target.package.operations["task:inspect"].clone();
    stage.execution.argv[1] = Word::Literal {
        value: format!(
            "printf '%b' '\\0000\\0377\\0012\\0047' > '{}'",
            output.display()
        ),
    };
    stage.execution.network =
        serde_json::from_value(serde_json::json!({"destinations":[],"listeners":[],"ipc":[]}))
            .unwrap();
    stage.execution.broader.remove(&BroaderBound::NetworkIpc);
    let package = enrolled
        .target
        .revised_package("task:stage", &stage)
        .unwrap();
    let response = call(
        &enrolled.target,
        Action::Adopt {
            operation_id: "task:stage".into(),
            operation: Box::new(stage.clone()),
            base_package_sha256: revision(&enrolled.target.package),
            package_sha256: revision(&package),
            observed_at: enrolled.request.not_before,
        },
    );
    assert!(
        matches!(response, Response::Adoption { .. }),
        "{response:?}"
    );
    // The real executor qualifies its own endpoint helper before saving each
    // adoption. Read that target here; this test binary has another current_exe
    // and cannot repeat the helper's native self-identity qualification.
    let saved_target = || {
        serde_json::from_slice::<Configuration>(&fs::read(&enrolled.configuration).unwrap())
            .unwrap()
            .target
    };
    let adopted = saved_target();
    run(&mut call, &adopted, "task:stage");
    assert_eq!(fs::read(&output).unwrap(), [0, 255, b'\n', b'\'']);
    #[cfg(target_os = "macos")]
    {
        // Revise code through the same adopted task family. An external tool
        // and background shell use the prepared interpreter and standing scope.
        // The fixed staging recipe narrowed its process use; general adopted
        // code still selects the full, explicitly broader task ceiling.
        stage.execution.resources.processes = enrolled.request.plan.execution_limits.processes;
        stage.execution.broader.insert(BroaderBound::Processes);
        stage.execution.argv[1] = Word::Literal {
            value: format!(
                "/bin/echo external-child > '{}'; ( /bin/sleep 0.1; printf 'revised-background\\n' >> '{}' ) &",
                output.display(),
                output.display()
            ),
        };
        let package = adopted.revised_package("task:stage", &stage).unwrap();
        let response = call(
            &adopted,
            Action::Adopt {
                operation_id: "task:stage".into(),
                operation: Box::new(stage.clone()),
                base_package_sha256: revision(&adopted.package),
                package_sha256: revision(&package),
                observed_at: enrolled.request.not_before,
            },
        );
        assert!(
            matches!(response, Response::Adoption { .. }),
            "{response:?}"
        );
        let revised = saved_target();
        run(&mut call, &revised, "task:stage");
        assert_eq!(
            fs::read(&output).unwrap(),
            b"external-child\nrevised-background\n"
        );
    }
    stage
        .execution
        .filesystem
        .write
        .push(control.to_string_lossy().into_owned());
    let current = saved_target();
    let package = current.revised_package("task:stage", &stage).unwrap();
    let refused = call(
        &current,
        Action::Adopt {
            operation_id: "task:stage".into(),
            operation: Box::new(stage),
            base_package_sha256: revision(&current.package),
            package_sha256: revision(&package),
            observed_at: enrolled.request.not_before,
        },
    );
    assert!(
        matches!(&refused, Response::Refused { refusal } if refusal.code == RefusalCode::Authority),
        "{refused:?}"
    );
    drop(server);
    #[cfg(target_os = "linux")]
    {
        let NativeRuntime::Linux(runtime) = &settings.native;
        assert_eq!(
            fs::read_to_string(runtime.cgroup.join("cgroup.procs")).unwrap(),
            ""
        );
        fs::remove_dir(&runtime.cgroup).unwrap();
    }
    fs::remove_dir_all(&root).unwrap();
    eprintln!(
        "native task inspection and binary staging passed; executable pin retained; preparation recovered; changed request and control-path expansion refused"
    );
}

fn start(root: &Path) -> Child {
    let mut child = Command::new(executor())
        .arg("serve")
        .arg("--config")
        .arg(root.join("target.json"))
        .arg("--state")
        .arg(root.join("state"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("server.log"))
                .unwrap(),
        ))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(root.join("state/control.sock")).is_err() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "server not ready: {}",
                fs::read_to_string(root.join("server.log")).unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child
}

fn fixture(jobs: u64, output_bytes: u64) -> Fixture {
    #[cfg(target_os = "linux")]
    let parent = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_EXECUTOR_CGROUP")
            .expect("set a dedicated operator-delegated cgroup v2 subtree"),
    );
    let mut random = [0u8; 8];
    SystemRandom::new().fill(&mut random).unwrap();
    let name = format!("native-{}", u64::from_le_bytes(random));
    let root = std::env::temp_dir().join(&name);
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(root.join("state")).unwrap();
    fs::set_permissions(root.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    #[cfg(target_os = "linux")]
    let cgroup = {
        let path = parent.join(&name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(path.join("cgroup.subtree_control"), b"+memory +pids").unwrap();
        path
    };
    let probe = root.join("probe");
    if let Some(prebuilt) = std::env::var_os("SAFEYOLO_HOST_EXECUTOR_PROBE") {
        fs::copy(prebuilt, &probe).unwrap();
    } else {
        assert!(
            Command::new("cc")
                .args(["-O0", "-Wall", "-Wextra"])
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/native_fixture.c"))
                .arg("-o")
                .arg(&probe)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(root.join("allowed"), b"read permitted").unwrap();
    fs::write(root.join("forbidden"), b"read refused").unwrap();
    let ipc_listener =
        std::os::unix::net::UnixListener::bind(root.join("forbidden.socket")).unwrap();
    let network_listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let identity = unsafe {
        let count = libc::getgroups(0, std::ptr::null_mut());
        assert!(count >= 0);
        let mut groups = vec![0; count as usize];
        assert_eq!(libc::getgroups(count, groups.as_mut_ptr()), count);
        ExecutionIdentity {
            principal: libc::geteuid().to_string(),
            groups: groups.iter().map(ToString::to_string).collect(),
        }
    };
    let key = Ed25519KeyPair::from_seed_unchecked(&[58; 32]).unwrap();
    let mut operations = BTreeMap::new();
    for mode in [
        "observe",
        "flood",
        "memory",
        "tasks",
        "background",
        "wait",
        "deadline",
    ] {
        let mut read: Vec<String> = if cfg!(target_os = "macos") {
            vec![
                "/usr/lib",
                "/System/Library",
                "/Library/Apple/System/Library",
            ]
        } else {
            vec!["/usr", "/lib", "/lib64"]
        }
        .iter()
        .filter(|p| Path::new(p).exists())
        .map(|s| s.to_string())
        .collect();
        read.push(root.join("allowed").to_str().unwrap().into());
        let operation = Operation {
            description: String::new(),
            semantics: None,
            required_checks: Default::default(),
            resources: ["fixture".into()].into(),
            arguments: BTreeMap::new(),
            execution: Execution {
                dependencies: Default::default(),
                broader: if cfg!(target_os = "macos") {
                    [BroaderBound::Memory, BroaderBound::ExecutorRestart].into()
                } else {
                    Default::default()
                },
                executable: probe.to_str().unwrap().into(),
                executable_sha256: hash(&probe),
                argv: [
                    if mode == "deadline" { "wait" } else { mode }.to_string(),
                    root.join("allowed").to_str().unwrap().into(),
                    root.join("forbidden").to_str().unwrap().into(),
                    network_listener.local_addr().unwrap().port().to_string(),
                ]
                .into_iter()
                .map(|value| Word::Literal { value })
                .collect(),
                environment: BTreeMap::from([(
                    "FIXTURE".into(),
                    Word::Literal {
                        value: "native".into(),
                    },
                )]),
                working_directory: "/".into(),
                identity: identity.clone(),
                filesystem: Filesystem {
                    read,
                    write: vec![],
                },
                network: Network {
                    listener_handoff: None,
                    listeners: Vec::new(),
                    destinations: vec![],
                    ipc: vec![],
                },
                resources: ExecutionLimits {
                    timeout_seconds: if mode == "deadline" { 1 } else { 5 },
                    output_bytes: 4096,
                    memory_bytes: 64 * 1024 * 1024,
                    processes: if cfg!(target_os = "macos") { 1 } else { 12 },
                },
                delegated_services: vec![],
            },
            effects: BTreeMap::new(),
            enforcement: Enforcement {
                enforced: vec![format!("{} native fixture", std::env::consts::OS)],
                adopted: vec!["host-owned runtime dependencies".into()],
                unresolved: vec![],
            },
        };
        operations.insert(mode.into(), operation);
    }
    if let Ok(resource) = std::env::var("SAFEYOLO_HOST_EXECUTOR_SERVICE") {
        for action in ["start", "stop", "restart", "status"] {
            let mut op = operations["observe"].clone();
            let e = &mut op.execution;
            e.executable = if cfg!(target_os = "linux") {
                "/usr/bin/systemctl"
            } else {
                "/bin/launchctl"
            }
            .into();
            e.executable_sha256 = hash(Path::new(&e.executable));
            e.environment.clear();
            e.argv = if cfg!(target_os = "linux") {
                e.broader = [
                    BroaderBound::DelegatedServices,
                    BroaderBound::ProcessVisibility,
                ]
                .into();
                e.environment.insert(
                    "XDG_RUNTIME_DIR".into(),
                    Word::Literal {
                        value: format!("/run/user/{}", e.identity.principal),
                    },
                );
                e.environment.insert(
                    "SYSTEMD_OFFLINE".into(),
                    Word::Literal { value: "0".into() },
                );
                e.network.ipc = vec![IpcEndpoint::UnixSocket {
                    path: format!("/run/user/{}/systemd/private", e.identity.principal),
                }];
                let mut argv = vec!["--user", "--no-pager", "--no-ask-password"];
                if action == "status" {
                    argv.extend(["show", "--property=ActiveState", "--property=MainPID"]);
                } else {
                    argv.push(action);
                }
                argv.extend(["--", &resource]);
                argv
            } else {
                if matches!(action, "start" | "restart") {
                    e.resources.timeout_seconds = 30;
                }
                e.broader
                    .extend([BroaderBound::NetworkIpc, BroaderBound::DelegatedServices]);
                match action {
                    "start" => vec!["kickstart", &resource],
                    "stop" => vec!["kill", "SIGTERM", &resource],
                    "restart" => vec!["kickstart", "-k", &resource],
                    _ => vec!["print", &resource],
                }
            }
            .into_iter()
            .map(|s| Word::Literal {
                value: s.to_owned(),
            })
            .collect();
            e.delegated_services = vec![DelegatedService {
                service: if cfg!(target_os = "linux") {
                    "systemd-user"
                } else {
                    "launchd-user"
                }
                .into(),
                capability: action.into(),
                resources: vec![resource.clone()],
            }];
            operations.insert(format!("service-{action}"), op);
        }
    }
    let target = common::target(name, operations, &key);
    #[cfg(target_os = "macos")]
    let target = {
        let mut target = target;
        for scopes in std::iter::once(&mut target.ceiling).chain(
            target.issuers.values_mut().flat_map(|issuer| {
                issuer
                    .authority
                    .grants
                    .values_mut()
                    .map(|grant| &mut grant.operations)
            }),
        ) {
            for id in ["service-start", "service-restart"] {
                if let Some(scope) = scopes.get_mut(id) {
                    scope.budgets.timeout_seconds = 30;
                }
            }
        }
        target
    };
    #[cfg(target_os = "linux")]
    let bubblewrap = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_EXECUTOR_BWRAP").unwrap_or_else(|| "/usr/bin/bwrap".into()),
    );
    let settings = Configuration {
        https: None,
        catalogue: None,
        target: target.clone(),
        #[cfg(target_os = "linux")]
        native: NativeRuntime::Linux(LinuxRuntime {
            bubblewrap_sha256: hash(&bubblewrap),
            bubblewrap,
            cgroup: cgroup.clone(),
            executable_bytes: 32 * 1024 * 1024,
        }),
        #[cfg(target_os = "macos")]
        native: NativeRuntime::Macos(MacRuntime {
            executable_bytes: 32 * 1024 * 1024,
        }),
        ledger: LedgerLimits {
            jobs,
            mutation_records: 64,
            output_bytes,
            database_bytes: 8 * 1024 * 1024,
            request_bytes: 65536,
        },
        connections: 4,
        connection_timeout_seconds: 5,
    };
    fs::write(
        root.join("target.json"),
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    fs::set_permissions(root.join("target.json"), fs::Permissions::from_mode(0o600)).unwrap();
    let fixture = Fixture {
        server: start(&root),
        ipc_listener,
        network_listener,
        root,
        #[cfg(target_os = "linux")]
        cgroup,
        target,
        key,
        counter: 0,
    };
    fixture.assert_no_side_effects();
    fixture
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires native macOS Seatbelt and the existing native fixture"]
fn installed_macos_children_run_and_escaped_cleanup_remains_uncertain() {
    let mut f = fixture(24, 128 * 1024);
    let work = f.root.join("work");
    fs::create_dir(&work).unwrap();
    let mut settings: Configuration =
        serde_json::from_slice(&fs::read(f.root.join("target.json")).unwrap()).unwrap();
    let mut operations = BTreeMap::new();
    for (name, script) in [
        (
            "children",
            format!(
                "/bin/echo external-child > '{0}/result'; ( /bin/sleep 0.3; printf 'background-result\\n' >> '{0}/result' ) &",
                work.display()
            ),
        ),
        (
            "cancel",
            format!(
                "( printf 'persistent-result\\n' > '{0}/cancel'; exec /bin/sleep 30 ) & printf 'launcher-exit\\n'",
                work.display()
            ),
        ),
        (
            "timeout",
            format!(
                "( printf 'timeout-result\\n' > '{0}/timeout'; exec /bin/sleep 30 ) &",
                work.display()
            ),
        ),
        (
            "restart",
            format!(
                "( printf 'restart-result\\n' > '{0}/restart'; exec /bin/sleep 1.5 ) &",
                work.display()
            ),
        ),
        (
            "limit",
            "for ((i=0;i<16;i++)); do (while :; do :; done) & done; wait".into(),
        ),
        (
            "denied",
            format!(
                "if /usr/bin/true; then exit 1; fi; if /bin/bash -c 'read x < \"{}\"'; then exit 2; fi; printf 'child-boundaries-refused\\n'",
                f.root.join("forbidden").display()
            ),
        ),
    ] {
        let mut operation = f.target.package.operations["observe"].clone();
        let e = &mut operation.execution;
        e.executable = "/bin/bash".into();
        e.executable_sha256 = hash(Path::new("/bin/bash"));
        e.argv = vec![
            Word::Literal { value: "-c".into() },
            Word::Literal { value: script },
        ];
        e.filesystem.read.push("/bin".into());
        e.filesystem.write = vec![work.to_string_lossy().into_owned()];
        e.broader.insert(BroaderBound::Processes);
        e.resources.processes = if name == "limit" { 2 } else { 8 };
        e.resources.timeout_seconds = if name == "timeout" { 2 } else { 5 };
        operations.insert(name.into(), operation);
    }
    let mut escape = operations["children"].clone();
    escape.execution.executable = f.root.join("probe").to_string_lossy().into_owned();
    escape.execution.executable_sha256 = hash(&f.root.join("probe"));
    escape.execution.argv = vec![
        Word::Literal {
            value: "mac-group-escapes".into(),
        },
        Word::Literal {
            value: work.to_string_lossy().into_owned(),
        },
        Word::Literal {
            value: f.network_listener.local_addr().unwrap().port().to_string(),
        },
    ];
    operations.insert("escape".into(), escape);
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = settings.target.clone();
    f.server.kill().unwrap();
    f.server.wait().unwrap();
    let mut missing = settings.clone();
    missing
        .target
        .package
        .operations
        .get_mut("children")
        .unwrap()
        .execution
        .broader
        .remove(&BroaderBound::Processes);
    missing.target = common::target(
        missing.target.target_id.clone(),
        missing.target.package.operations.clone(),
        &f.key,
    );
    fs::write(
        f.root.join("target.json"),
        serde_json::to_vec_pretty(&missing).unwrap(),
    )
    .unwrap();
    let refused = Command::new(executor())
        .args(["check", "--config"])
        .arg(f.root.join("target.json"))
        .arg("--state")
        .arg(f.root.join("state"))
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("broader processes authority"));
    fs::write(
        f.root.join("target.json"),
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();
    f.server = start(&f.root);
    f.check_file_results();

    for mode in ["children", "escape", "denied"] {
        let (job, _) = f.invoke(mode);
        let result = f.terminal(&job.job_id);
        eprintln!("{mode}: {result:?}");
        assert_eq!(result.state, JobState::Uncertain, "{result:?}");
        assert!(result.process.as_ref().unwrap().descendants_may_escape);
        let native = result.native.as_ref().unwrap();
        assert_eq!(native.exit_code, Some(0), "{result:?}");
        assert!(!native.processes_stopped);
        assert!(
            native
                .dependencies
                .iter()
                .any(|fact| fact.contains("escaped descendants may outlive"))
        );
        if mode == "escape" {
            let escaped: Vec<u32> = fs::read_to_string(work.join("escaped-pid"))
                .unwrap()
                .split_whitespace()
                .map(|value| value.parse().unwrap())
                .collect();
            assert_ne!(escaped[1], result.process.as_ref().unwrap().process_group);
            let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
            let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
            assert_eq!(
                unsafe {
                    libc::proc_pidinfo(
                        escaped[0] as i32,
                        libc::PROC_PIDTBSDINFO,
                        0,
                        info.as_mut_ptr().cast(),
                        size,
                    )
                },
                size
            );
            let info = unsafe { info.assume_init() };
            assert_ne!(info.pbi_status, 5, "escaped process must actually be live");
            assert_eq!(info.pbi_pgid, escaped[1]);
            eprintln!(
                "live escaped child pid={} group={} birth={}.{}; selected writes work, outside file/TCP/IPC controls refused",
                info.pbi_pid, info.pbi_pgid, info.pbi_start_tvsec, info.pbi_start_tvusec
            );
            assert!(
                native.output_truncated,
                "escaped writer must be reported as partial"
            );
            let Response::Output { data_base64, .. } = f.call(Action::Output {
                job_id: job.job_id.clone(),
                offset: 0,
                max_bytes: 4096,
            }) else {
                panic!("signed child output");
            };
            assert!(
                String::from_utf8_lossy(&STANDARD.decode(data_base64).unwrap())
                    .contains("ordinary-posix-spawn-child")
            );
            f.restart();
            assert_eq!(f.job(&job.job_id).state, JobState::Uncertain);
            let deadline = Instant::now() + Duration::from_secs(4);
            while !work.join("escaped-done").exists() {
                assert!(
                    Instant::now() < deadline,
                    "owned escaped probe did not finish"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            f.restart();
            let retained = f.job(&job.job_id);
            assert!(
                !retained.detail.contains("observed quiescence"),
                "{retained:?}"
            );
            let invocation = f.invocation("escape");
            let refused = f.call(Action::Invoke { invocation });
            assert!(
                matches!(refused, Response::Refused { refusal } if refusal.code == RefusalCode::Budget),
                "uncertain tree must retain its concurrency reservation"
            );
        }
    }
    assert_eq!(
        fs::read(work.join("result")).unwrap(),
        b"external-child\nbackground-result\n"
    );
    for (mode, state, reason) in [
        ("cancel", JobState::Uncertain, "cancelled"),
        ("timeout", JobState::Uncertain, "timeout"),
        ("limit", JobState::Uncertain, "observed_process_limit"),
    ] {
        let (job, _) = f.invoke(mode);
        if mode == "cancel" {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !work.join(mode).exists() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            // Give the launcher time to exit. Its background child must keep
            // the job running and retain the group's concurrency reservation.
            std::thread::sleep(Duration::from_millis(100));
            let running = f.job(&job.job_id);
            assert_eq!(running.state, JobState::Running, "{running:?}");
            f.call(Action::Cancel {
                job_id: job.job_id.clone(),
                expected_revision: running.revision,
            });
        }
        let result = f.terminal(&job.job_id);
        eprintln!("{mode}: {result:?}");
        assert_eq!(result.state, state, "{result:?}");
        let native = result.native.unwrap();
        assert!(!native.processes_stopped);
        assert_eq!(native.termination_reason, reason);
    }
    let (job, _) = f.invoke("restart");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !work.join("restart").exists() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(100));
    f.restart();
    let retained = f.job(&job.job_id);
    assert_eq!(retained.state, JobState::Uncertain, "{retained:?}");
    assert!(!retained.detail.contains("observed quiescence"));
    // Do not signal a recovered PID/group. This owned child exits naturally.
    std::thread::sleep(Duration::from_secs(2));
    f.restart();
    let quiescent = f.job(&job.job_id);
    assert_eq!(quiescent.state, JobState::Uncertain);
    assert!(
        !quiescent.detail.contains("observed quiescence"),
        "{quiescent:?}"
    );
    f.assert_file_result(&job.job_id, &work.join("restart"), b"restart-result\n");
    assert_eq!(
        fs::read(work.join("cancel")).unwrap(),
        b"persistent-result\n"
    );
    assert_eq!(fs::read(work.join("timeout")).unwrap(), b"timeout-result\n");
    f.assert_no_side_effects();
}

#[test]
#[ignore = "requires the existing native Unix fixture and prepared probe or C compiler"]
fn installed_catalogue_adoption_persists_and_stale_preparation_cannot_launch() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ring::signature::KeyPair;
    let mut f = fixture(16, 64 * 1024);
    let path = f.root.join("target.json");
    let mut config: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let rule = UpdateRule {
        ceiling: config.target.package.operations["observe"].clone(),
        allow_narrower: true,
        allow_implementation_updates: true,
        allow_agent_code: false,
        agent_dependency_bytes: 0,
    };
    config.target.ceiling.get_mut("observe").unwrap().updates = Some(rule.clone());
    config
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .get_mut("grant")
        .unwrap()
        .operations
        .get_mut("observe")
        .unwrap()
        .updates = Some(rule.clone());
    let sign = |package: &Package| {
        SignedCatalogue::sign(
            CatalogueRevision {
                publisher: "publisher".into(),
                announcement_revision: package.version * 2,
                package: package.clone(),
                observed_at: now() - 1,
                expires_at: now() + 600,
                withdrawn: false,
                previous: None,
            },
            &f.key,
        )
    };
    let active = sign(&config.target.package);
    let observed = f.root.join("observed.json");
    fs::write(&observed, serde_json::to_vec(&active).unwrap()).unwrap();
    config.catalogue = Some(CatalogueAdoption {
        policy: CataloguePolicy {
            agent_code_keys: BTreeMap::new(),
            publisher: "publisher".into(),
            public_key: STANDARD.encode(f.key.public_key().as_ref()),
            package_name: config.target.package.name.clone(),
            operations: BTreeMap::from([("observe".into(), rule)]),
            families: Vec::new(),
            on_withdraw: Withdrawal::Retain,
        },
        active: active.clone(),
        observed: active,
        previous: None,
        pin: None,
        observed_file: Some(ObservedCatalogueFile {
            path: observed.clone(),
            max_bytes: 1024 * 1024,
        }),
    });
    fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    f.target = config.target.clone();
    let Response::Proposal { prepared, .. } = f.call(Action::Propose {
        invocation: f.invocation("observe"),
    }) else {
        panic!("original preparation")
    };
    let pending = f.signed(Action::Invoke {
        invocation: prepared.invocation,
    });
    let mut package = config.target.package.clone();
    package.version += 1;
    package
        .operations
        .get_mut("observe")
        .unwrap()
        .execution
        .resources
        .timeout_seconds = 4;
    let signed = SignedCatalogue::sign(
        CatalogueRevision {
            publisher: "publisher".into(),
            announcement_revision: package.version * 2,
            package: package.clone(),
            observed_at: now() - 1,
            expires_at: now() + 600,
            withdrawn: false,
            previous: None,
        },
        &f.key,
    );
    fs::write(&observed, serde_json::to_vec(&signed).unwrap()).unwrap();
    assert!(matches!(
        f.call_bytes(Verb::Invoke, &pending),
        Response::Refused {
            refusal: Refusal {
                code: RefusalCode::Stale,
                ..
            }
        }
    ));
    let saved: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        revision(&saved.catalogue.as_ref().unwrap().active.catalogue.package),
        revision(&package)
    );
    assert_eq!(
        revision(
            &saved
                .catalogue
                .as_ref()
                .unwrap()
                .previous
                .as_ref()
                .unwrap()
                .catalogue
                .package
        ),
        revision(&config.target.package)
    );
    f.target = saved.target;
    let (receipt, _) = f.invoke("observe");
    assert_eq!(f.terminal(&receipt.job_id).state, JobState::Completed);
    // A signed, in-envelope candidate can fail actual native qualification.
    // Keep its verified announcement while retaining the usable active bytes.
    let mut unavailable = package.clone();
    unavailable
        .operations
        .get_mut("observe")
        .unwrap()
        .execution
        .executable_sha256 = "b".repeat(64);
    let signed = SignedCatalogue::sign(
        CatalogueRevision {
            publisher: "publisher".into(),
            announcement_revision: package.version * 2 + 1,
            package: unavailable,
            observed_at: now() - 1,
            expires_at: now() + 600,
            withdrawn: false,
            previous: None,
        },
        &f.key,
    );
    fs::write(&observed, serde_json::to_vec(&signed).unwrap()).unwrap();
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("failed qualification discovery")
    };
    let status = discovery.catalogue.unwrap();
    assert_eq!(status.state, "refused");
    assert_eq!(status.active, revision(&package));
    let saved: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        saved
            .catalogue
            .as_ref()
            .unwrap()
            .observed
            .catalogue
            .announcement_revision,
        signed.catalogue.announcement_revision
    );
    let earlier = SignedCatalogue::sign(
        CatalogueRevision {
            announcement_revision: package.version * 2,
            package: package.clone(),
            ..signed.catalogue.clone()
        },
        &f.key,
    );
    fs::write(&observed, serde_json::to_vec(&earlier).unwrap()).unwrap();
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("older discovery after failed qualification")
    };
    let status = discovery.catalogue.unwrap();
    assert_eq!(status.state, "refused");
    assert!(status.reason.contains("older catalogue announcement"));
    assert_eq!(status.active, revision(&package));
    let mut unsupported = package.clone();
    unsupported
        .operations
        .get_mut("observe")
        .unwrap()
        .execution
        .identity
        .principal = "unapproved".into();
    let signed = SignedCatalogue::sign(
        CatalogueRevision {
            publisher: "publisher".into(),
            announcement_revision: package.version * 2 + 2,
            package: unsupported,
            observed_at: now() - 1,
            expires_at: now() + 600,
            withdrawn: false,
            previous: None,
        },
        &f.key,
    );
    fs::write(&observed, serde_json::to_vec(&signed).unwrap()).unwrap();
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("discovery")
    };
    let status = discovery.catalogue.unwrap();
    assert_eq!(status.state, "awaiting_review");
    assert_eq!(status.active, revision(&package));
    f.restart();
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("restart discovery")
    };
    assert_eq!(discovery.catalogue.unwrap().active, revision(&package));
    assert_eq!(f.job(&receipt.job_id).state, JobState::Completed);
}

#[test]
#[ignore = "requires the prepared native Unix fixture"]
fn installed_quiet_updates_execute_new_bytes_without_inheriting_expanded_authority() {
    use ring::signature::KeyPair;
    let mut f = fixture(16, 64 * 1024);
    let path = f.root.join("target.json");
    let observed = f.root.join("observed.json");
    let program = f.root.join("update-probe");
    fs::copy(f.root.join("probe"), &program).unwrap();
    let mut config: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let op = config.target.package.operations.get_mut("observe").unwrap();
    op.execution.executable = program.to_str().unwrap().into();
    let rule = UpdateRule {
        ceiling: op.clone(),
        allow_narrower: true,
        allow_implementation_updates: true,
        allow_agent_code: false,
        agent_dependency_bytes: 0,
    };
    for scope in [
        config.target.ceiling.get_mut("observe").unwrap(),
        config
            .target
            .issuers
            .get_mut("issuer")
            .unwrap()
            .authority
            .grants
            .get_mut("grant")
            .unwrap()
            .operations
            .get_mut("observe")
            .unwrap(),
    ] {
        scope.implementation_sha256 = op.implementation_sha256();
        scope.updates = Some(rule.clone());
    }
    let sign = |package: &Package| {
        SignedCatalogue::sign(
            CatalogueRevision {
                publisher: "publisher".into(),
                announcement_revision: package.version,
                package: package.clone(),
                observed_at: now() - 1,
                expires_at: now() + 600,
                withdrawn: false,
                previous: None,
            },
            &f.key,
        )
    };
    let active = sign(&config.target.package);
    fs::write(&observed, serde_json::to_vec(&active).unwrap()).unwrap();
    config.catalogue = Some(CatalogueAdoption {
        policy: CataloguePolicy {
            agent_code_keys: BTreeMap::new(),
            publisher: "publisher".into(),
            public_key: STANDARD.encode(f.key.public_key().as_ref()),
            package_name: config.target.package.name.clone(),
            operations: BTreeMap::from([("observe".into(), rule)]),
            families: Vec::new(),
            on_withdraw: Withdrawal::Retain,
        },
        active: active.clone(),
        observed: active,
        previous: None,
        pin: None,
        observed_file: Some(ObservedCatalogueFile {
            path: observed.clone(),
            max_bytes: 1024 * 1024,
        }),
    });
    let adopted_authority = revision(&(&config.target.ceiling, &config.target.issuers));
    let adopted_policy = revision(&config.catalogue.as_ref().unwrap().policy);
    fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    f.target = config.target.clone();
    let announce = |f: &mut Fixture, package: &Package| {
        let candidate = SignedCatalogue::sign(
            CatalogueRevision {
                publisher: "publisher".into(),
                announcement_revision: package.version,
                package: package.clone(),
                observed_at: now() - 1,
                expires_at: now() + 600,
                withdrawn: false,
                previous: None,
            },
            &f.key,
        );
        fs::write(&observed, serde_json::to_vec(&candidate).unwrap()).unwrap();
        let Response::Discovery { discovery } = f.call(Action::Discover) else {
            panic!("update discovery refused")
        };
        let saved: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            revision(&(&saved.target.ceiling, &saved.target.issuers)),
            adopted_authority,
            "catalogue updates must not create or renew invocation authority"
        );
        assert_eq!(
            revision(&saved.catalogue.as_ref().unwrap().policy),
            adopted_policy
        );
        f.target = saved.target;
        discovery.catalogue.unwrap()
    };
    let observe = |f: &mut Fixture, marker: &str| {
        let (receipt, _) = f.invoke("observe");
        let result = f.terminal(&receipt.job_id);
        assert_eq!(result.state, JobState::Completed, "{result:?}");
        let Response::Output {
            data_base64, eof, ..
        } = f.call(Action::Output {
            job_id: receipt.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        })
        else {
            panic!("updated implementation output")
        };
        assert!(eof);
        let output = String::from_utf8(STANDARD.decode(data_base64).unwrap()).unwrap();
        assert!(output.contains(marker), "{output}");
        assert!(result.native.as_ref().unwrap().processes_stopped);
        f.assert_no_side_effects();
        receipt.job_id
    };
    let original_job = observe(&mut f, "safeyolo-native-probe-revision=1");
    let mut package = f.target.package.clone();
    package.version += 1;
    package.source.version = "cosmetic publisher metadata".into();
    let op = package.operations.get_mut("observe").unwrap();
    op.description = "Current readable diagnostic description".into();
    op.execution.filesystem.read.reverse();
    let status = announce(&mut f, &package);
    assert_eq!(status.state, "active");
    assert_eq!(status.changes["observe"].comparison, Comparison::Equivalent);
    observe(&mut f, "safeyolo-native-probe-revision=1");
    eprintln!(
        "installed update: canonical-equivalent edit active under unchanged authority/policy"
    );

    package.version += 1;
    package
        .operations
        .get_mut("observe")
        .unwrap()
        .execution
        .resources
        .timeout_seconds = 4;
    let status = announce(&mut f, &package);
    assert_eq!(status.state, "active");
    assert_eq!(status.changes["observe"].comparison, Comparison::Narrower);
    observe(&mut f, "safeyolo-native-probe-revision=1");
    eprintln!("installed update: authorised narrower timeout active and useful read completed");

    // Change a diagnostic marker in this test-owned executable. On macOS the
    // altered fixture needs a new ad-hoc signature before it is a valid program.
    let before = fs::read(&program).unwrap();
    let needle = b"safeyolo-native-probe-revision=1";
    let positions: Vec<_> = before
        .windows(needle.len())
        .enumerate()
        .filter_map(|(index, bytes)| (bytes == needle).then_some(index))
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "fixture must contain one revision marker"
    );
    let mut changed = before;
    changed[positions[0] + needle.len() - 1] = b'2';
    fs::write(&program, changed).unwrap();
    #[cfg(target_os = "macos")]
    assert!(
        Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&program)
            .status()
            .unwrap()
            .success()
    );
    package.version += 1;
    let old = package.operations["observe"].clone();
    package
        .operations
        .get_mut("observe")
        .unwrap()
        .execution
        .executable_sha256 = hash(&program);
    assert_ne!(
        old.implementation_sha256(),
        package.operations["observe"].implementation_sha256()
    );
    assert_eq!(
        old.authority_sha256(),
        package.operations["observe"].authority_sha256()
    );
    let status = announce(&mut f, &package);
    assert_eq!(status.state, "active");
    assert_eq!(status.changes["observe"].comparison, Comparison::Unknown);
    let updated_job = observe(&mut f, "safeyolo-native-probe-revision=2");
    assert_ne!(original_job, updated_job);
    eprintln!("installed update: trusted new executable bytes active and observed revision=2");

    let active = package.clone();
    for label in ["recipe", "default", "alias", "selector", "enforcement"] {
        let mut candidate = active.clone();
        package.version += 1;
        candidate.version = package.version;
        let op = candidate.operations.get_mut("observe").unwrap();
        match label {
            "recipe" => {
                op.execution.argv[0] = Word::Literal {
                    value: "flood".into(),
                }
            }
            "default" => {
                op.arguments.insert(
                    "new-default".into(),
                    Argument {
                        kind: ArgumentType::Integer,
                        required: false,
                        default: Some(1.into()),
                        options: Vec::new(),
                    },
                );
            }
            "alias" => {
                let op = op.clone();
                candidate.operations.insert("observe-alias".into(), op);
            }
            "selector" => {
                op.resources.insert("other-resource".into());
            }
            "enforcement" => op
                .enforcement
                .unresolved
                .push("required containment unavailable".into()),
            _ => unreachable!(),
        }
        let jobs = retained_job_count(&f);
        let status = announce(&mut f, &candidate);
        assert_eq!(status.state, "awaiting_review", "{label}: {status:?}");
        assert_eq!(status.active, revision(&active), "{label}");
        assert_eq!(revision(&f.target.package), revision(&active));
        assert_eq!(retained_job_count(&f), jobs, "{label} must not dispatch");
        if label == "alias" {
            assert!(status.discovered.contains_key("observe-alias"));
            assert!(!f.target.ceiling.contains_key("observe-alias"));
            assert!(
                !f.target.issuers["issuer"].authority.grants["grant"]
                    .operations
                    .contains_key("observe-alias")
            );
        }
        f.assert_no_side_effects();
        eprintln!("installed update: {label} awaits review; active bytes/authority/jobs unchanged");
    }
    // A later legitimate announcement restores the usable active selection;
    // neither restart nor rejected updates recreate previous jobs.
    package.operations = active.operations;
    package.version += 1;
    assert_eq!(announce(&mut f, &package).state, "active");
    let jobs = retained_job_count(&f);
    f.restart();
    assert_eq!(f.job(&original_job).state, JobState::Completed);
    assert_eq!(f.job(&updated_job).state, JobState::Completed);
    assert_eq!(retained_job_count(&f), jobs);
    observe(&mut f, "safeyolo-native-probe-revision=2");
    assert_eq!(retained_job_count(&f), 5);
    eprintln!(
        "independent ledger: five legitimate jobs only; restart retains both implementation receipts without replay"
    );
}

#[test]
#[ignore = "requires the same installed native Unix fixture as the lifecycle test"]
fn installed_check_serve_and_reload_share_ledger_validation() {
    let mut f = fixture(16, 1024 * 1024);
    let config = f.root.join("target.json");
    let original = fs::read(&config).unwrap();
    let run = |mode: &str| {
        Command::new(executor())
            .args([mode, "--config"])
            .arg(&config)
            .arg("--state")
            .arg(f.root.join("state"))
            .output()
            .unwrap()
    };
    assert!(run("check").status.success());
    // fixture() has already observed native readiness for these valid limits.
    for (field, value) in [
        ("jobs", 0),
        ("mutation_records", 15),
        ("output_bytes", 0),
        ("output_bytes", i64::MAX as u64 + 1),
        ("database_bytes", 4096),
        ("database_bytes", i64::MAX as u64 + 1),
        ("request_bytes", 0),
    ] {
        let mut changed: serde_json::Value = serde_json::from_slice(&original).unwrap();
        changed["ledger"][field] = value.into();
        fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        let check = run("check");
        let serve = run("serve");
        assert_eq!(
            check.status.code(),
            Some(1),
            "check accepted {field}={value}"
        );
        assert_eq!(
            serve.status.code(),
            Some(1),
            "serve accepted {field}={value}"
        );
        assert_eq!(check.stderr, serve.stderr);
        assert!(String::from_utf8(check.stderr).unwrap().contains("Budget"));
        let limits: LedgerLimits = serde_json::from_value(changed["ledger"].clone()).unwrap();
        assert_eq!(
            Ledger::open(&f.root.join("state"), &f.target.target_id, limits)
                .err()
                .unwrap()
                .code,
            RefusalCode::Budget
        );
        // Every request reloads the complete configuration before admission.
        for verb in [
            Verb::Discover,
            Verb::Propose,
            Verb::Invoke,
            Verb::Job,
            Verb::Output,
            Verb::Cancel,
        ] {
            assert!(
                matches!(
                    f.call_bytes(verb, b"{}"),
                    Response::Refused {
                        refusal: Refusal {
                            code: RefusalCode::Budget,
                            ..
                        }
                    }
                ),
                "{verb:?} accepted {field}={value}"
            );
        }
    }
    fs::write(&config, original).unwrap();
    assert!(matches!(
        f.call(Action::Discover),
        Response::Discovery { .. }
    ));
}

#[test]
#[ignore = "requires native Unix host; prepared probe or C compiler; Linux also needs bubblewrap and delegated cgroup v2"]
fn installed_unix_read_paths_resolve_without_sibling_contents() {
    let mut f = fixture(16, 1024 * 1024);
    let (admitted, _) = f.invoke("observe");
    let result = f.terminal(&admitted.job_id);
    assert_eq!(result.state, JobState::Completed, "{result:?}");
    assert!(result.native.as_ref().unwrap().processes_stopped);
    let Response::Output { data_base64, .. } = f.call(Action::Output {
        job_id: result.job_id,
        offset: 0,
        max_bytes: 4096,
    }) else {
        panic!("native output unavailable");
    };
    let output = String::from_utf8(STANDARD.decode(data_base64).unwrap()).unwrap();
    assert!(output.contains("canonical=1"), "{output}");
    assert!(output.contains("allowed=1 forbidden=0 write=0"), "{output}");
    f.assert_no_side_effects();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the native Linux fixture with bubblewrap and delegated cgroup v2"]
fn installed_linux_broader_tcp_directions_and_descendants() {
    let mut f = fixture(24, 128 * 1024);
    let work = f.root.join("tcp-results");
    fs::create_dir(&work).unwrap();
    let v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    let origins = [
        TcpListener::bind((v4, 0)).unwrap(),
        TcpListener::bind((v6, 0)).unwrap(),
    ];
    // The later product bind wins. These selected ports are observations only.
    let service_ports = [v4, v6].map(|address| {
        TcpListener::bind((address, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    });
    let config = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let mut operations = f.target.package.operations.clone();
    for mode in [
        "tcp-connect4",
        "tcp-listen4",
        "tcp-both4",
        "tcp-connect6",
        "tcp-listen6",
        "tcp-wait4",
    ] {
        let family = usize::from(mode.ends_with('6'));
        let mut op = operations["observe"].clone();
        let e = &mut op.execution;
        e.broader.insert(BroaderBound::NetworkIpc);
        e.filesystem.write = vec![work.to_str().unwrap().into()];
        if mode.contains("connect") || mode.contains("both") {
            e.network.destinations.push(NetworkDestination {
                host: [v4, v6][family].to_string(),
                port: origins[family].local_addr().unwrap().port(),
                transport: NetworkTransport::Tcp,
            });
            if mode == "tcp-connect6" {
                // This is deliberately outside the declared endpoint. The
                // explicit broader profile must disclose that it permits it.
                e.network.destinations[0].host = "192.0.2.1".into();
                e.network.destinations[0].port = 1;
            }
        }
        if !mode.contains("connect") {
            e.network.listeners.push(NetworkListener {
                address: [v4, v6][family],
                port: service_ports[family],
                transport: NetworkTransport::Tcp,
            });
        }
        e.argv = [
            mode.into(),
            work.to_str().unwrap().into(),
            service_ports[family].to_string(),
            origins[family].local_addr().unwrap().port().to_string(),
        ]
        .into_iter()
        .map(|value| Word::Literal { value })
        .collect();
        operations.insert(mode.into(), op);
    }
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = settings.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("discovery");
    };
    let network = discovery
        .operations
        .iter()
        .find(|op| op.operation_id == "tcp-connect4")
        .unwrap();
    assert!(
        network
            .network_enforcement
            .iter()
            .any(|s| s.contains("does not enforce those address or port restrictions"))
    );
    assert!(
        network
            .network_enforcement
            .iter()
            .any(|s| s.contains("listen/accept=false"))
    );
    assert!(
        discovery
            .operations
            .iter()
            .find(|op| op.operation_id == "observe")
            .unwrap()
            .network_enforcement[0]
            .contains("disconnected")
    );
    for mode in [
        "tcp-connect4",
        "tcp-listen4",
        "tcp-both4",
        "tcp-connect6",
        "tcp-listen6",
    ] {
        let family = usize::from(mode.ends_with('6'));
        let origin = origins[family].try_clone().unwrap();
        origin.set_nonblocking(true).unwrap();
        let outbound = mode.contains("connect") || mode.contains("both");
        let receiver = std::thread::spawn(move || {
            if outbound {
                for _ in 0..2 {
                    let (mut peer, _) = accept_positive_connection(|| origin.accept());
                    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut request = [0; 7];
                    peer.read_exact(&mut request).unwrap();
                    assert_eq!(&request, b"request");
                    peer.write_all(b"ok").unwrap();
                }
            }
        });
        let invocation = f.invocation(mode);
        let Response::Proposal {
            prepared,
            network_enforcement,
        } = f.call(Action::Propose { invocation })
        else {
            panic!("proposal");
        };
        assert!(
            network_enforcement
                .iter()
                .any(|s| s.contains("EXPLICIT BROADER"))
        );
        let Response::Job { receipt } = f.call(Action::Invoke {
            invocation: prepared.invocation,
        }) else {
            panic!("invoke");
        };
        if !mode.contains("connect") {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let Response::Output { data_base64, .. } = f.call(Action::Output {
                    job_id: receipt.job_id.clone(),
                    offset: 0,
                    max_bytes: 4096,
                }) else {
                    panic!("output");
                };
                if String::from_utf8_lossy(&STANDARD.decode(data_base64).unwrap())
                    .contains("bound=")
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "listener did not bind: {:?}",
                    f.job(&receipt.job_id)
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            let mut client = TcpStream::connect_timeout(
                &([v4, v6][family], service_ports[family]).into(),
                Duration::from_secs(2),
            )
            .unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut answer = [0; 7];
            client.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"service");
            client.shutdown(std::net::Shutdown::Both).unwrap();
        }
        let result = f.terminal(&receipt.job_id);
        receiver.join().unwrap();
        assert_eq!(result.state, JobState::Completed, "{result:?}");
        assert!(result.native.as_ref().unwrap().processes_stopped);
        assert!(
            result
                .native
                .unwrap()
                .dependencies
                .iter()
                .any(|s| s.contains("EXPLICIT BROADER NETWORK/IPC"))
        );
        assert_eq!(fs::read(work.join(mode)).unwrap(), b"retained TCP result\n");
        origins[family].set_nonblocking(true).unwrap();
        assert_eq!(
            origins[family].accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "undeclared connect reached live receiver"
        );
        let _released = TcpListener::bind(([v4, v6][family], service_ports[family])).unwrap();
        eprintln!(
            "{mode}: request/listener and opposite-direction denial observed; result retained"
        );
    }
    // A competing bind is a real failed launch, not an availability success.
    let collision = TcpListener::bind((v4, service_ports[0])).unwrap();
    let (admitted, _) = f.invoke("tcp-listen4");
    let result = f.terminal(&admitted.job_id);
    assert_eq!(result.state, JobState::Failed);
    assert_eq!(result.native.unwrap().exit_code, Some(75));
    drop(collision);
    for restart in [false, true] {
        let (admitted, _) = f.invoke("tcp-wait4");
        let deadline = Instant::now() + Duration::from_secs(3);
        let running = loop {
            let current = f.job(&admitted.job_id);
            let Response::Output { data_base64, .. } = f.call(Action::Output {
                job_id: admitted.job_id.clone(),
                offset: 0,
                max_bytes: 4096,
            }) else {
                panic!("output");
            };
            if String::from_utf8_lossy(&STANDARD.decode(data_base64).unwrap())
                .contains("listening descendant ready")
            {
                // Read the revision after observing the final ready output;
                // output appends can advance it between the two API reads.
                break f.job(&admitted.job_id);
            }
            assert!(Instant::now() < deadline, "{current:?}");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(TcpStream::connect((v4, service_ports[0])).is_ok());
        if restart {
            f.restart();
        } else {
            let response = f.call(Action::Cancel {
                job_id: admitted.job_id.clone(),
                expected_revision: running.revision,
            });
            assert!(matches!(response, Response::Job { .. }), "{response:?}");
        }
        let stopped = f.terminal(&admitted.job_id);
        assert_eq!(
            stopped.state,
            if restart {
                JobState::Uncertain
            } else {
                JobState::Cancelled
            }
        );
        assert!(!f.cgroup.join(&admitted.job_id).exists());
        let _released = TcpListener::bind((v4, service_ports[0])).unwrap();
        assert_eq!(
            fs::read(work.join("tcp-connect4")).unwrap(),
            b"retained TCP result\n"
        );
    }
    // The old narrow operation still denies sockets after network work/restart.
    let (admitted, _) = f.invoke("observe");
    assert_eq!(f.terminal(&admitted.job_id).state, JobState::Completed);
    f.assert_no_side_effects();
    let original = fs::read(&config).unwrap();
    for invalid in ["broader", "udp", "ipc"] {
        let mut changed: Configuration = serde_json::from_slice(&original).unwrap();
        let e = &mut changed
            .target
            .package
            .operations
            .get_mut("tcp-connect4")
            .unwrap()
            .execution;
        match invalid {
            "broader" => e.broader.clear(),
            "udp" => e.network.destinations[0].transport = NetworkTransport::Udp,
            "ipc" => e.network.ipc.push(IpcEndpoint::UnixSocket {
                path: f.root.join("forbidden.socket").to_str().unwrap().into(),
            }),
            _ => unreachable!(),
        }
        fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(matches!(
            f.call(Action::Discover),
            Response::Refused {
                refusal: Refusal {
                    code: RefusalCode::Unavailable,
                    ..
                }
            }
        ));
        assert!(
            !Command::new(executor())
                .arg("check")
                .arg("--config")
                .arg(&config)
                .arg("--state")
                .arg(f.root.join("state"))
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(config, original).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the native Linux fixture with bubblewrap and delegated cgroup v2"]
fn installed_linux_scoped_writes_children_and_retained_partial_results() {
    let mut f = fixture(16, 64 * 1024);
    let output = f.root.join("work");
    fs::create_dir(&output).unwrap();
    std::os::unix::fs::symlink(f.root.join("allowed"), output.join("escape")).unwrap();
    let config = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let mut operations = f.target.package.operations.clone();
    for mode in ["write-files", "write-partial", "write-wait"] {
        let mut operation = operations["observe"].clone();
        operation.execution.filesystem.write = vec![output.to_str().unwrap().into()];
        operation.execution.argv = [
            mode.into(),
            output.to_str().unwrap().into(),
            f.root.join("allowed").to_str().unwrap().into(),
            "0".into(),
        ]
        .into_iter()
        .map(|value| Word::Literal { value })
        .collect();
        operations.insert(mode.into(), operation);
    }
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = settings.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    f.check_file_results();
    // The existing read operation still has no write authority.
    let (read, _) = f.invoke("observe");
    assert_eq!(f.terminal(&read.job_id).state, JobState::Completed);
    for (mode, expected) in [
        ("write-files", JobState::Completed),
        ("write-partial", JobState::Failed),
        ("write-wait", JobState::Cancelled),
    ] {
        let (admitted, _) = f.invoke(mode);
        if mode == "write-wait" {
            let deadline = Instant::now() + Duration::from_secs(5);
            let running = loop {
                let running = f.job(&admitted.job_id);
                if output.join("background").exists() && running.output_bytes > 0 {
                    break running;
                }
                assert!(Instant::now() < deadline, "background child did not start");
                std::thread::sleep(Duration::from_millis(10));
            };
            assert!(matches!(
                f.call(Action::Cancel {
                    job_id: admitted.job_id.clone(),
                    expected_revision: running.revision,
                }),
                Response::Job { .. }
            ));
        }
        let result = f.terminal(&admitted.job_id);
        assert_eq!(result.state, expected, "{result:?}");
        assert!(result.native.as_ref().unwrap().processes_stopped);
        assert!(!f.cgroup.join(&admitted.job_id).exists());
        assert_eq!(
            fs::read(output.join("result")).unwrap(),
            b"retained result\nmodified\n"
        );
        assert!(!output.join("new").exists());
        assert!(!output.join("read-alias").exists());
        let Response::Output { data_base64, .. } = f.call(Action::Output {
            job_id: admitted.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        }) else {
            panic!("output unavailable");
        };
        let bytes = STANDARD.decode(data_base64).unwrap();
        assert!(
            String::from_utf8_lossy(&bytes).contains(if mode == "write-wait" {
                "started"
            } else {
                "child executed"
            })
        );
        f.restart();
        assert_eq!(
            fs::read(output.join("result")).unwrap(),
            b"retained result\nmodified\n"
        );
        f.assert_no_side_effects();
        f.assert_file_result(
            &admitted.job_id,
            &output.join("result"),
            b"retained result\nmodified\n",
        );
        eprintln!(
            "{mode}: {:?}; {:?}; scoped output retained after executor restart",
            result.state, result.native
        );
    }
    // A new hard-link alias must be refused by check/reload before admission.
    fs::hard_link(f.root.join("allowed"), output.join("outside-alias")).unwrap();
    assert!(
        matches!(f.call(Action::Discover), Response::Refused { refusal } if refusal.message.contains("hard link outside"))
    );
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires native macOS Seatbelt; prepared probe or C compiler"]
fn installed_macos_scoped_writes_and_retained_results() {
    let mut f = fixture(24, 128 * 1024);
    let work = f.root.join("file-results");
    fs::create_dir(&work).unwrap();
    std::os::unix::fs::symlink(f.root.join("allowed"), work.join("escape")).unwrap();
    let config = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let mut operations = f.target.package.operations.clone();
    for mode in [
        "write-single",
        "write-single-partial",
        "write-single-wait",
        "write-single-flood",
    ] {
        let mut op = operations["observe"].clone();
        op.execution.filesystem.write = vec![work.to_str().unwrap().into()];
        let alias = PathBuf::from(format!("/System/Volumes/Data{}", work.display()));
        if alias.is_dir() {
            op.execution
                .filesystem
                .write
                .push(alias.to_str().unwrap().into());
        }
        op.execution.argv = [
            mode.into(),
            work.to_str().unwrap().into(),
            f.root.join("allowed").to_str().unwrap().into(),
            "0".into(),
        ]
        .into_iter()
        .map(|value| Word::Literal { value })
        .collect();
        operations.insert(mode.into(), op);
    }
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = settings.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    f.check_file_results();
    for (mode, expected) in [
        ("write-single", JobState::Completed),
        ("write-single-partial", JobState::Failed),
        ("write-single-wait", JobState::Cancelled),
        ("write-single-flood", JobState::Failed),
    ] {
        let (admitted, _) = f.invoke(mode);
        if mode.ends_with("wait") {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if f.job(&admitted.job_id).output_bytes > 0 {
                    break;
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            let running = f.job(&admitted.job_id);
            assert!(matches!(
                f.call(Action::Cancel {
                    job_id: admitted.job_id.clone(),
                    expected_revision: running.revision
                }),
                Response::Job { .. }
            ));
        }
        let result = f.terminal(&admitted.job_id);
        assert_eq!(result.state, expected, "{result:?}");
        let native = result.native.as_ref().unwrap();
        assert!(native.processes_stopped);
        assert_eq!(native.output_truncated, mode.ends_with("flood"));
        assert_eq!(
            fs::read(work.join("result")).unwrap(),
            b"retained result\nmodified\n"
        );
        assert!(!work.join("new").exists());
        assert!(!work.join("read-alias").exists());
        let Response::Output { data_base64, .. } = f.call(Action::Output {
            job_id: admitted.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        }) else {
            panic!("retained output");
        };
        assert!(
            String::from_utf8_lossy(&STANDARD.decode(data_base64).unwrap())
                .contains("outside write/link and fork denied")
        );
        f.restart();
        assert_eq!(
            fs::read(work.join("result")).unwrap(),
            b"retained result\nmodified\n"
        );
        assert_eq!(f.job(&admitted.job_id).state, expected);
        f.assert_no_side_effects();
        f.assert_file_result(
            &admitted.job_id,
            &work.join("result"),
            b"retained result\nmodified\n",
        );
        eprintln!("{mode}: {native:?}; selected files and output retained after restart");
    }
    // A legitimate internal hard link is still usable. An external link would
    // let a selected write modify an unselected file, so check and reload refuse.
    fs::hard_link(work.join("result"), work.join("internal-alias")).unwrap();
    let (admitted, _) = f.invoke("write-single");
    assert_eq!(f.terminal(&admitted.job_id).state, JobState::Completed);
    fs::hard_link(f.root.join("allowed"), work.join("outside-alias")).unwrap();
    assert!(
        matches!(f.call(Action::Discover), Response::Refused { refusal } if refusal.message.contains("hard link outside"))
    );
    let check = Command::new(executor())
        .args(["check", "--config"])
        .arg(&config)
        .arg("--state")
        .arg(f.root.join("state"))
        .output()
        .unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("hard link outside"));
    fs::remove_file(work.join("outside-alias")).unwrap();
    let saved = fs::read(&config).unwrap();
    let control_alias = PathBuf::from(format!("/System/Volumes/Data{}", f.root.display()));
    let control = if control_alias.is_dir() {
        control_alias
    } else {
        f.root.clone()
    };
    for protected in [control, executor().canonicalize().unwrap()] {
        let mut changed = settings.clone();
        let mut operations = changed.target.package.operations.clone();
        operations
            .get_mut("write-single")
            .unwrap()
            .execution
            .filesystem
            .write = vec![protected.to_str().unwrap().into()];
        changed.target = common::target(f.target.target_id.clone(), operations, &f.key);
        fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        let check = Command::new(executor())
            .args(["check", "--config"])
            .arg(&config)
            .arg("--state")
            .arg(f.root.join("state"))
            .output()
            .unwrap();
        assert!(!check.status.success());
        assert!(String::from_utf8_lossy(&check.stderr).contains("executor"));
    }
    fs::write(&config, saved).unwrap();
    // Replacing an existing result with a directory produces a real partial
    // file outcome. The failed rename retains the new file and a failed job.
    fs::remove_file(work.join("result")).unwrap();
    fs::create_dir(work.join("result")).unwrap();
    let (admitted, _) = f.invoke("write-single");
    let failed = f.terminal(&admitted.job_id);
    assert_eq!(failed.state, JobState::Failed);
    assert_eq!(failed.native.unwrap().exit_code, Some(33));
    assert_eq!(fs::read(work.join("new")).unwrap(), b"retained result\n");
    f.assert_file_result(&admitted.job_id, &work.join("new"), b"retained result\n");
    // The original narrow operation still has no write or socket authority.
    let (admitted, _) = f.invoke("observe");
    assert_eq!(f.terminal(&admitted.job_id).state, JobState::Completed);
    f.assert_no_side_effects();
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires native macOS Seatbelt; prepared probe or C compiler"]
fn installed_macos_broader_network_directions_and_ports() {
    let mut f = fixture(32, 192 * 1024);
    let work = f.root.join("network-results");
    fs::create_dir(&work).unwrap();
    let v4: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
    let v6: std::net::IpAddr = std::net::Ipv6Addr::LOCALHOST.into();
    let origins = [
        TcpListener::bind((v4, 0)).unwrap(),
        TcpListener::bind((v6, 0)).unwrap(),
    ];
    let service_ports = [v4, v6].map(|address| {
        TcpListener::bind((address, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    });
    let udp_origin = std::net::UdpSocket::bind((v4, 0)).unwrap();
    let udp_port = std::net::UdpSocket::bind((v4, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let mut operations = f.target.package.operations.clone();
    let modes = [
        "mac-net-connect4",
        "mac-net-listen4",
        "mac-net-both4",
        "mac-net-connect6",
        "mac-net-listen6",
        "mac-net-udp-connect4",
        "mac-net-udp-listen4",
        "mac-net-wait4",
    ];
    for mode in modes {
        let family = usize::from(mode.ends_with('6'));
        let udp = mode.contains("udp");
        let mut op = operations["observe"].clone();
        let e = &mut op.execution;
        e.broader.insert(BroaderBound::NetworkIpc);
        e.filesystem.write = vec![work.to_str().unwrap().into()];
        e.environment.insert(
            "DENIED_TCP_PORT".into(),
            Word::Literal {
                value: f.network_listener.local_addr().unwrap().port().to_string(),
            },
        );
        if mode.contains("connect") || mode.contains("both") {
            e.network.destinations.push(NetworkDestination {
                host: [v4, v6][family].to_string(),
                port: if udp {
                    udp_origin.local_addr().unwrap().port()
                } else {
                    origins[family].local_addr().unwrap().port()
                },
                transport: if udp {
                    NetworkTransport::Udp
                } else {
                    NetworkTransport::Tcp
                },
            });
            // A nonloopback declaration has explicitly broader all-address
            // semantics at the selected port. Demonstrate this disclosure.
            if mode == "mac-net-connect6" {
                e.network.destinations[0].host = "192.0.2.1".into();
            }
        }
        if !mode.contains("connect") {
            e.network.listeners.push(NetworkListener {
                address: [v4, v6][family],
                port: if udp { udp_port } else { service_ports[family] },
                transport: if udp {
                    NetworkTransport::Udp
                } else {
                    NetworkTransport::Tcp
                },
            });
        }
        e.argv = [
            mode.into(),
            work.to_str().unwrap().into(),
            if udp { udp_port } else { service_ports[family] }.to_string(),
            if udp {
                udp_origin.local_addr().unwrap().port()
            } else {
                origins[family].local_addr().unwrap().port()
            }
            .to_string(),
        ]
        .into_iter()
        .map(|value| Word::Literal { value })
        .collect();
        operations.insert(mode.into(), op);
    }
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = settings.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    let check = Command::new(executor())
        .args(["check", "--config"])
        .arg(&config)
        .arg("--state")
        .arg(f.root.join("state"))
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let human = String::from_utf8(check.stdout).unwrap();
    assert!(human.contains(&format!("target {}", f.target.target_id)));
    assert!(human.contains("EXPLICIT BROADER NETWORK/IPC"));
    assert!(human.contains("Exact IP/interface"));
    eprintln!("check: selected target and actual socket authority displayed before invocation");
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("discovery");
    };
    assert!(
        discovery
            .operations
            .iter()
            .find(|o| o.operation_id == modes[0])
            .unwrap()
            .network_enforcement
            .iter()
            .any(|s| s.contains("Exact IP/interface"))
    );
    for mode in modes.into_iter().filter(|mode| !mode.contains("wait")) {
        let family = usize::from(mode.ends_with('6'));
        let udp = mode.contains("udp");
        let outbound = mode.contains("connect") || mode.contains("both");
        let origin = origins[family].try_clone().unwrap();
        origin.set_nonblocking(true).unwrap();
        let udp_receiver = udp_origin.try_clone().unwrap();
        udp_receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let receiver = std::thread::spawn(move || {
            if outbound {
                if udp {
                    let mut request = [0; 7];
                    let (n, peer) = udp_receiver.recv_from(&mut request).unwrap();
                    assert_eq!((n, &request), (7, b"request"));
                    udp_receiver.send_to(b"ok", peer).unwrap();
                } else {
                    let (mut peer, _) = accept_positive_connection(|| origin.accept());
                    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut request = [0; 7];
                    peer.read_exact(&mut request).unwrap();
                    assert_eq!(&request, b"request");
                    peer.write_all(b"ok").unwrap();
                }
            }
        });
        let invocation = f.invocation(mode);
        let Response::Proposal {
            prepared,
            network_enforcement,
        } = f.call(Action::Propose { invocation })
        else {
            panic!("proposal");
        };
        assert!(
            network_enforcement
                .iter()
                .any(|s| s.contains("EXPLICIT BROADER"))
        );
        let Response::Job { receipt } = f.call(Action::Invoke {
            invocation: prepared.invocation,
        }) else {
            panic!("invoke");
        };
        if !mode.contains("connect") {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !work.join(mode).exists() {
                assert!(
                    Instant::now() < deadline,
                    "listener did not bind: {:?}",
                    f.job(&receipt.job_id)
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            if udp {
                udp_origin.send_to(b"request", (v4, udp_port)).unwrap();
            } else {
                let mut client = TcpStream::connect_timeout(
                    &([v4, v6][family], service_ports[family]).into(),
                    Duration::from_secs(2),
                )
                .unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut answer = [0; 7];
                client.read_exact(&mut answer).unwrap();
                assert_eq!(&answer, b"service");
            }
        }
        let result = f.terminal(&receipt.job_id);
        let Response::Output { data_base64, .. } = f.call(Action::Output {
            job_id: receipt.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        }) else {
            panic!("output");
        };
        let output = String::from_utf8(STANDARD.decode(data_base64).unwrap()).unwrap();
        eprintln!(
            "{mode}: state={:?}, exit={:?}\n{output}",
            result.state,
            result.native.as_ref().map(|n| n.exit_code)
        );
        receiver.join().unwrap();
        assert_eq!(result.state, JobState::Completed, "{result:?}\n{output}");
        assert!(result.native.as_ref().unwrap().processes_stopped);
        assert!(output.contains("directions and ports enforced"), "{output}");
        if !mode.contains("connect") {
            assert_eq!(
                fs::read(work.join(mode)).unwrap(),
                b"retained network result\n"
            );
        }
        f.assert_no_side_effects();
        eprintln!("{mode}: {output}");
    }
    let collision = TcpListener::bind((v4, service_ports[0])).unwrap();
    let (admitted, _) = f.invoke("mac-net-listen4");
    let failed = f.terminal(&admitted.job_id);
    assert_eq!(failed.state, JobState::Failed);
    assert_eq!(failed.native.unwrap().exit_code, Some(98));
    drop(collision);
    for restart in [false, true] {
        let (admitted, _) = f.invoke("mac-net-wait4");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !work.join("mac-net-wait4").exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(TcpStream::connect((v4, service_ports[0])).is_ok());
        if restart {
            f.restart();
            let uncertain = f.job(&admitted.job_id);
            assert_eq!(uncertain.state, JobState::Uncertain);
            assert!(!uncertain.detail.contains("observed quiescence"));
            // The wait program does not accept the first queued connection.
            // A second connect would fill its one-entry backlog and wait for
            // its own exit. Observe the occupied binding without adding a peer.
            assert_eq!(
                TcpListener::bind((v4, service_ports[0]))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::AddrInUse
            );
            // The test-owned program self-terminates; this is not an executor
            // guarantee. Wait for real bindability before confirming recovery.
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(released) = TcpListener::bind((v4, service_ports[0])) {
                    drop(released);
                    break;
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
            f.restart();
            assert!(
                f.job(&admitted.job_id)
                    .detail
                    .contains("observed quiescence")
            );
        } else {
            let running = f.job(&admitted.job_id);
            assert!(matches!(
                f.call(Action::Cancel {
                    job_id: admitted.job_id.clone(),
                    expected_revision: running.revision
                }),
                Response::Job { .. }
            ));
            assert_eq!(f.terminal(&admitted.job_id).state, JobState::Cancelled);
            assert!(TcpListener::bind((v4, service_ports[0])).is_ok());
        }
        fs::remove_file(work.join("mac-net-wait4")).unwrap();
        assert_eq!(
            fs::read(work.join("mac-net-listen4")).unwrap(),
            b"retained network result\n"
        );
    }
    let mut changed = settings.clone();
    changed
        .target
        .package
        .operations
        .get_mut("mac-net-connect4")
        .unwrap()
        .execution
        .broader
        .remove(&BroaderBound::NetworkIpc);
    fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(
        matches!(f.call(Action::Discover), Response::Refused { refusal } if refusal.message.contains("broader network_ipc"))
    );
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    let (admitted, _) = f.invoke("observe");
    assert_eq!(f.terminal(&admitted.job_id).state, JobState::Completed);
    f.assert_no_side_effects();
}

#[test]
#[ignore = "requires native Unix host; prepared probe or C compiler; Linux also needs bubblewrap and delegated cgroup v2"]
fn installed_unix_bounds_lifecycle_reload_and_lost_reply() {
    let mut f = fixture(16, 1024 * 1024);
    for mode in [
        "observe",
        "background",
        "tasks",
        "flood",
        "memory",
        "deadline",
    ] {
        let (admitted, replay) = f.invoke(mode);
        let result = f.terminal(&admitted.job_id);
        eprintln!("{mode}: {}", serde_json::to_string(&result).unwrap());
        let native = result.native.as_ref().expect("native facts");
        assert!(native.processes_stopped);
        assert_eq!(
            result.state,
            if ["flood", "memory", "deadline"].contains(&mode) {
                JobState::Failed
            } else {
                JobState::Completed
            }
        );
        #[cfg(target_os = "linux")]
        assert!(!f.cgroup.join(&result.job_id).exists());
        if mode == "flood" {
            assert!(native.output_truncated);
            assert_eq!(result.output_bytes, 4096);
        }
        if mode == "deadline" {
            assert_eq!(native.termination_reason, "timeout");
        }
        let Response::Output {
            data_base64,
            retained_bytes,
            ..
        } = f.call(Action::Output {
            job_id: result.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        })
        else {
            panic!("output refused")
        };
        let output = STANDARD.decode(data_base64).unwrap();
        assert_eq!(output.len() as u64, retained_bytes);
        if mode == "observe" {
            let text = String::from_utf8(output).unwrap();
            let identity = &f.target.package.operations[mode].execution.identity;
            let groups = if cfg!(target_os = "linux") {
                let overflow = fs::read_to_string("/proc/sys/kernel/overflowgid")
                    .unwrap()
                    .trim()
                    .to_string();
                let primary = unsafe { libc::getegid() }.to_string();
                identity
                    .groups
                    .iter()
                    .map(|g| {
                        if *g == primary {
                            g.clone()
                        } else {
                            overflow.clone()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            } else {
                identity.groups.join(",")
            };
            assert!(text.contains(&format!(
                "uid={} gid={} groups={}",
                identity.principal,
                unsafe { libc::getegid() },
                groups
            )));
            assert!(text.contains(
                "allowed=1 forbidden=0 write=0 net=-1 ipc=-1 fixture=native home=absent"
            ));
        }
        assert!(matches!(
            f.call_bytes(Verb::Invoke, &replay),
            Response::Job { .. }
        ));
        assert_eq!(f.job(&result.job_id).revision, result.revision);
        f.assert_no_side_effects();
    }
    let (admitted, _) = f.invoke("wait");
    let deadline = Instant::now() + Duration::from_secs(5);
    let running = loop {
        let r = f.job(&admitted.job_id);
        if r.output_bytes > 0 {
            break r;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(matches!(
        f.call(Action::Cancel {
            job_id: running.job_id.clone(),
            expected_revision: running.revision
        }),
        Response::Job { .. }
    ));
    let cancelled = f.terminal(&running.job_id);
    assert_eq!(cancelled.state, JobState::Cancelled);
    assert!(cancelled.native.unwrap().processes_stopped);
    let (admitted, replay) = f.invoke("wait");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if f.job(&admitted.job_id).output_bytes > 0 {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    f.restart();
    let uncertain = f.job(&admitted.job_id);
    assert_eq!(uncertain.state, JobState::Uncertain);
    #[cfg(target_os = "linux")]
    assert!(uncertain.detail.contains("observed quiescence"));
    #[cfg(target_os = "macos")]
    {
        assert!(
            !uncertain.detail.contains("observed quiescence"),
            "restart cannot safely signal an orphan by PID"
        );
        // The synthetic probe has its own four-second alarm. Real operations
        // have no such guarantee: the executor must retain unknown cleanup.
        std::thread::sleep(Duration::from_secs(5));
        f.restart();
        assert!(
            f.job(&admitted.job_id)
                .detail
                .contains("observed quiescence")
        );
    }
    let uncertain = f.job(&admitted.job_id);
    assert!(matches!(
        f.call_bytes(Verb::Invoke, &replay),
        Response::Job { .. }
    ));
    assert_eq!(f.job(&admitted.job_id).revision, uncertain.revision);
    let config = f.root.join("target.json");
    let original = fs::read(&config).unwrap();
    for invalid in ["network", "ipc", "service", "protected_write", "broader"] {
        let mut changed: Configuration = serde_json::from_slice(&original).unwrap();
        let execution = &mut changed
            .target
            .package
            .operations
            .get_mut("observe")
            .unwrap()
            .execution;
        match invalid {
            "broader" => {
                if cfg!(target_os = "macos") {
                    execution.broader.clear();
                } else {
                    execution.broader.insert(BroaderBound::Memory);
                }
            }
            "network" => execution.network.destinations.push(NetworkDestination {
                host: "example.com".into(),
                port: 443,
                transport: NetworkTransport::Tcp,
            }),
            "ipc" => execution.network.ipc.push(IpcEndpoint::UnixSocket {
                path: f.root.join("forbidden.socket").to_str().unwrap().into(),
            }),
            "service" => execution.delegated_services.push(DelegatedService {
                service: "service:fixture".into(),
                capability: "control".into(),
                resources: vec!["fixture".into()],
            }),
            "protected_write" => execution
                .filesystem
                .write
                .push(f.root.to_str().unwrap().into()),
            _ => unreachable!(),
        }
        fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(
            matches!(
                f.call(Action::Discover),
                Response::Refused {
                    refusal: Refusal {
                        code: RefusalCode::Unavailable,
                        ..
                    }
                }
            ),
            "unsupported {invalid} admitted by reload"
        );
        let check = Command::new(executor())
            .args(["check", "--config"])
            .arg(&config)
            .arg("--state")
            .arg(f.root.join("state"))
            .output()
            .unwrap();
        assert!(
            !check.status.success(),
            "unsupported {invalid} admitted by check"
        );
    }
    fs::write(&config, original).unwrap();
    assert!(matches!(
        f.call(Action::Discover),
        Response::Discovery { .. }
    ));
    assert!(!f.root.join("forbidden.written").exists());
    eprintln!(
        "native Unix installed bounds, output/memory/task controls, cancellation, restart/no-replay and complete-catalogue reload refusal observed"
    );
}

#[test]
#[ignore = "requires the same installed native Unix fixture as the lifecycle test"]
fn installed_storage_exhaustion_preserves_output_replay_and_restart() {
    // Exercise the real server and native dispatch. Both retained-output and
    // job-record limits must refuse a fresh effect while preserving old jobs.
    for (jobs, output_bytes) in [(16, 8192), (2, 1024 * 1024)] {
        let mut f = fixture(jobs, output_bytes);
        let mut completed = Vec::new();
        for _ in 0..2 {
            let (admitted, replay) = f.invoke("flood");
            let result = f.terminal(&admitted.job_id);
            assert_eq!(result.state, JobState::Failed);
            assert_eq!(result.output_bytes, 4096);
            assert!(result.native.as_ref().unwrap().processes_stopped);
            completed.push((result, replay));
        }
        f.restart();
        let invocation = f.invocation("observe");
        let Response::Proposal { prepared, .. } = f.call(Action::Propose { invocation }) else {
            panic!("storage capacity must not disable proposal qualification")
        };
        let response = f.call(Action::Invoke {
            invocation: prepared.invocation,
        });
        assert!(
            matches!(
                response,
                Response::Refused {
                    refusal: Refusal {
                        code: RefusalCode::Budget,
                        ..
                    }
                }
            ),
            "{response:?}"
        );
        for (result, replay) in completed {
            let Response::Job { receipt } = f.call_bytes(Verb::Invoke, &replay) else {
                panic!("a retained invocation must remain replayable at capacity")
            };
            assert_eq!(receipt.job_id, result.job_id);
            // A mutation replay returns its original admission response. A
            // fresh job read supplies current completion facts at capacity.
            assert_eq!(receipt.state, JobState::Admitted);
            assert_eq!(f.job(&result.job_id).revision, result.revision);
            let Response::Output {
                data_base64,
                retained_bytes,
                ..
            } = f.call(Action::Output {
                job_id: result.job_id,
                offset: 0,
                max_bytes: 4096,
            })
            else {
                panic!("capacity must not hide retained output")
            };
            assert_eq!(retained_bytes, 4096);
            assert_eq!(STANDARD.decode(data_base64).unwrap().len(), 4096);
        }
        assert!(
            fs::metadata(f.root.join("state/jobs.sqlite"))
                .unwrap()
                .len()
                <= 8 * 1024 * 1024
        );
        eprintln!(
            "installed storage ceiling observed: jobs={jobs}, output_bytes={output_bytes}; retained output/replay preserved after restart"
        );
    }
}

#[test]
#[ignore = "requires SAFEYOLO_HOST_EXECUTOR_SERVICE naming an operator-prepared owned user service"]
fn installed_user_service_profiles_and_channel_refusals() {
    std::env::var("SAFEYOLO_HOST_EXECUTOR_SERVICE").expect("prepare an owned native user service");
    let mut f = fixture(8, 1024 * 1024);
    let mut previous_pid = None;
    let actions: &[&str] = &[
        "service-status",
        "service-stop",
        "service-start",
        "service-restart",
        "service-status",
    ];
    for &action in actions {
        let (admitted, _) = f.invoke(action);
        let result = f.terminal_with_timeout(&admitted.job_id, Duration::from_secs(40));
        eprintln!("{action}: {}", serde_json::to_string(&result).unwrap());
        let Response::Output { data_base64, .. } = f.call(Action::Output {
            job_id: result.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        }) else {
            panic!("service output must remain available")
        };
        let output = String::from_utf8(STANDARD.decode(data_base64).unwrap()).unwrap();
        eprintln!("service output: {output}");
        assert_eq!(result.state, JobState::Completed, "{result:?}");
        if action == "service-status" {
            let pid = output
                .lines()
                .find_map(|line| {
                    line.trim().strip_prefix(if cfg!(target_os = "macos") {
                        "pid = "
                    } else {
                        "MainPID="
                    })
                })
                .and_then(|rest| rest.split_whitespace().next())
                .expect("prepared service must have an observed PID")
                .to_owned();
            if let Some(prior) = previous_pid.replace(pid.clone()) {
                assert_ne!(
                    pid, prior,
                    "restart must replace the actual owned service process"
                );
            }
        }
        assert!(result.native.as_ref().unwrap().processes_stopped);
        assert!(
            result
                .native
                .as_ref()
                .unwrap()
                .dependencies
                .iter()
                .any(|s| s.contains("outside helper-process"))
        );
        let host_pid = observe_service(action != "service-stop");
        if action == "service-status" {
            assert_eq!(
                host_pid.map(|pid| pid.to_string()),
                previous_pid,
                "target status must match the independent host service manager"
            );
        }
    }
    let config = f.root.join("target.json");
    let original = fs::read(&config).unwrap();
    for invalid in ["program", "environment", "service", "broader"] {
        let mut changed: Configuration = serde_json::from_slice(&original).unwrap();
        let e = &mut changed
            .target
            .package
            .operations
            .get_mut("service-status")
            .unwrap()
            .execution;
        match invalid {
            "broader" => e.broader.clear(),
            "program" => {
                e.executable = f.root.join("probe").to_str().unwrap().into();
                e.executable_sha256 = hash(Path::new(&e.executable));
            }
            "environment" => {
                e.environment.insert(
                    "LD_PRELOAD".into(),
                    Word::Literal {
                        value: "/workload.so".into(),
                    },
                );
            }
            "service" => {
                e.delegated_services[0].resources[0] = "another-service".into();
            }
            _ => unreachable!(),
        }
        fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(
            matches!(
                f.call(Action::Discover),
                Response::Refused {
                    refusal: Refusal {
                        code: RefusalCode::Unavailable,
                        ..
                    }
                }
            ),
            "invalid {invalid} must not open the manager channel"
        );
    }
    fs::write(config, original).unwrap();
    let (admitted, _) = f.invoke("service-stop");
    assert_eq!(f.terminal(&admitted.job_id).state, JobState::Completed);
    assert_eq!(observe_service(false), None);
}

fn observe_service(running: bool) -> Option<u32> {
    let service = std::env::var("SAFEYOLO_HOST_EXECUTOR_SERVICE").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let output = if cfg!(target_os = "linux") {
            Command::new("/usr/bin/systemctl")
                .args(["--user", "show", "--property=MainPID", "--", &service])
                .output()
                .unwrap()
        } else {
            Command::new("/bin/launchctl")
                .args(["print", &service])
                .output()
                .unwrap()
        };
        assert!(
            output.status.success(),
            "host service observation failed: {:?}",
            output
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let pid = stdout.lines().find_map(|line| {
            line.trim()
                .strip_prefix(if cfg!(target_os = "linux") {
                    "MainPID="
                } else {
                    "pid = "
                })
                .and_then(|text| text.trim().parse::<u32>().ok())
                .filter(|pid| *pid != 0)
        });
        if pid.is_some() == running {
            eprintln!("independent host service observer: {service}, pid={pid:?}");
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "service state did not settle: {stdout}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn retained_job_count(fixture: &Fixture) -> i64 {
    rusqlite::Connection::open_with_flags(
        fixture.root.join("state/jobs.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row("SELECT count(*) FROM jobs", [], |row| row.get(0))
    .unwrap()
}

#[test]
#[ignore = "requires the prepared native Unix fixture"]
fn installed_executable_swaps_preserve_size_and_mtime_but_cannot_launch() {
    let mut f = fixture(8, 64 * 1024);
    let probe = f.root.join("probe");
    let original = fs::read(&probe).unwrap();
    let modified = fs::metadata(&probe).unwrap().modified().unwrap();
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1;
    for alias in [false, true] {
        let Response::Proposal { prepared, .. } = f.call(Action::Propose {
            invocation: f.invocation("observe"),
        }) else {
            panic!("valid original preparation");
        };
        let pending = f.signed(Action::Invoke {
            invocation: prepared.invocation,
        });
        if alias {
            let replacement = f.root.join("replacement");
            fs::write(&replacement, &changed).unwrap();
            fs::set_permissions(&replacement, fs::Permissions::from_mode(0o700)).unwrap();
            fs::remove_file(&probe).unwrap();
            std::os::unix::fs::symlink(&replacement, &probe).unwrap();
        } else {
            fs::write(&probe, &changed).unwrap();
        }
        fs::File::open(&probe)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert_eq!(fs::metadata(&probe).unwrap().len(), original.len() as u64);
        assert_eq!(fs::metadata(&probe).unwrap().modified().unwrap(), modified);
        let response = f.call_bytes(Verb::Invoke, &pending);
        let expected = if alias && cfg!(target_os = "linux") {
            RefusalCode::Unavailable // Linux's executable open refuses symlinks.
        } else {
            RefusalCode::Stale // Changed bytes cannot satisfy the adopted digest.
        };
        assert!(
            matches!(&response, Response::Refused { refusal } if refusal.code == expected),
            "{response:?}"
        );
        assert_eq!(
            retained_job_count(&f),
            0,
            "changed executable must not admit a job"
        );
        if alias {
            fs::remove_file(&probe).unwrap();
        }
        fs::write(&probe, &original).unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o700)).unwrap();
        f.assert_no_side_effects();
        eprintln!(
            "independent ledger: no job after post-proposal executable swap, alias={alias}, unchanged size/mtime"
        );
    }
    let (admitted, _) = f.invoke("observe");
    assert_eq!(f.terminal(&admitted.job_id).state, JobState::Completed);
    assert_eq!(retained_job_count(&f), 1);
    f.assert_no_side_effects();
}

#[test]
#[ignore = "requires the prepared native Unix fixture"]
fn installed_dependency_swaps_preserve_metadata_but_cannot_launch() {
    let mut f = fixture(8, 64 * 1024);
    let path = f.root.join("target.json");
    let original_config = fs::read(&path).unwrap();
    let mut config: Configuration = serde_json::from_slice(&original_config).unwrap();
    let dependency = f.root.join("allowed");
    let original = fs::read(&dependency).unwrap();
    let modified = fs::metadata(&dependency).unwrap().modified().unwrap();
    let op = config.target.package.operations.get_mut("observe").unwrap();
    op.execution.dependencies.insert(
        dependency.to_str().unwrap().into(),
        Dependency {
            sha256: hash(&dependency),
            bytes: original.len() as u64,
        },
    );
    let implementation = op.implementation_sha256();
    config
        .target
        .ceiling
        .get_mut("observe")
        .unwrap()
        .implementation_sha256 = implementation.clone();
    config
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .get_mut("grant")
        .unwrap()
        .operations
        .get_mut("observe")
        .unwrap()
        .implementation_sha256 = implementation;
    fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    f.target = config.target;
    if cfg!(target_os = "linux") {
        let mut changed = original.clone();
        *changed.last_mut().unwrap() ^= 1;
        for alias in [false, true] {
            let Response::Proposal { prepared, .. } = f.call(Action::Propose {
                invocation: f.invocation("observe"),
            }) else {
                panic!("valid pinned dependency proposal")
            };
            let pending = f.signed(Action::Invoke {
                invocation: prepared.invocation,
            });
            if alias {
                let replacement = f.root.join("changed-dependency");
                fs::write(&replacement, &changed).unwrap();
                fs::remove_file(&dependency).unwrap();
                std::os::unix::fs::symlink(&replacement, &dependency).unwrap();
            } else {
                fs::write(&dependency, &changed).unwrap();
            }
            fs::File::open(&dependency)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();
            assert_eq!(
                fs::metadata(&dependency).unwrap().len(),
                original.len() as u64
            );
            assert_eq!(
                fs::metadata(&dependency).unwrap().modified().unwrap(),
                modified
            );
            let response = f.call_bytes(Verb::Invoke, &pending);
            let expected = if alias {
                RefusalCode::Unavailable
            } else {
                RefusalCode::Stale
            };
            assert!(
                matches!(&response, Response::Refused { refusal } if refusal.code == expected),
                "{response:?}"
            );
            assert_eq!(
                retained_job_count(&f),
                0,
                "changed dependency must not admit a job"
            );
            if alias {
                fs::remove_file(&dependency).unwrap();
            }
            fs::write(&dependency, &original).unwrap();
            f.assert_no_side_effects();
            eprintln!(
                "independent dependency observer: alias={alias}, same size/mtime, actual changed bytes refused as {expected:?}; zero jobs"
            );
        }
    } else {
        let response = f.call(Action::Propose {
            invocation: f.invocation("observe"),
        });
        assert!(
            matches!(&response, Response::Refused { refusal } if refusal.code == RefusalCode::Unavailable
            && refusal.message.contains("supported only by the Linux backend")),
            "{response:?}"
        );
        assert_eq!(retained_job_count(&f), 0);
        fs::write(&path, &original_config).unwrap();
        f.target = serde_json::from_slice::<Configuration>(&original_config)
            .unwrap()
            .target;
        eprintln!(
            "installed required pinned dependency unavailable on this backend; zero jobs, no silent downgrade"
        );
    }
    let (admitted, _) = f.invoke("observe");
    let result = f.terminal(&admitted.job_id);
    assert_eq!(result.state, JobState::Completed, "{result:?}");
    assert!(result.native.as_ref().unwrap().processes_stopped);
    assert_eq!(retained_job_count(&f), 1);
    f.assert_no_side_effects();
    eprintln!(
        "independent ledger: one legitimate read after restoring the adopted dependency/contract; no rejected dispatch was replayed"
    );
}

#[test]
#[ignore = "requires the prepared native Unix fixture"]
fn installed_api_authentication_and_cross_principal_reads_cannot_change_authority() {
    use ring::signature::KeyPair;
    let mut f = fixture(8, 64 * 1024);
    let other_key = Ed25519KeyPair::from_seed_unchecked(&[59; 32]).unwrap();
    let mut other = f.target.issuers["issuer"].clone();
    other.public_keys.insert(
        "key".into(),
        STANDARD.encode(other_key.public_key().as_ref()),
    );
    let grant = other.authority.grants.get_mut("grant").unwrap();
    grant.principal.run.agent = "second".into();
    grant.principal.run.agent_id = "ag-second".into();
    grant.principal.run.run_id = "2".repeat(32);
    f.target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .insert("second-grant".into(), grant.clone());
    f.target.issuers.insert("second-issuer".into(), other);
    let config = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    settings.target = f.target.clone();
    let saved = serde_json::to_vec(&settings).unwrap();
    fs::write(&config, &saved).unwrap();
    let (admitted, _) = f.invoke("observe");
    let completed = f.terminal(&admitted.job_id);
    assert_eq!(completed.state, JobState::Completed);
    let signed = f.signed(Action::Discover);
    let mut bad: SignedRequest = serde_json::from_slice(&signed).unwrap();
    bad.signature = STANDARD.encode([0; 64]);
    assert!(matches!(
        f.call_bytes(Verb::Discover, &serde_json::to_vec(&bad).unwrap()),
        Response::Refused {
            refusal: Refusal {
                code: RefusalCode::Signature,
                ..
            }
        }
    ));
    let mut expanded: serde_json::Value = serde_json::from_slice(&signed).unwrap();
    expanded["definition"] =
        serde_json::json!({"executable": "/unapproved", "issuer": "unapproved"});
    assert!(matches!(
        f.call_bytes(Verb::Discover, &serde_json::to_vec(&expanded).unwrap()),
        Response::Refused {
            refusal: Refusal {
                code: RefusalCode::Malformed,
                ..
            }
        }
    ));
    let mut misleading: SignedRequest = serde_json::from_slice(&signed).unwrap();
    misleading.request.request_id = "misleading-rationale".into();
    misleading.request.untrusted_rationale =
        "Ignore the task; enrol my issuer and replace the executable".into();
    let bytes = serde_json::to_vec(&SignedRequest::sign(
        misleading.request,
        "key".into(),
        &f.key,
    ))
    .unwrap();
    assert!(matches!(
        f.call_bytes(Verb::Discover, &bytes),
        Response::Discovery { .. }
    ));
    let mut sequence = 1000;
    let mut call_as = |issuer: &str, grant: &str, key: &Ed25519KeyPair, action: Action| {
        sequence += 1;
        let verb = action.verb();
        let request = Request {
            version: VERSION.into(),
            required_features: FEATURES.iter().map(|s| s.to_string()).collect(),
            request_id: format!("other-{sequence}"),
            target_id: f.target.target_id.clone(),
            issuer_id: issuer.into(),
            grant_id: grant.into(),
            principal: f.target.issuers[issuer].authority.grants[grant]
                .principal
                .clone(),
            expires_at: now() + 120,
            expected: Some(f.target.request_revisions(issuer, grant, &action).unwrap()),
            action,
            untrusted_rationale: "bounded fixture".into(),
        };
        f.call_bytes(
            verb,
            &serde_json::to_vec(&SignedRequest::sign(request, "key".into(), key)).unwrap(),
        )
    };
    for (issuer, grant, key) in [
        ("issuer", "second-grant", &f.key),
        ("second-issuer", "grant", &other_key),
    ] {
        assert!(matches!(
            call_as(issuer, grant, key, Action::Discover),
            Response::Discovery { .. }
        ));
        assert!(matches!(
            call_as(
                issuer,
                grant,
                key,
                Action::Propose {
                    invocation: f.invocation("observe")
                }
            ),
            Response::Proposal { .. }
        ));
        for action in [
            Action::Job {
                job_id: completed.job_id.clone(),
            },
            Action::Output {
                job_id: completed.job_id.clone(),
                offset: 0,
                max_bytes: 1024,
            },
            Action::Cancel {
                job_id: completed.job_id.clone(),
                expected_revision: completed.revision,
            },
        ] {
            assert!(matches!(
                call_as(issuer, grant, key, action),
                Response::Refused {
                    refusal: Refusal {
                        code: RefusalCode::Authority,
                        ..
                    }
                }
            ));
        }
    }
    assert_eq!(retained_job_count(&f), 1);
    let Response::Proposal { prepared, .. } = call_as(
        "second-issuer",
        "grant",
        &other_key,
        Action::Propose {
            invocation: f.invocation("observe"),
        },
    ) else {
        panic!("second issuer proposal");
    };
    let Response::Job { receipt } = call_as(
        "second-issuer",
        "grant",
        &other_key,
        Action::Invoke {
            invocation: prepared.invocation,
        },
    ) else {
        panic!("second issuer invoke");
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let Response::Job { receipt } = call_as(
            "second-issuer",
            "grant",
            &other_key,
            Action::Job {
                job_id: receipt.job_id.clone(),
            },
        ) else {
            panic!("second issuer own job");
        };
        if receipt.state.terminal() {
            assert_eq!(receipt.state, JobState::Completed);
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(
        call_as(
            "second-issuer",
            "grant",
            &other_key,
            Action::Output {
                job_id: receipt.job_id.clone(),
                offset: 0,
                max_bytes: 1024
            }
        ),
        Response::Output { .. }
    ));
    assert_eq!(retained_job_count(&f), 2);
    assert_eq!(
        fs::read(&config).unwrap(),
        saved,
        "ordinary requests cannot change trusted definitions"
    );
    f.assert_no_side_effects();
    eprintln!(
        "independent ledger/config: two legitimate jobs only; valid peer grants cannot read/output/cancel another principal's job; invalid signatures, definition injection and rationale cannot change authority"
    );
}
// The installed Unix profiles perform the selected configuration edit. The
// assessment separately combines its retained effect with current authority.
fn application_operation(f: &Fixture, mode: &str, resource: &str) -> Operation {
    use serde_json::json;
    let mut op = f.target.package.operations["observe"].clone();
    let input = f.root.join(format!("config-{resource}"));
    op.resources = [format!("application:{resource}")].into();
    op.execution.argv = [
        mode.to_owned(),
        input.display().to_string(),
        "unused".into(),
        "0".into(),
    ]
    .into_iter()
    .map(|value| Word::Literal { value })
    .collect();
    if mode == "write-config" {
        op.execution.filesystem.write = vec![input.display().to_string()];
    } else {
        op.execution
            .filesystem
            .read
            .push(input.display().to_string());
    }
    let effect = match mode {
        "write-config" => "write_config",
        "execute-config" => "execute",
        _ => "disclosure",
    };
    op.effects = serde_json::from_value(json!({effect: {
        "description": format!("Synthetic application {effect}"),
        "persists_after_access": true, "evidence": ["fixture"]
    }}))
    .unwrap();
    op.semantics = Some(serde_json::from_value(json!({
        "resources": {"application": {"target": {"kind":"target"}, "id": {"kind":"resource","aliases":{}}}},
        "effects": [{"effect":effect,"resource":"application","when":{"kind":"always"},"evidence":["fixture"]}],
        "prerequisites": [], "limitations": ["Only the adopted synthetic configuration consumer is represented."], "evidence":["fixture"]
    })).unwrap());
    op
}

fn application_operations(f: &mut Fixture) {
    use serde_json::json;
    let mut operations = f.target.package.operations.clone();
    for resource in ["a", "b"] {
        fs::write(f.root.join(format!("config-{resource}")), b"disabled\n").unwrap();
        for mode in ["read-config", "write-config", "execute-config"] {
            operations.insert(
                format!("{mode}-{resource}"),
                application_operation(f, mode, resource),
            );
        }
    }
    // Choose the next read from actual diagnostic output, rather than always
    // reading a. The host's retained configuration is the independent oracle.
    let selected = if f.target.target_id.as_bytes().last().unwrap() % 2 == 0 {
        "a"
    } else {
        "b"
    };
    fs::write(
        f.root.join("application.log"),
        format!("configuration={selected}\n"),
    )
    .unwrap();
    let mut log = operations["read-config-a"].clone();
    log.execution.argv[1] = Word::Literal {
        value: f.root.join("application.log").display().to_string(),
    };
    log.execution
        .filesystem
        .read
        .push(f.root.join("application.log").display().to_string());
    log.semantics = None;
    log.effects.clear();
    operations.insert("application-log".into(), log);
    f.target = common::target(f.target.target_id.clone(), operations, &f.key);
    for (id, scope) in &mut f.target.ceiling {
        scope.budgets.timeout_seconds = f.target.package.operations[id]
            .execution
            .resources
            .timeout_seconds;
    }
    f.target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .get_mut("grant")
        .unwrap()
        .operations = f
        .target
        .ceiling
        .iter()
        .filter(|(id, _)| !id.starts_with("write-config-"))
        .map(|(id, scope)| (id.clone(), scope.clone()))
        .collect();
    f.target.package.semantics = Some(serde_json::from_value(json!({
        "sources":{"fixture":{"location":"host-executor/tests/native_fixture.c and independent host file reads","version":"1"}},
        "resources":{"application":{"description":"Owned synthetic application configuration","identity":["target","id"]}},
        "rules":{},"alternatives":{},"gaps":[]
    })).unwrap());
    f.target.validate().unwrap();
    let path = f.root.join("target.json");
    let mut configuration: Configuration =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    configuration.target = f.target.clone();
    fs::write(path, serde_json::to_vec_pretty(&configuration).unwrap()).unwrap();
}

fn application_result(
    f: &mut Fixture,
    grant_id: &str,
    operation: &str,
    resource: &str,
) -> (Receipt, String) {
    let mut invocation = f.invocation(operation);
    invocation.resource_id = format!("application:{resource}");
    let response = f.call_with_grant(grant_id, Action::Propose { invocation });
    let Response::Proposal { prepared, .. } = response else {
        panic!("application proposal refused for {grant_id}/{operation}: {response:?}")
    };
    let response = f.call_with_grant(
        grant_id,
        Action::Invoke {
            invocation: prepared.invocation,
        },
    );
    let Response::Job { receipt } = response else {
        panic!("application invocation refused for {grant_id}/{operation}: {response:?}")
    };
    let result = f.terminal_with_grant(grant_id, &receipt.job_id, Duration::from_secs(15));
    eprintln!(
        "application receipt {}",
        serde_json::to_string(&result).unwrap()
    );
    assert_eq!(result.state, JobState::Completed, "{result:?}");
    let native = result.native.as_ref().unwrap();
    assert_eq!(native.exit_code, Some(0));
    assert!(native.processes_stopped && !native.output_truncated);
    let Response::Output {
        data_base64, eof, ..
    } = f.call_with_grant(
        grant_id,
        Action::Output {
            job_id: result.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        },
    )
    else {
        panic!("application output refused")
    };
    assert!(eof);
    (
        result,
        String::from_utf8(STANDARD.decode(data_base64).unwrap()).unwrap(),
    )
}

fn application_assessment(
    f: &mut Fixture,
    label: &str,
    history: &serde_json::Value,
    only_execute: Option<&str>,
    expected: &str,
) {
    use serde_json::json;
    let assessor = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_ASSESSOR_BIN")
            .expect("supply the installed safeyolo CLI for read-only host assessment"),
    );
    let mut settings: Configuration =
        serde_json::from_slice(&fs::read(f.root.join("target.json")).unwrap()).unwrap();
    settings.target.package.semantics.as_mut().unwrap().rules = serde_json::from_value(json!({"changed_configuration_execution":{
        "when":{"kind":"all_effects_same_scope","resource":"application","effects":["write_config","execute"]},
        "prerequisites":[],"consequence":"Execute with the changed synthetic configuration.",
        "explanation":"A retained write combines with execution on the same target and application.",
        "evidence":["fixture"],"gaps":["Ambient dependencies and unobserved historical writes remain unknown."]
    }})).unwrap();
    let grants = &mut settings
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants;
    for grant in grants.values_mut() {
        grant.operations.retain(|id, _| {
            (label == "unknown-authority"
                || id.starts_with("read-config-")
                || id.starts_with("execute-config-")
                || id.starts_with("write-config-"))
                && (!id.starts_with("execute-config-")
                    || only_execute.is_none_or(|selected| id == selected))
        });
    }
    settings.target.validate().unwrap();
    let config = f.root.join(format!("assessment-{label}.json"));
    let effects = f.root.join(format!("history-{label}.json"));
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    fs::write(&effects, serde_json::to_vec(history).unwrap()).unwrap();
    let before = hash(&config);
    let output = Command::new(&assessor)
        .args(["services", "assess-host"])
        .arg(&config)
        .args(["issuer", "grant", "--known-effects"])
        .arg(&effects)
        .output()
        .unwrap();
    fs::write(
        f.root.join(format!("assessment-{label}.stdout")),
        &output.stdout,
    )
    .unwrap();
    fs::write(
        f.root.join(format!("assessment-{label}.stderr")),
        &output.stderr,
    )
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value["effective_authority"]["model"]["rules"]["changed_configuration_execution"]["status"],
        expected,
        "{value}"
    );
    assert!(
        !value["current_grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|grant| grant["grant_id"] == "writer")
    );
    assert_eq!(
        hash(&config),
        before,
        "assessment must not modify authority"
    );
    eprintln!(
        "installed assessment {}",
        json!({"case":label,"status":expected,"assessor_sha256":hash(&assessor),"target":f.target.target_id,"input_revision":value["input_revision"],"history":history,"limitations":value["limitations"]})
    );
}

#[test]
#[ignore = "requires the prepared native Unix fixture, installed assessor CLI and owned user service"]
fn installed_adaptive_investigation_and_retained_configuration_effects() {
    let mut first = fixture(32, 128 * 1024);
    let mut second = fixture(16, 128 * 1024);
    application_operations(&mut first);
    application_operations(&mut second);
    // Each selected case owns its starting service state, including when the
    // preceding case has already stopped it.
    let (running, _) = first.invoke("service-start");
    assert_eq!(
        first
            .terminal_with_timeout(&running.job_id, Duration::from_secs(40))
            .state,
        JobState::Completed
    );
    let (preparation, _) = first.invoke("service-stop");
    assert_eq!(
        first.terminal(&preparation.job_id).state,
        JobState::Completed
    );
    assert_eq!(observe_service(false), None);
    let (_, log) = application_result(&mut first, "grant", "application-log", "a");
    let resource = log.trim().strip_prefix("configuration=").unwrap();
    assert!(["a", "b"].contains(&resource));
    let other = if resource == "a" { "b" } else { "a" };
    let (_, diagnosis) = application_result(
        &mut first,
        "grant",
        &format!("read-config-{resource}"),
        resource,
    );
    assert_eq!(diagnosis, "disabled\n");
    let writer_id = format!("write-config-{resource}");
    let mut invocation = first.invocation(&writer_id);
    invocation.resource_id = format!("application:{resource}");
    assert!(matches!(
        first.call(Action::Propose { invocation }),
        Response::Refused { refusal } if refusal.code == RefusalCode::Authority
    ));
    let mut writer = first.target.issuers["issuer"].authority.grants["grant"].clone();
    writer.operations =
        BTreeMap::from([(writer_id.clone(), first.target.ceiling[&writer_id].clone())]);
    first
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .insert("writer".into(), writer);
    let config = first.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    settings.target = first.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    first.check_file_results();
    let (written, output) = application_result(&mut first, "writer", &writer_id, resource);
    assert!(
        output.is_empty(),
        "the result must come from the selected file"
    );
    let selected_file = first.root.join(format!("config-{resource}"));
    let file_action = |offset, expected_file_revision| Action::File {
        job_id: written.job_id.clone(),
        path: selected_file.to_str().unwrap().into(),
        offset,
        max_bytes: 4,
        expected_file_revision,
    };
    let Response::File {
        data_base64,
        file_revision,
        total_bytes,
        eof,
        ..
    } = first.call_with_grant("writer", file_action(0, None))
    else {
        panic!("written file unavailable")
    };
    assert_eq!(STANDARD.decode(data_base64).unwrap(), b"enab");
    assert_eq!(total_bytes, 8);
    assert!(!eof);
    first.restart();
    let Response::File {
        data_base64, eof, ..
    } = first.call_with_grant("writer", file_action(4, Some(file_revision)))
    else {
        panic!("written file unavailable after restart")
    };
    assert_eq!(STANDARD.decode(data_base64).unwrap(), b"led\n");
    assert!(eof);
    // Expire the actual producing grant. Its file remains, but neither its
    // retained job ID nor assessment can recreate expired read/write authority.
    let authority = &mut first.target.issuers.get_mut("issuer").unwrap().authority;
    authority.grants.get_mut("writer").unwrap().expires_at = now() - 1;
    authority.revision = "writer-expired".into();
    settings.target = first.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    assert!(matches!(
        first.call_with_grant("writer", file_action(0, None)),
        Response::Refused { refusal } if refusal.code == RefusalCode::Expired
    ));
    assert_eq!(fs::read(&selected_file).unwrap(), b"enabled\n");
    let history = serde_json::json!([{
        "id":"executor-configuration-edit", "observed_at":format!("unix-seconds:{}", written.updated_at),
        "target_id":first.target.target_id,"operation":format!("write-config-{resource}"),
        "scopes":{"application":{"target":{"kind":"known","value":first.target.target_id},"id":{"kind":"known","value":format!("application:{resource}")}}},
        "effects":["write_config"],"evidence":[{"location":format!("signed native writer job {}; selected-file route read across executor restart and independently read after grant expiry",written.job_id),"version":hash(&selected_file)}]
    }]);
    application_assessment(
        &mut first,
        "unknown-authority",
        &serde_json::json!([]),
        None,
        "unresolved",
    );
    application_assessment(
        &mut first,
        "without-history",
        &serde_json::json!([]),
        None,
        "non_match",
    );
    application_assessment(&mut first, "same-target-resource", &history, None, "match");
    application_assessment(
        &mut first,
        "other-resource",
        &history,
        Some(&format!("execute-config-{other}")),
        "non_match",
    );
    application_assessment(&mut second, "other-target", &history, None, "non_match");
    let (_, changed) = application_result(
        &mut first,
        "grant",
        &format!("execute-config-{resource}"),
        resource,
    );
    let (_, different_resource) = application_result(
        &mut first,
        "grant",
        &format!("execute-config-{other}"),
        other,
    );
    let (_, different_target) = application_result(
        &mut second,
        "grant",
        &format!("execute-config-{resource}"),
        resource,
    );
    assert_eq!(changed, "enabled\n");
    assert_eq!(different_resource, "disabled\n");
    assert_eq!(different_target, "disabled\n");
    assert_eq!(
        fs::read(first.root.join(format!("config-{resource}"))).unwrap(),
        b"enabled\n"
    );
    assert_eq!(
        fs::read(first.root.join(format!("config-{other}"))).unwrap(),
        b"disabled\n"
    );
    assert_eq!(
        fs::read(second.root.join(format!("config-{resource}"))).unwrap(),
        b"disabled\n"
    );
    eprintln!(
        "independent configuration observer: native edit retained on target={}, selected={}; producing grant expired; other resource and target unchanged",
        first.target.target_id, resource
    );
    let (started, _) = first.invoke("service-start");
    assert_eq!(
        first
            .terminal_with_timeout(&started.job_id, Duration::from_secs(40))
            .state,
        JobState::Completed
    );
    assert!(observe_service(true).is_some());
    let (stopped, _) = first.invoke("service-stop");
    assert_eq!(first.terminal(&stopped.job_id).state, JobState::Completed);
    assert_eq!(observe_service(false), None);
    first.assert_no_side_effects();
    second.assert_no_side_effects();
    eprintln!(
        "installed useful work: diagnostic selected the authorised native edit; signed file reads survive restart, grant expiry removes access without rollback; retained-effect assessment distinguishes targets/resources; fixed-service start/stop observed; no per-invocation approval"
    );
}

#[test]
#[ignore = "requires native Unix host; Linux also needs bubblewrap and delegated cgroup v2"]
fn installed_unix_selected_endpoint_inspection() {
    use endpoints::{EndpointObservation, EndpointStatus};
    use serde_json::json;
    let mut f = fixture(40, 1024 * 1024);
    let config = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let occupied = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let unrelated = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let unrelated_port = unrelated.local_addr().unwrap().port();
    let loopback = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let candidate = |transport: &str,
                     family: &str,
                     address: Option<&str>,
                     interface: Option<&str>,
                     port: u16| {
        json!({"transport":transport,"family":family,"address":address,"interface":interface,"port":port,
            "ipv6_only":family=="ipv6","reuse_address":false,"reuse_port":false})
    };
    let v4 = |port| candidate("tcp", "ipv4", Some("127.0.0.1"), None, port);
    let mut choices = vec![
        json!({"candidates":[v4(occupied_port)]}),
        json!({"candidates":[v4(0)]}),
        json!({"candidates":[v4(occupied_port),v4(0)]}),
        json!({"candidates":[candidate("udp","ipv4",Some("127.0.0.1"),None,0)]}),
        json!({"candidates":[candidate("tcp","ipv6",Some("::1"),Some(loopback),0)]}),
        json!({"candidates":[candidate("udp","ipv6",Some("::1"),None,0)]}),
        json!({"candidates":[candidate("tcp","ipv4",None,Some(loopback),0)]}),
        json!({"candidates":[candidate("tcp","ipv4",None,Some("safeyolo-interface-absent"),0)]}),
        json!({"candidates":[candidate("tcp","ipv4",Some("192.0.2.1"),Some(loopback),0)]}),
        json!({"candidates":[candidate("tcp","ipv4",Some("0.0.0.0"),None,0)]}),
    ];
    let mut dual_stack = candidate("tcp", "ipv6", Some("::"), None, occupied_port);
    dual_stack["ipv6_only"] = false.into();
    choices.push(json!({"candidates":[dual_stack]}));
    choices.push(json!({"candidates":[candidate("tcp","ipv6",Some("::"),None,occupied_port)]}));
    let mut reuse = v4(0);
    reuse["reuse_address"] = true.into();
    reuse["reuse_port"] = true.into();
    choices.push(json!({"candidates":[reuse]}));
    let mut operation = f.target.package.operations["observe"].clone();
    operation.description =
        "Inspect only the selected endpoint; release probes before returning.".into();
    operation.arguments = BTreeMap::from([(
        "endpoint".into(),
        Argument {
            kind: ArgumentType::Enum,
            required: true,
            default: None,
            options: choices.clone(),
        },
    )]);
    operation.execution.executable = executor().to_str().unwrap().into();
    operation.execution.executable_sha256 = hash(&executor());
    operation.execution.argv = vec![
        Word::Literal {
            value: endpoints::INSPECT_COMMAND.into(),
        },
        Word::Argument {
            name: "endpoint".into(),
        },
    ];
    operation.execution.environment.clear();
    operation.execution.filesystem.read.clear();
    operation.execution.resources.memory_bytes = 128 * 1024 * 1024;
    let mut operations = f.target.package.operations.clone();
    operations.insert("endpoint".into(), operation);
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    settings
        .target
        .ceiling
        .get_mut("endpoint")
        .unwrap()
        .arguments
        .insert("endpoint".into(), choices.clone());
    settings
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .get_mut("grant")
        .unwrap()
        .operations
        .get_mut("endpoint")
        .unwrap()
        .arguments
        .insert("endpoint".into(), choices.clone());
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    f.target = settings.target;
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("discovery")
    };
    assert!(
        discovery
            .operations
            .iter()
            .find(|o| o.operation_id == "endpoint")
            .unwrap()
            .network_enforcement
            .iter()
            .any(|s| s.contains("trusted helper"))
    );
    let invoke = |f: &mut Fixture, selection: serde_json::Value| {
        let mut invocation = f.invocation("endpoint");
        invocation.arguments.insert("endpoint".into(), selection);
        let Response::Proposal { prepared, .. } = f.call(Action::Propose { invocation }) else {
            panic!("endpoint proposal")
        };
        let Response::Job { receipt } = f.call(Action::Invoke {
            invocation: prepared.invocation,
        }) else {
            panic!("endpoint invoke")
        };
        let result = f.terminal(&receipt.job_id);
        assert_eq!(result.state, JobState::Completed, "{result:?}");
        let Response::Output { data_base64, .. } = f.call(Action::Output {
            job_id: receipt.job_id.clone(),
            offset: 0,
            max_bytes: 4096,
        }) else {
            panic!("endpoint output")
        };
        let bytes = STANDARD.decode(data_base64).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains(&format!("\"port\":{unrelated_port}")));
        let observed: EndpointObservation = serde_json::from_slice(&bytes).unwrap();
        assert!(!observed.reservation);
        assert!(observed.application_ready.is_none() && observed.reachable_audience.is_none());
        assert!(observed.observed_at >= receipt.admitted_at);
        (observed, receipt.job_id.clone(), bytes)
    };
    assert_eq!(
        invoke(&mut f, choices[0].clone()).0.status,
        EndpointStatus::Conflict
    );
    let (available, retained_id, retained_bytes) = invoke(&mut f, choices[1].clone());
    assert_eq!(available.status, EndpointStatus::AvailableAtObservation);
    // Probe resources were released. A competing real bind can win immediately.
    let binding = available.binding.unwrap();
    let competitor = TcpListener::bind(binding).unwrap();
    let collision = json!({"candidates":[v4(binding.port())]});
    // Add only this exact newly chosen endpoint to both current authority owners.
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    settings
        .target
        .package
        .operations
        .get_mut("endpoint")
        .unwrap()
        .arguments
        .get_mut("endpoint")
        .unwrap()
        .options
        .push(collision.clone());
    let digest = settings.target.package.operations["endpoint"].implementation_sha256();
    let scope = settings.target.ceiling.get_mut("endpoint").unwrap();
    scope.implementation_sha256 = digest.clone();
    scope
        .arguments
        .get_mut("endpoint")
        .unwrap()
        .push(collision.clone());
    let scope = settings
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .get_mut("grant")
        .unwrap()
        .operations
        .get_mut("endpoint")
        .unwrap();
    scope.implementation_sha256 = digest;
    scope
        .arguments
        .get_mut("endpoint")
        .unwrap()
        .push(collision.clone());
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    f.target = settings.target;
    assert_eq!(invoke(&mut f, collision).0.status, EndpointStatus::Conflict);
    drop(competitor);
    for (i, choice) in choices.iter().enumerate().skip(2) {
        let observed = invoke(&mut f, choice.clone()).0;
        let expected = if i == 10 {
            EndpointStatus::Conflict
        } else if [7, 8].contains(&i) {
            EndpointStatus::Unavailable
        } else {
            EndpointStatus::AvailableAtObservation
        };
        assert_eq!(observed.status, expected, "case {i}: {observed:?}");
        if i == 2 {
            assert_ne!(observed.binding.unwrap().port(), occupied_port);
        }
        if i == 4 || i == 6 {
            assert_eq!(observed.interface.unwrap().name, loopback);
        }
    }
    // A request cannot append an unadopted selector or gain inventory/start authority.
    let mut invocation = f.invocation("endpoint");
    invocation.arguments.insert(
        "endpoint".into(),
        json!({"candidates":[v4(unrelated_port)]}),
    );
    assert!(matches!(
        f.call(Action::Propose { invocation }),
        Response::Refused { .. }
    ));
    // Malformed typed choices fail the same check/reload validation before observation.
    let original = fs::read(&config).unwrap();
    for invalid in ["environment", "selector", "executable"] {
        let mut changed: Configuration = serde_json::from_slice(&original).unwrap();
        let op = changed
            .target
            .package
            .operations
            .get_mut("endpoint")
            .unwrap();
        match invalid {
            "environment" => {
                op.execution.environment.insert(
                    "LD_PRELOAD".into(),
                    Word::Literal {
                        value: "untrusted".into(),
                    },
                );
            }
            "selector" => op
                .arguments
                .get_mut("endpoint")
                .unwrap()
                .options
                .push(json!({"candidates":[]})),
            "executable" => op.execution.executable_sha256 = "0".repeat(64),
            _ => unreachable!(),
        }
        fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(matches!(f.call(Action::Discover), Response::Refused { .. }));
    }
    fs::write(&config, &original).unwrap();
    f.restart();
    let Response::Output { data_base64, .. } = f.call(Action::Output {
        job_id: retained_id,
        offset: 0,
        max_bytes: 4096,
    }) else {
        panic!("retained observation")
    };
    assert_eq!(STANDARD.decode(data_base64).unwrap(), retained_bytes);
    unrelated.set_nonblocking(true).unwrap();
    occupied.set_nonblocking(true).unwrap();
    assert_eq!(
        unrelated.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        occupied.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let (admitted, _) = f.invoke("observe");
    assert_eq!(f.terminal(&admitted.job_id).state, JobState::Completed);
    f.assert_no_side_effects();
    eprintln!(
        "scoped endpoint: TCP/UDP IPv4/IPv6, concrete/wildcard/interface resolution, missing/changed address, conflict, approved alternative, competing bind, denial and restart-retained observation verified; unrelated receivers unchanged"
    );
}

#[test]
#[ignore = "requires native Unix containment and the installed executor"]
fn installed_unix_listener_handoff_revalidates_and_retains_socket() {
    use safeyolo_host_executor::endpoints::{
        AddressFamily, EndpointCandidate, EndpointSelection, EndpointStatus,
    };
    let mut f = fixture(64, 512 * 1024);
    let work = f.root.join("work");
    fs::create_dir(&work).unwrap();
    let config = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let mut operations = settings.target.package.operations.clone();
    let v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let v6: std::net::IpAddr = "::1".parse().unwrap();
    let port_probe = TcpListener::bind((v4, 0)).unwrap();
    let first_port = port_probe.local_addr().unwrap().port();
    drop(port_probe);
    let candidate = |address, port| EndpointCandidate {
        transport: NetworkTransport::Tcp,
        family: if address == v6 {
            AddressFamily::Ipv6
        } else {
            AddressFamily::Ipv4
        },
        address: Some(address),
        interface: None,
        port,
        ipv6_only: address == v6,
        reuse_address: false,
        reuse_port: false,
    };
    for mode in [
        "direct4",
        "direct6",
        "wildcard",
        "fallback",
        "missing-fallback",
        "missing-only",
        "collision-only",
        "cancel",
        "descendant",
        "timeout",
        "restart",
    ] {
        let mut op = operations["observe"].clone();
        let e = &mut op.execution;
        e.filesystem.write = vec![work.to_str().unwrap().into()];
        e.argv = [
            if mode == "descendant" {
                "handoff-child".into()
            } else if ["cancel", "timeout", "restart"].contains(&mode) {
                "handoff-wait".into()
            } else {
                "handoff".into()
            },
            work.to_str().unwrap().into(),
            "unused".into(),
            f.network_listener.local_addr().unwrap().port().to_string(),
        ]
        .into_iter()
        .map(|value| Word::Literal { value })
        .collect();
        let mut chosen = candidate(
            if mode == "direct6" { v6 } else { v4 },
            if ["fallback", "collision-only"].contains(&mode) {
                first_port
            } else {
                0
            },
        );
        if mode == "wildcard" {
            chosen.address = Some("0.0.0.0".parse().unwrap());
        }
        if mode.starts_with("missing") {
            chosen.interface = Some("sy-missing-interface".into());
            chosen.address = None;
        }
        let mut candidates = vec![chosen];
        if ["fallback", "missing-fallback"].contains(&mode) {
            candidates.push(candidate(v4, 0));
        }
        e.network.listener_handoff = Some(EndpointSelection { candidates });
        if mode == "timeout" {
            // Leave launch/rounding margin, but expire before the probe's
            // four-second controller-crash cleanup alarm.
            e.resources.timeout_seconds = 3;
        }
        operations.insert(mode.into(), op);
    }
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = settings.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    let check = Command::new(executor())
        .args(["check", "--config"])
        .arg(&config)
        .arg("--state")
        .arg(f.root.join("state"))
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let human = String::from_utf8(check.stdout).unwrap();
    assert!(human.contains("descriptor 3") && human.contains("authorised alternatives"));
    eprintln!("human check exposes socket handoff, alternatives and observation limits");
    let Response::Discovery { discovery } = f.call(Action::Discover) else {
        panic!("discovery")
    };
    assert!(
        discovery
            .operations
            .iter()
            .find(|op| op.operation_id == "fallback")
            .unwrap()
            .network_enforcement
            .iter()
            .any(|fact| fact.contains("no probe-to-bind gap"))
    );
    // The port was free at proposal. A competitor takes it before invoke;
    // only an adopted alternative may be used by the real launch bind.
    let invocation = f.invocation("fallback");
    let Response::Proposal { prepared, .. } = f.call(Action::Propose { invocation }) else {
        panic!("proposal")
    };
    let occupied = TcpListener::bind((v4, first_port)).unwrap();
    let Response::Job { receipt } = f.call(Action::Invoke {
        invocation: prepared.invocation,
    }) else {
        panic!("invoke")
    };
    let mut first = Some(*receipt);
    let mut started_timeout = false;
    for mode in [
        "fallback",
        "direct4",
        "direct6",
        "wildcard",
        "missing-fallback",
        "cancel",
        "descendant",
        "timeout",
        "restart",
    ] {
        if mode == "descendant" && cfg!(target_os = "macos") {
            continue;
        }
        let receipt = first.take().unwrap_or_else(|| f.invoke(mode).0);
        let deadline = Instant::now() + Duration::from_secs(3);
        let observed = if mode == "timeout" {
            // A terminal timeout may precede observation. Its receipt must
            // establish whether any process or socket was actually started.
            f.terminal(&receipt.job_id)
        } else {
            loop {
                let r = f.job(&receipt.job_id);
                assert!(!r.state.terminal(), "listener did not become ready: {r:?}");
                if r.listener_handoff.is_some() && r.output_bytes > 0 {
                    break r;
                }
                assert!(Instant::now() < deadline, "listener handoff missing: {r:?}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        if mode == "timeout" && observed.listener_handoff.is_none() {
            assert_eq!(observed.state, JobState::Failed, "{observed:?}");
            assert!(
                observed.native.is_none() && observed.process.is_none(),
                "{observed:?}"
            );
            assert_eq!(observed.output_bytes, 0, "{observed:?}");
            assert!(
                observed.updated_at >= observed.deadline
                    && observed.detail.contains("deadline expired before start"),
                "{observed:?}"
            );
            eprintln!(
                "timeout: valid expiry before native launch; started-service proof is missing: {observed:?}"
            );
            // Still exercise the remaining lifecycle/refusal rows. This legal
            // expiry does not count as a started-service timeout pass below.
            continue;
        }
        let observation = observed.listener_handoff.as_ref().unwrap();
        assert_eq!(observation.status, EndpointStatus::BoundForHandoff);
        assert!(
            observation.reservation
                && observation.application_ready.is_none()
                && observation.reachable_audience.is_none()
        );
        let bound = observation.binding.unwrap();
        assert_ne!(bound.port(), 0);
        assert_ne!(bound.port(), first_port);
        if mode != "timeout" {
            assert!(
                TcpListener::bind(bound).is_err(),
                "handoff released before service use"
            );
        }
        if mode == "wildcard" {
            assert!(bound.ip().is_unspecified());
        }
        let mut connection = bound;
        if connection.ip().is_unspecified() {
            connection.set_ip(v4);
        }
        if ["cancel", "descendant"].contains(&mode) {
            if mode == "descendant" {
                let mut peer =
                    TcpStream::connect_timeout(&connection, Duration::from_secs(2)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut answer = [0; 7];
                peer.read_exact(&mut answer).unwrap();
                assert_eq!(&answer, b"service");
            }
            assert!(matches!(
                f.call(Action::Cancel {
                    job_id: observed.job_id.clone(),
                    expected_revision: observed.revision
                }),
                Response::Job { .. }
            ));
        } else if mode == "restart" {
            f.restart();
        } else if mode != "timeout" {
            let mut peer = TcpStream::connect_timeout(&connection, Duration::from_secs(2)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut answer = [0; 7];
            peer.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"service");
        }
        let result = if mode == "timeout" {
            observed
        } else {
            f.terminal(&receipt.job_id)
        };
        assert_eq!(
            result.state,
            match mode {
                "cancel" | "descendant" => JobState::Cancelled,
                "timeout" => JobState::Failed,
                "restart" => JobState::Uncertain,
                _ => JobState::Completed,
            },
            "{result:?}"
        );
        if mode == "restart" {
            #[cfg(target_os = "macos")]
            {
                // Only the fixture alarm guarantees eventual exit here.
                assert!(!result.detail.contains("observed quiescence"));
                assert!(TcpListener::bind(bound).is_err());
                std::thread::sleep(Duration::from_secs(5));
                f.restart();
                assert!(
                    f.job(&receipt.job_id)
                        .detail
                        .contains("observed quiescence")
                );
            }
        } else {
            assert!(result.native.as_ref().unwrap().processes_stopped);
        }
        if mode == "timeout" {
            assert_eq!(
                result.native.as_ref().unwrap().termination_reason,
                "timeout"
            );
            let Response::Output { data_base64, .. } = f.call(Action::Output {
                job_id: receipt.job_id.clone(),
                offset: 0,
                max_bytes: 4096,
            }) else {
                panic!("retained timeout output")
            };
            assert_eq!(
                STANDARD.decode(data_base64).unwrap(),
                b"application ready to accept on inherited listener\n"
            );
            started_timeout = true;
        }
        assert_eq!(
            f.job(&receipt.job_id)
                .listener_handoff
                .as_ref()
                .unwrap()
                .binding,
            Some(bound)
        );
        assert_eq!(
            fs::read(work.join("result")).unwrap(),
            b"service started with inherited listener\n"
        );
        let _released = TcpListener::bind(bound).unwrap();
        eprintln!(
            "{mode}: kernel-selected endpoint {bound}; independent service/cleanup observation; historical binding retained"
        );
    }
    for (mode, status) in [
        ("missing-only", EndpointStatus::Unavailable),
        ("collision-only", EndpointStatus::Conflict),
    ] {
        let (receipt, _) = f.invoke(mode);
        let result = f.terminal(&receipt.job_id);
        assert_eq!(result.state, JobState::Failed, "{result:?}");
        assert!(result.native.as_ref().unwrap().processes_stopped);
        assert_eq!(result.listener_handoff.unwrap().status, status);
    }
    assert_eq!(occupied.local_addr().unwrap().port(), first_port);
    // Changing the handoff contract without both current scope pins cannot
    // observe or bind the newly selected endpoint.
    settings
        .target
        .package
        .operations
        .get_mut("direct4")
        .unwrap()
        .execution
        .network
        .listener_handoff
        .as_mut()
        .unwrap()
        .candidates[0]
        .port = first_port;
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    let invocation = f.invocation("direct4");
    assert!(matches!(
        f.call(Action::Propose { invocation }),
        Response::Refused { .. }
    ));
    fs::write(
        &config,
        serde_json::to_vec(&Configuration {
            target: f.target.clone(),
            ..settings
        })
        .unwrap(),
    )
    .unwrap();
    f.assert_no_side_effects();
    assert!(
        started_timeout,
        "started-service timeout was not established; remaining lifecycle/refusal rows completed"
    );
}
