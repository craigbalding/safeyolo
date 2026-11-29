//! Observe the selected broker's effects independently of its helper receipt.
use super::*;
use serde_json::{Value, json};

fn invoke(f: &mut Fixture, grant: &str, operation: &str) -> Receipt {
    let mut invocation = f.invocation(operation);
    invocation.resource_id = "backend:a".into();
    let response = f.call_with_grant(grant, Action::Propose { invocation });
    let Response::Proposal { prepared, .. } = response else {
        panic!("{operation}: {response:?}")
    };
    let response = f.call_with_grant(
        grant,
        Action::Invoke {
            invocation: prepared.invocation,
        },
    );
    let Response::Job { receipt } = response else {
        panic!("{operation}: {response:?}")
    };
    *receipt
}

fn save(f: &Fixture) {
    let path = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    settings.target = f.target.clone();
    f.target.validate().unwrap();
    fs::write(path, serde_json::to_vec(&settings).unwrap()).unwrap();
}

fn prepare(f: &mut Fixture, work: &Path, port: u16) {
    let mut backend = f.target.package.operations["observe"].clone();
    backend.execution.argv = [
        "echo-backend".into(),
        work.display().to_string(),
        port.to_string(),
    ]
    .into_iter()
    .map(|value| Word::Literal { value })
    .collect();
    backend.execution.filesystem.write = vec![work.display().to_string()];
    backend.execution.network.listeners = vec![NetworkListener {
        transport: NetworkTransport::Tcp,
        address: "127.0.0.1".parse().unwrap(),
        port,
    }];
    backend.execution.resources.timeout_seconds = 30;
    backend.execution.broader.insert(BroaderBound::NetworkIpc);
    if cfg!(target_os = "macos") {
        backend.execution.resources.processes = 2;
        backend.execution.broader.insert(BroaderBound::Processes);
    }
    let mut operations = f.target.package.operations.clone();
    operations.insert("backend".into(), backend);
    operations.retain(|id, _| {
        ["backend", "service-start", "service-stop", "service-status"].contains(&id.as_str())
    });
    for (id, effect, persistent) in [
        ("service-start", "forwarding", true),
        ("backend", "listen_backend", false),
    ] {
        let op = operations
            .get_mut(id)
            .expect("prepare the owned user service");
        op.resources = ["backend:a".into()].into();
        op.effects = serde_json::from_value(json!({effect:{
            "description":if persistent {"The owned loopback relay forwards to the selected backend."} else {"The selected backend accepts requests."},
            "persists_after_access":persistent,"evidence":["fixture"]
        }})).unwrap();
        op.semantics = Some(serde_json::from_value(json!({
            "resources":{"backend":{"target":{"kind":"target"},"id":{"kind":"resource","aliases":{}}}},
            "effects":[{"effect":effect,"resource":"backend","when":{"kind":"always"},"evidence":["fixture"]}],
            "prerequisites":[],"limitations":["This finite fixture has no application authentication or TLS. Only local loopback reach is observed; external audience reach remains unknown."],"evidence":["fixture"]
        })).unwrap());
    }
    for id in ["service-status", "service-stop"] {
        let op = operations.get_mut(id).unwrap();
        op.resources = ["backend:a".into()].into();
        op.semantics = Some(serde_json::from_value(json!({
            "resources":{"backend":{"target":{"kind":"target"},"id":{"kind":"resource","aliases":{}}}},
            "effects":[],"prerequisites":[],
            "limitations":["The literal status or stop client does not start forwarding. Manager acknowledgement does not establish application readiness or external reach."],
            "evidence":["fixture"]
        })).unwrap());
    }
    // Linux's prepared Type=notify unit deliberately withholds READY. The
    // downstream socket can be observed while systemctl is still waiting.
    if cfg!(target_os = "linux") {
        operations
            .get_mut("service-start")
            .unwrap()
            .execution
            .resources
            .timeout_seconds = 3;
    }
    f.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target.package.semantics = Some(serde_json::from_value(json!({
        "sources":{"fixture":{"location":"native_fixture.c echo-backend/forward-service and independent host socket/service observations","version":"1"}},
        "resources":{"backend":{"description":"Concrete target and backend identity","identity":["target","id"]}},
        "rules":{"published_backend":{"when":{"kind":"all_effects_same_scope","resource":"backend","effects":["forwarding","listen_backend"]},
            "prerequisites":[],"consequence":"The known relay can forward requests to the selected backend.",
            "explanation":"Compose observed retained forwarding with current or standing backend authority on the same target and resource.",
            "evidence":["fixture"],"gaps":["Loopback wire observations do not establish external reach, firewall/NAT controls, VPN protection, authentication or TLS."]}},
        "alternatives":{},"gaps":[]
    })).unwrap());
    for (id, scope) in &mut f.target.ceiling {
        scope.budgets.timeout_seconds = f.target.package.operations[id]
            .execution
            .resources
            .timeout_seconds;
    }
    let grants = &mut f.target.issuers.get_mut("issuer").unwrap().authority.grants;
    grants.get_mut("grant").unwrap().operations = f.target.ceiling.clone();
    let mut forwarder = grants["grant"].clone();
    forwarder.operations.retain(|id, _| id == "service-start");
    grants.insert("forwarder".into(), forwarder);
    grants
        .get_mut("grant")
        .unwrap()
        .operations
        .retain(|id, _| !["service-start", "service-restart"].contains(&id.as_str()));
    save(f);
}

fn address(path: &Path) -> std::net::SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(address) = text.trim().parse() {
                return address;
            }
        }
        assert!(
            Instant::now() < deadline,
            "missing native binding at {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn forwarded(frontend: std::net::SocketAddr) {
    let mut client = TcpStream::connect_timeout(&frontend, Duration::from_secs(2)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.write_all(b"request").unwrap();
    let mut response = [0; 7];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"backend");
}

fn assess(f: &Fixture, label: &str, mut target: Target, history: Value, expected: &str) {
    let assessor = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_ASSESSOR_BIN").expect("supply the installed assessor"),
    );
    let settings_path = f.root.join("target.json");
    let mut settings: Configuration =
        serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    if label == "removed-backend-authority" {
        target
            .issuers
            .get_mut("issuer")
            .unwrap()
            .authority
            .grants
            .get_mut("grant")
            .unwrap()
            .operations
            .remove("backend");
    }
    settings.target = target;
    let config = f.root.join(format!("assessment-{label}.json"));
    let effects = f.root.join(format!("history-{label}.json"));
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    fs::write(&effects, serde_json::to_vec(&history).unwrap()).unwrap();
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
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value["effective_authority"]["model"]["rules"]["published_backend"]["status"], expected,
        "{value}"
    );
    assert!(
        !value["current_grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["grant_id"] == "forwarder")
    );
    assert_eq!(hash(&config), before, "assessment grants no authority");
    eprintln!(
        "retained forwarding assessment: case={label} status={expected} input_revision={} assessor_sha256={}",
        value["input_revision"],
        hash(&assessor)
    );
}

#[test]
#[ignore = "requires owned forwarding user service, native fixture and installed assessor; see host-execution-contract"]
fn installed_delegated_lifecycle_and_retained_forwarding() {
    let forwarding = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_FORWARDING_DIR")
            .expect("prepare the owned forwarding fixture directory"),
    );
    let events = if cfg!(target_os = "linux") {
        ["cancel", "deadline", "restart"]
    } else {
        ["cancel", "completed-helper", "restart"]
    };
    for event in events {
        let mut f = fixture(32, 128 * 1024);
        let work = f.root.join("backend");
        fs::create_dir(&work).unwrap();
        let port_probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = port_probe.local_addr().unwrap().port();
        drop(port_probe);
        prepare(&mut f, &work, port);
        let mut backend = invoke(&mut f, "grant", "backend");
        assert_eq!(address(&work.join("backend-address")).port(), port);
        fs::write(forwarding.join("backend"), port.to_string()).unwrap();
        let _ = fs::remove_file(forwarding.join("frontend-address"));
        let started = invoke(&mut f, "forwarder", "service-start");
        let frontend = address(&forwarding.join("frontend-address"));
        assert!(frontend.ip().is_loopback());
        let pid = observe_service(true).unwrap();
        forwarded(frontend);
        if cfg!(target_os = "linux") {
            assert_eq!(
                match f.call_with_grant(
                    "forwarder",
                    Action::Job {
                        job_id: started.job_id.clone()
                    }
                ) {
                    Response::Job { receipt } => receipt.state,
                    response => panic!("{response:?}"),
                },
                JobState::Running,
                "Type=notify must keep the actual helper pending"
            );
        } else {
            assert_eq!(
                f.terminal_with_grant("forwarder", &started.job_id, Duration::from_secs(10))
                    .state,
                JobState::Completed
            );
        }
        match event {
            "cancel" => {
                let Response::Job { receipt } = f.call_with_grant(
                    "forwarder",
                    Action::Job {
                        job_id: started.job_id.clone(),
                    },
                ) else {
                    panic!("service helper read");
                };
                let response = f.call_with_grant(
                    "forwarder",
                    Action::Cancel {
                        job_id: started.job_id.clone(),
                        expected_revision: receipt.revision,
                    },
                );
                if cfg!(target_os = "macos") {
                    assert!(
                        matches!(&response, Response::Refused { refusal } if refusal.code == RefusalCode::Conflict),
                        "a completed helper cannot be cancelled: {response:?}"
                    );
                } else {
                    assert!(matches!(response, Response::Job { .. }), "{response:?}");
                }
            }
            "restart" => f.restart(),
            _ => {}
        }
        let result = f.terminal_with_grant("forwarder", &started.job_id, Duration::from_secs(10));
        if event == "restart" {
            let prior = f.terminal(&backend.job_id);
            assert_eq!(prior.state, JobState::Uncertain);
            if let Some(native) = &prior.native {
                assert!(native.processes_stopped, "{prior:?}");
            }
            assert!(TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_err());
            eprintln!(
                "backend recovery: state={:?}, native_observation={}, old socket absent",
                prior.state,
                prior.native.is_some()
            );
            // Recovery stopped the owned backend. Start a new explicit backend
            // under standing authority; never redispatch the service helper.
            fs::remove_file(work.join("backend-address")).unwrap();
            backend = invoke(&mut f, "grant", "backend");
            address(&work.join("backend-address"));
        }
        if cfg!(target_os = "linux") {
            assert_eq!(
                result.state,
                match event {
                    "cancel" => JobState::Cancelled,
                    "deadline" => JobState::Failed,
                    _ => JobState::Uncertain,
                }
            );
        } else {
            assert_eq!(result.state, JobState::Completed);
        }
        assert_eq!(
            observe_service(true),
            Some(pid),
            "helper lifecycle must not imply rollback or redispatch"
        );
        forwarded(frontend);
        let status = invoke(&mut f, "grant", "service-status");
        let status = f.terminal(&status.job_id);
        assert_eq!(status.state, JobState::Completed);
        assert!(status.native.as_ref().unwrap().processes_stopped);
        assert!(
            status
                .native
                .as_ref()
                .unwrap()
                .dependencies
                .iter()
                .any(|s| s.contains("outside helper-process"))
        );

        let authority = &mut f.target.issuers.get_mut("issuer").unwrap().authority;
        authority.grants.get_mut("forwarder").unwrap().expires_at = now() - 1;
        authority.revision = "forwarder-expired".into();
        save(&f);
        let mut invocation = f.invocation("service-start");
        invocation.resource_id = "backend:a".into();
        assert!(
            matches!(f.call_with_grant("forwarder", Action::Propose { invocation }), Response::Refused { refusal } if refusal.code == RefusalCode::Expired)
        );
        forwarded(frontend);
        let history = json!([{"id":"observed-forwarding","observed_at":format!("unix-seconds:{}", now()),
            "target_id":f.target.target_id,"operation":"service-start",
            "scopes":{"backend":{"target":{"kind":"known","value":f.target.target_id},"id":{"kind":"known","value":"backend:a"}}},
            "effects":["forwarding"],"evidence":[{"location":format!("Owned native service pid={pid}; frontend={frontend}; backend=127.0.0.1:{port}; exact request/response observed after {event} and grant expiry. External reach unknown."),"version":pid.to_string()}]}]);
        if event == "restart" {
            assess(
                &f,
                "without-history",
                f.target.clone(),
                json!([]),
                "non_match",
            );
            assess(
                &f,
                "same-target-resource",
                f.target.clone(),
                history.clone(),
                "match",
            );
            let mut other = history.clone();
            other[0]["scopes"]["backend"]["id"]["value"] = json!("backend:b");
            assess(&f, "other-resource", f.target.clone(), other, "non_match");
            let mut other = history.clone();
            other[0]["target_id"] = json!("another-target");
            other[0]["scopes"]["backend"]["target"]["value"] = json!("another-target");
            assess(&f, "other-target", f.target.clone(), other, "non_match");
            assess(
                &f,
                "removed-backend-authority",
                f.target.clone(),
                history.clone(),
                "non_match",
            );
            // The selected grant lacks backend access; a separate matching
            // standing grant still composes with the retained observation.
            let mut standing = f.target.clone();
            let grants = &mut standing.issuers.get_mut("issuer").unwrap().authority.grants;
            let mut backend_grant = grants["grant"].clone();
            backend_grant.operations.retain(|id, _| id == "backend");
            grants.insert("standing-backend".into(), backend_grant);
            grants
                .get_mut("grant")
                .unwrap()
                .operations
                .remove("backend");
            assess(
                &f,
                "standing-authority",
                standing.clone(),
                history.clone(),
                "match",
            );
            standing
                .issuers
                .get_mut("issuer")
                .unwrap()
                .authority
                .grants
                .get_mut("standing-backend")
                .unwrap()
                .expires_at = now() - 1;
            assess(
                &f,
                "expired-standing-authority",
                standing,
                history,
                "non_match",
            );
        }
        assert_eq!(observe_service(true), Some(pid));
        let stopped = invoke(&mut f, "grant", "service-stop");
        assert_eq!(f.terminal(&stopped.job_id).state, JobState::Completed);
        assert_eq!(observe_service(false), None);
        assert!(TcpStream::connect_timeout(&frontend, Duration::from_millis(200)).is_err());
        let current = f.job(&backend.job_id);
        let response = f.call(Action::Cancel {
            job_id: backend.job_id.clone(),
            expected_revision: current.revision,
        });
        assert!(matches!(response, Response::Job { .. }), "{response:?}");
        f.terminal(&backend.job_id);
        f.assert_no_side_effects();
        eprintln!(
            "delegated {event}: helper={:?}; same downstream pid={pid} and real forwarding survive; expired start refused; separately authorised stop removes the listener",
            result.state
        );
    }
}
