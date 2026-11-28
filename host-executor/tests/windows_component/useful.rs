//! Real account/Job execution and the existing authorised inspection operation.
use super::*;
use std::net::{TcpListener, TcpStream};

fn inspection(root: &Path, identity: &ExecutionIdentity, path: &Path, limit: u32) -> Operation {
    operation(
        executor(),
        vec![
            "inspect".into(),
            "--root".into(),
            path.to_str().unwrap().into(),
            "--kind".into(),
            "content".into(),
            "--limit".into(),
            limit.to_string(),
        ],
        identity,
        root,
    )
}

fn job_output(fixture: &mut Fixture, id: &str) -> Vec<u8> {
    let response = fixture.call(Action::Output {
        job_id: id.into(),
        offset: 0,
        max_bytes: 4096,
    });
    let Response::Output { data_base64, .. } = response else {
        panic!("retained output refused: {response:?}");
    };
    STANDARD.decode(data_base64).unwrap()
}

fn inspect(fixture: &mut Fixture, name: &str, expected: &[u8], complete: bool) {
    let (job, _) = fixture.invoke(name);
    let result = fixture.terminal(&job.job_id);
    let bytes = job_output(fixture, &job.job_id);
    println!("inspection {name}: {}", String::from_utf8_lossy(&bytes));
    assert_eq!(result.state, JobState::Completed);
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["complete"], complete);
    assert_eq!(value["status"], if complete { "ok" } else { "partial" });
    assert_eq!(
        STANDARD
            .decode(value["data"]["bytes"].as_str().unwrap())
            .unwrap(),
        expected
    );
}

fn wait_file(path: &Path) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(bytes) = fs::read(path)
            && !bytes.is_empty()
        {
            return bytes;
        }
        assert!(
            Instant::now() < deadline,
            "workload did not publish {path:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn connected_work(root: PathBuf, attempt: &str, full_root: &Path) -> (Fixture, Receipt, Vec<u8>) {
    let configuration = load(&root);
    let NativeRuntime::Windows(runtime) = configuration.native;
    let identity = configuration.target.package.operations["observe"]
        .execution
        .identity
        .clone();
    let outbound = TcpListener::bind("127.0.0.1:0").unwrap();
    outbound.set_nonblocking(true).unwrap();
    let port = outbound.local_addr().unwrap().port();
    let mut operations = BTreeMap::new();
    for mode in ["work", "failure", "cancel", "full"] {
        let mut op = operation(
            probe_path(&root),
            vec![
                "--probe".into(),
                format!("useful-{mode}"),
                root.to_str().unwrap().into(),
                identity.principal.clone(),
                if mode == "full" {
                    full_root.to_str().unwrap().into()
                } else {
                    port.to_string()
                },
            ],
            &identity,
            &root,
        );
        if mode == "work" {
            op.execution.network.destinations.push(NetworkDestination {
                host: "127.0.0.1".into(),
                port,
                transport: NetworkTransport::Tcp,
            });
            op.execution.network.listeners.push(NetworkListener {
                address: "127.0.0.1".parse().unwrap(),
                port: 0,
                transport: NetworkTransport::Tcp,
            });
        }
        operations.insert(mode.into(), op);
    }
    let file = root.join("work/result.bin");
    for (name, path, limit) in [
        ("read-result", file.clone(), 4096),
        ("read-prefix", file.clone(), 3),
        ("read-full", full_root.join("partial.bin"), 3),
        ("read-missing", root.join("work/absent.bin"), 4096),
    ] {
        operations.insert(name.into(), inspection(&root, &identity, &path, limit));
    }
    let key = Ed25519KeyPair::from_seed_unchecked(&[58; 32]).unwrap();
    let target =
        super::super::common::target(format!("windows-useful1704-{attempt}"), operations, &key);
    save_target(&root, &runtime.credential, target);
    let mut fixture = Fixture::new(root.clone(), false);
    fixture.phase = format!("useful-{attempt}");
    assert!(matches!(
        fixture.call(Action::Discover),
        Response::Discovery { .. }
    ));
    let (job, _) = fixture.invoke("work");
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut connection = loop {
        match outbound.accept() {
            Ok((connection, _)) => break connection,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "no outbound request");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("outbound observer: {e}"),
        }
    };
    connection
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request = [0; 8];
    connection.read_exact(&mut request).unwrap();
    assert_eq!(&request, b"outbound");
    connection.write_all(b"ack").unwrap();
    let endpoint: serde_json::Value =
        serde_json::from_slice(&wait_file(&root.join("work/listener.json"))).unwrap();
    println!("actual endpoint {endpoint}");
    let processes = observe_job_processes(&fixture, &job);
    let mut client = TcpStream::connect(endpoint["address"].as_str().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(b"request").unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"served\n");
    let result = fixture.terminal(&job.job_id);
    let output = job_output(&mut fixture, &job.job_id);
    println!("useful output {}", String::from_utf8_lossy(&output));
    assert_eq!(result.state, JobState::Completed);
    assert_eq!(result.native.as_ref().unwrap().exit_code, Some(0));
    assert!(String::from_utf8_lossy(&output).contains("child-completed"));
    assert!(String::from_utf8_lossy(&output).contains("stderr-retained"));
    for process in processes {
        assert_eq!(
            unsafe { WaitForSingleObject(process.0, 5000) },
            WAIT_OBJECT_0
        );
    }
    (fixture, job, output)
}

pub(super) fn run(root: PathBuf, attempt: &str, retained: Option<&str>) {
    let full_root = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_EXECUTOR_FULL_ROOT")
            .expect("select an owned bounded test volume, not the shared system volume"),
    );
    assert!(full_root.is_absolute());
    let (mut fixture, job, output) = if let Some(id) = retained {
        let mut fixture = Fixture::new(root.clone(), false);
        fixture.phase = format!("useful-resume-{attempt}");
        let receipt = fixture.job(id);
        assert_eq!(receipt.prepared.invocation.operation_id, "work");
        assert_eq!(receipt.state, JobState::Completed);
        assert_eq!(receipt.native.as_ref().unwrap().exit_code, Some(0));
        let oversized = fixture.call(Action::Output {
            job_id: id.into(),
            offset: 0,
            max_bytes: 65536,
        });
        println!("retained oversized output: {oversized:?}");
        assert!(matches!(oversized, Response::Refused { .. }));
        let output = job_output(&mut fixture, id);
        println!(
            "resuming original job {id}, retained output {}",
            String::from_utf8_lossy(&output)
        );
        (fixture, receipt, output)
    } else {
        connected_work(root.clone(), attempt, &full_root)
    };
    // A resumed run may already have partial-file effects from the later cases.
    // Keep the initial successful-file checks on the fresh useful-work path.
    if retained.is_none() {
        inspect(&mut fixture, "read-result", b"created\nmodified\n", true);
        inspect(&mut fixture, "read-prefix", b"cre", false);
        restart(&mut fixture);
        assert_eq!(job_output(&mut fixture, &job.job_id), output);
        inspect(&mut fixture, "read-result", b"created\nmodified\n", true);
    }

    for mode in ["failure", "cancel"] {
        let marker = root.join("work/partial-ready");
        if marker.exists() {
            fs::remove_file(&marker).unwrap();
        }
        let (job, _) = fixture.invoke(mode);
        let ready = wait_file(&marker);
        let processes = if mode == "cancel" {
            let running = started_job(&mut fixture, &job.job_id);
            let handles = observe_job_processes(&fixture, &job);
            let child: u32 = std::str::from_utf8(&ready).unwrap().parse().unwrap();
            assert!(
                handles
                    .iter()
                    .any(|handle| unsafe { GetProcessId(handle.0) } == child),
                "observe the actual waiting child in the Job before cancellation"
            );
            fixture.call(Action::Cancel {
                job_id: job.job_id.clone(),
                expected_revision: running.revision,
            });
            handles
        } else {
            Vec::new()
        };
        let result = fixture.terminal(&job.job_id);
        assert_eq!(
            result.state,
            if mode == "cancel" {
                JobState::Cancelled
            } else {
                JobState::Failed
            }
        );
        assert!(result.native.as_ref().unwrap().processes_stopped);
        if mode == "failure" {
            assert_eq!(result.native.as_ref().unwrap().exit_code, Some(23));
        }
        for process in processes {
            assert_eq!(
                unsafe { WaitForSingleObject(process.0, 5000) },
                WAIT_OBJECT_0
            );
        }
        let stream = job_output(&mut fixture, &job.job_id);
        assert!(String::from_utf8_lossy(&stream).contains("partial-written"));
        inspect(&mut fixture, "read-result", b"partial\n", true);
        restart(&mut fixture);
        assert_eq!(job_output(&mut fixture, &job.job_id), stream);
        inspect(&mut fixture, "read-result", b"partial\n", true);
    }

    storage_checks(&mut fixture, &full_root);
}

pub(super) fn storage(root: PathBuf, attempt: &str) {
    let full_root = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_EXECUTOR_FULL_ROOT")
            .expect("select the existing owned bounded test volume"),
    );
    let mut fixture = Fixture::new(root, false);
    fixture.phase = format!("useful-storage-{attempt}");
    storage_checks(&mut fixture, &full_root);
}

fn storage_checks(fixture: &mut Fixture, full_root: &Path) {
    let root = fixture.root.clone();
    let file = root.join("work/result.bin");
    let (job, _) = fixture.invoke("full");
    let result = fixture.terminal(&job.job_id);
    let stream = job_output(fixture, &job.job_id);
    println!(
        "bounded-volume failure {}",
        String::from_utf8_lossy(&stream)
    );
    assert_eq!(result.state, JobState::Failed);
    assert_eq!(result.native.as_ref().unwrap().exit_code, Some(25));
    let error: serde_json::Value = serde_json::from_slice(&stream).unwrap();
    assert_eq!(error["disk_full"], true);
    assert!(error["partial_bytes"].as_u64().unwrap() > 0);
    inspect(fixture, "read-full", b"xxx", false);
    restart(fixture);
    inspect(fixture, "read-full", b"xxx", false);
    let (missing, _) = fixture.invoke("read-missing");
    assert_eq!(fixture.terminal(&missing.job_id).state, JobState::Failed);
    assert!(!job_output(fixture, &missing.job_id).is_empty());

    let original = fs::read(config_path(&root)).unwrap();
    let read = fixture.signed(Action::Output {
        job_id: job.job_id.clone(),
        offset: 0,
        max_bytes: 4096,
    });
    let operation = &fixture.target.package.operations["read-result"];
    let invocation = Invocation {
        operation_id: "read-result".into(),
        resource_id: "fixture".into(),
        operation_sha256: fixture
            .target
            .package
            .operation_sha256("read-result")
            .unwrap(),
        implementation_sha256: operation.implementation_sha256(),
        arguments: BTreeMap::new(),
        expected_assessment_sha256: None,
    };
    let Response::Proposal { prepared, .. } = fixture.call(Action::Propose { invocation }) else {
        panic!("inspection preparation failed before expiry");
    };
    let invocation = fixture.signed(Action::Invoke {
        invocation: prepared.invocation,
    });
    let mut expired = load(&root);
    expired
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .get_mut("grant")
        .unwrap()
        .expires_at = now();
    fs::write(config_path(&root), serde_json::to_vec(&expired).unwrap()).unwrap();
    assert!(
        matches!(fixture.bytes(Verb::Output, &read), Response::Refused { refusal } if refusal.code == RefusalCode::Expired)
    );
    assert!(
        matches!(fixture.bytes(Verb::Invoke, &invocation), Response::Refused { refusal } if refusal.code == RefusalCode::Expired)
    );
    assert_eq!(fs::read(&file).unwrap(), b"partial\n");
    assert!(fs::metadata(full_root.join("partial.bin")).unwrap().len() > 0);
    fs::write(config_path(&root), original).unwrap();
    assert_eq!(job_output(fixture, &job.job_id), stream);
    inspect(fixture, "read-result", b"partial\n", true);
    println!("Windows bounded-volume disk-full, retained inspection and expiry checks passed");
}

pub(super) fn probe(args: &[String]) {
    let root = Path::new(&args[1]);
    let file = root.join("work/result.bin");
    match args[0].as_str() {
        "useful-child" => {
            assert!(
                OpenOptions::new()
                    .write(true)
                    .open(root.join("control/target.json"))
                    .is_err()
            );
            let temporary = root.join("work/staged.bin");
            fs::write(&temporary, b"created\n").unwrap();
            fs::rename(&temporary, &file).unwrap();
            OpenOptions::new()
                .append(true)
                .open(&file)
                .unwrap()
                .write_all(b"modified\n")
                .unwrap();
            fs::write(&temporary, b"disposable").unwrap();
            fs::remove_file(&temporary).unwrap();
            println!("child-completed {}", std::process::id());
        }
        "useful-child-wait" => {
            fs::write(
                root.join("work/partial-ready"),
                std::process::id().to_string(),
            )
            .unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
        "useful-work" => {
            let child = Process::new(std::env::current_exe().unwrap())
                .args(["--probe", "useful-child", &args[1], &args[2]])
                .status()
                .unwrap();
            assert!(child.success());
            let mut outbound =
                TcpStream::connect(("127.0.0.1", args[3].parse::<u16>().unwrap())).unwrap();
            outbound
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            outbound.write_all(b"outbound").unwrap();
            let mut ack = [0; 3];
            outbound.read_exact(&mut ack).unwrap();
            assert_eq!(&ack, b"ack");
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = serde_json::json!({"pid":std::process::id(),"address":listener.local_addr().unwrap().to_string()});
            let temporary = root.join("work/listener.tmp");
            fs::write(&temporary, endpoint.to_string()).unwrap();
            fs::rename(temporary, root.join("work/listener.json")).unwrap();
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = [0; 7];
            client.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"request");
            client.write_all(b"served\n").unwrap();
            eprintln!("stderr-retained");
        }
        "useful-failure" | "useful-cancel" => {
            fs::write(&file, b"partial\n").unwrap();
            println!("partial-written");
            std::io::stdout().flush().unwrap();
            if args[0] == "useful-failure" {
                fs::write(root.join("work/partial-ready"), b"failure").unwrap();
                std::process::exit(23);
            }
            let mut child = Process::new(std::env::current_exe().unwrap())
                .args(["--probe", "useful-child-wait", &args[1], &args[2]])
                .spawn()
                .unwrap();
            child.wait().unwrap();
        }
        "useful-full" => {
            let path = Path::new(&args[3]).join("partial.bin");
            let mut file = fs::File::create(&path).unwrap();
            for _ in 0..8192 {
                if let Err(error) = file.write_all(&[b'x'; 4096]) {
                    let full = matches!(error.raw_os_error(), Some(39 | 112));
                    println!(
                        "{}",
                        serde_json::json!({"disk_full":full,"os_error":error.raw_os_error(),"partial_bytes":file.metadata().unwrap().len(),"path":path})
                    );
                    std::io::stdout().flush().unwrap();
                    std::process::exit(if full { 25 } else { 26 });
                }
            }
            panic!("bounded fixture did not reach disk-full within 32 MiB");
        }
        _ => panic!("unknown useful-work probe"),
    }
}
