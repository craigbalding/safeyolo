//! macOS VZ stop CLI/admin preservation test exercising `safeyolo-host-lifecycle`
//! and `safeyolo-admin-api` together above `safeyolo-proxy-runtime`.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use safeyolo_proxy::host_platform::{
    in_config, macos_process_token, remove_stopped_vz_sockets, vm_process_token,
    with_vz_test_identity_fault,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

#[tokio::test]
async fn vz_stop_test_helper() {
    let Some(root) = std::env::var_os("SAFEYOLO_TEST_VZ_STOP_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let control = tokio::net::UnixListener::bind(root.join("data/vm-control/alice.sock")).unwrap();
    let _shell =
        tokio::net::UnixListener::bind(root.join("data/shell-sockets/alice.sock")).unwrap();
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    let mut connections = 0;
    std::fs::write(root.join("helper.ready"), "ready").unwrap();
    loop {
        tokio::select! {
            _ = terminate.recv() => {
                let signals = root.join("signals");
                let count = std::fs::read_to_string(&signals).unwrap_or_default().parse::<u32>().unwrap_or(0);
                std::fs::write(signals, (count + 1).to_string()).unwrap();
                if std::env::var_os("SAFEYOLO_TEST_VZ_STOP_FAULT").is_none() {
                    break;
                }
                // The process and sockets stay live while executable
                // inspection fails. This is not positive process absence.
                match std::env::var("SAFEYOLO_TEST_VZ_STOP_FAULT").unwrap().as_str() {
                    "executable" => std::fs::remove_file(root.join("bin/safeyolo-vm")).unwrap(),
                    fault @ ("unavailable" | "conflict") => std::fs::write(root.join("identity-fault"), fault).unwrap(),
                    "ignore" => {},
                    _ => panic!("invalid VZ test helper fault"),
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(10)) => {
                if root.join("helper.exit").exists() {
                    break;
                }
            }
            accepted = control.accept() => {
                let (mut socket, _) = accepted.unwrap();
                connections += 1;
                std::fs::write(root.join("connections"), connections.to_string()).unwrap();
                let mut request = [0; 4096];
                if socket.read(&mut request).await.unwrap() != 0 {
                    let response = serde_json::json!({"schema_version":1,"ok":true,"instance":"owned-test","agent":"alice","pid":std::process::id()});
                    let _ = socket.write_all(format!("{response}\n").as_bytes()).await;
                }
            }
        }
    }
}

async fn spawn_vz_stop_test_helper(root: &Path, fault: Option<&str>) -> Child {
    for directory in [
        "bin",
        "agents/alice",
        "data/vm-control",
        "data/shell-sockets",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let executable = root.join("bin/safeyolo-vm");
    std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &executable).unwrap();
    let mut command = Command::new(&executable);
    command
        .args([
            "--exact",
            "vz_stop_tests::vz_stop_test_helper",
            "--nocapture",
            "--",
            "--control-socket",
        ])
        .arg(root.join("data/vm-control/alice.sock"))
        .arg("fake-secret-argv-canary")
        .arg("--config")
        .arg(root.join("config.toml"))
        .env("SAFEYOLO_TEST_VZ_STOP_ROOT", root)
        .env("SAFEYOLO_TEST_VZ_SECRET", "fake-secret-environment-canary")
        .env_remove("SAFEYOLO_TEST_VZ_STOP_FAULT")
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(fault) = fault {
        command.env("SAFEYOLO_TEST_VZ_STOP_FAULT", fault);
    }
    let mut child = command.spawn().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !root.join("helper.ready").exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "helper exited before ready"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let pid = child.id().unwrap() as i32;
    std::fs::write(root.join("agents/alice/vm.pid"), pid.to_string()).unwrap();
    std::fs::write(
        root.join("agents/alice/vm.token"),
        macos_process_token(i64::from(pid)).unwrap(),
    )
    .unwrap();
    child
}

#[tokio::test]
async fn vz_stop_cli_and_admin_preserve_uncertain_runtime_and_handles() {
    for caller in ["cli", "admin"] {
        for fault in ["unavailable", "conflict"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let config_path = root.as_path().join("config.toml");
            std::fs::write(&config_path, "admin_port = 0\n").unwrap();
            in_config(
                config_path.clone(),
                Box::pin(async {
                    let mut child = spawn_vz_stop_test_helper(root.as_path(), Some(fault)).await;
                    let pid = child.id().unwrap() as i32;
                    let birth = vm_process_token("alice", pid).unwrap();
                    let id = "ag-0123456789abcdef0123456789abcdef";
                    std::fs::write(
                        root.as_path().join("policy.toml"),
                        format!("[agents.alice]\nagent_id = '{id}'\n"),
                    )
                    .unwrap();
                    std::fs::create_dir_all(root.as_path().join("agents/alice/config-share"))
                        .unwrap();
                    std::fs::write(
                        root.as_path()
                            .join("agents/alice/config-share/host-launch-context.json"),
                        r#"{"generation":"0123456789abcdef0123456789abcdef"}"#,
                    )
                    .unwrap();
                    safeyolo_proxy::host_runs::save(
                        "alice",
                        &serde_json::json!({
                            "state": "running",
                            "run_id": "0123456789abcdef0123456789abcdef",
                            "backend_pid": pid,
                            "backend_token": birth,
                            "helper_instance": "owned-test"
                        }),
                    )
                    .unwrap();
                    let saved = [
                        "agents/alice/vm.pid",
                        "agents/alice/vm.token",
                        "agents/alice/runtime.json",
                    ]
                    .map(|path| (path, std::fs::read(root.as_path().join(path)).unwrap()));
                    let sockets = [
                        "data/vm-control/alice.sock",
                        "data/shell-sockets/alice.sock",
                    ]
                    .map(|path| {
                        (
                            path,
                            std::fs::metadata(root.as_path().join(path)).unwrap().ino(),
                        )
                    });
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    std::fs::write(
                        root.as_path().join("data/ready.json"),
                        format!(
                            r#"{{"admin_port":{}}}"#,
                            listener.local_addr().unwrap().port()
                        ),
                    )
                    .unwrap();
                    std::fs::write(root.as_path().join("data/admin_token"), "owned-test-token")
                        .unwrap();
                    // Give the live test process the ordinary proxy identity so
                    // agent stop takes the CLI -> authenticated Admin route.
                    std::os::unix::fs::symlink(
                        std::env::current_exe().unwrap(),
                        root.as_path().join("bin/safeyolo-proxy"),
                    )
                    .unwrap();
                    safeyolo_proxy::guest_commands::write_json(
                        &root.as_path().join("data/proxy-process.json"),
                        &serde_json::json!({"pid": pid, "token": birth}),
                    )
                    .unwrap();
                    assert!(safeyolo_proxy::host_commands::proxy_live());
                    with_vz_test_identity_fault(
                        pid,
                        root.as_path().join("identity-fault"),
                        Box::pin(async {
                            let config = safeyolo_proxy::native_config::read(&config_path).unwrap();
                            let host = safeyolo_proxy::command_centre::Host::from_config(&config)
                                .unwrap()
                                .unwrap();
                            let tasks = safeyolo_proxy::tasks::Registry::default();
                            let serve = Box::pin(async {
                                let (socket, _) = tokio::time::timeout(
                                    std::time::Duration::from_secs(3),
                                    listener.accept(),
                                )
                                .await
                                .expect("stop did not reach Admin")
                                .unwrap();
                                hyper::server::conn::http1::Builder::new()
                                    .serve_connection(
                                        hyper_util::rt::TokioIo::new(socket),
                                        hyper::service::service_fn(|request| async {
                                            let response =
                                                Box::pin(safeyolo_admin_api::respond_with_context(
                                                    request,
                                                    "owned-test-token",
                                                    safeyolo_admin_api::OperatorContext {
                                                        tasks: &tasks,
                                                        policy: None,
                                                        circuits: None,
                                                        stats: None,
                                                        view: None,
                                                        policy_path: None,
                                                        instance_id: None,
                                                        command_centre: Some(&host),
                                                        operator_modes: None,
                                                        agent_activity: None,
                                                        listeners: &[],
                                                        audit: None,
                                                        client_ip: None,
                                                        passthrough: None,
                                                        service_audit: None,
                                                        task_state: None,
                                                        shutdown: None,
                                                    },
                                                ))
                                                .await
                                                .unwrap();
                                            assert_eq!(
                                                response.status(),
                                                hyper::StatusCode::INTERNAL_SERVER_ERROR
                                            );
                                            Ok::<_, std::convert::Infallible>(
                                                response.into_response(),
                                            )
                                        }),
                                    )
                                    .await
                                    .unwrap();
                            });
                            let request = Box::pin(async {
                                if caller == "cli" {
                                    Box::pin(safeyolo_host_lifecycle::host_commands::run(
                                        config_path.clone(),
                                        &["agent".into(), "stop".into(), "alice".into()],
                                    ))
                                    .await
                                    .unwrap_err()
                                    .to_string()
                                } else {
                                    Box::pin(safeyolo_proxy::native_client::admin(
                                        &config_path,
                                        &format!("/admin/agents/{id}/stop"),
                                        hyper::Method::POST,
                                        serde_json::Value::Null,
                                        std::time::Duration::from_secs(20),
                                    ))
                                    .await
                                    .unwrap_err()
                                    .to_string()
                                }
                            });
                            let (error, ()) =
                                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                                    tokio::join!(request, serve)
                                })
                                .await
                                .unwrap();
                            assert!(error.contains("API 500"), "{caller}/{fault}: {error}");
                            assert!(
                                error
                                    .contains("VZ helper absence is unconfirmed; refusing SIGKILL"),
                                "{caller}/{fault}: {error}"
                            );
                            assert!(
                                error.contains(if fault == "unavailable" {
                                    "stage=proc_pidinfo return=0"
                                } else {
                                    "stage=birth_mismatch"
                                }),
                                "{error}"
                            );
                            assert!(child.try_wait().unwrap().is_none());
                            assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
                            assert_eq!(
                                std::fs::read_to_string(root.as_path().join("signals")).unwrap(),
                                "1"
                            );
                            for (path, bytes) in saved {
                                assert_eq!(
                                    std::fs::read(root.as_path().join(path)).unwrap(),
                                    bytes,
                                    "{path}"
                                );
                            }
                            for (path, inode) in sockets {
                                assert_eq!(
                                    std::fs::metadata(root.as_path().join(path)).unwrap().ino(),
                                    inode,
                                    "{path}"
                                );
                                assert!(
                                    std::os::unix::net::UnixStream::connect(
                                        root.as_path().join(path)
                                    )
                                    .is_ok(),
                                    "{path}"
                                );
                            }
                            let guard = remove_stopped_vz_sockets("alice").unwrap_err().to_string();
                            assert!(guard.contains("live listener"), "{guard}");
                            assert!(guard.contains(&format!("peer_pid={pid}")), "{guard}");
                            child.kill().await.unwrap();
                        }),
                    )
                    .await;
                }),
            )
            .await;
        }
    }
}
