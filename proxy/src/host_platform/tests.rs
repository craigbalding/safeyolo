use super::*;
use std::ffi::OsStr;

#[cfg(target_os = "macos")]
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
                    use tokio::io::AsyncWriteExt;
                    let response = serde_json::json!({"schema_version":1,"ok":true,"instance":"owned-test","agent":"alice","pid":std::process::id()});
                    let _ = socket.write_all(format!("{response}\n").as_bytes()).await;
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
async fn spawn_vz_stop_test_helper(root: &std::path::Path, fault: Option<&str>) -> Child {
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
            "host_platform::tests::vz_stop_test_helper",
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

#[cfg(target_os = "macos")]
#[tokio::test]
async fn vz_stop_failure_reports_first_identity_loss_and_listener_peer() {
    let temp = tempfile::tempdir().unwrap();
    in_config(temp.path().join("config.toml"), async {
        let mut child = spawn_vz_stop_test_helper(temp.path(), Some("executable")).await;
        let pid = child.id().unwrap() as i32;
        let birth = vm_process_token("alice", pid).unwrap();
        let error = stop_sandbox("alice").await.unwrap_err().to_string();
        assert!(child.try_wait().unwrap().is_none());
        for path in ["agents/alice/vm.pid", "agents/alice/vm.token"] {
            assert!(temp.path().join(path).exists(), "{path}");
        }
        assert!(
            error.contains("absence is unconfirmed; refusing SIGKILL"),
            "{error}"
        );
        let guard_error = remove_stopped_vz_sockets("alice").unwrap_err().to_string();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while std::fs::read_to_string(temp.path().join("connections")).unwrap() != "2" {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        // Cleanup the owned helper before testing the captured operands.
        child.kill().await.unwrap();
        assert!(error.contains("VZ stop invocation="), "{error}");
        assert!(!error.contains("fake-secret"), "{error}");
        assert!(
            error.contains(&format!("root={}", vz_diagnostic_path(temp.path()))),
            "{error}"
        );
        assert!(
            error.contains(&format!("expected_birth={birth}")),
            "{error}"
        );
        assert!(
            error.contains("first_wait_mismatch=stage=expected_executable_canonicalize"),
            "{error}"
        );
        assert!(error.contains("errno=Some(2)"), "{error}");
        assert!(
            error.contains("process_absent=false kill_zero_return=0 errno=None"),
            "{error}"
        );
        assert!(
            guard_error.contains("VZ socket still has a live listener"),
            "{guard_error}"
        );
        assert!(
            guard_error.contains(&format!(
                "socket={}",
                vz_diagnostic_path(&temp.path().join("data/vm-control/alice.sock"))
            )),
            "{guard_error}"
        );
        assert!(
            guard_error.contains(&format!("peer_pid={pid} peer_birth={birth}")),
            "{guard_error}"
        );
        // One status connection and the guard's existing connection only.
        assert_eq!(
            std::fs::read_to_string(temp.path().join("connections")).unwrap(),
            "2"
        );
    })
    .await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn vz_wait_distinguishes_birth_control_and_executable_mismatch_from_absence() {
    let temp = tempfile::tempdir().unwrap();
    in_config(temp.path().join("config.toml"), async {
        let mut child = spawn_vz_stop_test_helper(temp.path(), None).await;
        let pid = child.id().unwrap() as i32;
        let birth = vm_process_token("alice", pid).unwrap();
        let mut mismatch = None;
        assert!(!vz_helper_is_absent("alice", pid, &birth, &mut mismatch));
        assert!(mismatch.is_none());
        assert!(!vz_helper_is_absent(
            "alice",
            pid,
            "darwin:0:1:1",
            &mut mismatch
        ));
        let first = mismatch.clone();
        assert!(
            mismatch
                .as_ref()
                .unwrap()
                .contains(&format!("stage=birth_mismatch observed_birth={birth}"))
        );
        assert!(!vz_helper_is_absent("bob", pid, &birth, &mut mismatch));
        assert_eq!(mismatch, first);
        let control_error = vm_process_token_detail("bob", pid).unwrap_err();
        assert!(!control_error.contains("fake-secret"), "{control_error}");
        assert!(
            control_error.contains("stage=control_argument_mismatch"),
            "{control_error}"
        );
        assert!(
            control_error.contains(&format!(
                "actual_control_argument={}",
                vz_diagnostic_path(&temp.path().join("data/vm-control/alice.sock"))
            )),
            "{control_error}"
        );
        assert!(
            control_error.contains(&format!(
                "expected_control_argument={}",
                vz_diagnostic_path(&temp.path().join("data/vm-control/bob.sock"))
            )),
            "{control_error}"
        );
        std::fs::remove_file(temp.path().join("bin/safeyolo-vm")).unwrap();
        std::os::unix::fs::symlink("/bin/sh", temp.path().join("bin/safeyolo-vm")).unwrap();
        let executable_error = vm_process_token_detail("alice", pid).unwrap_err();
        assert!(
            executable_error.contains("stage=executable_mismatch actual_executable="),
            "{executable_error}"
        );
        assert!(
            executable_error.contains("expected_executable="),
            "{executable_error}"
        );
        child.kill().await.unwrap();
        let mut absent = None;
        assert!(vz_helper_is_absent("alice", pid, &birth, &mut absent));
        let absent = absent.unwrap();
        assert!(absent.contains("stage=proc_pidinfo return=0"), "{absent}");
        assert!(
            absent.contains(&format!(
                "process_absent=true kill_zero_return=-1 errno=Some({})",
                libc::ESRCH
            )),
            "{absent}"
        );
    })
    .await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn vz_socket_guard_identifies_control_and_shell_and_preserves_paths() {
    let temp = tempfile::tempdir().unwrap();
    in_config(temp.path().join("config.toml"), async {
        let birth = macos_process_token(i64::from(std::process::id())).unwrap();
        for directory in ["data/vm-control", "data/shell-sockets"] {
            let path = temp.path().join(directory).join("alice.sock");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            let error = remove_stopped_vz_sockets("alice").unwrap_err().to_string();
            assert!(path.exists());
            assert!(
                error.contains(&format!("socket={}", vz_diagnostic_path(&path))),
                "{error}"
            );
            assert!(
                error.contains(&format!(
                    "peer_pid={} peer_birth={birth}",
                    std::process::id()
                )),
                "{error}"
            );
            // Drain the guard's connection so the next iteration cannot
            // find this listener held by an unaccepted connection.
            listener.set_nonblocking(true).unwrap();
            match listener.accept() {
                Ok((peer, _)) => drop(peer),
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
            }
            drop(listener);
        }
        remove_stopped_vz_sockets("alice").unwrap();
        assert!(!temp.path().join("data/vm-control/alice.sock").exists());
        assert!(!temp.path().join("data/shell-sockets/alice.sock").exists());
    })
    .await;
}

#[cfg(target_os = "macos")]
#[test]
fn vz_diagnostic_paths_escape_controls_and_limit_output() {
    let path = PathBuf::from(format!("/{}", "a\n\t".repeat(1000)));
    let detail = vz_diagnostic_path(&path);
    assert!(!detail.contains(['\n', '\t']));
    assert!(detail.ends_with("...<truncated>"));
    assert!(detail.chars().count() <= 512 + "...<truncated>".len());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn vz_stop_success_removes_receipts_and_stale_sockets() {
    let temp = tempfile::tempdir().unwrap();
    in_config(temp.path().join("config.toml"), async {
        let mut child = spawn_vz_stop_test_helper(temp.path(), None).await;
        check_stop_sandbox("alice").await.unwrap();
        let (stopped, exited) = tokio::join!(stop_sandbox("alice"), child.wait());
        stopped.unwrap();
        assert!(exited.unwrap().success());
        for path in [
            "agents/alice/vm.pid",
            "agents/alice/vm.token",
            "data/vm-control/alice.sock",
            "data/shell-sockets/alice.sock",
        ] {
            assert!(!temp.path().join(path).exists(), "{path}");
        }
    })
    .await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn vz_stop_waits_for_real_absence_after_unavailable_identity() {
    let temp = tempfile::tempdir().unwrap();
    in_config(temp.path().join("config.toml"), async {
            let mut child = spawn_vz_stop_test_helper(temp.path(), Some("unavailable")).await;
            let pid = child.id().unwrap() as i32;
            let birth = vm_process_token("alice", pid).unwrap();
            VZ_TEST_IDENTITY_FAULT.scope((pid, temp.path().join("identity-fault")), async {
                let stopping = stop_sandbox("alice");
                tokio::pin!(stopping);
                tokio::select! {
                    result = &mut stopping => panic!("stop returned before identity loss: {result:?}"),
                    _ = async {
                        while !temp.path().join("identity-fault").exists() {
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    } => {}
                }
                let mut mismatch = None;
                assert!(!vz_helper_is_absent("alice", pid, &birth, &mut mismatch));
                assert!(mismatch.unwrap().contains("stage=proc_pidinfo return=0"));
                assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
                assert!(std::os::unix::net::UnixStream::connect(temp.path().join("data/vm-control/alice.sock")).is_ok());
                tokio::select! {
                    result = &mut stopping => panic!("stop returned with a live helper: {result:?}"),
                    _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                }
                assert!(temp.path().join("agents/alice/vm.pid").exists());
                assert!(temp.path().join("agents/alice/vm.token").exists());
                std::fs::write(temp.path().join("helper.exit"), "exit").unwrap();
                assert!(child.wait().await.unwrap().success());
                stopping.await.unwrap();
                assert!(crate::host_runs::process_is_absent(pid));
                assert_eq!(std::fs::read_to_string(temp.path().join("signals")).unwrap(), "1");
                for path in ["agents/alice/vm.pid", "agents/alice/vm.token", "data/vm-control/alice.sock", "data/shell-sockets/alice.sock"] {
                    assert!(!temp.path().join(path).exists(), "{path}");
                }
            }).await;
        }).await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn vz_stop_escalates_only_with_fresh_expected_identity() {
    use std::os::unix::process::ExitStatusExt;
    let temp = tempfile::tempdir().unwrap();
    in_config(temp.path().join("config.toml"), async {
        let mut child = spawn_vz_stop_test_helper(temp.path(), Some("ignore")).await;
        let pid = child.id().unwrap() as i32;
        let (stopped, exited) = tokio::join!(stop_sandbox("alice"), child.wait());
        stopped.unwrap();
        assert_eq!(exited.unwrap().signal(), Some(libc::SIGKILL));
        assert!(crate::host_runs::process_is_absent(pid));
        assert_eq!(
            std::fs::read_to_string(temp.path().join("signals")).unwrap(),
            "1"
        );
        assert!(!temp.path().join("agents/alice/vm.pid").exists());
        assert!(!temp.path().join("agents/alice/vm.token").exists());
    })
    .await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn vz_stop_cli_and_admin_preserve_uncertain_runtime_and_handles() {
    use std::os::unix::fs::MetadataExt;
    for caller in ["cli", "admin"] {
        for fault in ["unavailable", "conflict"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let config_path = root.as_path().join("config.toml");
            std::fs::write(&config_path, "admin_port = 0\n").unwrap();
            in_config(config_path.clone(), async {
                    let mut child = spawn_vz_stop_test_helper(root.as_path(), Some(fault)).await;
                    let pid = child.id().unwrap() as i32;
                    let birth = vm_process_token("alice", pid).unwrap();
                    let id = "ag-0123456789abcdef0123456789abcdef";
                    std::fs::write(root.as_path().join("policy.toml"), format!("[agents.alice]\nagent_id = '{id}'\n")).unwrap();
                    std::fs::create_dir_all(root.as_path().join("agents/alice/config-share")).unwrap();
                    std::fs::write(root.as_path().join("agents/alice/config-share/host-launch-context.json"), r#"{"generation":"0123456789abcdef0123456789abcdef"}"#).unwrap();
                    crate::host_runs::save("alice", &serde_json::json!({"state":"running", "run_id":"0123456789abcdef0123456789abcdef", "backend_pid":pid, "backend_token":birth, "helper_instance":"owned-test"})).unwrap();
                    let saved = ["agents/alice/vm.pid", "agents/alice/vm.token", "agents/alice/runtime.json"].map(|path| (path, std::fs::read(root.as_path().join(path)).unwrap()));
                    let sockets = ["data/vm-control/alice.sock", "data/shell-sockets/alice.sock"].map(|path| (path, std::fs::metadata(root.as_path().join(path)).unwrap().ino()));
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    std::fs::write(root.as_path().join("data/ready.json"), format!(r#"{{"admin_port":{}}}"#, listener.local_addr().unwrap().port())).unwrap();
                    std::fs::write(root.as_path().join("data/admin_token"), "owned-test-token").unwrap();
                    // Give the live test process the ordinary proxy identity so
                    // agent stop takes the CLI -> authenticated Admin route.
                    std::os::unix::fs::symlink(std::env::current_exe().unwrap(), root.as_path().join("bin/safeyolo-proxy")).unwrap();
                    crate::guest_commands::write_json(&root.as_path().join("data/proxy-process.json"), &serde_json::json!({"pid":pid,"token":birth})).unwrap();
                    assert!(crate::host_commands::proxy_live());
                    VZ_TEST_IDENTITY_FAULT.scope((pid, root.as_path().join("identity-fault")), async {
                        let config = crate::native_config::read(&config_path).unwrap();
                        let host = crate::command_centre::Host::from_config(&config).unwrap().unwrap();
                        let tasks = crate::tasks::Registry::default();
                        let serve = async {
                            let (socket, _) = tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept()).await.expect("stop did not reach Admin").unwrap();
                            hyper::server::conn::http1::Builder::new().serve_connection(
                                hyper_util::rt::TokioIo::new(socket),
                                hyper::service::service_fn(|request| async {
                                    let response = crate::admin_api::respond_with_context(request, "owned-test-token", crate::admin_api::OperatorContext {
                                        tasks: &tasks, policy: None, circuits: None, stats: None, view: None, policy_path: None, instance_id: None,
                                        command_centre: Some(&host), operator_modes: None, agent_activity: None, listeners: &[], audit: None,
                                        client_ip: None, passthrough: None, service_audit: None, task_state: None, shutdown: None,
                                    }).await.unwrap();
                                    assert_eq!(response.status(), hyper::StatusCode::INTERNAL_SERVER_ERROR);
                                    Ok::<_, std::convert::Infallible>(response.into_response())
                                }),
                            ).await.unwrap();
                        };
                        let request = async {
                            if caller == "cli" {
                                crate::host_commands::run(config_path.clone(), &["agent".into(), "stop".into(), "alice".into()]).await.unwrap_err().to_string()
                            } else {
                                crate::native_client::admin(&config_path, &format!("/admin/agents/{id}/stop"), hyper::Method::POST, serde_json::Value::Null, std::time::Duration::from_secs(20)).await.unwrap_err().to_string()
                            }
                        };
                        let (error, ()) = tokio::time::timeout(std::time::Duration::from_secs(20), async { tokio::join!(request, serve) }).await.unwrap();
                        assert!(error.contains("API 500"), "{caller}/{fault}: {error}");
                        assert!(error.contains("VZ helper absence is unconfirmed; refusing SIGKILL"), "{caller}/{fault}: {error}");
                        assert!(error.contains(if fault == "unavailable" { "stage=proc_pidinfo return=0" } else { "stage=birth_mismatch" }), "{error}");
                        assert!(child.try_wait().unwrap().is_none());
                        assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
                        assert_eq!(std::fs::read_to_string(root.as_path().join("signals")).unwrap(), "1");
                        for (path, bytes) in saved {
                            assert_eq!(std::fs::read(root.as_path().join(path)).unwrap(), bytes, "{path}");
                        }
                        for (path, inode) in sockets {
                            assert_eq!(std::fs::metadata(root.as_path().join(path)).unwrap().ino(), inode, "{path}");
                            assert!(std::os::unix::net::UnixStream::connect(root.as_path().join(path)).is_ok(), "{path}");
                        }
                        let guard = remove_stopped_vz_sockets("alice").unwrap_err().to_string();
                        assert!(guard.contains("live listener"), "{guard}");
                        assert!(guard.contains(&format!("peer_pid={pid}")), "{guard}");
                        child.kill().await.unwrap();
                    }).await;
                }).await;
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn failed_linux_start_reports_workload_cleanup() {
    const TEST: &str = "host_platform::tests::failed_linux_start_reports_workload_cleanup";
    if let Some(root) = std::env::var_os("SAFEYOLO_TEST_FAILED_START_ROOT") {
        let root = PathBuf::from(root);
        let launch = std::env::var("SAFEYOLO_TEST_FAILED_START_LAUNCH").unwrap();
        let stop = std::env::var("SAFEYOLO_TEST_FAILED_START_STOP").unwrap();
        let directory = root.join("agents/alice");
        let share = directory.join("config-share");
        std::fs::create_dir_all(&share).unwrap();
        std::fs::create_dir(root.join("bin")).unwrap();
        // Restricted PATH cases omit the mapper or namespace entry, but still
        // need account lookup before reaching the intended failure.
        std::os::unix::fs::symlink("/usr/bin/getent", root.join("bin/getent")).unwrap();
        std::fs::write(share.join("guest-init"), b"fixture").unwrap();
        std::fs::write(
            directory.join("config.json"),
            br#"{"linux":{"namespaces":[]}}"#,
        )
        .unwrap();
        let run_id = "0123456789abcdef0123456789abcdef";
        std::fs::write(
            share.join("host-launch-context.json"),
            serde_json::json!({"generation":run_id}).to_string(),
        )
        .unwrap();
        std::fs::write(
            directory.join("runtime.json"),
            serde_json::json!({"run_id":run_id,"state":"starting"}).to_string(),
        )
        .unwrap();
        for (name, script) in [
            (
                "setfacl",
                format!(
                    "#!/bin/sh\nprintf 'prepared' > '{}/fixture-acl'\n",
                    directory.display()
                ),
            ),
            (
                "ip",
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}/fixture-ip'\nif [ \"$*\" = 'addr add 127.0.0.1/32 dev lo' ]; then exit 17; fi\n",
                    directory.display(),
                ),
            ),
            ("systemctl", "#!/bin/sh\nexit 1\n".to_owned()),
            (
                "unshare",
                format!(
                    "#!/bin/sh\nprintf '%s' \"$$\" > '{}/fixture-holder.pid'\nexec /usr/bin/unshare \"$@\"\n",
                    directory.display()
                ),
            ),
            ("tail", "#!/bin/sh\nexec /usr/bin/tail \"$@\"\n".to_owned()),
            (
                "nsenter",
                "#!/bin/sh\nexec /usr/bin/nsenter --preserve-credentials \"$@\"\n".to_owned(),
            ),
            (
                "runsc",
                format!(
                    r#"#!/bin/sh
case " $* " in
  *" create "*)
    /bin/cp '{0}/runtime.json' '{0}/fixture-holder.json'
    if [ "$SAFEYOLO_TEST_FAILED_START_STOP" = after-running ]; then exit 0; fi
    if [ "$SAFEYOLO_TEST_FAILED_START_STOP" = failed ]; then
      printf '{{"run_id":"changed"}}' > '{0}/runtime.json'
    fi
    printf 'fixture boot failure' >&2
    exit 17;;
  *" start "*)
    : > '{0}/fixture-running'
    while [ ! -f '{0}/fixture-resume' ]; do /bin/sleep 0.02; done
    printf 'fixture start failure' >&2
    exit 17;;
  *" state "*)
    fixture_pid=$(/bin/cat '{0}/fixture-holder.pid')
    if [ -f '{0}/fixture-running' ] && [ ! -f '{0}/fixture-resume' ]; then
      printf '{{"id":"safeyolo-{run_id}","status":"running","pid":%s}}' "$fixture_pid"
    else
      printf '{{"id":"safeyolo-{run_id}","status":"stopped","pid":%s}}' "$fixture_pid"
    fi;;
  *" delete "*) exit 0;;
  *) exit 2;;
esac
"#,
                    directory.display()
                ),
            ),
        ] {
            if name == "runsc" {
                guest_command_test_run::install_runtime(&root, &script);
                continue;
            }
            let path = root.join("bin").join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let attempt = in_instance(root.clone(), async {
            let job = stop == "job-loopback";
            let starting = start_linux_sandbox(
                "alice",
                if job { "127.0.0.1" } else { "10.200.0.1" },
                4096,
                true,
                job,
            );
            let inspect = async {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while !directory.join("fixture-running").exists() {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "runsc did not reach start"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let observed = crate::host_runs::observe("alice").await;
                let exec = guest_exec_available("alice").await;
                let original = crate::host_runs::read("alice").unwrap().unwrap();
                let mut ready = original.clone();
                ready["linux"]["extra_share_startup"] = "ready".into();
                crate::host_runs::save("alice", &ready).unwrap();
                let ready_status = crate::host_runs::observe("alice").await;
                ready.as_object_mut().unwrap().remove("linux");
                crate::host_runs::save("alice", &ready).unwrap();
                let legacy_status = crate::host_runs::observe("alice").await;
                crate::host_runs::save("alice", &original).unwrap();
                // Release before assertions so even a regression permits
                // the ordinary failed-start cleanup to finish.
                std::fs::write(directory.join("fixture-resume"), b"").unwrap();
                (observed, exec, ready_status, legacy_status)
            };
            let (started, observation) = if stop == "after-running" {
                let (started, observation) = tokio::join!(starting, inspect);
                (started, Some(observation))
            } else {
                (starting.await, None)
            };
            assert!(matches!(started, Err(LinuxStartError::Backend(_))));
            let error = started.unwrap_err().into_error();
            eprintln!("failed-start {launch}/{stop}: {error}");
            let record = std::fs::read(directory.join("fixture-holder.json"))
                .or_else(|_| std::fs::read(directory.join("runtime.json")))
                .unwrap();
            let run: serde_json::Value = serde_json::from_slice(&record).unwrap();
            assert_eq!(
                std::fs::read_to_string(directory.join("fixture-acl")).unwrap(),
                "prepared"
            );
            if launch == "missing-entry" {
                assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
                assert!(!directory.join("fixture-holder.pid").exists());
                assert!(!directory.join("fixture-holder.json").exists());
                assert!(!directory.join("userns.pid").exists());
                assert_eq!(run, serde_json::json!({"run_id":run_id,"state":"starting"}));
                return;
            }
            let error = error.to_string();
            let holder_pid: i64 = std::fs::read_to_string(directory.join("fixture-holder.pid"))
                .unwrap_or_else(|receipt_error| {
                    panic!("namespace holder receipt: {receipt_error}; start_sandbox: {error}")
                })
                .parse()
                .unwrap();
            // A successful SIGKILL can return before process exit is visible.
            if stop != "failed" {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                while crate::host_lifecycle::process_token(holder_pid).is_some()
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            let holder_live = run["holder_pid"].as_i64().is_some_and(|pid| {
                crate::host_lifecycle::process_token(pid).as_deref() == run["holder_token"].as_str()
            });
            // Reap only this test's identified holder before assertions,
            // including the deliberately refused cleanup case.
            if holder_live {
                unsafe {
                    libc::kill(run["holder_pid"].as_i64().unwrap() as i32, libc::SIGKILL);
                }
            }
            let holder = PathBuf::from(format!("/proc/{holder_pid}"));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while holder.exists() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                !holder.exists(),
                "identified namespace holder was not reaped: {holder_pid}"
            );
            let apparmor = match launch.as_str() {
                "direct" => false,
                "apparmor" => true,
                "native" => std::fs::read_to_string(
                    "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                )
                .is_ok_and(|value| value.trim() == "1"),
                _ => panic!("unknown launch fixture: {launch}"),
            };
            assert_eq!(directory.join("fixture-namespace-entry").exists(), apparmor);
            if apparmor {
                assert_eq!(
                    std::fs::read_to_string(directory.join("fixture-namespace-entry")).unwrap(),
                    "unshare\n-Un\ntail\n-f\n/dev/null\n"
                );
            }
            if stop == "missing-mapper" {
                assert!(error.contains("No such file or directory"), "{error}");
                assert!(!error.contains("cleanup failed"), "{error}");
                assert!(crate::host_lifecycle::process_token(holder_pid).is_none());
                assert!(!directory.join("userns.pid").exists());
                return;
            }
            let expected = if stop == "after-running" {
                "runsc start failed: fixture start failure"
            } else {
                "runsc create failed: fixture boot failure"
            };
            assert!(error.contains(expected), "{error}");
            let ip = std::fs::read_to_string(directory.join("fixture-ip")).unwrap();
            assert!(ip.contains("link set lo up\n"), "{ip}");
            if job {
                assert!(!ip.contains("addr add"), "{ip}");
            } else {
                assert!(ip.contains("addr add 10.200.0.1/32 dev lo\n"), "{ip}");
            }
            if let Some((observed, exec, ready, legacy)) = observation {
                assert_eq!(observed["backend"]["status"], "running", "{observed}");
                assert_eq!(observed["runtime_state"], "starting", "{observed}");
                assert_eq!(observed["exec"], false, "{observed}");
                assert_eq!(observed["port_forward"], false, "{observed}");
                assert!(!exec);
                for status in [ready, legacy] {
                    assert_eq!(status["runtime_state"], "running", "{status}");
                    assert_eq!(status["exec"], true, "{status}");
                }
                assert!(!share.join("per-run-go").exists());
                assert!(!directory.join("status/per-run-started").exists());
            }
            let failed_stop = stop == "failed";
            assert_eq!(
                error.contains("sandbox cleanup failed"),
                failed_stop,
                "{error}"
            );
            assert_eq!(holder_live, failed_stop, "{error}");
            if failed_stop {
                assert!(
                    error.contains(
                        "backend process identity is stale or unverified; no process was signalled"
                    ),
                    "{error}"
                );
                assert_eq!(
                    std::fs::read(directory.join("runtime.json")).unwrap(),
                    br#"{"run_id":"changed"}"#
                );
                assert!(directory.join("userns.pid").is_file());
            } else {
                assert!(!directory.join("userns.pid").exists());
                assert_eq!(
                    crate::host_runs::read("alice").unwrap().unwrap()["state"],
                    "stopped"
                );
                assert_eq!(
                    crate::host_runs::observe("alice").await["runtime_state"],
                    "stopped"
                );
                stop_sandbox("alice").await.unwrap();
            }
        });
        crate::linux_host::worker_memory::MOCK_BOUNDARY
            .scope((), attempt)
            .await;
        return;
    }
    for (launch, stop) in [
        ("direct", "job-loopback"),
        ("direct", "after-running"),
        ("native", "succeeded"),
        ("native", "failed"),
        ("native", "missing-mapper"),
        ("direct", "succeeded"),
        ("direct", "failed"),
        ("direct", "missing-mapper"),
        ("apparmor", "succeeded"),
        ("apparmor", "failed"),
        ("apparmor", "missing-mapper"),
        ("missing-entry", "succeeded"),
    ] {
        let root = tempfile::tempdir().unwrap();
        // Prepare profiles before restricting the child's PATH to omit the
        // mapper: loading and removing the fixture profile still need sudo.
        let _profile = if launch != "missing-entry" {
            std::fs::create_dir(root.path().join("host")).unwrap();
            let entry = root.path().join("host/namespace-entry");
            std::fs::write(&entry, format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}/fixture-namespace-entry'\nexec \"$@\"\n",
                    root.path().join("agents/alice").display(),
                )).unwrap();
            std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).unwrap();
            (launch != "direct").then(|| crate::linux_host::TestNamespaceProfile::load(&entry))
        } else {
            None
        };
        // A direct launch needs an allowed parent on restricted hosts.
        // The native and apparmor rows still enter from an unconfined parent.
        let direct_entry = root.path().join("direct-entry");
        let _direct_profile = if launch == "direct" {
            std::fs::write(&direct_entry, b"#!/bin/sh\nexec \"$@\"\n").unwrap();
            std::fs::set_permissions(&direct_entry, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            Some(crate::linux_host::TestNamespaceProfile::load(&direct_entry))
        } else {
            None
        };
        let mut runner = if launch == "direct" {
            let mut runner = std::process::Command::new(&direct_entry);
            runner.arg(std::env::current_exe().unwrap());
            runner
        } else {
            std::process::Command::new(std::env::current_exe().unwrap())
        };
        let output = runner
            .args(["--exact", TEST, "--nocapture"])
            .env("SAFEYOLO_TEST_FAILED_START_ROOT", root.path())
            .env("SAFEYOLO_TEST_FAILED_START_STOP", stop)
            .env("SAFEYOLO_TEST_FAILED_START_LAUNCH", launch)
            .env(
                "PATH",
                if stop == "missing-mapper" || launch == "missing-entry" {
                    root.path().join("bin").display().to_string()
                } else {
                    format!("{}:/usr/bin:/bin", root.path().join("bin").display())
                },
            )
            .env("SAFEYOLO_RUNSC_PLATFORM", "systrap")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{launch}/{stop}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn guest_output_descriptor_mutator() {
    use std::io::{Read, Write};
    let Ok(command) = std::env::var("SAFEYOLO_TEST_GUEST_FD_MUTATOR") else {
        return;
    };
    assert_eq!(unsafe { (libc::getuid(), libc::geteuid()) }, (0, 0));
    assert_eq!(unsafe { (libc::getgid(), libc::getegid()) }, (0, 0));
    let mut byte = [0];
    assert_eq!(std::io::stdin().read(&mut byte).unwrap(), 0);
    for fd in [1, 2] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        // Emulate runsc's stdio ownership setup in the real mapped user
        // namespace, including mutation of the shared open-file flags.
        assert_eq!(unsafe { libc::fchown(fd, 0, 0) }, 0);
        let mut metadata = unsafe { std::mem::zeroed::<libc::stat>() };
        assert_eq!(unsafe { libc::fstat(fd, &mut metadata) }, 0);
        if metadata.st_mode & libc::S_IFMT == libc::S_IFREG {
            assert_eq!(unsafe { libc::fchmod(fd, 0o640) }, 0);
        }
        // Blocking writes exercise output larger than a pipe's buffer.
        if command.contains("large-output") {
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFL, flags) }, 0);
        }
    }
    if command.contains("large-output") {
        std::io::stdout()
            .write_all(&vec![b'O'; 128 * 1024])
            .unwrap();
        std::io::stderr()
            .write_all(&vec![b'E'; 128 * 1024])
            .unwrap();
    } else {
        println!("guest-output-ready");
        std::io::stdout().flush().unwrap();
        let root = std::env::var_os("SAFEYOLO_TEST_GUEST_STDIO_ROOT").unwrap();
        let release = PathBuf::from(root).join("release");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !release.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "guest output was not streamed"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        eprintln!("guest diagnostic: {command}");
        if command.contains("cancelled-output") {
            std::fs::write(
                release.with_file_name("transport.pid"),
                std::process::id().to_string(),
            )
            .unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    if command.contains("signal-exit") {
        unsafe { libc::raise(libc::SIGTERM) };
    }
    std::process::exit(if command.contains("auth-failure") {
        7
    } else {
        0
    });
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn guest_command_preserves_private_log_and_streams_output() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    const TEST: &str =
        "host_platform::tests::guest_command_preserves_private_log_and_streams_output";
    if let Some(root) = std::env::var_os("SAFEYOLO_TEST_GUEST_STDIO_ROOT") {
        let root = PathBuf::from(root);
        std::fs::create_dir(root.join("bin")).unwrap();
        let mut run = guest_command_test_run::OwnedRun::start(&root);
        // Descriptor setup needs mapped namespace root. Select its IDs
        // explicitly without requiring a rootless caller to clear groups
        // after the owned fixture has disabled setgroups.
        std::fs::write(
                root.join("bin/nsenter"),
                "#!/bin/sh\nexec /usr/bin/nsenter --preserve-credentials --setuid=0 --setgid=0 \"$@\"\n",
            )
            .unwrap();
        let script = format!(
            "#!/bin/sh\ncase \"$3\" in\n state) printf '{{\"id\":\"%s\",\"status\":\"running\"}}\\n' \"$4\";;\n exec) for argument; do SAFEYOLO_TEST_GUEST_FD_MUTATOR=$argument; done; export SAFEYOLO_TEST_GUEST_FD_MUTATOR; exec '{}' --exact host_platform::tests::guest_output_descriptor_mutator --nocapture;;\n *) exit 2;;\nesac\n",
            std::env::current_exe().unwrap().display()
        );
        guest_command_test_run::install_runtime(&root, &script);
        // Environment changes are confined to this test's child process.
        unsafe {
            std::env::set_var("PATH", root.join("bin"));
        }
        in_instance(root.clone(), async {
            if std::env::var_os("SAFEYOLO_TEST_INHERITED_GUEST_OUTPUT").is_some() {
                assert!(
                    runsc_command("alice")
                        .unwrap()
                        .args(["exec", "inherited-control"])
                        .stdin(std::process::Stdio::null())
                        .status()
                        .await
                        .unwrap()
                        .success()
                );
            } else {
                for (command, code) in [
                    ("/safeyolo/guest-desktop start 1280x800", 0),
                    ("/home/agent/.safeyolo-command --version", 0),
                    ("codex login status # auth-failure", 7),
                    ("large-output", 0),
                    ("signal-exit", 1),
                ] {
                    assert_eq!(exec_guest_command("alice", command).await.unwrap(), code);
                }
                assert!(
                    exec_guest_command("../other-agent", "ignored")
                        .await
                        .is_err()
                );
                assert!(
                    tokio::time::timeout(
                        Duration::from_secs(1),
                        exec_guest_command("alice", "cancelled-output")
                    )
                    .await
                    .is_err()
                );
                let pid: i64 = std::fs::read_to_string(root.join("transport.pid"))
                    .unwrap()
                    .parse()
                    .unwrap();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while crate::host_lifecycle::process_token(pid).is_some() {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "cancelled guest transport survived"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                std::fs::remove_file(root.join("libexec/runsc")).unwrap();
                assert!(exec_guest_command("alice", "ignored").await.is_err());
            }
        })
        .await;
        run.child.kill().unwrap();
        run.assert_exited();
        return;
    }
    for inherited in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("logs")).unwrap();
        std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let path = root.join("logs/proxy.log");
        let log = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let before = log.metadata().unwrap();
        let flags = unsafe { libc::fcntl(log.as_raw_fd(), libc::F_GETFL) };
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST, "--nocapture"])
            .env("SAFEYOLO_TEST_GUEST_STDIO_ROOT", root)
            .stdin(std::process::Stdio::piped())
            .stdout(log.try_clone().unwrap())
            .stderr(log.try_clone().unwrap())
            .kill_on_drop(true);
        if inherited {
            command.env("SAFEYOLO_TEST_INHERITED_GUEST_OUTPUT", "1");
        }
        let mut child = command.spawn().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let mut bytes = [0; 4096];
            let count = log.read_at(&mut bytes, 0).unwrap();
            if String::from_utf8_lossy(&bytes[..count]).contains("guest-output-ready") {
                std::fs::write(root.join("release"), "continue").unwrap();
                break;
            }
            assert!(
                child.try_wait().unwrap().is_none(),
                "guest transport exited before streaming output: {}",
                String::from_utf8_lossy(&bytes[..count])
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "guest output was not visible before completion: {}",
                String::from_utf8_lossy(&bytes[..count])
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .unwrap()
            .unwrap();
        let after = log.metadata().unwrap();
        let observed = unsafe { libc::fcntl(log.as_raw_fd(), libc::F_GETFL) };
        if inherited {
            let mapping = crate::linux_host::selected_mapping().unwrap();
            assert_eq!(
                (after.uid(), after.gid(), after.mode() & 0o777),
                (mapping.uid_base, mapping.gid_base, 0o640)
            );
            assert_eq!(observed, flags | libc::O_NONBLOCK);
            assert_eq!(
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        } else {
            assert_eq!(
                (after.uid(), after.gid(), after.mode()),
                (before.uid(), before.gid(), before.mode())
            );
            assert_eq!(observed, flags);
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"restarted\n")
                .unwrap();
            let output = std::fs::read(&path).unwrap();
            // Concurrent stdout/stderr writes may interleave in this shared sink.
            for byte in [b'O', b'E'] {
                assert_eq!(
                    output.iter().filter(|&&value| value == byte).count(),
                    128 * 1024,
                    "incomplete guest output for byte {byte:?}"
                );
            }
            assert!(String::from_utf8_lossy(&output).contains("guest diagnostic:"));
        }
        assert!(
            status.success(),
            "{}",
            String::from_utf8_lossy(&std::fs::read(&path).unwrap_or_default())
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn guest_output_deadline_refuses_partial_output_and_stops_its_transport() {
    let child = Command::new("/bin/sh")
        .args(["-c", "printf 'partial running state'; exec /bin/sleep 60"])
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = i64::from(child.id().unwrap());
    let token = crate::host_lifecycle::process_token(pid).unwrap();
    let started = std::time::Instant::now();
    let error = wait_guest_command_output(child, std::time::Duration::from_millis(100))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while crate::host_lifecycle::process_token(pid).as_deref() == Some(&token) {
        assert!(
            std::time::Instant::now() < deadline,
            "owned transport survived its deadline"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let completed = Command::new("/bin/sh")
        .args(["-c", "printf '{}'"])
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    assert_eq!(
        wait_guest_command_output(completed, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .stdout,
        b"{}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn port_forward_failures_are_bounded_and_do_not_disclose_stderr() {
    for (script, kind, reason) in [
        (
            "printf 'connection was refused: /private/path secret-token' >&2; exit 1",
            io::ErrorKind::ConnectionRefused,
            "guest port refused",
        ),
        (
            "printf 'runsc failed: /private/path secret-token' >&2; exit 1",
            io::ErrorKind::Other,
            "runsc command, state or port forwarding failed",
        ),
        (
            "exec /bin/sleep 5",
            io::ErrorKind::TimedOut,
            "transport timed out",
        ),
    ] {
        let mut child = Command::new("/bin/sh")
            .args(["-c", script])
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let failure = port_forward_failure(&mut child).await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        assert_eq!(failure.kind(), kind);
        assert!(failure.to_string().contains(reason), "{failure}");
        assert!(!failure.to_string().contains("private"));
        assert!(!failure.to_string().contains("secret-token"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn guest_stdin_flag_mutator() {
    // Run only as a child of the descriptor regression, so the test
    // runner's own input flags and bytes are never changed.
    let Ok(mode) = std::env::var("SAFEYOLO_TEST_STDIN_MUTATOR") else {
        return;
    };
    let flags = unsafe { libc::fcntl(0, libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(0, libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    use std::io::Read;
    if mode == "interactive" {
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        assert_eq!(input, "guest input\n");
    } else if mode == "null" {
        let mut byte = [0];
        assert_eq!(std::io::stdin().read(&mut byte).unwrap(), 0);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn guest_command_stdin_preserves_operator_input_and_interactive_input() {
    use std::io::{BufRead, Read, Write};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    const TEST: &str =
        "host_platform::tests::guest_command_stdin_preserves_operator_input_and_interactive_input";
    if let Ok(mode) = std::env::var("SAFEYOLO_TEST_GUEST_STDIN") {
        let original = unsafe { libc::fcntl(0, libc::F_GETFL) };
        assert!(original >= 0 && original & libc::O_NONBLOCK == 0);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "host_platform::tests::guest_stdin_flag_mutator",
                "--nocapture",
            ])
            .env(
                "SAFEYOLO_TEST_STDIN_MUTATOR",
                if matches!(mode.as_str(), "interactive" | "supervised") {
                    "interactive"
                } else if mode == "inherited" {
                    "flags"
                } else {
                    "null"
                },
            );
        let mut runtime = guest_command_stdio(
            &mut command,
            matches!(mode.as_str(), "captured" | "supervised"),
            matches!(mode.as_str(), "inherited" | "interactive" | "supervised"),
        )
        .spawn()
        .unwrap();
        if mode == "supervised" {
            // The supervisor forwards guest input through its own pipe.
            // The operator's input must keep its flags and remaining bytes.
            runtime
                .stdin
                .take()
                .unwrap()
                .write_all(b"guest input\n")
                .await
                .unwrap();
        }
        assert!(runtime.wait().await.unwrap().success());
        let observed = unsafe { libc::fcntl(0, libc::F_GETFL) };
        if matches!(mode.as_str(), "inherited" | "interactive") {
            assert_eq!(observed, original | libc::O_NONBLOCK);
            if mode == "inherited" {
                let mut byte = [0];
                assert_eq!(
                    std::io::stdin().read(&mut byte).unwrap_err().raw_os_error(),
                    Some(libc::EAGAIN)
                );
            }
            // Only the deliberately inherited negative control needs
            // restoration. Production noninteractive commands do not.
            assert_eq!(unsafe { libc::fcntl(0, libc::F_SETFL, original) }, 0);
        } else {
            assert_eq!(observed, original);
        }
        if mode == "interactive" {
            let mut remaining = String::new();
            std::io::stdin().read_to_string(&mut remaining).unwrap();
            assert!(remaining.is_empty());
        } else {
            println!("operator-input-ready");
            std::io::stdout().flush().unwrap();
            let mut input = std::io::stdin().lock();
            let mut final_line = String::new();
            input.read_line(&mut final_line).unwrap();
            assert_eq!(final_line, "finish\n");
            let mut remaining = String::new();
            input.read_to_string(&mut remaining).unwrap();
            assert_eq!(remaining, "remaining input\n");
        }
        return;
    }
    for mode in [
        "inherited",
        "visible",
        "captured",
        "interactive",
        "supervised",
    ] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env("SAFEYOLO_TEST_GUEST_STDIN", mode)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        if mode == "interactive" {
            input.write_all(b"guest input\n").await.unwrap();
        } else {
            loop {
                let line = tokio::time::timeout(Duration::from_secs(5), output.next_line())
                    .await
                    .unwrap()
                    .unwrap()
                    .expect("stdin control ended before final input");
                if line == "operator-input-ready" {
                    break;
                }
            }
            input.write_all(b"finish\nremaining input\n").await.unwrap();
        }
        drop(input);
        let result = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn vz_test_runner_receives_the_installed_helper_directly() {
    let helper = std::path::Path::new("/owned/bin/safeyolo-vm");
    let direct = vz_helper_command(helper, None, None).unwrap();
    assert_eq!(direct.as_std().get_program(), helper);
    assert_eq!(direct.as_std().get_args().count(), 0);
    let temporary = tempfile::tempdir().unwrap();
    let runner = temporary.path().join("run-vz-test");
    std::fs::write(&runner, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut supervised =
        vz_helper_command(helper, Some(runner.as_os_str()), Some(OsStr::new("900"))).unwrap();
    supervised
        .arg("run")
        .arg("--control-socket")
        .arg("/owned/data/vm-control/probe.sock");
    assert_eq!(supervised.as_std().get_program(), runner);
    assert_eq!(
        supervised.as_std().get_args().collect::<Vec<_>>(),
        vec![
            "--timeout-seconds",
            "900",
            "--",
            "/owned/bin/safeyolo-vm",
            "run",
            "--control-socket",
            "/owned/data/vm-control/probe.sock"
        ]
    );
    for timeout in [
        None,
        Some(OsStr::new("0")),
        Some(OsStr::new("-1")),
        Some(OsStr::new("1.5")),
    ] {
        assert!(vz_helper_command(helper, Some(runner.as_os_str()), timeout).is_err());
    }
    assert!(vz_helper_command(helper, None, Some(OsStr::new("900"))).is_err());
    std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(vz_helper_command(helper, Some(runner.as_os_str()), Some(OsStr::new("900"))).is_err());
    assert!(
        vz_helper_command(
            helper,
            Some(OsStr::new("run-vz-test")),
            Some(OsStr::new("900"))
        )
        .is_err()
    );
}

#[tokio::test]
async fn failed_vz_start_allows_the_owned_runner_to_finish_cleanup() {
    for sandbox_stop_failed in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("cleaned");
        let mut child = Command::new("/bin/sh")
            .args(["-c", "trap 'printf cleaned > \"$1\"; exit 0' TERM; printf ready; while :; do sleep 0.02; done", "runner"])
            .arg(&marker)
            .stdout(std::process::Stdio::piped())
            .spawn().unwrap();
        let mut ready = [0; 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            child.stdout.as_mut().unwrap().read_exact(&mut ready),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&ready, b"ready");
        let startup = io::Error::new(io::ErrorKind::NotFound, "fixture startup failure");
        let stop = if sandbox_stop_failed {
            Err(io::Error::other("helper identity is missing"))
        } else {
            Ok(())
        };
        let error = cleanup_failed_vz_start(startup, stop, &mut child).await;
        assert!(error.to_string().starts_with("fixture startup failure"));
        if sandbox_stop_failed {
            assert!(error.to_string().contains(
                "sandbox stop failed: helper identity is missing; owned VZ launch process stopped"
            ));
        } else {
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert_eq!(error.to_string(), "fixture startup failure");
        }
        assert_eq!(std::fs::read(marker).unwrap(), b"cleaned");
        assert!(child.try_wait().unwrap().is_some());
    }
}

#[tokio::test]
async fn failed_vz_start_preserves_the_startup_and_launch_owner_errors() {
    for sandbox_stop_failed in [false, true] {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; printf ready; exec sleep 60"])
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut ready = [0; 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            child.stdout.as_mut().unwrap().read_exact(&mut ready),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&ready, b"ready");
        let stop = if sandbox_stop_failed {
            Err(io::Error::other("fixture sandbox stop failure"))
        } else {
            Ok(())
        };
        tokio::time::pause();
        let error = cleanup_failed_vz_start(
            io::Error::other("fixture startup failure"),
            stop,
            &mut child,
        )
        .await
        .to_string();
        tokio::time::resume();
        let survived = child.try_wait().unwrap().is_none();
        child.kill().await.unwrap();
        assert!(survived);
        assert!(error.starts_with("fixture startup failure"), "{error}");
        assert!(error.contains("VZ launch-owner cleanup failed: VZ launch owner did not finish cleanup; preserve the disposable instance"), "{error}");
        assert_eq!(
            error.contains("sandbox cleanup failed: fixture sandbox stop failure"),
            sandbox_stop_failed,
            "{error}"
        );
        assert!(!error.contains("cleanup succeeded"));
    }
}

#[test]
fn vz_cpus_uses_configured_positive_value_or_default() {
    assert_eq!(vz_cpus(&serde_json::json!({})), 4);
    assert_eq!(vz_cpus(&serde_json::json!({"cpus": 0})), 4);
    assert_eq!(vz_cpus(&serde_json::json!({"cpus": -2})), 4);
    assert_eq!(vz_cpus(&serde_json::json!({"cpus": "8"})), 4);
    assert_eq!(vz_cpus(&serde_json::json!({"cpus": 1})), 1);
    assert_eq!(vz_cpus(&serde_json::json!({"cpus": 10})), 10);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn prepare_vz_disks_creates_sparse_image_and_preserves_existing_data() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let agent_dir = temp.path().join("sylab");
    std::fs::create_dir_all(&agent_dir).unwrap();
    assert!(
        prepare_vz_disks(&agent_dir, &serde_json::json!({}))
            .unwrap()
            .is_empty()
    );

    let size = 64_u64 * 1024 * 1024;
    let context = serde_json::json!({
        "block_disks": [{"id": "sy-0123456789abcdef", "guest_path": "/build-storage", "size_bytes": size}]
    });
    let created = prepare_vz_disks(&agent_dir, &context).unwrap();
    assert_eq!(created.len(), 1);
    let (img, id) = &created[0];
    assert_eq!(id, "sy-0123456789abcdef");
    assert_eq!(img.metadata().unwrap().len(), size);
    assert_eq!(img.metadata().unwrap().permissions().mode() & 0o777, 0o600);

    // Existing non-empty disk image of matching size must be preserved untouched.
    {
        let mut handle = std::fs::OpenOptions::new().write(true).open(img).unwrap();
        handle.write_all(b"existing-ext4-marker").unwrap();
    }
    let reused = prepare_vz_disks(&agent_dir, &context).unwrap();
    assert_eq!(reused[0].0, *img);
    let mut head = [0_u8; 20];
    std::io::Read::read_exact(&mut std::fs::File::open(img).unwrap(), &mut head).unwrap();
    assert_eq!(&head, b"existing-ext4-marker");

    // Changing configured size for an existing non-empty image must fail instead of misreporting size.
    let resized = serde_json::json!({
        "block_disks": [{"id": "sy-0123456789abcdef", "guest_path": "/build-storage", "size_bytes": size * 2}]
    });
    let err = prepare_vz_disks(&agent_dir, &resized).unwrap_err();
    assert!(err.to_string().contains("configured size"), "{err}");

    // Symlink at image path must be refused without following or modifying target.
    let outside = temp.path().join("outside-secret");
    std::fs::write(&outside, b"keep-me").unwrap();
    let link_context = serde_json::json!({
        "block_disks": [{"id": "sy-symlinktest1234", "guest_path": "/other", "size_bytes": size}]
    });
    std::os::unix::fs::symlink(&outside, agent_dir.join("disks/sy-symlinktest1234.img")).unwrap();
    assert!(prepare_vz_disks(&agent_dir, &link_context).is_err());
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep-me");

    // Reject path-traversal IDs, oversized serials, duplicate IDs, and tiny disks.
    for bad in [
        serde_json::json!({"block_disks": [{"id": "../escape", "size_bytes": size}]}),
        serde_json::json!({"block_disks": [{"id": "012345678901234567890", "size_bytes": size}]}),
        serde_json::json!({"block_disks": [{"id": "sy-dup", "size_bytes": size}, {"id": "sy-dup", "size_bytes": size}]}),
        serde_json::json!({"block_disks": [{"id": "sy-tiny", "size_bytes": 1024}]}),
    ] {
        assert!(prepare_vz_disks(&agent_dir, &bad).is_err(), "{bad}");
    }
}
