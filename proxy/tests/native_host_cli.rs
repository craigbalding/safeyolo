//! Native operator configuration and instance isolation at the installed CLI.

use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
    time::Duration,
};

#[cfg(target_os = "linux")]
#[path = "support/owned_run.rs"]
mod owned_run;

fn cli(root: &Path, args: &[&str]) -> Output {
    invoke(root, args, true)
}

fn invoke(root: &Path, args: &[&str], json: bool) -> Output {
    Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .arg("--instance-dir")
        .arg(root)
        .args(json.then_some("--json"))
        .args(args)
        .output()
        .unwrap()
}
fn value(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn unknown_agent_runtimes(output: Output) -> Value {
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let runtimes = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "Agent runtimes")
        .unwrap();
    assert_eq!(runtimes["status"], "unknown");
    runtimes["details"].clone()
}
fn admin_post(root: &Path, id: &str, operation: &str) -> (u16, Value) {
    let ready: Value =
        serde_json::from_slice(&fs::read(root.join("data/ready.json")).unwrap()).unwrap();
    let address = (
        std::net::Ipv4Addr::LOCALHOST,
        ready["admin_port"].as_u64().unwrap() as u16,
    );
    let token = fs::read_to_string(root.join("data/admin_token")).unwrap();
    let mut stream = TcpStream::connect_timeout(&address.into(), Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "POST /admin/agents/{id}/{operation} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull",
        token.trim()
    ).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let header_end = response
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap()
        + 4;
    let status = std::str::from_utf8(&response[..header_end])
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (
        status,
        serde_json::from_slice(&response[header_end..]).unwrap(),
    )
}
fn initialize(root: &Path) {
    let output = cli(root, &["init"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::create_dir(root.join("bin")).unwrap();
    symlink(env!("CARGO_BIN_EXE_safeyolo"), root.join("bin/safeyolo")).unwrap();
    symlink(
        env!("CARGO_BIN_EXE_safeyolo-proxy"),
        root.join("bin/safeyolo-proxy"),
    )
    .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_selection_checks_bundled_bytes_with_an_unrelated_runsc_on_path() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("instance");
    initialize(&root);
    let inspect = || {
        let output = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .args(["--instance-dir", root.to_str().unwrap(), "--json", "doctor"])
            .env("PATH", root.join("bin"))
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "Linux runtime and namespaces")
            .unwrap();
        if let Some(error) = check["details"]["error"].as_str() {
            assert!(
                check["message"].as_str().unwrap().contains(error),
                "{check}"
            );
        }
        check["details"].clone()
    };
    for name in [
        "runsc",
        "gvisor-bin/gvisor_sentry",
        "gvisor-bin/gvisor-sentry-prewarmer",
        "gvisor-bin/runsc-fd-parking",
        "gvisor-bin/gvisor-proc-umounter",
    ] {
        owned_run::install_runtime(&root, "#!/bin/sh\nexit 0\n");
        let valid = inspect();
        assert_eq!(valid["version"], "release-20261109.0-safeyolo.1", "{valid}");
        assert_eq!(valid["origin"], "bundled");
        let path = root.join("libexec").join(name);
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"changed after valid ELF header")
            .unwrap();
        let changed = inspect();
        assert_eq!(changed["state"], "unavailable");
        assert!(
            changed["error"]
                .as_str()
                .unwrap()
                .contains("checksum differs"),
            "{changed}"
        );
        fs::remove_file(&path).unwrap();
        let missing = inspect();
        assert_eq!(missing["state"], "unavailable");
        assert!(
            missing["error"]
                .as_str()
                .unwrap()
                .contains("reinstall the complete SafeYolo host package"),
            "{missing}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires guest root; run with TMPDIR on the gVisor overlay to cover split device numbers"]
fn profile_tree_remapping_preserves_ownership_and_outside_files() {
    use std::os::unix::fs::{MetadataExt, chown};

    assert_eq!(unsafe { libc::geteuid() }, 0);
    let stage = tempfile::Builder::new()
        .prefix("extract-")
        .tempdir()
        .unwrap();
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let tree = stage.path().join("rootfs-tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("root-file"), "root").unwrap();
    fs::write(tree.join("user-file"), "user").unwrap();
    chown(tree.join("user-file"), Some(1000), Some(1000)).unwrap();
    fs::hard_link(tree.join("root-file"), tree.join("second-link")).unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    symlink(outside.path(), tree.join("outside-symlink")).unwrap();
    chown(stage.path(), Some(1000), Some(1000)).unwrap();

    let archived = cli(
        stage.path(),
        &[
            "host",
            "archive-profile-tree",
            tree.to_str().unwrap(),
            "1000",
        ],
    );
    assert!(
        archived.status.success(),
        "{}",
        String::from_utf8_lossy(&archived.stderr)
    );
    assert_eq!(fs::metadata(&tree).unwrap().uid(), 100000);
    assert_eq!(fs::metadata(tree.join("user-file")).unwrap().uid(), 101000);
    let mapped = cli(
        stage.path(),
        &[
            "host",
            "remap-rootfs",
            tree.to_str().unwrap(),
            "100000",
            "100000",
            "1000",
            "1000",
        ],
    );
    assert!(
        mapped.status.success(),
        "{}",
        String::from_utf8_lossy(&mapped.stderr)
    );
    assert_eq!(fs::metadata(tree.join("user-file")).unwrap().uid(), 1000);
    assert_eq!(fs::metadata(tree.join("root-file")).unwrap().uid(), 100000);
    assert_eq!(outside.as_file().metadata().unwrap().uid(), 0);

    let escape_stage = tempfile::Builder::new()
        .prefix("extract-")
        .tempdir()
        .unwrap();
    fs::set_permissions(escape_stage.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let escape_tree = escape_stage.path().join("rootfs-tree");
    fs::create_dir(&escape_tree).unwrap();
    fs::hard_link(outside.path(), escape_tree.join("outside-hard-link")).unwrap();
    chown(escape_stage.path(), Some(1000), Some(1000)).unwrap();
    let refused = cli(
        escape_stage.path(),
        &[
            "host",
            "archive-profile-tree",
            escape_tree.to_str().unwrap(),
            "1000",
        ],
    );
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("hard link outside"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(fs::metadata(&escape_tree).unwrap().uid(), 0);
    assert_eq!(outside.as_file().metadata().unwrap().uid(), 0);
}

#[test]
fn initialization_makes_only_the_public_ca_world_readable() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("instance");
    let initialized = Command::new("sh")
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .args(["-c", "umask 077; exec \"$@\"", "init-test"])
        .arg(env!("CARGO_BIN_EXE_safeyolo"))
        .arg("--instance-dir")
        .arg(&root)
        .arg("init")
        .output()
        .unwrap();
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let certificate = root.join("certs/mitmproxy-ca-cert.pem");
    assert_eq!(
        fs::metadata(&certificate).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let public = fs::read_to_string(certificate).unwrap();
    assert!(public.contains("BEGIN CERTIFICATE"));
    assert!(!public.contains("PRIVATE KEY"));
    for secret in [
        "certs/mitmproxy-ca.pem",
        "data/admin_token",
        "data/agent_token",
    ] {
        assert_eq!(
            fs::metadata(root.join(secret))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "{secret} must remain private"
        );
    }
}

#[test]
fn host_subscription_import_keeps_provider_files_outside_agent_state() {
    let directory = tempfile::tempdir().unwrap();
    let passphrase_file = directory.path().join("storage-passphrase");
    fs::write(
        &passphrase_file,
        "synthetic-subscription-storage-passphrase",
    )
    .unwrap();
    for storage in ["local", "passphrase"] {
        let root = directory.path().join(storage);
        initialize(&root);
        let input = directory.path().join("host-login.json");
        fs::write(&input, b"{\"private\": \"synthetic-not-json").unwrap();
        let failed = cli(
            &root,
            &[
                "credentials",
                "import-client",
                "account",
                "--client",
                "codex",
                "--auth-file",
                input.to_str().unwrap(),
            ],
        );
        assert!(!failed.status.success());
        assert!(!root.join("data/credentials.key").exists());
        for (client, source) in [
            (
                "codex",
                serde_json::json!({"auth_mode":"chatgpt", "tokens":{
                    "access_token":"header.eyJleHAiOjIwMDAwMDAwMDB9.signature", "refresh_token":"synthetic-host-codex-refresh", "account_id":"host-account"
                }}),
            ),
            (
                "claude",
                serde_json::json!({"claudeAiOauth":{
                    "accessToken":"synthetic-host-claude-access", "refreshToken":"synthetic-host-claude-refresh", "expiresAt":2000000000000_i64, "scopes":["user:inference"]
                }}),
            ),
        ] {
            let bytes = serde_json::to_vec(&source).unwrap();
            fs::write(&input, &bytes).unwrap();
            let mut arguments = vec![
                "credentials",
                "import-client",
                client,
                "--client",
                client,
                "--auth-file",
                input.to_str().unwrap(),
                "--expires-at",
                "2020-01-01T00:00:00Z",
            ];
            if !root.join("data/credentials.key").exists() {
                let unselected = cli(&root, &arguments);
                assert!(!unselected.status.success());
                assert!(String::from_utf8_lossy(&unselected.stderr).contains("--storage"));
                assert!(!root.join("data/credentials.key").exists());
                assert!(!root.join("data/credentials.enc").exists());
            }
            arguments.extend(["--storage", storage]);
            if storage == "passphrase" {
                arguments.extend(["--passphrase-file", passphrase_file.to_str().unwrap()]);
            }
            let imported = cli(&root, &arguments);
            assert!(
                imported.status.success(),
                "{}",
                String::from_utf8_lossy(&imported.stderr)
            );
            assert_eq!(fs::read(&input).unwrap(), bytes);
            assert!(!root.join("agents").exists());
            let vault = if storage == "local" {
                safeyolo_proxy::credentials::open_existing(&root.join("data"))
                    .unwrap()
                    .unwrap()
            } else {
                assert!(safeyolo_proxy::credentials::open_existing(&root.join("data")).is_err());
                let ciphertext = fs::read(root.join("data/credentials.enc")).unwrap();
                let wrong = directory.path().join("wrong-passphrase");
                fs::write(&wrong, "synthetic-wrong-passphrase").unwrap();
                let mut rejected = arguments.clone();
                *rejected.last_mut().unwrap() = wrong.to_str().unwrap();
                assert!(!cli(&root, &rejected).status.success());
                assert_eq!(
                    fs::read(root.join("data/credentials.enc")).unwrap(),
                    ciphertext
                );
                safeyolo_proxy::credentials::Vault::unlock_existing(
                    root.join("data/credentials.enc"),
                    &safeyolo_proxy::credentials::Secret::new(
                        fs::read_to_string(&passphrase_file).unwrap(),
                    ),
                )
                .unwrap()
            };
            let stored = vault.get(client).unwrap().unwrap();
            assert_eq!(stored.credential_type, "oauth2");
            assert_eq!(stored.expires_at.as_deref(), Some("2020-01-01T00:00:00Z"));
            let mut listing_arguments = vec!["credentials", "list"];
            if storage == "passphrase" {
                listing_arguments.extend(["--passphrase-file", passphrase_file.to_str().unwrap()]);
                assert!(String::from_utf8_lossy(&imported.stderr).contains("credentials unlock"));
            }
            let listing = cli(&root, &listing_arguments);
            let output = String::from_utf8_lossy(&listing.stdout);
            assert!(listing.status.success());
            assert!(!output.contains("synthetic-host"));
            assert!(!String::from_utf8_lossy(&imported.stdout).contains("synthetic-host"));
        }
        for service in ["codex", "claude"] {
            assert!(
                root.join(format!("builtin-services/{service}.yaml"))
                    .is_file()
            );
        }
    }
}

#[test]
fn host_events_preserve_configured_audit_rotation_and_retention() {
    use std::io::{Seek, SeekFrom};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let config = root.join("config.toml");
    let mut document = fs::read_to_string(&config)
        .unwrap()
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    document["audit"]["max_bytes"] = toml_edit::value(100_000_000);
    document["audit"]["backups"] = toml_edit::value(10);
    fs::write(config, document.to_string()).unwrap();
    let log = root.join("logs/audit.jsonl");
    let backup = root.join("logs/audit.jsonl.5");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::write(&backup, b"retained historical backup\n").unwrap();
    let mut current = fs::File::create(&log).unwrap();
    current
        .write_all(b"{\"event\":\"historical\",\"summary\":\"")
        .unwrap();
    std::io::copy(&mut std::io::repeat(b' ').take(51_000_000), &mut current).unwrap();
    current.write_all(b"\"}\n").unwrap();
    drop(current);
    let before = fs::metadata(&log).unwrap().len();

    assert_eq!(
        value(cli(&root, &["agent", "stop", "marker"]))["runtime_state"],
        "stopped"
    );
    assert!(fs::metadata(&log).unwrap().len() > before);
    assert!(!root.join("logs/audit.jsonl.1").exists());
    assert_eq!(fs::read(&backup).unwrap(), b"retained historical backup\n");
    let mut current = fs::File::open(&log).unwrap();
    current.seek(SeekFrom::Start(before)).unwrap();
    let mut appended = String::new();
    current.read_to_string(&mut appended).unwrap();
    let event: Value = serde_json::from_str(appended.trim()).unwrap();
    assert_eq!(event["event"], "agent.stopped");
    assert_eq!(event["agent"], "marker");
    assert_eq!(event["details"]["reason"], "user_request");
}

#[cfg(target_os = "linux")]
#[test]
fn foreground_exit_stops_only_its_successful_owned_run_and_retains_saved_files() {
    use owned_run::OwnedRun;

    for (code, keep_running) in [(0, false), (0, true), (9, false)] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize(&root);
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                "alice",
                "--workspace",
                temp.path().to_str().unwrap(),
                "--command",
                "true",
            ],
        ));
        let mut config: toml_edit::DocumentMut = fs::read_to_string(root.join("config.toml"))
            .unwrap()
            .parse()
            .unwrap();
        config["admin_port"] = toml_edit::value(0);
        fs::write(root.join("config.toml"), config.to_string()).unwrap();
        let config_path = root.join("config.toml");
        let _proxy = StopOnDrop(&config_path);
        let home = root.join("agents/alice/home");
        fs::create_dir_all(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(home.join("session"), "retained login fixture").unwrap();
        let mut run = OwnedRun::start(&root);
        let runtime = root.join("agents/alice/runtime.json");
        let mut record: Value = serde_json::from_slice(&fs::read(&runtime).unwrap()).unwrap();
        record["agent_id"] = created["configuration"]["id"].clone();
        record["state"] = "running".into();
        fs::write(&runtime, serde_json::to_vec(&record).unwrap()).unwrap();
        // The native entrypoint runs against a controlled transport. Namespace,
        // run and process ownership checks, launch records and stop are real.
        owned_run::install_runtime(
            &root,
            &format!(
                r#"#!/bin/bash
case "$3" in
  state)
    state=running
    [ ! -e '{root}/stopped' ] || state=stopped
    printf '{{"id":"%s","status":"%s"}}\n' "$4" "$state";;
  exec)
    case "${{@: -1}}" in
      *'observe check') printf stopped;;
      *'observe exec'*) exit {code};;
      *) exit 2;;
    esac;;
  kill|delete) /usr/bin/touch '{root}/stopped';;
  *) exit 2;;
esac
"#,
                root = root.display()
            ),
        );
        // Both lifecycle and observation use this fixture's namespace wrapper.
        // Plain nsenter resets supplementary groups, refused by the fixture's
        // rootless setgroups=deny mapping. Its wrapper preserves host credentials.
        let fixture_command = || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_safeyolo"));
            command
                .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
                .arg("--instance-dir")
                .arg(&root)
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", root.join("bin").display()),
                )
                .env_remove("SAFEYOLO_RUNSC_ROOT");
            command
        };
        let mut command = fixture_command();
        command.args(["agent", "start", "alice", "--foreground"]);
        if keep_running {
            command.arg("--keep-running");
        }
        let output = command.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let observed = value(
            fixture_command()
                .args(["--json", "agent", "status", "alice"])
                .output()
                .unwrap(),
        );
        eprintln!(
            "foreground fixture: code={code}, keep_running={keep_running}, status={observed}, owned_run={:?}, selected_runsc={}",
            fs::read_to_string(&runtime),
            root.join("libexec/runsc").display()
        );
        assert_eq!(observed["exit_code"], code);
        if code == 0 && !keep_running {
            run.assert_exited();
            assert_eq!(observed["runtime_state"], "stopped");
            assert!(
                output.stdout.is_empty(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        } else {
            assert!(run.child.try_wait().unwrap().is_none());
            assert_eq!(
                observed["runtime_state"], "running",
                "code={code}, keep_running={keep_running}, status={observed}"
            );
            assert!(!root.join("stopped").exists());
        }
        assert_eq!(observed["agent_id"], created["configuration"]["id"]);
        assert_eq!(
            fs::read_to_string(home.join("session")).unwrap(),
            "retained login fixture"
        );
        assert!(root.join("policy.toml").is_file());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn holder_stop_pins_the_original_birth_and_run_before_delete() {
    use owned_run::OwnedRun;

    for change in ["none", "birth", "incarnation"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize(&root);
        let configured = value(cli(
            &root,
            &[
                "agent",
                "create",
                "alice",
                "--workspace",
                temp.path().to_str().unwrap(),
            ],
        ));
        let mut run = OwnedRun::start(&root);
        let path = root.join("agents/alice/runtime.json");
        let mut saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        saved["agent_id"] = configured["configuration"]["id"].clone();
        saved["state"] = "running".into();
        fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
        let foreign_root = temp.path().join("foreign");
        fs::create_dir_all(foreign_root.join("bin")).unwrap();
        let mut foreign = OwnedRun::start(&foreign_root);
        let mut changed = saved.clone();
        if change == "birth" {
            changed["holder_token"] = "changed-birth".into();
        } else if change == "incarnation" {
            changed = serde_json::from_slice(
                &fs::read(foreign_root.join("agents/alice/runtime.json")).unwrap(),
            )
            .unwrap();
        }
        fs::write(
            root.join("changed.json"),
            serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        let script = format!(
            r#"#!/bin/sh
case "$3" in
  state) printf '{{"id":"%s","status":"stopped"}}\n' "$4";;
  delete)
    /bin/cp '{root}/agents/alice/runtime.json' '{root}/stopping.json'
    /bin/cp '{root}/changed.json' '{root}/agents/alice/runtime.json'
    if [ '{change}' = incarnation ]; then
      /bin/cp '{foreign}/agents/alice/userns.pid' '{root}/agents/alice/userns.pid'
      /bin/cp '{foreign}/agents/alice/config-share/host-launch-context.json' '{root}/agents/alice/config-share/host-launch-context.json'
    fi;;
  *) exit 2;;
esac
"#,
            root = root.display(),
            foreign = foreign_root.display()
        );
        owned_run::install_runtime(&root, &script);
        let output = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .args([
                "--instance-dir",
                root.to_str().unwrap(),
                "agent",
                "stop",
                "alice",
            ])
            .env("PATH", root.join("bin"))
            .output()
            .unwrap();
        let holder_survived = run.child.try_wait().unwrap().is_none();
        let foreign_survived = foreign.child.try_wait().unwrap().is_none();
        // Reap only fixture-owned children, even when an assertion below fails.
        let _ = run.child.kill();
        run.assert_exited();
        let _ = foreign.child.kill();
        foreign.assert_exited();
        let stopping: Value =
            serde_json::from_slice(&fs::read(root.join("stopping.json")).unwrap()).unwrap();
        assert_eq!(
            stopping["state"], "stopping",
            "authority stayed active at destructive stop"
        );
        assert_eq!(stopping["agent_id"], saved["agent_id"]);
        assert!(foreign_survived, "foreign incarnation was signalled");
        if change == "none" {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!root.join("agents/alice/userns.pid").exists());
        } else {
            assert!(!output.status.success());
            assert!(
                holder_survived,
                "changed holder identity authorized a signal"
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("state was preserved"));
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
                changed
            );
            assert!(root.join("agents/alice/userns.pid").exists());
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unverified_holders_never_authorize_nsenter_or_signal() {
    use owned_run::OwnedRun;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "alice",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let mut run = OwnedRun::start(&root);
    let path = root.join("agents/alice/runtime.json");
    let saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let foreign_root = temp.path().join("foreign");
    fs::create_dir_all(foreign_root.join("bin")).unwrap();
    let mut foreign = OwnedRun::start(&foreign_root);
    fs::write(
        root.join("bin/nsenter"),
        format!(
            "#!/bin/sh\nprintf attempted >> '{}'; exit 99\n",
            root.join("nsenter-attempts").display()
        ),
    )
    .unwrap();
    let mut results = Vec::new();
    for case in [
        "reused",
        "birth",
        "missing-token",
        "lookup-unavailable",
        "zombie",
    ] {
        let mut record = saved.clone();
        record["backend_pid"] = Value::Null;
        record["backend_token"] = Value::Null;
        let pid = match case {
            "reused" => foreign.child.id(),
            "lookup-unavailable" => u32::MAX,
            _ => run.child.id(),
        };
        record["holder_pid"] = pid.into();
        match case {
            "birth" => record["holder_token"] = "different-birth".into(),
            "missing-token" | "lookup-unavailable" => record["holder_token"] = Value::Null,
            "zombie" => {
                run.child.kill().unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while fs::read_to_string(format!("/proc/{pid}/stat"))
                    .unwrap()
                    .rsplit_once(')')
                    .unwrap()
                    .1
                    .split_whitespace()
                    .next()
                    != Some("Z")
                {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            _ => {}
        }
        let bytes = serde_json::to_vec(&record).unwrap();
        fs::write(&path, &bytes).unwrap();
        fs::write(root.join("agents/alice/userns.pid"), pid.to_string()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .args([
                "--instance-dir",
                root.to_str().unwrap(),
                "agent",
                "stop",
                "alice",
            ])
            .env("PATH", root.join("bin"))
            .output()
            .unwrap();
        results.push((
            case,
            output,
            fs::read(&path).unwrap() == bytes,
            foreign.child.try_wait().unwrap().is_none(),
        ));
    }
    run.assert_exited();
    foreign.child.kill().unwrap();
    foreign.assert_exited();
    for (case, output, preserved, survived) in results {
        assert!(!output.status.success(), "{case}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unverified"),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            preserved && survived,
            "{case}: state or foreign process changed"
        );
    }
    assert!(!root.join("nsenter-attempts").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn provider_failures_have_request_correlated_reasons_and_generic_502() {
    use owned_run::OwnedRun;
    use std::os::unix::net::UnixStream;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "alice",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let mut run = OwnedRun::start(&root);
    let record = root.join("agents/alice/runtime.json");
    let saved = fs::read(&record).unwrap();
    fs::create_dir_all(root.join("services")).unwrap();
    fs::write(root.join("services/alice.yaml"), "schema_version: 1\nname: alice\ndefault_host: proofspot.safeyolo.internal\ncapabilities:\n  reader:\n    routes:\n      - methods: [GET]\n        path: /api/**\n").unwrap();
    // Permit the fixture's incoming service bearer at its provider destination
    // so these requests reach the provider failure checks.
    fs::write(root.join("policy.toml"), format!(
        "[hosts.\"proofspot.safeyolo.internal\"]\nservice='alice'\negress='allow'\nallow=['unknown:*']\n[hosts.\"*\"]\negress='deny'\n[agents.alice]\nagent_id='ag-11111111111111111111111111111111'\nfolder={}\n[agents.bob]\nagent_id='ag-22222222222222222222222222222222'\n[agents.bob.services.alice]\ncapability='reader'\n", serde_json::to_string(temp.path().to_str().unwrap()).unwrap()
    )).unwrap();
    let socket = root.join("bob.sock");
    let config = root.join("config.toml");
    fs::write(&config, format!("admin_port=0\nflow_store_enabled=false\nagent_api_enabled=true\ngateway_services_dir='services'\nreadiness_file='data/ready.json'\n[[listeners]]\nagent_id='bob'\nsocket_path={}\n", serde_json::to_string(socket.to_str().unwrap()).unwrap())).unwrap();
    owned_run::install_runtime(
        &root,
        &format!(
            r#"#!/bin/sh
mode=$(/bin/cat '{root}/mode')
case "$3" in
  state)
    [ "$mode" != state-error ] || {{ printf 'private-stderr secret-token' >&2; exit 1; }}
    if [ "$mode" = not-ready ]; then state=stopped; else state=running; fi
    printf '{{"id":"%s","status":"%s"}}\n' "$4" "$state";;
  port-forward)
    case "$mode" in
      refused) printf 'connection was refused: /private/path secret-token' >&2; exit 1;;
      timeout) exec /bin/sleep 30;;
      *) printf 'private-stderr secret-token' >&2; exit 1;;
    esac;;
  delete) exit 0;;
  *) exit 2;;
esac
"#,
            root = root.display()
        ),
    );
    fs::write(root.join("mode"), "refused").unwrap();
    let log = root.join("process.log");
    let _stop = StopOnDrop(&config);
    let mut proxy = Command::new(env!("CARGO_BIN_EXE_safeyolo-proxy"))
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .args(["--config", config.to_str().unwrap()])
        .env("SAFEYOLO_CONFIG_DIR", &root)
        .env("PATH", root.join("bin"))
        .stdout(fs::File::create(&log).unwrap())
        .stderr(fs::File::options().append(true).open(&log).unwrap())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !root.join("data/ready.json").is_file() || !socket.exists() {
        assert!(
            proxy.try_wait().unwrap().is_none(),
            "{}",
            fs::read_to_string(&log).unwrap()
        );
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let request = |url: &str, token: &str| {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(25)))
            .unwrap();
        let host = url
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap();
        write!(stream, "GET {url} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        let end = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        (
            String::from_utf8(bytes[..end].to_vec()).unwrap(),
            bytes[end..].to_vec(),
        )
    };
    let api_token = fs::read_to_string(root.join("data/agent_token")).unwrap();
    let (_, body) = request(
        "http://_safeyolo.proxy.internal/gateway/services",
        api_token.trim(),
    );
    let services: Value = serde_json::from_slice(&body).unwrap();
    let token = services["authorized"]["alice"]["token"].as_str().unwrap();
    for (mode, reason) in [
        ("not-ready", "provider runtime is not ready"),
        (
            "namespace",
            "provider namespace control is unavailable or recovery failed",
        ),
        (
            "state-error",
            "provider runsc command, state or port forwarding failed",
        ),
        (
            "forward-error",
            "provider runsc command, state or port forwarding failed",
        ),
        ("refused", "provider guest port refused the connection"),
        ("timeout", "provider transport timed out"),
    ] {
        fs::write(root.join("mode"), mode).unwrap();
        if mode == "namespace" {
            let mut changed: Value = serde_json::from_slice(&saved).unwrap();
            changed["holder_token"] = "unverified-holder".into();
            changed["backend_token"] = "unverified-backend".into();
            fs::write(&record, serde_json::to_vec(&changed).unwrap()).unwrap();
        } else {
            fs::write(&record, &saved).unwrap();
        }
        let (head, body) = request("http://proofspot.safeyolo.internal:8764/api/ready", token);
        assert!(head.starts_with("HTTP/1.1 502"), "{mode}: {head}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            serde_json::json!({"error":"Proxy request failed"}),
            "{mode}"
        );
        let request_id = head
            .lines()
            .find_map(|line| line.strip_prefix("x-safeyolo-request-id: "))
            .unwrap()
            .trim();
        let logs = fs::read_to_string(&log).unwrap();
        assert!(
            logs.contains(&format!("request {request_id} failed: {reason}")),
            "{mode}: {logs}"
        );
        assert!(
            !logs.contains("secret-token")
                && !logs.contains("private-stderr")
                && !logs.contains("/private/path")
        );
        assert!(
            !fs::read_to_string(root.join("logs/audit.jsonl"))
                .unwrap()
                .contains("traffic.egress")
        );
    }
    fs::write(&record, saved).unwrap();
    fs::write(root.join("mode"), "not-ready").unwrap();
    let stopped = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .args([
            "--instance-dir",
            root.to_str().unwrap(),
            "agent",
            "stop",
            "alice",
        ])
        .env("PATH", root.join("bin"))
        .output()
        .unwrap();
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    run.assert_exited();
    value(cli(&root, &["stop"]));
    proxy.wait().unwrap();
}

fn initialize_tmux_launcher(root: &Path) {
    initialize(root);
    let paths = std::env::var_os("PATH").expect("native launcher fixtures require PATH");
    let tmux = std::env::split_paths(&paths)
        .map(|directory| directory.join("tmux"))
        .find(|path| {
            path.is_file() && fs::metadata(path).unwrap().permissions().mode() & 0o111 != 0
        })
        .expect("native launcher fixtures require an installed tmux executable");
    symlink(fs::canonicalize(tmux).unwrap(), root.join("bin/tmux")).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn concurrent_starts_reuse_a_terminal_before_guest_command_observation() {
    use owned_run::OwnedRun;
    use std::process::Stdio;

    for pause in ["transport", "entrypoint", "absent-pane"] {
        let entrypoint_paused = pause != "transport";
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize_tmux_launcher(&root);
        let workspace = temp.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let launcher = temp.path().join("launcher.sh");
        let preset = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../cli/src/safeyolo/launchers/tmux-window.sh");
        let script = format!(
            r#"#!/bin/bash
case "$1" in
  launch)
    '{preset}' launch > "$SAFEYOLO_CONFIG_DIR/target.json" || exit
    printf ready > "$SAFEYOLO_CONFIG_DIR/launcher-ready"
    read -r release < "$SAFEYOLO_CONFIG_DIR/launcher-gate"
    /bin/cat "$SAFEYOLO_CONFIG_DIR/target.json";;
  pre_launch|post_launch|on_exit)
    printf '%s %s\n' "$SAFEYOLO_LAUNCH_ID" "$1" >> "$SAFEYOLO_CONFIG_DIR/hooks";;
  *) exec '{preset}' "$@";;
esac
"#,
            preset = preset.display()
        );
        fs::write(&launcher, script).unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                "alice",
                "--workspace",
                workspace.to_str().unwrap(),
                "--command",
                "printf marker",
                "--launcher",
                launcher.to_str().unwrap(),
            ],
        ));
        let mut document: toml_edit::DocumentMut = fs::read_to_string(root.join("config.toml"))
            .unwrap()
            .parse()
            .unwrap();
        document["admin_port"] = toml_edit::value(0);
        fs::write(root.join("config.toml"), document.to_string()).unwrap();
        let config = root.join("config.toml");
        let _proxy = StopOnDrop(&config);
        let run = OwnedRun::start(&root);
        let path_env = format!("{}:/usr/bin:/bin", root.join("bin").display());
        let selected_cli = |args: &[&str]| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_safeyolo"));
            command
                .arg("--json")
                .args(["--instance-dir", root.to_str().unwrap()])
                .args(args)
                .env("PATH", &path_env)
                .env_remove("SAFEYOLO_RUNSC_ROOT");
            command
        };
        for name in ["launcher-gate", "entrypoint-gate", "transport-gate"] {
            let path = std::ffi::CString::new(root.join(name).to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        struct Gates<'a>(&'a Path);
        impl Drop for Gates<'_> {
            fn drop(&mut self) {
                for name in ["launcher-gate", "entrypoint-gate", "transport-gate"] {
                    if let Ok(mut gate) = std::fs::OpenOptions::new()
                        .write(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(self.0.join(name))
                    {
                        let _ = gate.write_all(b"release\n");
                    }
                }
                let _ = Command::new("tmux")
                    .arg("-S")
                    .arg(self.0.join("data/tmux.sock"))
                    .arg("kill-server")
                    .output();
            }
        }
        use std::os::unix::fs::OpenOptionsExt;
        let _gates = Gates(&root);
        // Gate the actual native entrypoint, or the controlled guest transport,
        // while using real namespace identity checks, tmux and the Admin route.
        // The fixture supplies no installed guest or physical-platform proof.
        fs::remove_file(root.join("bin/safeyolo")).unwrap();
        fs::write(
            root.join("bin/safeyolo"),
            format!(
                r#"#!/bin/bash
if [ "$4" = entrypoint ] && [ '{pause}' != transport ]; then
  printf ready > "$SAFEYOLO_CONFIG_DIR/entrypoint-ready"
  read -r release < "$SAFEYOLO_CONFIG_DIR/entrypoint-gate"
fi
exec '{binary}' "$@"
"#,
                binary = env!("CARGO_BIN_EXE_safeyolo")
            ),
        )
        .unwrap();
        fs::set_permissions(root.join("bin/safeyolo"), fs::Permissions::from_mode(0o755)).unwrap();
        owned_run::install_runtime(
            &root,
            &format!(
                r#"#!/bin/bash
case "$3" in
  state) printf '{{"id":"%s","status":"running"}}\n' "$4";;
  exec)
    case "${{@: -1}}" in
      *'observe check')
        [ ! -e '{root}/observer-error' ] || exit 2
        if [ -e '{root}/observed' ]; then printf running; else printf stopped; fi;;
      *'observe exec'*)
        printf '%s\n' "$$" >> '{root}/starts'
        read -r release < '{root}/transport-gate'
        printf ready > '{root}/observed'
        exec /bin/sleep 30;;
      *) exit 2;;
    esac;;
  *) exit 2;;
esac
"#,
                root = root.display()
            ),
        );
        let runtime = fs::read(root.join("agents/alice/runtime.json")).unwrap();
        let status = value(
            selected_cli(&["agent", "status", "alice"])
                .output()
                .unwrap(),
        );
        assert_eq!(status["runtime_state"], "running");
        assert_eq!(status["agent_state"], "stopped");
        struct Calls<'a> {
            children: Vec<std::process::Child>,
            completed: Vec<Output>,
            root: &'a Path,
            pause: &'a str,
        }
        impl Calls<'_> {
            fn read_diagnostic(label: &str, reader: &mut impl Read) -> Vec<u8> {
                let mut bytes = Vec::new();
                let result = reader.take(16 * 1024).read_to_end(&mut bytes);
                eprintln!(
                    "{label} (at most 16384 bytes, read={result:?}):\n{}",
                    String::from_utf8_lossy(&bytes)
                );
                bytes
            }

            fn pipe_diagnostic(label: &str, pipe: &mut (impl Read + std::os::fd::AsRawFd)) {
                // A live CLI or an inherited pipe can remain open at a failed gate.
                // Read only the bytes available now; never wait for EOF in cleanup.
                let fd = pipe.as_raw_fd();
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                if flags < 0
                    || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
                {
                    eprintln!("{label}: {}", std::io::Error::last_os_error());
                    return;
                }
                Self::read_diagnostic(label, pipe);
            }

            fn child_diagnostic(label: &str, child: &mut std::process::Child) {
                eprintln!("{label}: pid={} status={:?}", child.id(), child.try_wait());
                if let Some(stdout) = child.stdout.as_mut() {
                    Self::pipe_diagnostic(&format!("{label} stdout"), stdout);
                }
                if let Some(stderr) = child.stderr.as_mut() {
                    Self::pipe_diagnostic(&format!("{label} stderr"), stderr);
                }
            }

            fn diagnostics(&mut self) {
                eprintln!("{}: fixture diagnostics before cleanup", self.pause);
                for marker in ["launcher-ready", "entrypoint-ready", "starts", "observed"] {
                    eprintln!("{marker}={}", self.root.join(marker).exists());
                }
                let mut launch_pid_is_u64 = false;
                for name in [
                    "agents/alice/current-launch.json",
                    "target.json",
                    "hooks",
                    "starts",
                ] {
                    match fs::File::open(self.root.join(name)) {
                        Ok(mut file) => {
                            let bytes = Self::read_diagnostic(name, &mut file);
                            if name.ends_with("current-launch.json") {
                                let record: Value =
                                    serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                                launch_pid_is_u64 = record["pid"].is_u64();
                            }
                        }
                        Err(error) => eprintln!("{name}: {error}"),
                    }
                }
                eprintln!("launch_pid_is_u64={launch_pid_is_u64}");
                for (index, child) in self.children.iter_mut().enumerate() {
                    Self::child_diagnostic(&format!("start child {index} before kill"), child);
                }
                for (index, output) in self.completed.iter().enumerate() {
                    eprintln!("completed start child {index}: status={}", output.status);
                    Self::read_diagnostic(
                        &format!("completed start child {index} stdout"),
                        &mut output.stdout.as_slice(),
                    );
                    Self::read_diagnostic(
                        &format!("completed start child {index} stderr"),
                        &mut output.stderr.as_slice(),
                    );
                }
                // Query only this fixture's private server. Each command has its own
                // short diagnostic budget, independent of the unchanged gate timeout.
                for args in [
                    vec![
                        "list-panes",
                        "-a",
                        "-F",
                        "#{pane_id} pid=#{pane_pid} dead=#{pane_dead} status=#{pane_dead_status} launch=#{@safeyolo_launch_id} command=#{pane_current_command}",
                    ],
                    vec!["capture-pane", "-p", "-S", "-80"],
                ] {
                    let label = format!("tmux {}", args[0]);
                    match Command::new(self.root.join("bin/tmux"))
                        .arg("-S")
                        .arg(self.root.join("data/tmux.sock"))
                        .args(args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                    {
                        Ok(mut child) => {
                            let deadline = std::time::Instant::now() + Duration::from_secs(1);
                            loop {
                                match child.try_wait() {
                                    Ok(None) if std::time::Instant::now() < deadline => {
                                        std::thread::sleep(Duration::from_millis(10));
                                    }
                                    result => {
                                        eprintln!("{label}: completion={result:?}");
                                        break;
                                    }
                                }
                            }
                            Self::child_diagnostic(&label, &mut child);
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                        Err(error) => eprintln!("{label}: {error}"),
                    }
                }
            }
        }
        impl Drop for Calls<'_> {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.diagnostics();
                }
                for child in &mut self.children {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let mut calls = Calls {
            children: vec![
                selected_cli(&["agent", "start", "alice"])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            ],
            completed: Vec::new(),
            root: &root,
            pause,
        };
        let wait_for = |gate: &str, check: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !check() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{pause}: fixture gate not reached: {gate}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let launch_path = root.join("agents/alice/current-launch.json");
        let launch =
            || -> Value { serde_json::from_slice(&fs::read(&launch_path).unwrap()).unwrap() };
        wait_for(
            if entrypoint_paused {
                "launcher-ready and entrypoint-ready"
            } else {
                "launcher-ready and starts and launch PID"
            },
            &|| {
                root.join("launcher-ready").exists()
                    && if entrypoint_paused {
                        root.join("entrypoint-ready").exists()
                    } else {
                        root.join("starts").exists() && launch()["pid"].is_u64()
                    }
            },
        );
        assert!(calls.children[0].try_wait().unwrap().is_none());
        calls.children.push(
            selected_cli(&["agent", "start", "alice"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        fs::OpenOptions::new()
            .write(true)
            .open(root.join("launcher-gate"))
            .unwrap()
            .write_all(b"release\n")
            .unwrap();
        let mut results = Vec::new();
        while !calls.children.is_empty() {
            let child = calls.children.remove(0);
            calls.completed.push(child.wait_with_output().unwrap());
            let output = calls.completed.last().unwrap();
            assert!(
                output.status.success(),
                "{pause}: status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            results.push(serde_json::from_slice::<Value>(&output.stdout).unwrap());
        }
        for result in &results {
            assert_eq!(result["agent_id"], created["configuration"]["id"]);
            assert_eq!(result["run_id"], status["run_id"]);
            assert_eq!(result["launch_id"], results[0]["launch_id"]);
            assert_eq!(
                result["agent_state"],
                if entrypoint_paused {
                    "starting"
                } else {
                    "launching"
                }
            );
        }
        let pending_record = launch();
        let tmux = |args: &[&str]| {
            Command::new("tmux")
                .args(["-S", pending_record["tmux_socket"].as_str().unwrap()])
                .args(args)
                .output()
                .unwrap()
        };
        let pane = pending_record["pane_id"].as_str().unwrap();
        let pane_observation = || {
            let output = tmux(&[
                "display-message",
                "-p",
                "-t",
                pane,
                "#{@safeyolo_launch_id}:#{pane_dead}",
            ]);
            assert!(output.status.success());
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        let live_pane = format!("{}:0", pending_record["launch_id"].as_str().unwrap());
        assert_eq!(pane_observation(), live_pane);
        if entrypoint_paused {
            assert!(!root.join("starts").exists());
            let saved_launch = fs::read(&launch_path).unwrap();
            let change = if pause == "absent-pane" {
                tmux(&["kill-pane", "-t", pane])
            } else {
                tmux(&[
                    "set-option",
                    "-p",
                    "-t",
                    pane,
                    "@safeyolo_launch_id",
                    "another-launch",
                ])
            };
            assert!(change.status.success());
            let unknown = value(
                selected_cli(&["agent", "status", "alice"])
                    .output()
                    .unwrap(),
            );
            assert_eq!(unknown["agent_state"], "unknown", "{pause}: {unknown}");
            assert_eq!(unknown["runtime_state"], "running");
            assert_eq!(unknown["run_id"], status["run_id"]);
            assert_eq!(unknown["terminal_state"], "absent");
            assert_eq!(unknown["attachable"], false);
            let refused = selected_cli(&["agent", "start", "alice"]).output().unwrap();
            assert!(!refused.status.success());
            assert!(
                String::from_utf8_lossy(&refused.stderr)
                    .contains("API 409 Conflict: Agent cannot start while unknown")
            );
            let (code, refused) = admin_post(
                &root,
                created["configuration"]["id"].as_str().unwrap(),
                "start",
            );
            assert_eq!(code, 409, "{refused}");
            assert_eq!(refused["error"], "Agent cannot start while unknown");
            assert_eq!(fs::read(&launch_path).unwrap(), saved_launch);
            assert_eq!(
                fs::read(root.join("agents/alice/runtime.json")).unwrap(),
                runtime
            );
            assert!(!root.join("starts").exists());
            assert!(!root.join("hooks").exists());
            assert_eq!(
                owned_run::process_token(run.child.id()),
                serde_json::from_slice::<Value>(&runtime).unwrap()["backend_token"]
            );
            if pause == "absent-pane" {
                continue;
            }
            assert_eq!(pane_observation(), "another-launch:0");
            assert!(
                tmux(&[
                    "set-option",
                    "-p",
                    "-t",
                    pane,
                    "@safeyolo_launch_id",
                    pending_record["launch_id"].as_str().unwrap(),
                ])
                .status
                .success()
            );
            assert_eq!(pane_observation(), live_pane);
        }
        if pause == "transport" {
            let pending = fs::read(&launch_path).unwrap();
            let record = launch();
            let mut wrong_birth = record.clone();
            wrong_birth["process_token"] = "different-birth".into();
            let changed = serde_json::to_vec(&wrong_birth).unwrap();
            fs::write(&launch_path, &changed).unwrap();
            let refused = selected_cli(&["agent", "start", "alice"]).output().unwrap();
            assert!(!refused.status.success());
            assert!(
                String::from_utf8_lossy(&refused.stderr)
                    .contains("API 409 Conflict: Agent cannot start while finishing")
            );
            assert_eq!(fs::read(&launch_path).unwrap(), changed);
            assert_eq!(
                owned_run::process_token(record["pid"].as_u64().unwrap() as u32),
                record["process_token"].as_str().unwrap()
            );
            fs::write(&launch_path, &pending).unwrap();
        }
        if entrypoint_paused {
            assert!(!root.join("starts").exists());
            fs::OpenOptions::new()
                .write(true)
                .open(root.join("entrypoint-gate"))
                .unwrap()
                .write_all(b"release\n")
                .unwrap();
        }
        wait_for("starts", &|| root.join("starts").exists());
        // The child can start before the parent publishes its PID and birth token.
        // This launch's post_launch hook follows that publication.
        let post_launch_line = format!("{} post_launch", results[0]["launch_id"].as_str().unwrap());
        wait_for("post_launch hook", &|| {
            fs::read_to_string(root.join("hooks"))
                .is_ok_and(|hooks| hooks.lines().any(|line| line == post_launch_line))
        });
        fs::OpenOptions::new()
            .write(true)
            .open(root.join("transport-gate"))
            .unwrap()
            .write_all(b"release\n")
            .unwrap();
        wait_for("observed", &|| root.join("observed").exists());
        // Observe the first confirmation through Admin, before the CLI can
        // mask a stale projection with its preliminary runtime observation.
        let (code, running) = admin_post(
            &root,
            created["configuration"]["id"].as_str().unwrap(),
            "start",
        );
        assert_eq!(code, 200, "{running}");
        assert_eq!(running["agent_state"], "running");
        assert_eq!(running["launch_id"], results[0]["launch_id"]);
        assert_eq!(running["terminal_state"], "running");
        assert_eq!(running["attachable"], true);
        assert_eq!(pane_observation(), live_pane);
        assert_eq!(launch()["state"], "running");
        assert_eq!(
            fs::read_to_string(root.join("starts"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(
            fs::read_to_string(root.join("hooks"))
                .unwrap()
                .lines()
                .count(),
            2
        );
        assert_eq!(
            fs::read(root.join("agents/alice/runtime.json")).unwrap(),
            runtime
        );
        assert!(Path::new(&format!("/proc/{}", run.child.id())).exists());
        let saved_launch = fs::read(&launch_path).unwrap();
        for failure in ["stopped", "error"] {
            if failure == "stopped" {
                fs::remove_file(root.join("observed")).unwrap();
            } else {
                fs::write(root.join("observer-error"), b"unverified guest observation").unwrap();
            }
            let unknown = value(
                selected_cli(&["agent", "status", "alice"])
                    .output()
                    .unwrap(),
            );
            assert_eq!(unknown["agent_state"], "unknown", "{failure}: {unknown}");
            assert_eq!(unknown["terminal_state"], "running");
            assert_eq!(unknown["attachable"], true);
            assert_eq!(pane_observation(), live_pane);
            let refused = selected_cli(&["agent", "start", "alice"]).output().unwrap();
            assert!(!refused.status.success());
            assert!(
                String::from_utf8_lossy(&refused.stderr)
                    .contains("API 409 Conflict: Agent cannot start while unknown")
            );
            assert_eq!(fs::read(&launch_path).unwrap(), saved_launch);
            assert_eq!(
                fs::read(root.join("agents/alice/runtime.json")).unwrap(),
                runtime
            );
            assert_eq!(
                fs::read_to_string(root.join("starts"))
                    .unwrap()
                    .lines()
                    .count(),
                1
            );
            fs::write(root.join("observed"), b"ready").unwrap();
        }
        // A guest command without a current managed launch is reported as
        // manual, even if the old launch's terminal still exists.
        fs::remove_file(root.join("observer-error")).unwrap();
        let mut exited = launch();
        exited["state"] = "exited".into();
        let unclaimed = serde_json::to_vec(&exited).unwrap();
        fs::write(&launch_path, &unclaimed).unwrap();
        let (code, manual) = admin_post(
            &root,
            created["configuration"]["id"].as_str().unwrap(),
            "start",
        );
        assert_eq!(code, 200, "{manual}");
        assert_eq!(manual["agent_state"], "manual");
        assert_eq!(manual["launcher"]["kind"], "manual");
        assert_eq!(manual["terminal_state"], "absent");
        assert_eq!(manual["attachable"], false);
        assert_eq!(manual["run_id"], status["run_id"]);
        assert_eq!(pane_observation(), live_pane);
        assert_eq!(fs::read(&launch_path).unwrap(), unclaimed);
        assert_eq!(
            fs::read(root.join("agents/alice/runtime.json")).unwrap(),
            runtime
        );
        assert_eq!(
            fs::read_to_string(root.join("starts"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(
            fs::read_to_string(root.join("hooks"))
                .unwrap()
                .lines()
                .count(),
            2
        );
        fs::write(&launch_path, &saved_launch).unwrap();
    }
}

struct StopOnDrop<'a>(&'a Path);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        let _ = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .arg("--config")
            .arg(self.0)
            .arg("stop")
            .output();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn failed_preboot_start_retires_only_its_run_and_preserves_peer_listeners() {
    use owned_run::OwnedRun;
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("i");
    initialize(&root);
    // Direct CLI and Admin retries need the same checked bundled fixture.
    owned_run::install_runtime(&root, "#!/bin/sh\nexit 17\n");
    for name in ["alice", "marker"] {
        value(cli(
            &root,
            &[
                "agent",
                "create",
                name,
                "--workspace",
                temp.path().to_str().unwrap(),
                "--launcher",
                "supervisor",
            ],
        ));
    }
    let mut config: toml_edit::DocumentMut = fs::read_to_string(root.join("config.toml"))
        .unwrap()
        .parse()
        .unwrap();
    config["admin_port"] = toml_edit::value(0);
    fs::write(root.join("config.toml"), config.to_string()).unwrap();
    let mut policy: toml_edit::DocumentMut = fs::read_to_string(root.join("policy.toml"))
        .unwrap()
        .parse()
        .unwrap();
    policy["agents"]["alice"]["network_slot"] = toml_edit::value(0);
    policy["agents"]["marker"]["network_slot"] = toml_edit::value(1);
    fs::write(root.join("policy.toml"), policy.to_string()).unwrap();

    // Reach the real preboot transaction with minimal installed-layout inputs.
    // These staging fixtures supply no executable guest or platform proof.
    let assets = root.join("assets/guest");
    fs::create_dir_all(&assets).unwrap();
    for name in [
        "guest-init",
        "guest-init-static",
        "guest-init-per-run",
        "guest-proxy-forwarder",
        "guest-shell-bridge",
        "guest-desktop",
    ] {
        fs::write(assets.join(name), b"#!/bin/sh\n").unwrap();
    }
    let mut header = [0_u8; 20];
    header[..4].copy_from_slice(b"\x7fELF");
    fs::write(assets.join("safeyolo-guest"), header).unwrap();
    fs::create_dir_all(root.join("assets/skills/safeyolo")).unwrap();
    fs::write(
        root.join("assets/skills/safeyolo/SKILL.md"),
        "staging fixture",
    )
    .unwrap();
    // This small input needs real subordinate ownership. The shared instance
    // filesystem can remap chown, so keep only the empty rootfs fixture here.
    // Binaries, logs and runtime output stay under the caller's disk TMPDIR.
    let rootfs_input = tempfile::tempdir_in("/var/tmp").unwrap();
    let rootfs = rootfs_input.path().join("rootfs-tree");
    fs::create_dir_all(root.join("share")).unwrap();
    std::os::unix::fs::symlink(&rootfs, root.join("share/rootfs-tree")).unwrap();
    for path in [
        "etc",
        "workspace",
        "safeyolo",
        "safeyolo-status",
        "home/agent",
        "usr/local/share/ca-certificates",
    ] {
        fs::create_dir_all(rootfs.join(path)).unwrap();
    }
    fs::write(
        rootfs.join("usr/local/share/ca-certificates/safeyolo.crt"),
        b"",
    )
    .unwrap();
    // The temporary parent is private. Permit owned fixture cleanup after
    // assigning the staging directory's required subordinate root UID/GID.
    fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o777)).unwrap();
    let (uid_base, gid_base) = owned_run::subordinate_bases();
    assert!(
        Command::new("sudo")
            .args(["-n", "chown", &format!("{uid_base}:{gid_base}")])
            .arg(&rootfs)
            .status()
            .unwrap()
            .success(),
        "preboot fixture requires guest sudo for subordinate root ownership"
    );

    assert_eq!(fs::metadata(&rootfs).unwrap().uid(), uid_base);
    assert_eq!(fs::metadata(&rootfs).unwrap().gid(), gid_base);

    let _peer = OwnedRun::start(&root);
    // The retired map supplied these fields in the earlier fixture. Use the
    // same host-owned run/boot fields as production, bound to this observed run.
    let peer_path = root.join("agents/alice/runtime.json");
    let mut peer: Value = serde_json::from_slice(&fs::read(&peer_path).unwrap()).unwrap();
    peer["agent_id"] = policy["agents"]["alice"]["agent_id"]
        .as_str()
        .unwrap()
        .into();
    peer["ip"] = "10.200.0.1".into();
    peer["state"] = "running".into();
    fs::write(&peer_path, serde_json::to_vec(&peer).unwrap()).unwrap();
    let context = root.join("agents/alice/config-share/host-launch-context.json");
    let mut boot: Value = serde_json::from_slice(&fs::read(&context).unwrap()).unwrap();
    boot["agent_id"] = peer["agent_id"].clone();
    boot["ip"] = peer["ip"].clone();
    fs::write(context, serde_json::to_vec(&boot).unwrap()).unwrap();
    let peer_runtime = fs::read(root.join("agents/alice/runtime.json")).unwrap();
    let peer_launch = root.join("agents/alice/current-launch.json");
    fs::write(
        &peer_launch,
        b"{\"state\":\"exited\",\"launch_id\":\"retained-peer\"}\n",
    )
    .unwrap();
    let map = root.join("data/agent_map.json");
    fs::write(&map, b"retired-map-must-not-be-read").unwrap();
    let config_path = root.join("config.toml");
    let _stop = StopOnDrop(&config_path);
    value(
        Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
            .arg("--json")
            .args(["--instance-dir", root.to_str().unwrap(), "start"])
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", root.join("bin").display()),
            )
            .output()
            .unwrap(),
    );
    let proxy_process = fs::read(root.join("data/proxy-process.json")).unwrap();
    let peer_socket = root.join("agents/alice/proxy/proxy.sock");
    let peer_inode = fs::metadata(&peer_socket).unwrap_or_else(|error| {
        panic!(
            "peer listener missing: {error}; config={}; status={}",
            fs::read_to_string(&config_path).unwrap(),
            String::from_utf8_lossy(&cli(&root, &["agent", "status", "alice"]).stdout),
        )
    });
    let peer_launch_bytes = fs::read(&peer_launch).unwrap();
    let marker_socket = root.join("agents/marker/proxy/proxy.sock");
    let marker_directory = marker_socket.parent().unwrap();
    fs::write(marker_directory, b"occupied directory").unwrap();
    let failed = cli(&root, &["agent", "start", "marker", "--sandbox-only"]);
    assert!(!failed.status.success());
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("listener update was not acknowledged"),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(!root.join("agents/marker/runtime.json").exists());
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "stopped"
    );
    let saved_map = fs::read(&map).unwrap();
    let listener_lock = root.join("data/native-listeners.lock");
    fs::remove_file(&listener_lock).unwrap();
    fs::create_dir(&listener_lock).unwrap();
    let failed = cli(&root, &["agent", "start", "marker", "--sandbox-only"]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("preboot rollback failed"));
    assert!(!root.join("agents/marker/runtime.json").exists());
    assert_eq!(fs::read(&map).unwrap(), saved_map);
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "stopped"
    );
    fs::remove_dir(&listener_lock).unwrap();
    fs::remove_file(marker_directory).unwrap();
    fs::create_dir(marker_directory).unwrap();
    let foreign_listener = UnixListener::bind(&marker_socket).unwrap();
    let failed = cli(&root, &["agent", "start", "marker", "--sandbox-only"]);
    assert!(!failed.status.success());
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("listener update was not acknowledged")
    );
    assert!(!root.join("agents/marker/runtime.json").exists());
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "stopped"
    );
    // Ordinary named start uses authenticated Admin, unlike sandbox-only.
    let failed = cli(&root, &["agent", "start", "marker"]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("API 500"));
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("listener update was not acknowledged")
    );
    assert!(!root.join("agents/marker/runtime.json").exists());
    assert!(
        fs::read_to_string(root.join("logs/proxy.log"))
            .unwrap()
            .contains("configuration reload failed: listener already active")
    );
    assert_eq!(fs::read(&map).unwrap(), saved_map);
    assert_eq!(
        fs::read(root.join("agents/alice/runtime.json")).unwrap(),
        peer_runtime
    );
    assert_eq!(fs::read(&peer_launch).unwrap(), peer_launch_bytes);
    assert_eq!(
        fs::read(root.join("data/proxy-process.json")).unwrap(),
        proxy_process
    );
    use std::os::unix::fs::MetadataExt;
    assert_eq!(fs::metadata(&peer_socket).unwrap().ino(), peer_inode.ino());
    assert!(std::os::unix::net::UnixStream::connect(&peer_socket).is_ok());
    drop(foreign_listener);
    fs::remove_file(&marker_socket).unwrap();
    // Restoring the listener lets the same start reach ACL preparation, before
    // backend creation. Its failure must retire this run and permit retry.
    // Restricted hosts enter through the wrapper installed by host prepare.
    // The injected unshare below exits before creating any namespaces.
    let namespace_entry = root.join("host/namespace-entry");
    fs::create_dir_all(namespace_entry.parent().unwrap()).unwrap();
    fs::write(&namespace_entry, b"#!/bin/sh\nexec \"$@\"\n").unwrap();
    fs::set_permissions(&namespace_entry, fs::Permissions::from_mode(0o755)).unwrap();
    let namespace_attempt = root.join("namespace-attempted");
    let unshare = root.join("bin/unshare");
    fs::write(
        &unshare,
        format!(
            "#!/bin/sh\nprintf attempted > '{}'\nexit 17\n",
            namespace_attempt.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&unshare, fs::Permissions::from_mode(0o755)).unwrap();
    let acl = root.join("bin/setfacl");
    fs::write(&acl, b"#!/bin/sh\nexit 17\n").unwrap();
    fs::set_permissions(&acl, fs::Permissions::from_mode(0o755)).unwrap();
    let retried = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .args([
            "--instance-dir",
            root.to_str().unwrap(),
            "agent",
            "start",
            "marker",
            "--sandbox-only",
        ])
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .output()
        .unwrap();
    assert!(!retried.status.success());
    assert!(
        String::from_utf8_lossy(&retried.stderr)
            .contains("setfacl failed on runsc state directory"),
        "{}",
        String::from_utf8_lossy(&retried.stderr)
    );
    assert!(!String::from_utf8_lossy(&retried.stderr).contains("not acknowledged"));
    assert!(!namespace_attempt.exists());
    assert!(!root.join("agents/marker/runtime.json").exists());
    assert!(!marker_socket.exists());
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "stopped"
    );
    assert_eq!(
        fs::read(root.join("agents/alice/runtime.json")).unwrap(),
        peer_runtime
    );
    // Repeat the same agent start without manually removing runtime state.
    // Listener rollback faults preserve the original ACL error in both CLI and
    // Admin diagnostics, after retiring only this prebackend run.
    for fault in ["none", "listener", "admin-listener"] {
        let mut script = String::from("#!/bin/sh\n");
        if fault != "none" {
            script.push_str(&format!(
                "/bin/rm '{0}/data/native-listeners.lock'\n/bin/mkdir '{0}/data/native-listeners.lock'\n", root.display()
            ));
        }
        script.push_str("exit 17\n");
        fs::write(&acl, script).unwrap();
        let mut args = vec![
            "--instance-dir",
            root.to_str().unwrap(),
            "agent",
            "start",
            "marker",
        ];
        if fault != "admin-listener" {
            args.push("--sandbox-only");
        }
        let failed = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
            .args(args)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", root.join("bin").display()),
            )
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&failed.stderr);
        assert!(!failed.status.success(), "{fault}");
        assert!(
            error.contains("setfacl failed on runsc state directory"),
            "{fault}: {error}"
        );
        assert_eq!(
            error.contains("preboot rollback failed"),
            fault != "none",
            "{fault}: {error}"
        );
        if fault == "admin-listener" {
            assert!(
                error.contains("API 500 Internal Server Error: Agent operation failed:"),
                "{error}"
            );
        }
        assert!(!namespace_attempt.exists(), "{fault}");
        assert!(!root.join("agents/marker/runtime.json").exists(), "{fault}");
        assert_eq!(
            value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
            "stopped",
            "{fault}"
        );
        assert_eq!(
            std::os::unix::net::UnixStream::connect(&marker_socket).is_ok(),
            fault != "none",
            "{fault}"
        );

        assert_eq!(fs::read(&map).unwrap(), saved_map);
        assert_eq!(
            fs::read(root.join("agents/alice/runtime.json")).unwrap(),
            peer_runtime
        );
        assert_eq!(fs::read(&peer_launch).unwrap(), peer_launch_bytes);
        assert_eq!(fs::metadata(&peer_socket).unwrap().ino(), peer_inode.ino());
        assert!(std::os::unix::net::UnixStream::connect(&peer_socket).is_ok());
        let lock = root.join("data/native-listeners.lock");
        if lock.is_dir() {
            fs::remove_dir(lock).unwrap();
        }
    }

    // After ACL repair, fail at namespace launch instead. Backend entry cannot
    // prove absence, so preserve the uncertain run and refuse stop and retry.
    fs::write(&acl, b"#!/bin/sh\nexit 0\n").unwrap();
    let failed = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .args([
            "--instance-dir",
            root.to_str().unwrap(),
            "agent",
            "start",
            "marker",
            "--sandbox-only",
        ])
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("user namespace holder"),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(namespace_attempt.exists());
    let uncertain = fs::read(root.join("agents/marker/runtime.json")).unwrap();
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "unknown"
    );
    assert!(!marker_socket.exists());
    for operation in ["stop", "start"] {
        let refused = cli(&root, &["agent", operation, "marker"]);
        assert!(!refused.status.success(), "{operation}");
        assert_eq!(
            fs::read(root.join("agents/marker/runtime.json")).unwrap(),
            uncertain,
            "{operation}"
        );
    }
    assert_eq!(fs::read(&map).unwrap(), saved_map);
    assert_eq!(
        fs::read(root.join("agents/alice/runtime.json")).unwrap(),
        peer_runtime
    );
    assert_eq!(fs::read(&peer_launch).unwrap(), peer_launch_bytes);
    assert_eq!(
        fs::read(root.join("data/proxy-process.json")).unwrap(),
        proxy_process
    );
    assert_eq!(fs::metadata(&peer_socket).unwrap().ino(), peer_inode.ino());
    assert!(std::os::unix::net::UnixStream::connect(&peer_socket).is_ok());
}

#[test]
fn conflicting_ids_are_reported_by_admin_without_changing_agents() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let hook = temp.path().join("launcher.sh");
    let markers = temp.path().join("markers");
    fs::write(&markers, b"").unwrap();
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\nprintf '%s:%s\\n' \"$SAFEYOLO_AGENT_NAME\" \"$1\" >> '{}'\n",
            markers.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let mut ids = Vec::new();
    for name in ["alpha", "beta", "gamma"] {
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                name,
                "--workspace",
                workspace.to_str().unwrap(),
                "--launcher",
                "supervisor",
            ],
        ));
        ids.push(created["configuration"]["id"].as_str().unwrap().to_owned());
        let directory = root.join("agents").join(name);
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            directory.join("current-launch.json"),
            serde_json::to_vec(&serde_json::json!({
                "name":name,"agent_id":ids.last().unwrap(),"launch_id":format!("launch-{name}"),
                "state":"unknown","launcher":{"kind":"script","script":hook}
            }))
            .unwrap(),
        )
        .unwrap();
    }
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[0], ids[2]);
    assert_ne!(ids[1], ids[2]);
    let config = root.join("config.toml");
    let mut document: toml_edit::DocumentMut =
        fs::read_to_string(&config).unwrap().parse().unwrap();
    document["admin_port"] = toml_edit::value(0);
    fs::write(&config, document.to_string()).unwrap();
    let _stop = StopOnDrop(&config);
    value(cli(&root, &["start"]));
    let post = |id: &str, operation: &str| admin_post(&root, id, operation);
    let policy = root.join("policy.toml");
    let mut document: toml_edit::DocumentMut =
        fs::read_to_string(&policy).unwrap().parse().unwrap();
    document["agents"]["beta"]["agent_id"] = toml_edit::value(&ids[0]);
    fs::write(&policy, document.to_string()).unwrap();
    let paths = [
        config.clone(),
        policy,
        root.join("agents/alpha/current-launch.json"),
        root.join("agents/beta/current-launch.json"),
        root.join("agents/gamma/current-launch.json"),
        markers.clone(),
    ];
    let before: Vec<_> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
    let missing = post("ag-00000000000000000000000000000000", "stop");
    assert_eq!(missing.0, 404, "{}", missing.1);
    assert_eq!(missing.1["error"], "Agent not found");
    for operation in ["start", "start-interactive", "stop"] {
        let (status, refused) = post(&ids[0], operation);
        let error = refused["error"].as_str().unwrap();
        assert_eq!(status, 500, "{operation}: {refused}");
        assert!(
            error.contains("alpha") && error.contains("beta") && error.contains(&ids[0]),
            "{error}"
        );
        assert_eq!(
            paths
                .iter()
                .map(|path| fs::read(path).unwrap())
                .collect::<Vec<_>>(),
            before
        );
    }
    let (status, stopped) = post(&ids[2], "stop");
    assert_eq!(status, 200, "{stopped}");
    assert_eq!(stopped["name"], "gamma");
    assert_eq!(fs::read_to_string(&markers).unwrap(), "gamma:stop\n");
    for index in [1, 2, 3] {
        assert_eq!(fs::read(&paths[index]).unwrap(), before[index]);
    }
    value(cli(&root, &["stop"]));
    assert!(!root.join("data/ready.json").exists());
}

#[test]
fn conflicting_ids_reject_named_operations_without_touching_either_agent() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let hook = temp.path().join("launcher.sh");
    let markers = temp.path().join("markers");
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\nprintf '%s:%s\\n' \"$SAFEYOLO_AGENT_NAME\" \"$1\" >> '{}'\n",
            markers.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let mut ids = Vec::new();
    for name in ["alpha", "beta"] {
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                name,
                "--workspace",
                workspace.to_str().unwrap(),
                "--launcher",
                "supervisor",
            ],
        ));
        ids.push(created["configuration"]["id"].as_str().unwrap().to_owned());
        let directory = root.join("agents").join(name);
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            directory.join("current-launch.json"),
            serde_json::to_vec(&serde_json::json!({
                "name":name,"agent_id":ids.last().unwrap(),"launch_id":format!("launch-{name}"),
                "state":"unknown","launcher":{"kind":"script","script":hook}
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(value(cli(&root, &["agent", "stop", name]))["name"], name);
    }
    assert_ne!(ids[0], ids[1]);
    assert_eq!(
        fs::read_to_string(&markers).unwrap(),
        "alpha:stop\nbeta:stop\n"
    );
    let policy = root.join("policy.toml");
    let mut document: toml_edit::DocumentMut =
        fs::read_to_string(&policy).unwrap().parse().unwrap();
    document["agents"]["beta"]["agent_id"] = toml_edit::value(&ids[0]);
    document["agents"]["policy-only"]["hosts"]["example.com"]["egress"] = toml_edit::value("allow");
    fs::write(&policy, document.to_string()).unwrap();
    assert!(
        cli(&root, &["policy", "check", policy.to_str().unwrap()])
            .status
            .success()
    );
    let paths = [
        policy,
        root.join("config.toml"),
        root.join("agents/alpha/current-launch.json"),
        root.join("agents/beta/current-launch.json"),
        markers,
    ];
    let before: Vec<_> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
    for name in ["alpha", "beta"] {
        for operation in [
            "stop", "start", "cleanup", "retire", "status", "attach", "shell", "present",
        ] {
            let rejected = invoke(
                &root,
                &["agent", operation, name],
                !matches!(operation, "attach" | "shell"),
            );
            assert!(!rejected.status.success(), "{operation} {name}");
            let error = String::from_utf8_lossy(&rejected.stderr);
            assert!(
                error.contains("alpha")
                    && error.contains("beta")
                    && error.contains("durable identity"),
                "{error}"
            );
            assert_eq!(
                paths
                    .iter()
                    .map(|path| fs::read(path).unwrap())
                    .collect::<Vec<_>>(),
                before
            );
            assert!(!root.join("data/proxy-process.json").exists());
        }
    }
}

#[test]
fn rejected_launcher_selection_precedes_config_setup_and_proxy_or_backend_effects() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let unsafe_script = workspace.join("unsafe.sh");
    fs::write(&unsafe_script, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&unsafe_script, fs::Permissions::from_mode(0o755)).unwrap();
    let setup = temp.path().join("setup.sh");
    let setup_marker = temp.path().join("setup-ran");
    fs::write(
        &setup,
        format!("#!/bin/sh\ntouch '{}'\n", setup_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&setup, fs::Permissions::from_mode(0o755)).unwrap();
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            workspace.to_str().unwrap(),
        ],
    ));
    let policy = fs::read(root.join("policy.toml")).unwrap();
    let original_config = fs::read_to_string(root.join("config.toml")).unwrap();
    let invalid = [
        "unsupported-review-launcher".to_owned(),
        "manager:/missing-817-manager".to_owned(),
        "manager:relative-script.sh".to_owned(),
        format!("manager:{}", unsafe_script.display()),
        "/missing-817-script".to_owned(),
    ];
    for launcher in invalid {
        for (operation, name) in [("create", "new"), ("configure", "marker")] {
            assert!(
                !cli(
                    &root,
                    &[
                        "agent",
                        operation,
                        name,
                        "--workspace",
                        workspace.to_str().unwrap(),
                        "--host-script",
                        setup.to_str().unwrap(),
                        "--launcher",
                        &launcher
                    ]
                )
                .status
                .success()
            );
            assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
            assert!(!setup_marker.exists());
        }
        let config = format!(
            "{original_config}\n[agent_launcher]\ndefault = {}\n",
            toml_edit::Value::from(launcher)
        );
        fs::write(root.join("config.toml"), &config).unwrap();
        let rejected = cli(&root, &["agent", "start", "marker"]);
        assert!(!rejected.status.success());
        assert_eq!(
            fs::read(root.join("config.toml")).unwrap(),
            config.as_bytes()
        );
        assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
        for path in [
            "logs/proxy.log",
            "data/proxy-process.json",
            "data/agent-map.json",
            "agents/marker/runtime.json",
            "agents/marker/config-share",
        ] {
            assert!(
                !root.join(path).exists(),
                "rejected launcher created {path}"
            );
        }
        fs::write(root.join("config.toml"), &original_config).unwrap();
    }
    let valid_script = temp.path().join("launcher.sh");
    fs::write(&valid_script, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&valid_script, fs::Permissions::from_mode(0o755)).unwrap();
    for launcher in [
        "tmux-window".to_owned(),
        "tmux-pane".to_owned(),
        "supervisor".to_owned(),
        valid_script.to_str().unwrap().to_owned(),
        format!("manager:{}", valid_script.display()),
    ] {
        value(cli(
            &root,
            &["agent", "configure", "marker", "--launcher", &launcher],
        ));
    }
}

#[test]
fn workflow_stop_inherits_the_selected_lock_without_releasing_the_parent_barrier() {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    for name in ["marker", "other"] {
        value(cli(
            &root,
            &[
                "agent",
                "create",
                name,
                "--workspace",
                temp.path().to_str().unwrap(),
            ],
        ));
    }
    let directory = root.join("agents/marker");
    fs::create_dir_all(&directory).unwrap();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(directory.join("host-setup.lock"))
        .unwrap();
    let descriptor = lock.as_raw_fd();
    assert_eq!(unsafe { libc::flock(descriptor, libc::LOCK_EX) }, 0);
    let run = |name| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_safeyolo"));
        command
            .arg("--json")
            .arg("--instance-dir")
            .arg(&root)
            .args(["agent", "stop", name])
            .env("SAFEYOLO_HOST_SETUP_LOCK_FD", descriptor.to_string());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.output().unwrap()
    };
    assert_eq!(value(run("marker"))["runtime_state"], "stopped");
    let contender = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.join("host-setup.lock"))
        .unwrap();
    assert_ne!(
        unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let rejected = run("other");
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("does not belong to the selected agent")
    );
    drop(lock);
    // A concurrent fork can retain a close-on-exec copy until the child execs.
    let (released, receive) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let result = if unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
        drop(contender);
        // A retained lock can make the receiver time out and fail the test.
        let _ = released.send(result);
    });
    receive
        .recv_timeout(Duration::from_secs(5))
        .expect("setup lock remained held after parent close")
        .expect("acquire setup lock after parent close");
    waiter.join().unwrap();
}

#[test]
fn invalid_local_start_selection_cannot_start_proxy_or_change_agent_state() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let policy = fs::read(root.join("policy.toml")).unwrap();
    for arguments in [
        vec!["agent", "start", "marker", "--foreground", "--sandbox-only"],
        vec![
            "agent",
            "start",
            "marker",
            "--sandbox-only",
            "--",
            "fixture argument",
        ],
        vec!["agent", "start", "marker", "--host-executable", "/fixture"],
    ] {
        assert!(!cli(&root, &arguments).status.success());
        assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
        assert!(!root.join("data/proxy-process.json").exists());
        assert!(!root.join("agents/marker/current-launch.json").exists());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn dead_vz_handle_and_stale_socket_can_be_cleaned_without_signalling_a_live_pid() {
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir().unwrap();
    // The CLI adds /private to Darwin's /var alias. Keep both owned socket
    // paths within SUN_LEN while still passing the ordinary alias to the CLI.
    let root = temp.path().join("i");
    initialize(&root);
    let configured = value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let directory = root.join("agents/marker");
    fs::create_dir_all(&directory).unwrap();
    fs::create_dir_all(root.join("data/vm-control")).unwrap();
    let socket = root.join("data/vm-control/marker.sock");
    drop(UnixListener::bind(&socket).unwrap());
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    assert_eq!(
        unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        },
        size
    );
    let info = unsafe { info.assume_init() };
    assert_eq!(info.pbi_pid, child.id());
    assert!(info.pbi_start_tvsec > 0 && info.pbi_start_tvusec < 1_000_000);
    let backend_token = format!(
        "darwin:{pid}:{}:{}",
        info.pbi_start_tvsec, info.pbi_start_tvusec
    );
    let record = directory.join("runtime.json");
    let mut run = serde_json::json!({
        "agent_id":configured["configuration"]["id"], "state":"running",
        "run_id":"0123456789abcdef0123456789abcdef",
        "backend_pid":child.id(), "backend_token":backend_token
    });
    fs::write(&record, serde_json::to_vec(&run).unwrap()).unwrap();
    let live = value(cli(&root, &["agent", "status", "marker"]));
    let stop = cli(&root, &["agent", "stop", "marker"]);
    let survived = child.try_wait().unwrap().is_none();
    let record_preserved = fs::read(&record).unwrap() == serde_json::to_vec(&run).unwrap();
    let socket_preserved = socket.exists();
    fs::remove_file(&socket).unwrap();
    let without_control = cli(&root, &["agent", "status", "marker"]);
    drop(UnixListener::bind(&socket).unwrap());
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(live["runtime_state"], "unknown");
    assert!(!stop.status.success());
    assert!(record_preserved, "refused stop changed the current run");
    assert!(survived, "an unrelated live PID was signalled");
    assert!(socket_preserved);
    let without_control = value(without_control);
    assert_eq!(without_control["runtime_state"], "unknown");
    assert!(without_control["next_action"].as_str().is_some());
    run["backend_token"] = "unrelated-fixture".into();
    let malformed_record = serde_json::to_vec(&run).unwrap();
    fs::write(&record, &malformed_record).unwrap();
    let unidentified_dead = value(cli(&root, &["agent", "status", "marker"]));
    assert_eq!(unidentified_dead["runtime_state"], "unknown");
    for operation in ["stop", "cleanup"] {
        assert!(!cli(&root, &["agent", operation, "marker"]).status.success());
        assert_eq!(fs::read(&record).unwrap(), malformed_record);
        assert!(socket.exists());
    }
    run["backend_token"] = backend_token.into();
    fs::write(&record, serde_json::to_vec(&run).unwrap()).unwrap();
    let dead = value(cli(&root, &["agent", "status", "marker"]));
    assert_eq!(dead["runtime_state"], "stopped", "{dead}");
    fs::create_dir_all(root.join("data/shell-sockets")).unwrap();
    let shell_path = root.join("data/shell-sockets/marker.sock");
    let listener = UnixListener::bind(&shell_path).unwrap();
    assert!(!cli(&root, &["agent", "cleanup", "marker"]).status.success());
    assert!(socket.exists());
    assert!(directory.join("runtime.json").exists());
    drop(listener);
    let cleaned = value(cli(&root, &["agent", "cleanup", "marker"]));
    assert_eq!(cleaned["runtime_state"], "stopped");
    assert!(!socket.exists());
    assert!(!shell_path.exists());
    assert!(!directory.join("runtime.json").exists());
}

#[test]
fn incomplete_launcher_stop_can_be_repeated_and_cleaned_without_a_new_launch() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            workspace.to_str().unwrap(),
        ],
    ));
    let agent_id = value(cli(&root, &["agent", "status", "marker"]))["agent_id"].clone();
    let script = temp.path().join("launcher.sh");
    let actions = temp.path().join("actions");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$1\" >> '{}'\n",
            actions.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let launch = root.join("agents/marker/current-launch.json");
    fs::write(
        &launch,
        serde_json::to_vec(&serde_json::json!({
            "name":"marker", "agent_id":agent_id, "launch_id":"launch-incomplete",
            "state":"unknown", "launcher":{"kind":"script","script":script}
        }))
        .unwrap(),
    )
    .unwrap();
    for _ in 0..2 {
        let stopped = value(cli(&root, &["agent", "stop", "marker"]));
        assert_eq!(stopped["runtime_state"], "stopped");
        assert_eq!(stopped["agent_id"], agent_id);
    }
    assert_eq!(fs::read_to_string(&actions).unwrap(), "stop\nstop\n");
    let saved: Value = serde_json::from_slice(&fs::read(&launch).unwrap()).unwrap();
    assert_eq!(saved["launch_id"], "launch-incomplete");
    assert_eq!(saved["state"], "stopping");
    value(cli(&root, &["agent", "cleanup", "marker"]));
    assert!(!launch.exists());
    assert_eq!(fs::read_to_string(&actions).unwrap(), "stop\nstop\nstop\n");
    let mut wrong_agent = saved;
    wrong_agent["agent_id"] = "another-agent".into();
    fs::write(&launch, serde_json::to_vec(&wrong_agent).unwrap()).unwrap();
    assert!(!cli(&root, &["agent", "stop", "marker"]).status.success());
    assert_eq!(fs::read_to_string(&actions).unwrap(), "stop\nstop\nstop\n");
}

#[cfg(target_os = "linux")]
#[test]
fn runsc_state_without_a_runtime_record_holds_native_and_admin_start() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            temp.path().to_str().unwrap(),
            "--launcher",
            "supervisor",
        ],
    ));
    let directory = root.join("agents/marker");
    let share = directory.join("config-share");
    fs::create_dir_all(&share).unwrap();
    let generation = "0123456789abcdef0123456789abcdef";
    let context = serde_json::to_vec(&serde_json::json!({"generation":generation})).unwrap();
    fs::write(share.join("host-launch-context.json"), &context).unwrap();
    let runsc = root.join("run");
    fs::create_dir(&runsc).unwrap();
    let state = runsc.join(format!(
        "safeyolo-{generation}_sandbox:safeyolo-{generation}.state"
    ));
    fs::write(&state, b"unreconciled backend state").unwrap();

    let config = root.join("config.toml");
    let document = fs::read_to_string(&config)
        .unwrap()
        .replace("admin_port = 9090", "admin_port = 0");
    fs::write(&config, document).unwrap();
    let _stop = StopOnDrop(&config);
    value(cli(&root, &["start"]));
    for args in [
        ["agent", "status", "marker"],
        ["agent", "diagnostics", "marker"],
    ] {
        let observed = value(cli(&root, &args));
        assert_eq!(observed["runtime_state"], "unknown");
        assert_eq!(observed["sandbox_state"], "unknown");
        assert_eq!(observed["exec"], false);
        assert_eq!(observed["port_forward"], false);
    }
    assert_eq!(
        unknown_agent_runtimes(cli(&root, &["doctor"]))["agents"][0]["runtime_state"],
        "unknown"
    );
    // Ordinary start goes through the authenticated Admin caller. The explicit
    // sandbox-only mode reaches the same owner through the native CLI.
    let admin = cli(&root, &["agent", "start", "marker"]);
    assert!(!admin.status.success());
    assert!(String::from_utf8_lossy(&admin.stderr).contains("API 409"));
    assert!(
        !cli(&root, &["agent", "start", "marker", "--sandbox-only"])
            .status
            .success()
    );
    for operation in ["stop", "cleanup"] {
        assert!(!cli(&root, &["agent", operation, "marker"]).status.success());
    }
    assert!(!directory.join("runtime.json").exists());
    assert!(!directory.join("current-launch.json").exists());
    assert_eq!(fs::read(&state).unwrap(), b"unreconciled backend state");
    assert_eq!(
        fs::read(share.join("host-launch-context.json")).unwrap(),
        context
    );

    // A dangling or inaccessible backend path cannot establish absence.
    fs::remove_file(&state).unwrap();
    symlink(runsc.join("absent"), &state).unwrap();
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "unknown"
    );
    fs::remove_file(&state).unwrap();
    let blocked_parent = root.join("blocked");
    fs::create_dir(&blocked_parent).unwrap();
    fs::set_permissions(&blocked_parent, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .arg("--json")
        .arg("--instance-dir")
        .arg(&root)
        .args(["agent", "status", "marker"])
        .env("SAFEYOLO_RUNSC_ROOT", blocked_parent.join("run"))
        .output()
        .unwrap();
    fs::set_permissions(&blocked_parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(value(denied)["runtime_state"], "unknown");
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "stopped"
    );

    // Corrupt launch context must not disappear into an absent identity.
    fs::write(share.join("host-launch-context.json"), b"corrupt").unwrap();
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "unknown"
    );
    assert_eq!(
        fs::read(share.join("host-launch-context.json")).unwrap(),
        b"corrupt"
    );
}

#[test]
fn missing_runtime_record_does_not_make_unverified_pid_files_stopped() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let directory = root.join("agents/marker");
    let share = directory.join("config-share");
    fs::create_dir_all(&share).unwrap();
    fs::write(
        share.join("host-launch-context.json"),
        b"{\"generation\":\"0123456789abcdef0123456789abcdef\"}",
    )
    .unwrap();
    #[cfg(target_os = "linux")]
    let handles = ["userns.pid", "container.pid"];
    #[cfg(target_os = "macos")]
    let handles = ["vm.pid", "vm.token"];
    for handle in handles {
        let path = directory.join(handle);
        fs::write(&path, b"unverified handle").unwrap();
        let observed = value(cli(&root, &["agent", "status", "marker"]));
        assert_eq!(observed["runtime_state"], "unknown", "{handle}: {observed}");
        assert_eq!(observed["exec"], false);
        assert!(!cli(&root, &["agent", "stop", "marker"]).status.success());
        assert!(!cli(&root, &["agent", "cleanup", "marker"]).status.success());
        assert_eq!(fs::read(&path).unwrap(), b"unverified handle");
        assert!(!directory.join("runtime.json").exists());
        fs::remove_file(path).unwrap();
    }
    assert_eq!(
        value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
        "stopped"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn an_exited_backend_with_or_without_runsc_state_can_be_cleaned() {
    use std::os::unix::process::CommandExt;

    for retain_state in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize(&root);
        value(cli(
            &root,
            &[
                "agent",
                "create",
                "marker",
                "--workspace",
                temp.path().to_str().unwrap(),
            ],
        ));
        let directory = root.join("agents/marker");
        fs::create_dir_all(directory.join("config-share")).unwrap();
        let generation = "0123456789abcdef0123456789abcdef";
        let id = format!("safeyolo-{generation}");
        fs::write(
            directory.join("config-share/host-launch-context.json"),
            serde_json::to_vec(&serde_json::json!({"generation":generation})).unwrap(),
        )
        .unwrap();
        // Reach the native backend identity path without giving this harmless
        // fixture the operator's namespace or any product signal authority.
        let mut backend = Command::new("/bin/sh")
            .arg0("runsc-sandbox")
            .args(["-c", "read line"])
            .arg(format!("--root={}", root.join("run").display()))
            .args(["boot", &id])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = backend.id();
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let started = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap();
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let saved = serde_json::to_vec(&serde_json::json!({"run_id":generation,"backend_pid":pid,"backend_token":format!("linux:{}:{pid}:{started}",boot.trim())})).unwrap();
        fs::write(directory.join("runtime.json"), &saved).unwrap();
        let state = root.join("run").join(format!("{id}_sandbox:{id}.state"));
        let lock = state.with_extension("lock");
        let metadata = serde_json::to_vec(&serde_json::json!({
            "id":id,"sandbox":{"id":id,"pid":pid}
        }))
        .unwrap();
        let other_state = root.join("run/safeyolo-fedcba9876543210fedcba9876543210_sandbox:safeyolo-fedcba9876543210fedcba9876543210.state");
        if retain_state {
            fs::create_dir_all(root.join("run")).unwrap();
            fs::write(&state, &metadata).unwrap();
            fs::write(&lock, b"").unwrap();
            fs::write(&other_state, b"another retained incarnation").unwrap();
            fs::write(other_state.with_extension("lock"), b"").unwrap();
        }
        let live = cli(&root, &["agent", "status", "marker"]);
        let live_stop = cli(&root, &["agent", "stop", "marker"]);
        let live_record_unchanged = fs::read(directory.join("runtime.json")).unwrap() == saved;
        backend.kill().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while fs::read_to_string(format!("/proc/{pid}/stat"))
            .unwrap()
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .next()
            != Some("Z")
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let zombie = cli(&root, &["agent", "status", "marker"]);
        let mut wrong_birth: Value = serde_json::from_slice(&saved).unwrap();
        wrong_birth["backend_token"] = format!(
            "linux:{}:{pid}:{}",
            boot.trim(),
            started.parse::<u64>().unwrap() + 1
        )
        .into();
        let wrong_birth = serde_json::to_vec(&wrong_birth).unwrap();
        fs::write(directory.join("runtime.json"), &wrong_birth).unwrap();
        let other_zombie = cli(&root, &["agent", "status", "marker"]);
        let zombie_stop = cli(&root, &["agent", "stop", "marker"]);
        let zombie_preserved = fs::read(directory.join("runtime.json")).unwrap() == wrong_birth;
        fs::write(directory.join("runtime.json"), &saved).unwrap();
        backend.wait().unwrap();
        let live = value(live);
        assert_eq!(live["runtime_state"], "degraded");
        assert_eq!(live["run_id"], generation);
        assert_eq!(live["exec"], false);
        assert_eq!(live["port_forward"], false);
        assert!(!live_stop.status.success());
        assert!(live_record_unchanged);
        assert_eq!(value(zombie)["runtime_state"], "stopped");
        assert_eq!(value(other_zombie)["runtime_state"], "unknown");
        assert!(!zombie_stop.status.success());
        assert!(zombie_preserved);
        assert_eq!(
            value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
            "stopped"
        );
        assert_eq!(fs::read(directory.join("runtime.json")).unwrap(), saved);
        // A dead numeric PID with an empty, malformed or conflicting birth
        // token cannot authorize reconciliation or deletion through any caller.
        let mut unrelated = Command::new("sleep").arg("120").spawn().unwrap();
        let other_pid = unrelated.id();
        let other_stat = fs::read_to_string(format!("/proc/{other_pid}/stat")).unwrap();
        let other_started = other_stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap();
        let context_path = directory.join("config-share/host-launch-context.json");
        let context = fs::read(&context_path).unwrap();
        let mut results = Vec::new();
        for token in [
            Value::Null,
            serde_json::json!(""),
            serde_json::json!(format!("linux:{}:{other_pid}:{other_started}", boot.trim())),
            serde_json::json!(format!("linux::{pid}:{started}")),
            serde_json::json!(format!("linux:not-a-boot-id:{pid}:{started}")),
            serde_json::json!(format!("linux:{}:{pid}", boot.trim())),
            serde_json::json!(format!("linux:{}:{pid}:bad", boot.trim())),
            serde_json::json!(format!("linux:{}:{pid}:{started}:extra", boot.trim())),
            serde_json::json!(format!("darwin:{pid}:1:0")),
        ] {
            let mut record: Value = serde_json::from_slice(&saved).unwrap();
            record["backend_token"] = token;
            let bytes = serde_json::to_vec(&record).unwrap();
            fs::write(directory.join("runtime.json"), &bytes).unwrap();
            results.push((
                cli(&root, &["agent", "status", "marker"]),
                cli(&root, &["doctor"]),
                cli(&root, &["agent", "stop", "marker"]),
                cli(&root, &["agent", "cleanup", "marker"]),
                fs::read(directory.join("runtime.json")).unwrap() == bytes
                    && fs::read(&context_path).unwrap() == context
                    && (!retain_state || (fs::read(&state).unwrap() == metadata && lock.exists())),
            ));
        }
        let other_survived = unrelated.try_wait().unwrap().is_none()
            && fs::read_to_string(format!("/proc/{other_pid}/stat"))
                .unwrap()
                .rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .nth(19)
                == Some(other_started);
        unrelated.kill().unwrap();
        unrelated.wait().unwrap();
        assert!(other_survived, "unrelated process birth was not preserved");
        for (status, doctor, stop, cleanup, preserved) in results {
            assert_eq!(value(status)["runtime_state"], "unknown");
            assert_eq!(
                unknown_agent_runtimes(doctor)["agents"][0]["runtime_state"],
                "unknown"
            );
            assert!(!stop.status.success());
            assert!(!cleanup.status.success());
            assert!(preserved);
        }
        fs::write(directory.join("runtime.json"), &saved).unwrap();
        let mut wrong_run: Value = serde_json::from_slice(&saved).unwrap();
        wrong_run["run_id"] = "fedcba9876543210fedcba9876543210".into();
        let wrong_run = serde_json::to_vec(&wrong_run).unwrap();
        fs::write(directory.join("runtime.json"), &wrong_run).unwrap();
        assert_eq!(
            value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
            "unknown"
        );
        assert!(!cli(&root, &["agent", "stop", "marker"]).status.success());
        assert!(!cli(&root, &["agent", "cleanup", "marker"]).status.success());
        assert_eq!(fs::read(directory.join("runtime.json")).unwrap(), wrong_run);
        fs::write(directory.join("runtime.json"), &saved).unwrap();
        if retain_state {
            assert_eq!(fs::read(&state).unwrap(), metadata);
            assert!(lock.exists());
            // Production runsc writes mode 0640 as the mapped root UID/GID.
            // Matching dead metadata must not require host-readable contents.
            fs::set_permissions(&state, fs::Permissions::from_mode(0o0)).unwrap();
            if unsafe { libc::geteuid() } != 0 {
                assert_eq!(
                    fs::read(&state).unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied
                );
            }
            assert_eq!(
                value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
                "stopped"
            );
        }
        assert_eq!(
            value(cli(&root, &["agent", "stop", "marker"]))["runtime_state"],
            "stopped"
        );
        assert!(!state.exists());
        assert!(!lock.exists());
        if retain_state {
            // Retry must also retire a lock left after the state file was
            // removed; its saved birth/generation still identifies the owner.
            fs::write(&lock, b"").unwrap();
        }
        for operation in ["stop", "cleanup", "cleanup", "stop"] {
            assert_eq!(
                value(cli(&root, &["agent", operation, "marker"]))["runtime_state"],
                "stopped"
            );
            assert!(!state.exists());
            assert!(!lock.exists());
            if retain_state {
                assert_eq!(
                    fs::read(&other_state).unwrap(),
                    b"another retained incarnation"
                );
                assert!(other_state.with_extension("lock").exists());
            }
        }
        assert!(!directory.join("runtime.json").exists());
        assert_eq!(
            value(cli(&root, &["agent", "status", "marker"]))["runtime_state"],
            "stopped"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_unrelated_live_pid_is_not_a_backend_or_signal_authority() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let directory = root.join("agents/marker");
    fs::create_dir_all(directory.join("config-share")).unwrap();
    let run_id = "0123456789abcdef0123456789abcdef";
    fs::write(
        directory.join("config-share/host-launch-context.json"),
        serde_json::to_vec(&serde_json::json!({"generation":run_id})).unwrap(),
    )
    .unwrap();
    let mut unrelated = Command::new("sleep").arg("30").spawn().unwrap();
    let pid = unrelated.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let started = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let token = format!("linux:{}:{pid}:{started}", boot.trim());
    let mut results = Vec::new();
    for record in [
        serde_json::json!({"run_id":run_id,"backend_pid":pid,"backend_token":token}),
        serde_json::json!({"run_id":run_id,"backend_pid":pid,"backend_token":"different-birth"}),
        serde_json::json!({"run_id":run_id,"backend_pid":pid}),
        serde_json::json!({"run_id":run_id,"backend_pid":"bad","backend_token":token}),
        serde_json::json!({"run_id":run_id}),
    ] {
        let saved = serde_json::to_vec(&record).unwrap();
        fs::write(directory.join("runtime.json"), &saved).unwrap();
        results.push((
            cli(&root, &["agent", "status", "marker"]),
            cli(&root, &["agent", "stop", "marker"]),
            fs::read(directory.join("runtime.json")).unwrap() == saved,
        ));
    }
    let survived = unrelated.try_wait().unwrap().is_none();
    unrelated.kill().unwrap();
    unrelated.wait().unwrap();
    for (status, stop, state_preserved) in results {
        let observed = value(status);
        assert_eq!(observed["runtime_state"], "unknown");
        assert!(
            observed["runtime_error"]
                .as_str()
                .unwrap()
                .contains("unrelated process")
        );
        assert!(!stop.status.success());
        assert!(state_preserved);
    }
    assert!(survived, "the unrelated process was signalled");
}

#[cfg(target_os = "linux")]
#[test]
fn sentry_arguments_do_not_replace_birth_run_and_namespace_validation() {
    use std::os::unix::process::CommandExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let configured = value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            temp.path().to_str().unwrap(),
        ],
    ));
    let directory = root.join("agents/marker");
    fs::create_dir_all(directory.join("config-share")).unwrap();
    let run_id = "0123456789abcdef0123456789abcdef";
    let id = format!("safeyolo-{run_id}");
    // An ordinary host process can carry the sentry's argument form.
    // Its argv must not grant signal authority when birth/run disagree or
    // when it shares the operator's namespaces instead of the sandbox's.
    let mut unrelated = Command::new("/bin/sh")
        .arg0("runsc-sandbox")
        .args(["-c", "read line"])
        .arg(format!("--root={}", root.join("run").display()))
        .args(["boot", &id])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = unrelated.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let started = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let token = format!("linux:{}:{pid}:{started}", boot.trim());
    fs::create_dir_all(root.join("run")).unwrap();
    fs::write(
        root.join("run").join(format!("{id}_sandbox:{id}.state")),
        b"unreconciled backend state",
    )
    .unwrap();
    let saved = serde_json::json!({"agent_id":configured["configuration"]["id"],"run_id":run_id,"state":"running","backend_pid":pid,"backend_token":token});
    let mut results = Vec::new();
    for (field, replacement, generation, expected_state) in [
        (
            "backend_token",
            "different-process-birth",
            run_id,
            "unknown",
        ),
        (
            "run_id",
            "fedcba9876543210fedcba9876543210",
            run_id,
            "unknown",
        ),
        (
            "run_id",
            run_id,
            "fedcba9876543210fedcba9876543210",
            "unknown",
        ),
        ("backend_token", token.as_str(), run_id, "degraded"),
    ] {
        let mut run = saved.clone();
        run[field] = replacement.into();
        fs::write(
            directory.join("runtime.json"),
            serde_json::to_vec(&run).unwrap(),
        )
        .unwrap();
        fs::write(
            directory.join("config-share/host-launch-context.json"),
            serde_json::to_vec(&serde_json::json!({"generation":generation})).unwrap(),
        )
        .unwrap();
        results.push((
            cli(&root, &["agent", "status", "marker"]),
            cli(&root, &["agent", "stop", "marker"]),
            unrelated.try_wait().unwrap().is_none(),
            fs::read(directory.join("runtime.json")).unwrap() == serde_json::to_vec(&run).unwrap(),
            expected_state,
        ));
    }
    if unrelated.try_wait().unwrap().is_none() {
        unrelated.kill().unwrap();
    }
    unrelated.wait().unwrap();
    for (status, stop, survived, state_preserved, expected_state) in results {
        assert_eq!(value(status)["runtime_state"], expected_state);
        assert!(!stop.status.success());
        assert!(
            state_preserved,
            "unverified stop changed the runtime record"
        );
        assert!(
            survived,
            "a process with mismatched birth/run/namespace evidence was signalled"
        );
    }
}

#[test]
fn protected_directories_persist_resolved_paths_and_allow_removal() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let future = temp.path().join("future/private");
    let alias = temp.path().join("alias");
    symlink("future", &alias).unwrap();
    let config = root.join("config.toml");
    let initial = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("# retain this comment\n{initial}")).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o640)).unwrap();
    let designated = value(
        Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .arg("--json")
            .args([
                "--instance-dir",
                root.to_str().unwrap(),
                "mount",
                "protect",
                "alias/child/../private",
            ])
            .current_dir(temp.path())
            .output()
            .unwrap(),
    );
    let resolved = temp.path().canonicalize().unwrap().join("future/private");
    assert_eq!(
        designated["protected_host_directories"],
        serde_json::json!([resolved])
    );
    assert!(!future.exists());
    let saved = fs::read(&config).unwrap();
    assert!(String::from_utf8_lossy(&saved).contains("# retain this comment"));
    assert_eq!(
        fs::metadata(&config).unwrap().permissions().mode() & 0o777,
        0o640
    );
    value(cli(&root, &["mount", "protect", future.to_str().unwrap()]));
    assert_eq!(
        fs::read(&config).unwrap(),
        saved,
        "duplicate designation rewrote config"
    );
    assert_eq!(
        value(cli(&root, &["mount", "list"]))["protected_host_directories"],
        designated["protected_host_directories"]
    );
    let other = temp.path().join("other-instance");
    initialize(&other);
    assert_eq!(
        value(cli(&other, &["mount", "list"]))["protected_host_directories"],
        serde_json::json!([])
    );
    fs::create_dir_all(&future).unwrap();
    let removed = value(cli(
        &root,
        &[
            "mount",
            "unprotect",
            alias.join("private").to_str().unwrap(),
        ],
    ));
    assert_eq!(removed["protected_host_directories"], serde_json::json!([]));
    assert_eq!(
        value(cli(&root, &["mount", "list"]))["protected_host_directories"],
        serde_json::json!([])
    );
    for arguments in [
        vec!["mount", "protect", ""],
        vec!["mount", "protect"],
        vec!["mount", "list", "extra"],
    ] {
        let saved = fs::read(&config).unwrap();
        assert!(!cli(&root, &arguments).status.success());
        assert_eq!(fs::read(&config).unwrap(), saved);
    }
    for target in ["loop", "missing/../loop"] {
        let loop_link = temp.path().join("loop");
        symlink(target, &loop_link).unwrap();
        let saved = fs::read(&config).unwrap();
        assert!(
            !cli(&root, &["mount", "protect", loop_link.to_str().unwrap()])
                .status
                .success()
        );
        assert_eq!(fs::read(&config).unwrap(), saved);
        fs::remove_file(&loop_link).unwrap();
    }
}

#[test]
fn protected_directory_settings_use_the_selected_config_and_reject_invalid_types() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let selected = root.join("selected.toml");
    fs::write(&selected, "protected_host_directories = ['reference']\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .arg("--json")
        .args(["--config", selected.to_str().unwrap(), "mount", "list"])
        .current_dir(temp.path())
        .output()
        .unwrap();
    assert_eq!(
        value(output)["protected_host_directories"],
        serde_json::json!([root.canonicalize().unwrap().join("reference")])
    );
    value(
        Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .arg("--json")
            .args([
                "--config",
                selected.to_str().unwrap(),
                "mount",
                "protect",
                temp.path().to_str().unwrap(),
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(
        value(cli(&root, &["mount", "list"]))["protected_host_directories"],
        serde_json::json!([])
    );
    for setting in ["17", "'directory'", "[true]", "[17]", "['']"] {
        let source = format!("protected_host_directories = {setting}\n");
        fs::write(&selected, &source).unwrap();
        let checked = cli(&root, &["config", "check", selected.to_str().unwrap()]);
        assert!(!checked.status.success(), "accepted {setting}");
        let error = String::from_utf8_lossy(&checked.stderr);
        assert!(
            error.contains("config.toml settings") || error.contains("protected_host_directories"),
            "{setting}: {error}"
        );
        let rejected = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .args([
                "--config",
                selected.to_str().unwrap(),
                "mount",
                "unprotect",
                temp.path().to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!rejected.status.success());
        assert_eq!(fs::read_to_string(&selected).unwrap(), source);
    }
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let directory = temp.path().join(OsStr::from_bytes(b"reference-\xff"));
        fs::create_dir(&directory).unwrap();
        symlink(&directory, root.join("alias")).unwrap();
        fs::write(&selected, "protected_host_directories = ['alias']\n").unwrap();
        let saved = fs::read(&selected).unwrap();
        let listed = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .args(["--config", selected.to_str().unwrap(), "mount", "list"])
            .output()
            .unwrap();
        assert!(!listed.status.success());
        let error = String::from_utf8_lossy(&listed.stderr);
        assert!(
            error.contains("UTF-8") && !error.contains("panicked"),
            "{error}"
        );
        assert_eq!(fs::read(&selected).unwrap(), saved);
    }
}

#[test]
fn protected_mount_rejection_preserves_native_configuration_and_read_only_controls() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let protected = temp.path().join("reference");
    let child = protected.join("child");
    let sibling = temp.path().join("reference-backup");
    fs::create_dir_all(&child).unwrap();
    fs::create_dir(&sibling).unwrap();
    let alias = temp.path().join("alias");
    symlink(&protected, &alias).unwrap();
    let colon_directory = protected.join("with:colon");
    fs::create_dir(&colon_directory).unwrap();
    let colon_alias = temp.path().join("colon-alias");
    symlink(&colon_directory, &colon_alias).unwrap();
    value(cli(&root, &["mount", "protect", alias.to_str().unwrap()]));
    let read_only = format!("{}:/opt/reference:ro", alias.join("child").display());
    let writable = format!("{}:/opt/sibling", sibling.display());
    let ancestor = format!("{}:/opt/parent", temp.path().display());
    // Protection applies to extra mounts, even when the selected workspace
    // itself belongs to the protected directory.
    let created = value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            protected.to_str().unwrap(),
            "--mount",
            &read_only,
            "--mount",
            &writable,
            "--mount",
            &ancestor,
        ],
    ));
    assert_eq!(
        created["configuration"]["mounts"],
        serde_json::json!([read_only, writable, ancestor])
    );
    let runtime = root.join("agents/marker/runtime.json");
    let current = br#"{"state":"running","run_id":"0123456789abcdef0123456789abcdef"}"#;
    fs::write(&runtime, current).unwrap();
    let policy = fs::read(root.join("policy.toml")).unwrap();
    let config = fs::read(root.join("config.toml")).unwrap();
    for source in [
        &protected,
        &child,
        &alias,
        &alias.join("child/../child"),
        &colon_alias,
    ] {
        let spec = format!("{}:/opt/writable", source.display());
        for (operation, name) in [("create", "new"), ("configure", "marker")] {
            let rejected = cli(
                &root,
                &[
                    "agent",
                    operation,
                    name,
                    "--workspace",
                    protected.to_str().unwrap(),
                    "--memory",
                    "768",
                    "--mount",
                    &writable,
                    "--mount",
                    &spec,
                ],
            );
            assert!(!rejected.status.success());
            let error = String::from_utf8_lossy(&rejected.stderr);
            for expected in [
                source.canonicalize().unwrap().to_str().unwrap(),
                protected.canonicalize().unwrap().to_str().unwrap(),
                "explicit :ro mount",
            ] {
                assert!(error.contains(expected), "{error}");
            }
            assert!(
                error.contains(&format!("explicit :ro mount: {spec}:ro")),
                "{error}"
            );
            assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
            assert_eq!(fs::read(root.join("config.toml")).unwrap(), config);
            assert_eq!(fs::read(&runtime).unwrap(), current);
        }
    }
    let reserved = format!("{}:/safeyolo/settings:ro", protected.display());
    assert!(
        !cli(
            &root,
            &["agent", "configure", "marker", "--mount", &reserved]
        )
        .status
        .success()
    );
    assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
    let requested = format!("{}:/opt/colon", colon_alias.display());
    let rejected = cli(
        &root,
        &["agent", "configure", "marker", "--mount", &requested],
    );
    let error = String::from_utf8_lossy(&rejected.stderr);
    let remedy = error.split("explicit :ro mount: ").nth(1).unwrap().trim();
    value(cli(
        &root,
        &["agent", "configure", "marker", "--mount", remedy],
    ));
    assert_eq!(fs::read(&runtime).unwrap(), current);
    value(cli(
        &root,
        &["mount", "unprotect", protected.to_str().unwrap()],
    ));
    let allowed = format!("{}:/opt/now-writable", alias.display());
    value(cli(
        &root,
        &["agent", "configure", "marker", "--mount", &allowed],
    ));
    assert_eq!(fs::read(&runtime).unwrap(), current);
}

#[test]
fn protected_saved_mounts_refuse_native_and_admin_start_before_guest_effects() {
    for scenario in ["new-protection", "retargeted-symlink", "future-directory"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize(&root);
        let workspace = temp.path().join("workspace");
        let source = temp.path().join("source");
        let protected = temp.path().join("protected");
        fs::create_dir(&workspace).unwrap();
        fs::create_dir(&source).unwrap();
        if scenario != "future-directory" {
            fs::create_dir(&protected).unwrap();
        }
        let alias = temp.path().join("alias");
        symlink(&source, &alias).unwrap();
        let spec = format!("{}:/opt/reference", alias.display());
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                "marker",
                "--workspace",
                workspace.to_str().unwrap(),
                "--mount",
                &spec,
            ],
        ));
        let policy_path = root.join("policy.toml");
        let actual = if scenario == "new-protection" {
            &source
        } else {
            &protected
        };
        value(cli(&root, &["mount", "protect", actual.to_str().unwrap()]));
        if scenario != "new-protection" {
            fs::create_dir_all(&protected).unwrap();
            fs::remove_file(&alias).unwrap();
            symlink(&protected, &alias).unwrap();
        }
        let policy = fs::read(&policy_path).unwrap();
        let config_path = root.join("config.toml");
        let config = fs::read(&config_path).unwrap();
        // Revalidating an existing configuration also refuses a saved
        // writable mount after the operator designates its source.
        assert!(
            !cli(&root, &["agent", "configure", "marker", "--memory", "768"])
                .status
                .success()
        );
        assert_eq!(fs::read(&policy_path).unwrap(), policy);
        for options in [vec![], vec!["--sandbox-only"], vec!["--foreground"]] {
            let mut args = vec!["agent", "start", "marker"];
            args.extend(options);
            let rejected = cli(&root, &args);
            assert!(!rejected.status.success());
            let error = String::from_utf8_lossy(&rejected.stderr);
            assert!(
                error.contains(actual.canonicalize().unwrap().to_str().unwrap())
                    && error.contains("explicit :ro mount"),
                "{scenario}: {error}"
            );
            assert_eq!(fs::read(&config_path).unwrap(), config);
            assert_eq!(fs::read(&policy_path).unwrap(), policy);
            for path in [
                "logs/proxy.log",
                "data/proxy-process.json",
                "data/agent-map.json",
                "agents/marker/runtime.json",
                "agents/marker/config-share",
            ] {
                assert!(
                    !root.join(path).exists(),
                    "{scenario}: rejected start created {path}"
                );
            }
        }
        let mut config: toml_edit::DocumentMut =
            fs::read_to_string(&config_path).unwrap().parse().unwrap();
        config["admin_port"] = toml_edit::value(0);
        fs::write(&config_path, config.to_string()).unwrap();
        let _stop = StopOnDrop(&config_path);
        value(cli(&root, &["start"]));
        // The running Admin caller reads subsequent protection changes from
        // the same file, without requiring a proxy restart.
        value(cli(
            &root,
            &["mount", "unprotect", actual.to_str().unwrap()],
        ));
        value(cli(&root, &["mount", "protect", actual.to_str().unwrap()]));
        for operation in ["start", "start-interactive"] {
            let (status, rejected) = admin_post(
                &root,
                created["configuration"]["id"].as_str().unwrap(),
                operation,
            );
            assert_eq!(status, 500, "{scenario}: {rejected}");
            let error = rejected["error"].as_str().unwrap();
            assert!(
                error.contains(actual.canonicalize().unwrap().to_str().unwrap())
                    && error.contains("explicit :ro mount"),
                "{scenario}: {error}"
            );
            assert_eq!(fs::read(&policy_path).unwrap(), policy);
            for path in [
                "agents/marker/runtime.json",
                "agents/marker/config-share",
                "data/agent-map.json",
            ] {
                assert!(
                    !root.join(path).exists(),
                    "{scenario}: Admin start created {path}"
                );
            }
        }
        value(cli(&root, &["stop"]));
        assert!(!root.join("data/ready.json").exists());
    }
}

#[test]
fn mount_source_rejection_preserves_native_configuration() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let directory_link = temp.path().join("directory-link");
    symlink(&workspace, &directory_link).unwrap();
    let writable = format!("{}:/opt/writable", workspace.display());
    let read_only = format!("{}:/opt/read-only:ro", directory_link.display());
    let created = value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            workspace.to_str().unwrap(),
            "--mount",
            &writable,
        ],
    ));
    let configured = value(cli(
        &root,
        &["agent", "configure", "marker", "--mount", &read_only],
    ));
    assert_eq!(
        configured["configuration"]["id"],
        created["configuration"]["id"]
    );
    assert_eq!(
        configured["configuration"]["mounts"],
        serde_json::json!([writable, read_only])
    );
    let file = temp.path().join("settings.json");
    fs::write(&file, "{}").unwrap();
    let file_link = temp.path().join("file-link");
    symlink(&file, &file_link).unwrap();
    let runtime = root.join("agents/marker/runtime.json");
    let current = br#"{"state":"running","run_id":"0123456789abcdef0123456789abcdef"}"#;
    fs::write(&runtime, current).unwrap();
    let policy = fs::read(root.join("policy.toml")).unwrap();
    let config = fs::read(root.join("config.toml")).unwrap();
    for source in [&file, &file_link] {
        let spec = format!("{}:/opt/settings.json:ro", source.display());
        for (operation, name) in [("create", "new"), ("configure", "marker")] {
            let rejected = cli(
                &root,
                &[
                    "agent",
                    operation,
                    name,
                    "--workspace",
                    workspace.to_str().unwrap(),
                    "--memory",
                    "768",
                    "--mount",
                    &writable,
                    "--mount",
                    &spec,
                ],
            );
            assert!(!rejected.status.success());
            let error = String::from_utf8_lossy(&rejected.stderr);
            assert!(
                error.contains(file.canonicalize().unwrap().to_str().unwrap()),
                "{error}"
            );
            assert!(
                error.contains("regular file") && error.contains("dedicated directory"),
                "{error}"
            );
            assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
            assert_eq!(fs::read(root.join("config.toml")).unwrap(), config);
            assert_eq!(fs::read(&runtime).unwrap(), current);
        }
    }
}

#[test]
fn saved_mount_source_rejection_precedes_native_and_admin_start() {
    for scenario in ["saved-file", "replaced-directory", "retargeted-symlink"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize(&root);
        let workspace = temp.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        let file = temp.path().join("settings.json");
        fs::write(&file, "{}").unwrap();
        let link = temp.path().join("source-link");
        symlink(&source, &link).unwrap();
        let mounted = if scenario == "retargeted-symlink" {
            &link
        } else {
            &source
        };
        let spec = format!("{}:/opt/settings:ro", mounted.display());
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                "marker",
                "--workspace",
                workspace.to_str().unwrap(),
                "--mount",
                &spec,
            ],
        ));
        let policy_path = root.join("policy.toml");
        let actual = match scenario {
            "saved-file" => {
                let mut document: toml_edit::DocumentMut =
                    fs::read_to_string(&policy_path).unwrap().parse().unwrap();
                let mut mounts = toml_edit::Array::new();
                mounts.push(format!("{}:/opt/settings:ro", file.display()));
                document["agents"]["marker"]["mounts"] = toml_edit::value(mounts);
                fs::write(&policy_path, document.to_string()).unwrap();
                &file
            }
            "replaced-directory" => {
                fs::remove_dir(&source).unwrap();
                fs::write(&source, "{}").unwrap();
                &source
            }
            "retargeted-symlink" => {
                fs::remove_file(&link).unwrap();
                symlink(&file, &link).unwrap();
                &file
            }
            _ => unreachable!(),
        };
        let policy = fs::read(&policy_path).unwrap();
        let config_path = root.join("config.toml");
        let config = fs::read(&config_path).unwrap();
        for options in [vec![], vec!["--sandbox-only"], vec!["--foreground"]] {
            let mut args = vec!["agent", "start", "marker"];
            args.extend(options);
            let rejected = cli(&root, &args);
            assert!(!rejected.status.success());
            let error = String::from_utf8_lossy(&rejected.stderr);
            assert!(
                error.contains(actual.canonicalize().unwrap().to_str().unwrap()),
                "{scenario}: {error}"
            );
            assert!(
                error.contains("regular file") && error.contains("dedicated directory"),
                "{scenario}: {error}"
            );
            assert_eq!(fs::read(&config_path).unwrap(), config);
            assert_eq!(fs::read(&policy_path).unwrap(), policy);
            for path in [
                "logs/proxy.log",
                "data/proxy-process.json",
                "data/agent-map.json",
                "agents/marker/runtime.json",
                "agents/marker/config-share",
            ] {
                assert!(
                    !root.join(path).exists(),
                    "{scenario}: rejected start created {path}"
                );
            }
        }
        let mut config: toml_edit::DocumentMut =
            fs::read_to_string(&config_path).unwrap().parse().unwrap();
        config["admin_port"] = toml_edit::value(0);
        fs::write(&config_path, config.to_string()).unwrap();
        let _stop = StopOnDrop(&config_path);
        value(cli(&root, &["start"]));
        for operation in ["start", "start-interactive"] {
            let (status, rejected) = admin_post(
                &root,
                created["configuration"]["id"].as_str().unwrap(),
                operation,
            );
            assert_eq!(status, 500, "{scenario}: {rejected}");
            let error = rejected["error"].as_str().unwrap();
            assert!(
                error.contains(actual.canonicalize().unwrap().to_str().unwrap()),
                "{scenario}: {error}"
            );
            assert!(
                error.contains("regular file") && error.contains("dedicated directory"),
                "{scenario}: {error}"
            );
            assert_eq!(fs::read(&policy_path).unwrap(), policy);
            for path in [
                "agents/marker/runtime.json",
                "agents/marker/config-share",
                "data/agent-map.json",
            ] {
                assert!(
                    !root.join(path).exists(),
                    "{scenario}: Admin start created {path}"
                );
            }
        }
        value(cli(&root, &["stop"]));
        assert!(!root.join("data/ready.json").exists());
    }
}

#[test]
fn configuration_rejection_is_atomic_and_current_run_is_unchanged() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let first = temp.path().join("first");
    let next = temp.path().join("next");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&next).unwrap();
    let created = value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            first.to_str().unwrap(),
            "--memory",
            "512",
            "--command",
            "printf marker",
        ],
    ));
    let id = created["configuration"]["id"].clone();
    let directory = root.join("agents/marker");
    fs::create_dir_all(&directory).unwrap();
    let runtime =
        br#"{"run_id":"0123456789abcdef0123456789abcdef","state":"running","workspace":"old"}"#;
    fs::write(directory.join("runtime.json"), runtime).unwrap();
    let policy = fs::read(root.join("policy.toml")).unwrap();
    for args in [
        vec!["--memory", "0"],
        vec!["--memory", "true"],
        vec!["--workspace", "/missing-817-workspace"],
        vec!["--mount", "/:/safeyolo"],
        vec!["--mount", "/://"],
        vec!["--mount", "/:/workspace:rw"],
    ] {
        let mut command = vec!["agent", "configure", "marker"];
        command.extend(args);
        assert!(!cli(&root, &command).status.success());
        assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
        assert_eq!(fs::read(directory.join("runtime.json")).unwrap(), runtime);
    }
    let changed = value(cli(
        &root,
        &[
            "agent",
            "configure",
            "marker",
            "--workspace",
            next.to_str().unwrap(),
            "--memory",
            "768",
        ],
    ));
    assert_eq!(changed["configuration"]["id"], id);
    assert_eq!(
        changed["configuration"]["folder"],
        fs::canonicalize(&next).unwrap().to_str().unwrap()
    );
    assert_eq!(
        changed["scope"],
        "next sandbox start; current run is unchanged"
    );
    assert_eq!(fs::read(directory.join("runtime.json")).unwrap(), runtime);
    let output = cli(&root, &["agent", "create", "unowned", "--workspace", "/"]);
    if unsafe { libc::geteuid() } != 0 {
        assert!(!output.status.success());
        let allowed = cli(
            &root,
            &[
                "agent",
                "create",
                "unowned",
                "--workspace",
                "/",
                "--dangerously-allow-unowned",
            ],
        );
        assert!(
            allowed.status.success(),
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );
    }
}

#[test]
fn host_scripts_cannot_execute_from_the_proposed_writable_workspace() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let script = workspace.join("hook");
    fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let policy = fs::read(root.join("policy.toml")).unwrap();
    for setting in ["--host-script", "--launcher"] {
        let output = cli(
            &root,
            &[
                "agent",
                "create",
                "unsafe",
                "--workspace",
                workspace.to_str().unwrap(),
                setting,
                script.to_str().unwrap(),
            ],
        );
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("agent-writable"));
        assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
    }
}

#[test]
fn host_setup_keeps_the_explicit_config_and_failed_setup_does_not_publish() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let selected = root.join("selected.toml");
    fs::copy(root.join("config.toml"), &selected).unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let hook = temp.path().join("setup-hook.sh");
    fs::write(&hook, b"#!/bin/sh\nprintf '%s\\n' \"$SAFEYOLO_NATIVE_CONFIG_PATH\" > \"$SAFEYOLO_AGENT_HOME/source\"\nexit 41\n").unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let call = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
            .arg("--json")
            .arg("--config")
            .arg(&selected)
            .args(args)
            .output()
            .unwrap()
    };
    value(call(&[
        "agent",
        "create",
        "marker",
        "--workspace",
        workspace.to_str().unwrap(),
    ]));
    let saved = fs::read(root.join("policy.toml")).unwrap();
    let failed = call(&[
        "agent",
        "configure",
        "marker",
        "--host-script",
        hook.to_str().unwrap(),
    ]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("saved configuration is unchanged"));
    assert_eq!(fs::read(root.join("policy.toml")).unwrap(), saved);
    assert_eq!(
        fs::canonicalize(
            fs::read_to_string(root.join("agents/marker/home/source"))
                .unwrap()
                .trim()
        )
        .unwrap(),
        fs::canonicalize(&selected).unwrap()
    );
}

#[test]
fn same_named_agents_have_separate_native_state_and_read_only_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    initialize(&a);
    initialize(&b);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    for root in [&a, &b] {
        value(cli(
            root,
            &[
                "agent",
                "create",
                "marker",
                "--workspace",
                workspace.to_str().unwrap(),
            ],
        ));
    }
    let a_id = value(cli(&a, &["agent", "status", "marker"]))["agent_id"].clone();
    let b_id = value(cli(&b, &["agent", "status", "marker"]))["agent_id"].clone();
    assert_ne!(a_id, b_id);
    let b_policy = fs::read(b.join("policy.toml")).unwrap();
    let b_instance = fs::read(b.join("data/instance_id")).unwrap();
    let dir = a.join("agents/marker");
    fs::create_dir_all(&dir).unwrap();
    for record in [
        "corrupt",
        "null",
        "[]",
        "{}",
        "{\"run_id\":42}",
        "{\"run_id\":\"bad\"}",
    ] {
        fs::write(dir.join("runtime.json"), record).unwrap();
        let observed = value(cli(&a, &["agent", "status", "marker"]));
        assert_eq!(observed["runtime_state"], "unknown", "{record}: {observed}");
        let output = cli(&a, &["doctor"]);
        let runtimes = unknown_agent_runtimes(output);
        assert_eq!(runtimes["agents"][0]["runtime_state"], "unknown");
        assert_eq!(
            fs::read(dir.join("runtime.json")).unwrap(),
            record.as_bytes()
        );
    }
    assert_eq!(fs::read(b.join("policy.toml")).unwrap(), b_policy);
    assert_eq!(fs::read(b.join("data/instance_id")).unwrap(), b_instance);
    assert_eq!(
        value(cli(&b, &["agent", "status", "marker"]))["runtime_state"],
        "stopped"
    );
    assert!(!cli(&b, &["agent", "attach", "marker"]).status.success());
    assert!(!dir.join("launch.json").exists());
}

#[test]
fn help_uses_spec_lifecycle_names_and_keeps_run_as_an_alias() {
    let root = tempfile::tempdir().unwrap();
    initialize(root.path());
    let output = cli(root.path(), &["agent", "--help"]);
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    let (_, commands) = help.split_once("\nCommands\n").unwrap();
    let commands = commands
        .lines()
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>();
    for required in ["add", "start", "attach", "diag", "config", "remove"] {
        assert!(
            commands
                .iter()
                .any(|line| line.split_whitespace().next() == Some(required)),
            "{required}: {help}"
        );
    }
    assert!(help.contains("agent COMMAND --help"));
    let output = cli(root.path(), &["agent", "run", "--help"]);
    assert!(output.status.success());
    let start_help = String::from_utf8(output.stdout).unwrap();
    for required in ["start NAME", "--foreground", "--sandbox-only", "agent run"] {
        assert!(start_help.contains(required), "{required}: {start_help}");
    }
    for alias in [
        "agent up",
        "agent down",
        "agent check",
        "python -m",
        "hostPython",
        "retire",
    ] {
        assert!(!help.contains(alias));
    }
}

#[test]
fn fresh_proxy_uses_the_explicit_toml_and_keeps_the_other_instance_unchanged() {
    let temp = tempfile::tempdir().unwrap();
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    initialize(&a);
    initialize(&b);
    let selected = a.join("selected.toml");
    let source = fs::read_to_string(a.join("config.toml"))
        .unwrap()
        .replace("admin_port = 9090", "admin_port = 0");
    let source = format!(
        "parent_proxy = \"http://127.0.0.1:18080\"\nparent_proxy_agents = [\"marker\"]\nparent_proxy_hosts = [\"auth.example.test\"]\n{source}"
    );
    fs::write(&selected, &source).unwrap();
    let a_default = fs::read(a.join("config.toml")).unwrap();
    let b_default = fs::read(b.join("config.toml")).unwrap();
    let selected_cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
            .arg("--json")
            .env("SAFEYOLO_NATIVE_CONFIG_PATH", &selected)
            .env("SAFEYOLO_CONFIG_DIR", &b)
            .args(args)
            .output()
            .unwrap()
    };
    let _stop = StopOnDrop(&selected);
    value(selected_cli(&["start"]));
    assert!(a.join("data/ready.json").is_file());
    assert!(!b.join("data/ready.json").exists());
    // No listener changed, so startup must preserve the selected document.
    assert_eq!(fs::read_to_string(&selected).unwrap(), source);
    let saved: toml::Value = toml::from_str(&fs::read_to_string(&selected).unwrap()).unwrap();
    assert_eq!(
        saved["parent_proxy"].as_str(),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(saved["parent_proxy_agents"][0].as_str(), Some("marker"));
    assert_eq!(
        saved["parent_proxy_hosts"][0].as_str(),
        Some("auth.example.test")
    );
    assert_eq!(fs::read(a.join("config.toml")).unwrap(), a_default);
    assert_eq!(fs::read(b.join("config.toml")).unwrap(), b_default);
    value(selected_cli(&[
        "agent",
        "create",
        "marker",
        "--workspace",
        temp.path().to_str().unwrap(),
    ]));
    assert_eq!(
        value(selected_cli(&["agent", "status", "marker"]))["name"],
        "marker"
    );
    assert!(
        !fs::read_to_string(b.join("policy.toml"))
            .unwrap()
            .contains("[agents.marker]")
    );
    value(selected_cli(&["stop"]));
    fs::write(&selected, "agent_launcher = false\n").unwrap();
    let failed = selected_cli(&["agent", "status", "marker"]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("config.toml settings"));
    assert_eq!(fs::read(a.join("config.toml")).unwrap(), a_default);
    assert_eq!(fs::read(b.join("config.toml")).unwrap(), b_default);
}

#[cfg(target_os = "linux")]
#[test]
fn native_tmux_launch_uses_current_environment_on_the_owned_socket() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("a");
    initialize_tmux_launcher(&root);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let created = value(cli(
        &root,
        &[
            "agent",
            "create",
            "marker",
            "--workspace",
            workspace.to_str().unwrap(),
        ],
    ));
    let dir = root.join("agents/marker");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("current-launch.json"),
        serde_json::to_vec(&serde_json::json!({
            "name":"marker", "agent_id":created["configuration"]["id"], "launch_id":"launch-env",
            "launcher":{"kind":"tmux-window"}, "state":"starting", "tmux_session":"fixture"
        }))
        .unwrap(),
    )
    .unwrap();
    let socket = root.join("data/tmux.sock");
    struct OwnedServer<'a>(&'a Path);
    impl Drop for OwnedServer<'_> {
        fn drop(&mut self) {
            let _ = Command::new("tmux")
                .arg("-S")
                .arg(self.0)
                .arg("kill-server")
                .output();
        }
    }
    let _server = OwnedServer(&socket);
    let old = Command::new("tmux")
        .arg("-S")
        .arg(&socket)
        .env("SAFEYOLO_RUNSC_ROOT", "old-server-root")
        .env("SAFEYOLO_CONFIG_DIR", "old-server-config")
        .args(["new-session", "-d", "-s", "control", "sleep", "30"])
        .output()
        .unwrap();
    assert!(
        old.status.success(),
        "{}",
        String::from_utf8_lossy(&old.stderr)
    );
    // This harmless terminal fixture records selected nonsecret values. It
    // supplies no sandbox or coding-agent acceptance.
    fs::remove_file(root.join("bin/safeyolo")).unwrap();
    fs::write(root.join("bin/safeyolo"), b"#!/bin/sh\nprintf '%s\\n' \"$SAFEYOLO_CONFIG_DIR\" \"${SAFEYOLO_RUNSC_ROOT-unset}\" > \"$SAFEYOLO_CONFIG_DIR/environment-marker\"\nexec sleep 30\n").unwrap();
    fs::set_permissions(root.join("bin/safeyolo"), fs::Permissions::from_mode(0o755)).unwrap();
    let started = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .arg("--json")
        .arg("--instance-dir")
        .arg(&root)
        .args(["agent", "launcher-session", "marker", "launch-env"])
        .env("SAFEYOLO_CONFIG_DIR", &root)
        .env_remove("SAFEYOLO_RUNSC_ROOT")
        .output()
        .unwrap();
    let target = value(started);
    assert_eq!(target["tmux_socket"], socket.to_str().unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !root.join("environment-marker").exists() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(
        fs::read_to_string(root.join("environment-marker")).unwrap(),
        format!("{}\nunset\n", root.display())
    );
    assert!(
        Command::new("tmux")
            .arg("-S")
            .arg(&socket)
            .args(["has-session", "-t", "=control"])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn custom_launchers_can_delegate_to_the_shipped_tmux_presets() {
    for (kind, preset) in [("script", "tmux-window"), ("manager", "tmux-pane")] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize_tmux_launcher(&root);
        let workspace = temp.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                "marker",
                "--workspace",
                workspace.to_str().unwrap(),
            ],
        ));
        let directory = root.join("agents/marker");
        fs::create_dir_all(&directory).unwrap();
        let record = serde_json::json!({
            "name":"marker", "agent_id":created["configuration"]["id"],
            "launch_id":"launch-custom", "launcher":{"kind":kind},
            "state":"starting", "tmux_session":"custom"
        });
        fs::write(
            directory.join("current-launch.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        // A terminal-only control records entry. The real preset and native
        // CLI arrange it; this fixture does not claim guest/runtime proof.
        fs::remove_file(root.join("bin/safeyolo")).unwrap();
        fs::write(
            root.join("bin/safeyolo"),
            b"#!/bin/sh\nprintf entered > \"$SAFEYOLO_CONFIG_DIR/custom-entry\"\nexec sleep 30\n",
        )
        .unwrap();
        fs::set_permissions(root.join("bin/safeyolo"), fs::Permissions::from_mode(0o755)).unwrap();
        let socket = root.join("data/tmux.sock");
        struct OwnedServer<'a>(&'a Path);
        impl Drop for OwnedServer<'_> {
            fn drop(&mut self) {
                let _ = Command::new("tmux")
                    .arg("-S")
                    .arg(self.0)
                    .arg("kill-server")
                    .output();
            }
        }
        let _server = OwnedServer(&socket);
        let invalid = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .arg("--instance-dir")
            .arg(&root)
            .args(["agent", "launcher-session", "marker", "launch-custom"])
            .env("SAFEYOLO_TMUX_LAYOUT", "invalid")
            .output()
            .unwrap();
        assert!(!invalid.status.success());
        assert!(!root.join("custom-entry").exists());
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../cli/src/safeyolo/launchers")
            .join(format!("{preset}.sh"));
        let launch_preset = || {
            Command::new("bash")
                .arg(&script)
                .arg("launch")
                .env("SAFEYOLO_EXECUTABLE", env!("CARGO_BIN_EXE_safeyolo"))
                .env("SAFEYOLO_NATIVE_CONFIG_PATH", root.join("config.toml"))
                .env("SAFEYOLO_CONFIG_DIR", &root)
                .env("SAFEYOLO_AGENT_NAME", "marker")
                .env("SAFEYOLO_LAUNCH_ID", "launch-custom")
                .env("SAFEYOLO_TMUX_SESSION", "custom")
                .env("SAFEYOLO_TMUX_SOCKET", &socket)
                .output()
                .unwrap()
        };
        let installed_tmux = root.join("bin/tmux");
        let held_tmux = root.join("bin/tmux-held");
        fs::rename(&installed_tmux, &held_tmux).unwrap();
        let missing = launch_preset();
        assert!(!missing.status.success());
        assert!(
            String::from_utf8_lossy(&missing.stderr).contains("Installed tmux runtime is missing")
        );
        assert!(!root.join("custom-entry").exists());
        assert!(!socket.exists());
        fs::rename(&held_tmux, &installed_tmux).unwrap();
        let started = launch_preset();
        assert!(
            started.status.success(),
            "{kind} / {preset}: {}",
            String::from_utf8_lossy(&started.stderr)
        );
        let target: Value = serde_json::from_slice(&started.stdout).unwrap();
        assert_eq!(
            fs::canonicalize(target["tmux_socket"].as_str().unwrap()).unwrap(),
            fs::canonicalize(&socket).unwrap()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !root.join("custom-entry").exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(fs::read(root.join("custom-entry")).unwrap(), b"entered");
        let saved: Value =
            serde_json::from_slice(&fs::read(directory.join("current-launch.json")).unwrap())
                .unwrap();
        assert_eq!(
            saved, record,
            "delegation replaced the custom hook identity"
        );
    }
}

#[test]
fn native_demo_preserves_a_shared_proxy_when_guest_prerequisites_fail() {
    let temp = tempfile::tempdir().unwrap();
    let instance = temp.path().join("instance");
    initialize(&instance);
    // Demo resolves the selected config. Reuse must recognize the same file
    // through an alias without replacing its verified process incarnation.
    let root = temp.path().join("selected");
    symlink(&instance, &root).unwrap();
    let config = root.join("config.toml");
    let mut document: toml_edit::DocumentMut =
        fs::read_to_string(&config).unwrap().parse().unwrap();
    document["admin_port"] = toml_edit::value(0);
    fs::write(&config, document.to_string()).unwrap();
    let _stop = StopOnDrop(&config);
    value(cli(&root, &["start"]));
    let process = root.join("data/proxy-process.json");
    let record = fs::read(&process).unwrap();
    // This native instance has no guest artifacts. Setup must fail normally
    // and clean its new Demo state while leaving the pre-existing proxy alive.
    let failed = invoke(&root, &["demo", "--task", "tiny-web-app"], false);
    assert!(!failed.status.success());
    assert!(
        String::from_utf8(failed.stdout)
            .unwrap()
            .contains(&safeyolo_proxy::cli_spec::template("demo", "cleanup", &[]))
    );
    assert_eq!(fs::read(&process).unwrap(), record);
    let status = value(cli(&root, &["status"]));
    assert_eq!(status["proxy_state"], "running");
    assert!(status["agents"].as_array().unwrap().is_empty());
    assert!(fs::read_dir(root.join("agents")).unwrap().next().is_none());
    assert!(fs::read_dir(root.join("data")).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("demo-")
    }));
}

#[test]
fn native_demo_is_discoverable_and_early_cancellation_preserves_workspace() {
    let root = tempfile::tempdir().unwrap();
    initialize(root.path());
    let help = cli(root.path(), &["demo", "--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert_eq!(
        help,
        safeyolo_proxy::cli_spec::help_for_path("demo").unwrap()
    );
    assert!(
        String::from_utf8(cli(root.path(), &["--help"]).stdout)
            .unwrap()
            .contains("demo")
    );
    let original = fs::read(root.path().join("policy.toml")).unwrap();
    let mut cancel = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .arg("--instance-dir")
        .arg(root.path())
        .arg("demo")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    cancel.stdin.take().unwrap().write_all(b"cancel\n").unwrap();
    let cancelled = cancel.wait_with_output().unwrap();
    assert!(cancelled.status.success());
    assert!(
        String::from_utf8(cancelled.stdout)
            .unwrap()
            .ends_with(&format!(
                "{}\n",
                safeyolo_proxy::cli_spec::template("demo", "cancelled", &[])
            ))
    );
    assert!(
        value(cli(root.path(), &["agent", "list"]))["agents"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let workspace = root.path().join("existing-work");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("marker"), "operator files").unwrap();
    let refused = invoke(
        root.path(),
        &[
            "demo",
            "--task",
            "tiny-web-app",
            "--workspace",
            workspace.to_str().unwrap(),
        ],
        false,
    );
    assert!(!refused.status.success());
    assert!(
        String::from_utf8(refused.stderr)
            .unwrap()
            .contains("empty workspace")
    );
    assert_eq!(
        fs::read_to_string(workspace.join("marker")).unwrap(),
        "operator files"
    );
    assert_eq!(fs::read(root.path().join("policy.toml")).unwrap(), original);
}

#[test]
fn saved_mounts_are_destination_keyed_and_preserve_other_configuration() {
    for inline in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize(&root);
        for directory in ["workspace", "old", "new", "unrelated"] {
            fs::create_dir(temp.path().join(directory)).unwrap();
        }
        let spec =
            |source: &str, guest: &str| format!("{}:{guest}", temp.path().join(source).display());
        let old = spec("old", "/mnt/selected");
        let unrelated = spec("unrelated", "/mnt/unrelated:ro");
        for name in ["alice", "bob"] {
            value(cli(
                &root,
                &[
                    "agent",
                    "create",
                    name,
                    "--workspace",
                    temp.path().join("workspace").to_str().unwrap(),
                    "--launcher",
                    "supervisor",
                ],
            ));
        }
        value(cli(
            &root,
            &[
                "agent",
                "configure",
                "alice",
                "--mount",
                &old,
                "--mount",
                &unrelated,
            ],
        ));
        let policy_path = root.join("policy.toml");
        let mut document: toml_edit::DocumentMut =
            fs::read_to_string(&policy_path).unwrap().parse().unwrap();
        let table = document["agents"]["alice"].clone().into_table().unwrap();
        document["agents"]["alice"] = if inline {
            toml_edit::Item::Value(toml_edit::Value::InlineTable(table.into_inline_table()))
        } else {
            toml_edit::Item::Table(table)
        };
        let bob = document["agents"]["bob"].clone();
        fs::write(&policy_path, document.to_string()).unwrap();
        let runtime_path = root.join("agents/alice/runtime.json");
        let recorded = b"{\"state\":\"running\",\"run_id\":\"unknown-receipt\"}";
        fs::write(&runtime_path, recorded).unwrap();
        // An unavailable old source must not prevent replacement or removal.
        fs::remove_dir(temp.path().join("old")).unwrap();
        let replacement = spec("new", "/mnt//selected/.:ro");
        let changed = value(cli(
            &root,
            &["agent", "mounts", "update", "alice", &replacement],
        ));
        assert_eq!(changed["destination"], "/mnt/selected");
        assert_eq!(changed["saved_configuration_changed"], true);
        assert_eq!(
            changed["saved_mounts"],
            serde_json::json!([replacement, unrelated])
        );
        assert_eq!(fs::read(&runtime_path).unwrap(), recorded);
        let once = fs::read(&policy_path).unwrap();
        for action in ["add", "update", "add"] {
            let repeated = value(cli(
                &root,
                &["agent", "mounts", action, "alice", &replacement],
            ));
            assert_eq!(repeated["saved_configuration_changed"], false);
            assert_eq!(fs::read(&policy_path).unwrap(), once);
        }
        value(cli(
            &root,
            &[
                "agent",
                "configure",
                "alice",
                "--mount",
                &replacement,
                "--mount",
                &replacement,
            ],
        ));
        assert_eq!(fs::read(&policy_path).unwrap(), once);
        for operand in [
            "/:/safeyolo",
            "/missing-saved-source:/mnt/new",
            "/:/mnt/../escape",
            "/:/mnt/x:rw",
        ] {
            assert!(
                !cli(&root, &["agent", "mounts", "add", "alice", operand])
                    .status
                    .success()
            );
            assert_eq!(fs::read(&policy_path).unwrap(), once);
        }
        value(cli(
            &root,
            &[
                "agent",
                "mounts",
                "update",
                "alice",
                &spec("new", "/mnt/selected"),
            ],
        ));
        value(cli(
            &root,
            &[
                "mount",
                "protect",
                temp.path().join("new").to_str().unwrap(),
            ],
        ));
        // Repair saved writable intent after its old source becomes protected.
        value(cli(
            &root,
            &["agent", "mounts", "update", "alice", &replacement],
        ));

        assert!(
            !cli(
                &root,
                &[
                    "agent",
                    "mounts",
                    "update",
                    "alice",
                    &spec("new", "/mnt/selected")
                ]
            )
            .status
            .success()
        );
        assert_eq!(fs::read(&policy_path).unwrap(), once);
        fs::remove_dir(temp.path().join("new")).unwrap();
        for destination in ["/mnt/selected", "/mnt//selected/."] {
            let removed = value(cli(
                &root,
                &["agent", "mounts", "remove", "alice", destination],
            ));
            assert_eq!(removed["saved_mounts"], serde_json::json!([unrelated]));
        }
        let after: toml_edit::DocumentMut =
            fs::read_to_string(&policy_path).unwrap().parse().unwrap();
        assert_eq!(after["agents"]["bob"].to_string(), bob.to_string());
        assert_eq!(fs::read(&runtime_path).unwrap(), recorded);
    }
}

#[test]
fn retirement_previews_retention_and_preserves_a_concurrent_saved_writer() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    initialize(&root);
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let mut ids = Vec::new();
    for name in ["alice", "bob"] {
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                name,
                "--workspace",
                workspace.to_str().unwrap(),
                "--launcher",
                "supervisor",
            ],
        ));
        ids.push(created["configuration"]["id"].clone());
    }
    let home = root.join("agents/alice/home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("retained"), b"operator data").unwrap();
    let policy = fs::read(root.join("policy.toml")).unwrap();
    let preview = value(cli(&root, &["agent", "retire", "alice"]));
    assert_eq!(preview["retirement_state"], "preview");
    assert_eq!(preview["agent_id"], ids[0]);
    assert_eq!(
        fs::canonicalize(preview["home"].as_str().unwrap()).unwrap(),
        fs::canonicalize(&home).unwrap()
    );
    assert_eq!(preview["retained_references"]["coord"]["state"], "unknown");
    assert_eq!(
        preview["retained_references"]["credentials"]["state"],
        "unknown"
    );
    assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
    assert!(!root.join("data/credentials.enc").exists());
    // The launcher's existing stop hook represents a cooperating writer that
    // completes after retirement preflight and before final saved deletion.
    let script = temp.path().join("stop.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\n'{}' --instance-dir '{}' agent configure bob --memory 777 >/dev/null\n",
            env!("CARGO_BIN_EXE_safeyolo"),
            root.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.join("agents/alice/current-launch.json"), serde_json::to_vec(&serde_json::json!({
        "name":"alice","agent_id":ids[0],"launch_id":"launch-retirement","state":"unknown","launcher":{"kind":"script","script":script}
    })).unwrap()).unwrap();
    let retired = value(cli(&root, &["agent", "retire", "alice", "--yes"]));
    assert_eq!(retired["retirement_state"], "retired");
    assert_eq!(retired["definition_removed"], true);
    assert_eq!(fs::read(home.join("retained")).unwrap(), b"operator data");
    let document: toml_edit::DocumentMut = fs::read_to_string(root.join("policy.toml"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(document["agents"].get("alice").is_none());
    assert_eq!(
        document["agents"]["bob"]["agent_id"].as_str(),
        ids[1].as_str()
    );
    assert_eq!(
        document["agents"]["bob"]["memory_mb"].as_integer(),
        Some(777)
    );
    assert!(!root.join("data/credentials.enc").exists());
}

#[test]
fn retirement_preserves_definition_on_stop_failure_and_reports_final_write_failure() {
    for fail_stop in [true, false] {
        if !fail_stop && unsafe { libc::geteuid() } == 0 {
            continue;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        initialize(&root);
        let workspace = temp.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let created = value(cli(
            &root,
            &[
                "agent",
                "create",
                "alice",
                "--workspace",
                workspace.to_str().unwrap(),
                "--launcher",
                "supervisor",
            ],
        ));
        let directory = root.join("agents/alice");
        fs::create_dir_all(directory.join("home")).unwrap();
        fs::write(directory.join("home/retained"), "kept").unwrap();
        let script = temp.path().join("stop.sh");
        fs::write(
            &script,
            if fail_stop {
                "#!/bin/sh\nexit 1\n".to_owned()
            } else {
                format!("#!/bin/sh\nchmod 500 '{}'\n", root.display())
            },
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(directory.join("current-launch.json"), serde_json::to_vec(&serde_json::json!({
            "name":"alice","agent_id":created["configuration"]["id"],"launch_id":"launch-failure","state":"unknown","launcher":{"kind":"script","script":script}
        })).unwrap()).unwrap();
        let policy = fs::read(root.join("policy.toml")).unwrap();
        let failed = cli(&root, &["agent", "retire", "alice", "--yes"]);
        // Restore permission before assertions so the fixture is always removable.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            !failed.status.success(),
            "{}",
            String::from_utf8_lossy(&failed.stdout)
        );
        let result: Value = serde_json::from_slice(&failed.stdout).unwrap();
        assert_eq!(result["retirement_state"], "incomplete");
        assert_eq!(
            result["failed_stage"],
            if fail_stop { "stop" } else { "saved_removal" }
        );
        assert_eq!(result["definition_removed"], false);
        assert_eq!(result["saved_definition"]["state"], "present");
        if !fail_stop {
            assert_eq!(result["cleanup_completed"], true);
            assert_eq!(result["runtime_state"], "stopped");
            let retry = value(cli(&root, &["agent", "retire", "alice", "--yes"]));
            assert_eq!(retry["retirement_state"], "retired");
        } else {
            assert_eq!(fs::read(root.join("policy.toml")).unwrap(), policy);
        }
        assert_eq!(
            fs::read_to_string(directory.join("home/retained")).unwrap(),
            "kept"
        );
    }
}

#[test]
fn operator_clear_mounts_updates_saved_agent_and_preserves_other_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("selected instance");
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    initialize(&root);
    let first = format!("{}:/first:ro", project.display());
    let second = format!("{}:/second", project.display());
    let replacement = format!("{}:/replacement:ro", project.display());
    let created = value(cli(
        &root,
        &[
            "agent",
            "add",
            "codey",
            project.to_str().unwrap(),
            "--no-run",
            "--memory",
            "6144",
            "--mount",
            &first,
            "--mount",
            &second,
        ],
    ));
    let saved_id = &created["agent"]["id"];
    let policy_path = root.join("policy.toml");
    let original: toml_edit::DocumentMut =
        fs::read_to_string(&policy_path).unwrap().parse().unwrap();
    let other_configuration = original["agents"]["codey"].clone();

    let cleared = value(cli(&root, &["agent", "config", "codey", "--clear-mounts"]));
    assert_eq!(cleared["saved_settings"]["mounts"], serde_json::json!([]));
    assert_eq!(cleared["effective_configuration"], Value::Null);
    let readback = value(cli(&root, &["agent", "config", "codey", "--show"]));
    assert_eq!(readback["saved_settings"]["mounts"], serde_json::json!([]));

    for clear_first in [true, false] {
        value(cli(
            &root,
            &[
                "agent",
                "config",
                "codey",
                "--add-mount",
                &first,
                "--add-mount",
                &second,
            ],
        ));
        let before_invalid = fs::read(&policy_path).unwrap();
        let invalid = cli(
            &root,
            &[
                "agent",
                "config",
                "codey",
                "--clear-mounts",
                "--add-mount",
                "/missing-saved-source:/invalid",
            ],
        );
        assert!(!invalid.status.success());
        assert_eq!(fs::read(&policy_path).unwrap(), before_invalid);
        let options = if clear_first {
            ["--clear-mounts", "--add-mount", replacement.as_str()]
        } else {
            ["--add-mount", replacement.as_str(), "--clear-mounts"]
        };
        let changed = value(cli(
            &root,
            &[
                "agent", "config", "codey", options[0], options[1], options[2],
            ],
        ));
        assert_eq!(
            changed["saved_settings"]["mounts"],
            serde_json::json!([replacement])
        );
        assert_eq!(&changed["saved_settings"]["id"], saved_id);
        assert_eq!(
            changed["saved_settings"]["folder"],
            project.canonicalize().unwrap().to_str().unwrap()
        );
        assert_eq!(changed["saved_settings"]["memory_mb"], 6144);
        let mut saved: toml_edit::DocumentMut =
            fs::read_to_string(&policy_path).unwrap().parse().unwrap();
        assert!(saved["agents"]["codey"].get("clear_mounts").is_none());
        saved["agents"]["codey"]["mounts"] = other_configuration["mounts"].clone();
        assert_eq!(saved.to_string(), original.to_string());
        assert!(!root.join("data/proxy-process.json").exists());
    }
}

#[test]
fn operator_spec_controls_native_agent_journey() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("selected instance");
    let project = directory.path().join("codey project");
    let project_alias = directory.path().join("project alias");
    let reference = directory.path().join("references");
    fs::create_dir(&project).unwrap();
    symlink(&project, &project_alias).unwrap();
    fs::create_dir(&reference).unwrap();
    fs::write(project.join("keep.txt"), "project file").unwrap();
    initialize(&root);

    let specification = value(cli(&root, &["cli", "spec"]));
    assert_eq!(specification["version"], 2);
    let browser_reference = invoke(&root, &["cli", "reference"], false);
    assert!(browser_reference.status.success());
    let browser_reference = String::from_utf8(browser_reference.stdout).unwrap();
    assert!(browser_reference.contains("agent add NAME FOLDER"));
    assert!(browser_reference.contains("href=\"#agent-add\""));
    assert!(browser_reference.contains("<section id=\"agent-add\">"));

    let mount = format!("{}:/reference:ro", reference.display());
    let created = value(cli(
        &root,
        &[
            "agent",
            "add",
            "codey",
            project_alias.to_str().unwrap(),
            "--no-run",
            "-m",
            &mount,
        ],
    ));
    assert_eq!(created["state"], "saved");
    assert_eq!(
        created["agent"]["folder"],
        project.canonicalize().unwrap().to_str().unwrap()
    );
    let saved_id = created["agent"]["id"].as_str().unwrap();
    assert!(!root.join("data/proxy-process.json").exists());
    assert_eq!(
        value(cli(&root, &["agent", "list"]))["agents"][0]["name"],
        "codey"
    );

    let settings = value(cli(
        &root,
        &[
            "agent",
            "config",
            "codey",
            "--memory",
            "6144",
            "--remove-mount",
            "/reference",
        ],
    ));
    assert_eq!(settings["saved_settings"]["memory_mb"], 6144);
    assert_eq!(settings["saved_settings"]["mounts"], serde_json::json!([]));
    assert_eq!(settings["saved_settings"]["id"], saved_id);
    assert_eq!(settings["effective_configuration"], Value::Null);
    let defaults = value(cli(
        &root,
        &["agent", "config", "--tmux-session", "operator"],
    ));
    assert_eq!(defaults["host_defaults"]["tmux_session"], "operator");

    let diagnose = value(cli(&root, &["agent", "diag", "codey"]));
    assert_eq!(diagnose["runtime_state"], "stopped");
    assert_eq!(diagnose["proxy_state"], "unavailable");
    assert_eq!(diagnose["shell"]["state"], "unavailable");
    let doctor_command = diagnose["diagnostic_commands"]["doctor"]["command"]
        .as_str()
        .unwrap();
    assert!(
        doctor_command.contains(root.to_str().unwrap()),
        "{doctor_command}"
    );

    let human = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .args([
            "--instance-dir",
            root.to_str().unwrap(),
            "agent",
            "diag",
            "codey",
        ])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    for observed in [
        "codey - diagnostics",
        "Sandbox",
        "stopped",
        "Proxy",
        "unavailable",
        "Shell",
    ] {
        assert!(human.contains(observed), "{observed}: {human}");
    }
    assert!(!human.contains("\"agent_id\""), "{human}");
    assert!(!root.join("data/proxy-process.json").exists());

    let home = root.join("agents/codey/home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("private.txt"), "private agent file").unwrap();
    let preview = cli(&root, &["agent", "remove", "codey"]);
    assert_eq!(preview.status.code(), Some(2));
    let preview: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert!(preview["error"].as_str().unwrap().contains("--yes"));
    assert!(home.join("private.txt").is_file());
    assert_eq!(
        value(cli(&root, &["agent", "list"]))["agents"][0]["agent_id"],
        saved_id
    );
    let removed = value(cli(&root, &["agent", "remove", "codey", "--yes"]));
    assert_eq!(removed["definition_removed"], true);
    assert_eq!(removed["home_retained"], false);
    assert!(!home.exists());
    assert!(project.join("keep.txt").is_file());
}
