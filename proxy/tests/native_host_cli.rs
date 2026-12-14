//! Native operator configuration and instance isolation at the installed CLI.

#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    os::unix::fs::symlink,
    path::Path,
    process::{Command, Output},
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
#[cfg(target_os = "linux")]
fn value(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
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
struct StopOnDrop<'a>(&'a Path);
#[cfg(target_os = "linux")]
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
    // Reuse the reviewed fixture binary in an offline guest.
    if let Some(binary) = std::env::var_os("SAFEYOLO_COORD_NATS_BINARY") {
        value(cli(
            &root,
            &["coord", "start", "--binary", binary.to_str().unwrap()],
        ));
    }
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
    let check_next_step = |failed: &Output| {
        let message = String::from_utf8_lossy(&failed.stderr);
        let command = format!(
            "{} --config {} doctor",
            safeyolo_audit_log::shell_quote(&root.join("bin/safeyolo").to_string_lossy()),
            safeyolo_audit_log::shell_quote(&config_path.to_string_lossy())
        );
        assert!(message.contains("for marker"), "{message}");
        assert!(message.contains("logs/proxy.log"), "{message}");
        assert!(message.contains(&command), "{message}");
    };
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
    check_next_step(&failed);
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
    let error = String::from_utf8_lossy(&failed.stderr);
    assert!(error.contains("API 500"), "{error}");
    assert!(
        error.contains("listener update was not acknowledged"),
        "{error}"
    );
    check_next_step(&failed);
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
