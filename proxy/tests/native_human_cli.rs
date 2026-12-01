//! Ordinary operator discovery and output through the real native executable.

use serde_json::Value;
#[path = "support/operator_pty.rs"]
mod operator_pty;
use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};

fn executable() -> OsString {
    std::env::var_os("SAFEYOLO_NATIVE_CLI").unwrap_or_else(|| env!("CARGO_BIN_EXE_safeyolo").into())
}

fn cli(root: &Path, arguments: &[&str]) -> Output {
    Command::new(executable())
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .arg("--instance-dir")
        .arg(root)
        .args(arguments)
        .env("SAFEYOLO_CONFIG_DIR", root.join("conflicting selection"))
        .output()
        .unwrap()
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn first_use_diagnostics_show_shell_evidence_and_preserve_uncertain_state() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected instance");
    stdout(cli(&root, &["init"]));
    stdout(cli(
        &root,
        &[
            "agent",
            "create",
            "demo",
            "--workspace",
            scratch.path().to_str().unwrap(),
        ],
    ));
    let ordinary = stdout(cli(&root, &["agent", "status", "demo"]));
    assert!(!ordinary.contains("Shell evidence:"), "{ordinary}");
    let human = stdout(cli(&root, &["agent", "diagnostics", "demo"]));
    assert!(
        human.contains("runtime stopped") && human.contains("Shell access: unavailable"),
        "{human}"
    );
    let observed: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["agent", "diagnostics", "demo", "--json"],
    )))
    .unwrap();
    assert_eq!(observed["runtime_state"], "stopped");
    assert_eq!(observed["shell"]["state"], "unavailable");
    #[cfg(target_os = "linux")]
    {
        let evidence = observed["shell"]["evidence"].as_str().unwrap();
        assert!(evidence.contains("Derived") && evidence.contains("no separate shell probe"));
        assert!(human.contains(evidence), "{human}");
    }
    let record = root.join("agents/demo/runtime.json");
    fs::write(&record, "corrupt").unwrap();
    let uncertain = stdout(cli(&root, &["agent", "diagnostics", "demo"]));
    assert!(uncertain.contains("runtime unknown"), "{uncertain}");
    assert_eq!(fs::read_to_string(record).unwrap(), "corrupt");
    assert!(!root.join("data/proxy-process.json").exists());
}

#[test]
fn first_use_secure_home_creation_preserves_unsafe_existing_paths() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    fs::create_dir(&project).unwrap();
    let script = scratch.path().join("setup.sh");
    fs::write(
        &script,
        "#!/bin/sh\nset -eu\nprintf setup > \"$SAFEYOLO_AGENT_HOME/kept\"\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    for mask in ["0002", "0022", "0077"] {
        let root = scratch.path().join(mask);
        stdout(cli(&root, &["init"]));
        let output = Command::new("sh")
            .args(["-c", "umask \"$1\"; shift; exec \"$@\"", "home-test", mask])
            .arg(executable())
            .arg("--instance-dir")
            .arg(&root)
            .args(["agent", "create", "demo", "--workspace"])
            .arg(&project)
            .arg("--host-script")
            .arg(&script)
            .output()
            .unwrap();
        stdout(output);
        let home = root.join("agents/demo/home");
        assert_eq!(
            fs::metadata(&home).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::read(home.join("kept")).unwrap(), b"setup");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o777)).unwrap();
        let refused = cli(
            &root,
            &[
                "agent",
                "configure",
                "demo",
                "--host-script",
                script.to_str().unwrap(),
            ],
        );
        assert!(!refused.status.success());
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(
            error.contains("unsafe agent-local path") && error.contains("0777"),
            "{error}"
        );
        assert_eq!(
            fs::metadata(home).unwrap().permissions().mode() & 0o777,
            0o777
        );
    }
}

#[test]
fn first_use_installed_command_recovers_its_custom_instance() {
    let binary = fs::canonicalize(executable()).unwrap();
    let scratch = tempfile::tempdir_in(binary.parent().unwrap()).unwrap();
    let root = scratch.path().join("custom instance");
    stdout(cli(&root, &["init"]));
    fs::create_dir(root.join("bin")).unwrap();
    let installed = root.join("bin/safeyolo");
    fs::hard_link(binary, &installed).unwrap();
    let output = Command::new(&installed)
        .args(["credentials", "init", "--storage", "local"])
        .env_remove("SAFEYOLO_CONFIG_DIR")
        .env_remove("SAFEYOLO_HOME")
        .env_remove("SAFEYOLO_NATIVE_CONFIG_PATH")
        .env("HOME", scratch.path().join("empty operator home"))
        .output()
        .unwrap();
    let human = stdout(output);
    assert!(human.contains(root.to_str().unwrap()), "{human}");
    assert!(root.join("data/credentials.enc").is_file());
    assert!(
        !scratch
            .path()
            .join("empty operator home/.safeyolo")
            .exists()
    );
    fs::remove_file(root.join("data/instance_id")).unwrap();
    let output = Command::new(&installed)
        .args(["credentials", "list"])
        .env_remove("SAFEYOLO_CONFIG_DIR")
        .env_remove("SAFEYOLO_HOME")
        .env_remove("SAFEYOLO_NATIVE_CONFIG_PATH")
        .env("HOME", scratch.path().join("empty operator home"))
        .output()
        .unwrap();
    stdout(output);
    fs::write(root.join("data/instance_id"), "retained-instance\n").unwrap();
    fs::remove_file(root.join("config.toml")).unwrap();
    let output = Command::new(&installed)
        .args(["credentials", "list"])
        .env_remove("SAFEYOLO_CONFIG_DIR")
        .env_remove("SAFEYOLO_HOME")
        .env_remove("SAFEYOLO_NATIVE_CONFIG_PATH")
        .env("HOME", scratch.path().join("empty operator home"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains(root.to_str().unwrap()));
}

#[test]
fn first_use_rename_retains_home_identity_configuration_and_collision_refusal() {
    use std::os::unix::fs::MetadataExt;
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("instance");
    let project = scratch.path().join("demo");
    fs::create_dir(&project).unwrap();
    stdout(cli(&root, &["init"]));
    stdout(cli(
        &root,
        &[
            "agent",
            "create",
            "demo-0123456789ab",
            "--workspace",
            project.to_str().unwrap(),
            "--memory",
            "512",
        ],
    ));
    let home = root.join("agents/demo-0123456789ab/home");
    fs::create_dir(&home).unwrap();
    fs::write(home.join("session"), b"retained session").unwrap();
    let inode = fs::metadata(&home).unwrap().ino();
    let before: toml::Value =
        toml::from_str(&fs::read_to_string(root.join("policy.toml")).unwrap()).unwrap();
    let human = stdout(cli(
        &root,
        &["agent", "rename", "demo-0123456789ab", "demo"],
    ));
    assert!(
        human.contains("Renamed agent demo-0123456789ab to demo"),
        "{human}"
    );
    let after: toml::Value =
        toml::from_str(&fs::read_to_string(root.join("policy.toml")).unwrap()).unwrap();
    assert_eq!(
        after["agents"]["demo"],
        before["agents"]["demo-0123456789ab"]
    );
    let renamed = root.join("agents/demo/home");
    assert_eq!(fs::metadata(&renamed).unwrap().ino(), inode);
    assert_eq!(
        fs::read(renamed.join("session")).unwrap(),
        b"retained session"
    );
    assert!(!home.exists());
    let policy_path = root.join("policy.toml");
    let saved = fs::read(&policy_path).unwrap();
    let repeated: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["agent", "rename", "demo-0123456789ab", "demo", "--json"],
    )))
    .unwrap();
    assert_eq!(repeated["already_completed"], true);
    assert_eq!(fs::read(&policy_path).unwrap(), saved);
    let receipt_path = root.join("data/agent-rename-demo.json");
    let mut receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    let operation = receipt["operation_id"].clone();
    receipt["completed"] = Value::Bool(false);
    for name in ["demo", "demo-0123456789ab"] {
        fs::write(
            root.join(format!("data/agent-rename-{name}.json")),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
    }
    let mut interrupted: toml_edit::DocumentMut =
        String::from_utf8(saved).unwrap().parse().unwrap();
    let agents = interrupted["agents"].as_table_like_mut().unwrap();
    let selected = agents.remove("demo").unwrap();
    agents.insert("demo-0123456789ab", selected);
    fs::write(&policy_path, interrupted.to_string()).unwrap();
    for arguments in [
        vec![
            "agent",
            "configure",
            "demo-0123456789ab",
            "--memory",
            "1024",
        ],
        vec![
            "agent",
            "create",
            "demo",
            "--workspace",
            project.to_str().unwrap(),
        ],
    ] {
        let refused = cli(&root, &arguments);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("rename is unfinished"));
        assert!(!root.join("agents/demo-0123456789ab").exists());
    }
    let resumed: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["agent", "rename", "demo-0123456789ab", "demo", "--json"],
    )))
    .unwrap();
    assert_eq!(resumed["operation_id"], operation);
    assert_eq!(fs::metadata(&renamed).unwrap().ino(), inode);
    assert_eq!(
        fs::read(renamed.join("session")).unwrap(),
        b"retained session"
    );
    stdout(cli(
        &root,
        &[
            "agent",
            "create",
            "other",
            "--workspace",
            project.to_str().unwrap(),
        ],
    ));
    let saved = fs::read(root.join("policy.toml")).unwrap();
    for name in ["other", "INVALID"] {
        let refused = cli(&root, &["agent", "rename", "demo", name]);
        assert!(!refused.status.success());
        assert_eq!(fs::read(root.join("policy.toml")).unwrap(), saved);
        assert_eq!(fs::metadata(&renamed).unwrap().ino(), inode);
    }
    let listed = stdout(cli(&root, &["agent", "list"]));
    assert!(
        listed.contains("demo") && !listed.contains("0123456789ab"),
        "{listed}"
    );
    let lab = root.join("labs/demo/lab-state.json");
    fs::create_dir_all(lab.parent().unwrap()).unwrap();
    fs::write(&lab, b"retained Lab intent").unwrap();
    let refused = cli(&root, &["agent", "rename", "demo", "another"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("saved Lab binding"));
    assert_eq!(fs::read(&policy_path).unwrap(), saved);
    assert_eq!(fs::read(lab).unwrap(), b"retained Lab intent");
    assert_eq!(fs::metadata(&renamed).unwrap().ino(), inode);
}

#[test]
fn retained_log_filters_preserve_human_json_and_raw_views() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("absent instance");
    let file = scratch.path().join("audit.jsonl");
    let records = [
        ("traffic.request_outcome", "high", "selected"),
        ("traffic.request_outcome", "low", "selected"),
        ("traffic.request_outcome", "critical", "other"),
        ("ops.fixture", "high", "selected"),
    ];
    let lines = records.map(|(event, severity, request)| {
        serde_json::json!({"schema_version":2,"ts":"2026-11-30T00:00:00Z",
            "event":event,"kind":event.split('.').next().unwrap(),"severity":severity,
            "summary":"Retained filter example","agent":"codey","request_id":request,
            "details":{"status":200}})
        .to_string()
    });
    fs::write(&file, lines.join("\n") + "\n").unwrap();
    let arguments = [
        "logs",
        "--file",
        file.to_str().unwrap(),
        "-a",
        "codey",
        "-n",
        "10",
        "-e",
        "traffic.",
        "-r",
        "selected",
        "--severity",
        "high",
    ];
    let human = stdout(cli(&root, &arguments));
    assert!(human.contains("Retained filter example"), "{human}");
    let mut json = arguments.to_vec();
    json.push("--json");
    let result: Value = serde_json::from_str(&stdout(cli(&root, &json))).unwrap();
    let selected = &result["inputs"][0]["events"];
    assert_eq!(selected.as_array().unwrap().len(), 1, "{result}");
    assert_eq!(selected[0]["record"]["severity"], "high");
    let mut raw = arguments.to_vec();
    raw.push("--raw");
    let record: Value = serde_json::from_str(&stdout(cli(&root, &raw))).unwrap();
    assert_eq!(record, selected[0]["record"]);
    let empty = stdout(cli(
        &root,
        &[
            "logs",
            "--file",
            file.to_str().unwrap(),
            "--event",
            "missing.",
        ],
    ));
    assert!(
        empty.contains("No retained events in this selection."),
        "{empty}"
    );
    let invalid = cli(
        &root,
        &[
            "logs",
            "--file",
            file.to_str().unwrap(),
            "--severity",
            "invented",
        ],
    );
    assert!(!invalid.status.success());
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("Choose low, medium, high or critical")
    );
    assert!(!root.exists(), "offline logs created an instance");
}

#[tokio::test]
async fn first_use_terminal_launch_uses_readable_names_preserves_explicit_names_and_refuses_collisions()
 {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected instance");
    let project = scratch.path().join("demo");
    fs::create_dir(&project).unwrap();
    stdout(cli(&root, &["init"]));
    let scripts = root.join("assets/contrib");
    fs::create_dir_all(&scripts).unwrap();
    let script = scripts.join("claude-host-setup.sh");
    fs::write(&script, "#!/bin/sh\nexit 99\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let saved = fs::read(root.join("policy.toml")).unwrap();
    for (name, arguments) in [
        ("demo", vec!["agent", "launch", project.to_str().unwrap()]),
        (
            "chosen",
            vec![
                "agent",
                "launch",
                project.to_str().unwrap(),
                "--name",
                "chosen",
            ],
        ),
    ] {
        let mut terminal = operator_pty::Terminal::start(&root, &arguments);
        let human = terminal
            .until(0, "Run this setup and share this workspace? [y/N]")
            .await;
        assert!(
            human.contains(&format!("SafeYolo host — agent {name}, workspace")),
            "{human}"
        );
        let after = terminal.mark();
        terminal.send("n\r");
        terminal
            .until(
                after,
                "Setup declined; saved agents and services are unchanged.",
            )
            .await;
        terminal.wait_success().await;
        assert_eq!(fs::read(root.join("policy.toml")).unwrap(), saved);
    }
    let other = scratch.path().join("other demo");
    fs::create_dir(&other).unwrap();
    stdout(cli(
        &root,
        &[
            "agent",
            "create",
            "demo",
            "--workspace",
            other.to_str().unwrap(),
        ],
    ));
    let saved = fs::read(root.join("policy.toml")).unwrap();
    let refused = cli(&root, &["agent", "launch", project.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Choose another --name"));
    assert_eq!(fs::read(root.join("policy.toml")).unwrap(), saved);
}

#[test]
fn policy_capabilities_explain_definitions_without_exposing_internal_records() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected policy instance");
    // Discovery also works before installation and must not create instance state.
    let human = stdout(cli(&root, &["policy", "capabilities"]));
    assert!(
        human.contains("Policy controls\n  Scope: Local native policy controls"),
        "{human}"
    );
    assert!(
        human.contains("Effects: Configure network, credential"),
        "{human}"
    );
    assert!(
        human.contains("Coverage limits: Typed controls do not describe the entire"),
        "{human}"
    );
    assert!(
        human.contains(
            "Host execution bindings (service access to a native target)\n  Scope: Not described"
        ),
        "{human}"
    );
    assert!(human.contains("Effects: Not described"), "{human}");
    assert!(
        human.contains("Instance permission and readiness: unknown"),
        "{human}"
    );
    assert!(
        human.contains("grants no access and performs no protected operation"),
        "{human}"
    );
    for internal in [
        "null",
        "::",
        "[\"",
        "[null]",
        "\"controls\"",
        "host_execution_binding",
    ] {
        assert!(!human.contains(internal), "{internal}: {human}");
    }
    assert!(!root.exists());
    let machine = stdout(cli(&root, &["policy", "capabilities", "--json"]));
    let machine: Value = serde_json::from_str(&machine).unwrap();
    // The selected CLI can be a production build while this driver is a test build.
    let mut actual = machine.clone();
    let mut expected = safeyolo_proxy::policy::capabilities::discover();
    actual.as_object_mut().unwrap().remove("build_profile");
    expected.as_object_mut().unwrap().remove("build_profile");
    assert_eq!(actual, expected);
    let binding = machine["definitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|definition| definition["definition"] == "host_execution_binding")
        .unwrap();
    assert_eq!(
        binding["owner"],
        "host_execution::gateway::Binding::validate"
    );
    assert!(binding["scope"].is_null());
    assert_eq!(binding["gaps"], serde_json::json!([null]));
    assert!(binding["permission"]["granted"].is_null());
    assert_eq!(binding["readiness"]["observation"], "unknown");
    assert!(!root.exists());
}

#[tokio::test]
async fn service_capabilities_without_descriptions_do_not_look_unavailable() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected service instance");
    stdout(cli(&root, &["init"]));
    fs::create_dir_all(root.join("services")).unwrap();
    let definition = serde_json::json!({
        "schema_version": 1,
        "name": "notes",
        "default_host": "notes.safeyolo.internal",
        "capabilities": {
            "reader": {"routes": [{"methods": ["GET"], "path": "/notes"}]},
            "writer": {
                "description": "Write saved notes",
                "routes": [{"methods": ["POST"], "path": "/notes"}]
            }
        }
    });
    fs::write(root.join("services/notes.yaml"), definition.to_string()).unwrap();
    fs::write(
        root.join("config.toml"),
        "admin_port = 0\nlisteners = []\nflow_store_enabled = false\n",
    )
    .unwrap();
    let proxy = safeyolo_proxy::Proxy::start(
        safeyolo_proxy::native_config::read(&root.join("config.toml")).unwrap(),
    )
    .await
    .unwrap();
    let (human, machine) = tokio::task::spawn_blocking(move || {
        (
            stdout(cli(&root, &["services", "show", "notes"])),
            stdout(cli(&root, &["services", "show", "notes", "--json"])),
        )
    })
    .await
    .unwrap();
    proxy.shutdown().await;
    assert!(human.contains("  reader\n"), "{human}");
    assert!(human.contains("  writer: Write saved notes\n"), "{human}");
    assert!(!human.contains("unavailable"), "{human}");
    let machine: Value = serde_json::from_str(&machine).unwrap();
    assert_eq!(machine["definition"], definition);
}

#[tokio::test]
async fn publication_failure_preserves_context_and_recovers_to_real_empty_results() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected web instance");
    stdout(cli(&root, &["init"]));
    stdout(cli(
        &root,
        &[
            "agent",
            "create",
            "builder",
            "--workspace",
            scratch.path().to_str().unwrap(),
        ],
    ));
    assert!(stdout(cli(&root, &["agent", "publish", "--help"])).contains("agent publish NAME"));
    assert!(stdout(cli(&root, &["agent", "list"])).contains("builder"));
    assert!(stdout(cli(&root, &["status"])).contains("selected web instance"));
    fs::write(
        root.join("config.toml"),
        "admin_port = 0\nlisteners = []\nflow_store_enabled = false\n",
    )
    .unwrap();
    let config = fs::read(root.join("config.toml")).unwrap();
    for args in [
        vec!["agent", "publications", "builder"],
        vec!["agent", "publications", "builder", "--json"],
        vec![
            "agent",
            "publish",
            "builder",
            "--port",
            "3000",
            "--audience",
            "local",
        ],
        vec![
            "agent",
            "unpublish",
            "builder",
            "--port",
            "3000",
            "--audience",
            "local",
        ],
    ] {
        let failed = cli(&root, &args);
        assert_eq!(failed.status.code(), Some(1));
        if args.contains(&"--json") {
            let report: Value = serde_json::from_slice(&failed.stdout).unwrap();
            assert_eq!(report["command"], "agent publications");
            assert_eq!(report["ok"], false);
            assert!(report["error"].as_str().unwrap().contains("agent builder"));
        } else {
            assert!(failed.stdout.is_empty());
        }
        let error = String::from_utf8(failed.stderr).unwrap();
        assert!(
            error.contains("agent builder") && error.contains("selected web instance"),
            "{error}"
        );
        assert!(
            error.contains("--config '") && error.contains(" status"),
            "{error}"
        );
        assert!(
            error.contains("agent publications builder")
                && error.contains("before repeating a change"),
            "{error}"
        );
        assert!(!error.contains("No web publications"), "{error}");
        assert!(!root.join("data/ready.json").exists());
        assert_eq!(fs::read(root.join("config.toml")).unwrap(), config);
    }
    let proxy = safeyolo_proxy::Proxy::start(
        safeyolo_proxy::native_config::read(&root.join("config.toml")).unwrap(),
    )
    .await
    .unwrap();
    // The real CLI is a blocking child; the product proxy must keep serving.
    let selected = root.clone();
    let (human, machine) = tokio::task::spawn_blocking(move || {
        (
            stdout(cli(&selected, &["agent", "publications", "builder"])),
            stdout(cli(
                &selected,
                &["agent", "publications", "builder", "--json"],
            )),
        )
    })
    .await
    .unwrap();
    assert!(
        human.contains("No web publications for this agent."),
        "{human}"
    );
    let machine: Value = serde_json::from_str(&machine).unwrap();
    assert_eq!(machine["publications"], serde_json::json!([]));
    proxy.shutdown().await;
}

#[test]
fn factory_contract_modes_keep_validation_approval_and_cancellation_distinct() {
    use std::{io::Write, process::Stdio};
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected factory instance");
    fs::create_dir(&root).unwrap();
    let contract = scratch.path().join("factory.toml");
    fs::write(
        scratch.path().join("role\u{1b}[2J.md"),
        "Follow the assigned work.\n",
    )
    .unwrap();
    fs::write(
        &contract,
        r#"schema = "safeyolo.factory/v1"
name = "human-audit"
room = "human-audit"
[operator_input]
to = "worker"
types = ["DIRECTION"]
[roles.worker]
agent = "audit-worker"
contract = "role\u001b[2J.md"
[work]
authorities = ["worker"]
deciders = ["worker"]
independent = true
"#,
    )
    .unwrap();
    let file = contract.to_str().unwrap();
    let checked: Value =
        serde_json::from_str(&stdout(cli(&root, &["factory", "check", file, "--json"]))).unwrap();
    assert_eq!(checked["valid"], true);
    assert_eq!(checked["contract"]["name"], "human-audit");
    assert_eq!(
        checked["contract"]["roles"]["worker"]["contract_text"],
        "Follow the assigned work.\n"
    );
    assert!(!root.join("factories").exists());
    let human = stdout(cli(&root, &["factory", "check", file]));
    assert!(human.contains("factory=human-audit") && human.contains("agent=audit-worker"));
    assert!(human.contains("contract=\"role\\u001b[2J.md\""));
    assert!(!human.contains('\u{1b}'));
    let mut declined = Command::new(executable())
        .arg("--instance-dir")
        .arg(&root)
        .args(["factory", "approve", file, "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    declined.stdin.take().unwrap().write_all(b"n\n").unwrap();
    let declined = declined.wait_with_output().unwrap();
    assert!(!declined.status.success() && declined.stdout.is_empty());
    let diagnostic = String::from_utf8(declined.stderr).unwrap();
    assert!(diagnostic.contains("factory=human-audit"));
    assert!(!diagnostic.contains('\u{1b}'));
    assert!(diagnostic.contains("Approve this exact Factory contract?"));
    assert!(diagnostic.contains("cancelled"));
    assert!(!root.join("factories").exists());
    let approved: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["factory", "approve", file, "--yes", "--json"],
    )))
    .unwrap();
    assert_eq!(approved["approved"], true);
    assert_eq!(approved["snapshot_id"], checked["snapshot_id"]);
    assert_eq!(approved["roles_started"], false);
    assert!(Path::new(approved["path"].as_str().unwrap()).is_file());
    assert!(!root.join("agents").exists());
}

#[test]
fn federation_receipts_show_saved_trust_and_routing_without_exposing_credentials() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected federation instance");
    stdout(cli(&root, &["init"]));
    let empty = stdout(cli(&root, &["coord", "federation", "peers"]));
    assert!(empty.contains("No federation peers configured"));
    let token = scratch.path().join("peer-token");
    let file = token.to_str().unwrap();
    let created = stdout(cli(&root, &["coord", "federation", "credential", file]));
    assert!(created.contains("Created: yes"));
    assert_eq!(
        token.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let secret = fs::read_to_string(&token).unwrap();
    let trusted = stdout(cli(
        &root,
        &["coord", "federation", "trust", "peer-instance", file],
    ));
    assert!(trusted.contains("Instance: peer-instance") && trusted.contains("Trusted: yes"));
    assert!(trusted.contains("Trust epoch: 1") && trusted.contains("restart"));
    let peers = stdout(cli(&root, &["coord", "federation", "peers"]));
    assert!(peers.contains("peer-instance") && peers.contains("TRUSTED"));
    let machine: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["coord", "federation", "peers", "--json"],
    )))
    .unwrap();
    assert_eq!(machine["peers"][0]["trusted"], true);
    let saved = stdout(cli(
        &root,
        &[
            "coord",
            "federation",
            "home",
            "remote",
            "peer-instance",
            "loopback",
            "nats://127.0.0.1:4222",
            file,
        ],
    ));
    assert!(saved.contains("Home: remote") && saved.contains("Instance: peer-instance"));
    assert!(saved.contains("Activation: next_request") && saved.contains("grants no room"));
    let removed = stdout(cli(&root, &["coord", "federation", "unhome", "remote"]));
    assert!(removed.contains("Home: remote") && removed.contains("Removed: yes"));
    let revoked = stdout(cli(
        &root,
        &["coord", "federation", "revoke", "peer-instance"],
    ));
    assert!(revoked.contains("Trusted: no") && revoked.contains("Revoked memberships: 0"));
    let machine: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["coord", "federation", "peers", "--json"],
    )))
    .unwrap();
    assert_eq!(machine["peers"][0]["trusted"], false);
    for output in [created, trusted, peers, saved, removed, revoked] {
        assert!(!output.contains(&secret));
    }
    assert!(!root.join("data/coord/nats/process.json").exists());
    assert!(!root.join("agents").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn doctor_observes_helper_capability_identity_and_executable_terminal_without_starting() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected Mac instance");
    stdout(cli(&root, &["init"]));
    fs::create_dir_all(root.join("bin")).unwrap();
    let report = || -> Value {
        let output = cli(&root, &["doctor", "--json"]);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code().unwrap(), report["exit_code"]);
        assert!(!root.join("data/proxy-process.json").exists());
        report
    };
    let row = |report: &Value, name: &str| -> Value {
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap()
            .clone()
    };
    let absent = report();
    assert_eq!(row(&absent, "Virtualization helper")["status"], "fail");
    assert_eq!(
        row(&absent, "Virtualization helper identity")["status"],
        "skip"
    );
    let helper = root.join("bin/safeyolo-vm");
    let terminal = root.join("bin/vsock-term");
    fs::write(&terminal, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&terminal, fs::Permissions::from_mode(0o700)).unwrap();
    let mut identity = serde_json::json!({"schema_version":1,"helper_version":"fixture-helper",
        "version":"0.1.0","git_sha":"0123456789012345678901234567890123456789",
        "build_profile":"production","architecture":"arm64","get_task_allow":false,
        "hardened_runtime":true});
    let write_helper = |capability: &str, identity: &Value| {
        fs::write(&helper, format!("#!/bin/sh\ncase \"$1\" in\ncheck) {capability};;\n--version) printf '%s\\n' '{identity}';;\n*) exit 99;;\nesac\n")).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    };
    for (capability, status, message) in [
        (
            "printf 'safeyolo-vm check: ok\\n'",
            "pass",
            "capability check passed",
        ),
        (
            "printf 'stale helper\\n'",
            "unknown",
            "unexpected capability",
        ),
        (
            "printf 'Virtualization is not supported\\n' >&2; exit 7",
            "fail",
            "not supported",
        ),
        ("exec sleep 20", "unknown", "timed out"),
    ] {
        write_helper(capability, &identity);
        let current = report();
        let capability = row(&current, "Virtualization helper");
        assert_eq!(capability["status"], status, "{current}");
        assert!(
            capability["message"].as_str().unwrap().contains(message),
            "{current}"
        );
        assert_eq!(
            row(&current, "Virtualization helper identity")["status"],
            "pass"
        );
        assert_eq!(row(&current, "Interactive terminal")["status"], "pass");
    }
    identity["get_task_allow"] = Value::Bool(true);
    write_helper("printf 'safeyolo-vm check: ok\\n'", &identity);
    fs::set_permissions(&terminal, fs::Permissions::from_mode(0o600)).unwrap();
    let warning = report();
    let identity = row(&warning, "Virtualization helper identity");
    assert_eq!(identity["status"], "warn");
    assert!(
        identity["message"]
            .as_str()
            .unwrap()
            .contains("authorized debuggers")
    );
    assert_eq!(row(&warning, "Interactive terminal")["status"], "fail");
    assert!(
        row(&warning, "Interactive terminal")["next_action"]
            .as_str()
            .unwrap()
            .contains(root.to_str().unwrap())
    );
    let human = String::from_utf8(cli(&root, &["doctor"]).stdout).unwrap();
    assert!(human.contains("Virtualization helper identity") && human.contains("Overall:"));
}

#[test]
fn discovery_precedes_instance_access_and_does_not_create_state() {
    let scratch = tempfile::tempdir().unwrap();
    let absent = scratch.path().join("absent parent/instance");
    for arguments in [
        vec![],
        vec!["--help"],
        vec!["agent"],
        vec!["agent", "list", "--help"],
        vec!["agent", "launch", "--help"],
        vec!["agent", "publish", "--help"],
        vec!["policy"],
        vec!["coord"],
        vec!["tls", "--help"],
    ] {
        let output = stdout(cli(&absent, &arguments));
        assert!(!output.trim().is_empty());
        assert!(!absent.exists(), "help created state for {arguments:?}");
        assert!(
            output.lines().count() < 90,
            "help should be scoped: {arguments:?}"
        );
    }
    let overview = stdout(cli(&absent, &[]));
    for action in [
        "agent list",
        "agent add",
        "status",
        "watch",
        "--instance-dir",
        "--json",
    ] {
        assert!(
            overview.contains(action),
            "missing discoverable action {action}"
        );
    }
    let retired = cli(&absent, &["--root", "/unselected", "status"]);
    assert!(!retired.status.success());
    assert!(!absent.exists());
}

#[test]
fn scoped_help_keeps_required_syntax_and_reaches_its_owners_without_configuration() {
    let scratch = tempfile::tempdir().unwrap();
    let absent = scratch.path().join("missing instance");
    for (arguments, required) in [
        (
            vec!["agent", "lifecycle", "--help"],
            "lifecycle NAME configure FILE.json",
        ),
        (
            vec!["instance", "run", "--help"],
            "instance run --ephemeral",
        ),
        (vec!["coord", "start", "--help"], "--client-port PORT"),
        (vec!["coord", "stop", "--help"], "coord stop|status"),
        (vec!["coord", "room", "--help"], "coord room create NAME"),
        (vec!["coord", "status", "--help"], "ROOM"),
        (vec!["signals"], "signals status"),
        (vec!["codex", "--help"], "codex prefetch DIRECTORY"),
    ] {
        let output = stdout(cli(&absent, &arguments));
        assert!(output.contains(required), "{arguments:?}: {output}");
        assert!(!absent.exists(), "help created state: {arguments:?}");
    }
    for group in ["approvals", "traffic", "support"] {
        let output = stdout(cli(&absent, &[group, "--help"]));
        assert!(output.contains("--help"));
        assert!(!output.contains("safeyolo inspect"), "{group}: {output}");
        assert!(output.lines().count() < 30, "{group}: {output}");
    }
    let run = stdout(cli(&absent, &["instance", "run", "--help"]));
    assert!(run.contains("-- COMMAND [ARGUMENTS...]"));
    assert!(run.contains("Example: safeyolo instance run --ephemeral -- safeyolo status"));
    let approvals = stdout(cli(&absent, &["approvals", "approve", "--help"]))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        approvals.contains("--option ID") && approvals.contains("Persistent credential approval")
    );
    assert!(!approvals.contains("Logs connection/request"));
}

#[test]
fn forwarded_program_help_reaches_agent_lookup_instead_of_cli_help() {
    let scratch = tempfile::tempdir().unwrap();
    stdout(cli(scratch.path(), &["init"]));
    for flag in ["--help", "-h", "--version"] {
        let output = cli(
            scratch.path(),
            &["agent", "start", "missing-agent", "--", flag],
        );
        assert!(!output.status.success(), "forwarded {flag} was intercepted");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains("agent not found: missing-agent"),
            "{flag}: {error}"
        );
    }
}

#[test]
fn incomplete_configuration_and_policy_commands_show_scoped_help_without_state() {
    let scratch = tempfile::tempdir().unwrap();
    let absent = scratch.path().join("absent instance");
    for (arguments, syntax) in [
        (vec!["config", "check"], "safeyolo config check FILE"),
        (vec!["config", "misspelled"], "safeyolo config check FILE"),
        (vec!["policy", "check"], "check FILE"),
        (vec!["policy", "evaluate"], "evaluate FILE REQUEST"),
        (vec!["policy", "apply"], "apply FILE"),
        (vec!["policy", "misspelled"], "policy check ./policy.toml"),
    ] {
        for structured in [false, true] {
            let mut arguments = arguments.clone();
            if structured {
                arguments.insert(0, "--json");
            }
            let output = cli(&absent, &arguments);
            assert!(!output.status.success(), "{arguments:?}");
            assert!(output.stdout.is_empty(), "diagnostics belong on stderr");
            let error = String::from_utf8(output.stderr).unwrap();
            assert!(
                error.contains("unknown or incomplete") && error.contains(syntax),
                "{error}"
            );
            assert!(error.lines().count() < 20, "{error}");
            assert!(!absent.exists(), "incomplete command created state");
        }
    }
}

#[test]
fn factory_preview_has_human_results_and_explicit_full_contracts() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    stdout(cli(root, &["init"]));
    let contract =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/factories/backlog-native/backlog.toml");
    let human = stdout(cli(
        root,
        &["factory", "setup", contract.to_str().unwrap(), "--preview"],
    ));
    assert!(human.contains("Instance:") && human.contains("AUTHENTICATION"));
    assert!(human.contains("Contract change:") && human.contains("--preview --json"));
    assert!(!human.contains("selected_contract") && !human.contains("contract_text"));
    assert!(human.lines().count() < 90, "{human}");
    let full: Value = serde_json::from_str(&stdout(cli(
        root,
        &[
            "factory",
            "setup",
            contract.to_str().unwrap(),
            "--preview",
            "--json",
        ],
    )))
    .unwrap();
    assert!(
        full["selected_contract"]["roles"]["owner"]["contract_text"]
            .as_str()
            .unwrap()
            .len()
            > 1000
    );
    assert_eq!(full["status"], "preview");
    assert!(!root.join("factories/backlog/approved").exists());
}

#[test]
fn empty_inventory_and_redirected_status_are_human_and_json_is_explicit() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected instance");
    stdout(cli(&root, &["init"]));
    let inventory = stdout(cli(&root, &["agent", "list"]));
    assert!(inventory.contains("No agents configured"));
    assert!(inventory.contains("agent add NAME FOLDER"));
    assert!(!inventory.trim_start().starts_with('{'));
    let report: Value =
        serde_json::from_str(&stdout(cli(&root, &["agent", "list", "--json"]))).unwrap();
    assert_eq!(report["root"], root.to_str().unwrap());
    assert_eq!(report["agents"], serde_json::json!([]));
    let status = stdout(cli(&root, &["status"]));
    assert!(status.contains(&*root.to_string_lossy()));
    assert!(status.contains("not verified running"));
    assert!(!status.contains("diagnostic_commands"));
    let status: Value = serde_json::from_str(&stdout(cli(&root, &["--json", "status"]))).unwrap();
    assert_eq!(status["proxy_state"], "unavailable");
}

#[test]
fn saved_mount_and_lifecycle_results_keep_the_agent_effect_and_activation() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected instance");
    let shared = scratch.path().join("shared files");
    fs::create_dir(&shared).unwrap();
    stdout(cli(&root, &["init"]));
    stdout(cli(
        &root,
        &[
            "agent",
            "create",
            "work",
            "--workspace",
            shared.to_str().unwrap(),
        ],
    ));
    let mount = format!("{}:/mnt/shared:ro", shared.display());
    let human = stdout(cli(&root, &["agent", "mounts", "add", "work", &mount]));
    for fact in [
        "Agent: work",
        "Mount operation: add",
        "Guest path: /mnt/shared",
        "Saved configuration changed: yes",
        "current sandbox is unchanged",
    ] {
        assert!(human.contains(fact), "{human}");
    }
    let unchanged: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["agent", "mounts", "update", "work", &mount, "--json"],
    )))
    .unwrap();
    assert_eq!(unchanged["saved_configuration_changed"], false);
    assert_eq!(unchanged["saved_mounts"], serde_json::json!([mount]));

    let empty = stdout(cli(&root, &["agent", "lifecycle", "work", "status"]));
    assert!(
        empty.contains("Agent: work") && empty.contains("No lifecycle configuration"),
        "{empty}"
    );
    let configuration = scratch.path().join("lifecycle.json");
    fs::write(&configuration, r#"{"mode":"on_demand","paused":false}"#).unwrap();
    let configured = stdout(cli(
        &root,
        &[
            "agent",
            "lifecycle",
            "work",
            "configure",
            configuration.to_str().unwrap(),
        ],
    ));
    assert!(
        configured.contains("Mode: on_demand")
            && configured.contains("No sandbox was started or stopped"),
        "{configured}"
    );
    let paused = stdout(cli(&root, &["agent", "lifecycle", "work", "pause"]));
    assert!(paused.contains("Paused: yes"), "{paused}");
    let observed: Value = serde_json::from_str(&stdout(cli(
        &root,
        &["agent", "lifecycle", "work", "status", "--json"],
    )))
    .unwrap();
    assert_eq!(observed["name"], "work");
    assert_eq!(observed["saved_configuration"]["paused"], true);
    assert!(!root.join("data/proxy-process.json").exists());
}

#[test]
fn stopped_agent_recovery_keeps_the_executable_and_selected_config() {
    let scratch = tempfile::tempdir().unwrap();
    let a = scratch.path().join("old instance");
    let b = scratch.path().join("selected 'instance");
    let workspace = scratch.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    for root in [&a, &b] {
        stdout(cli(root, &["init"]));
        stdout(cli(
            root,
            &[
                "agent",
                "create",
                "work",
                "--workspace",
                workspace.to_str().unwrap(),
            ],
        ));
    }
    let selected_config = b.join("selected config.toml");
    fs::rename(b.join("config.toml"), &selected_config).unwrap();
    let old_policy = fs::read(a.join("policy.toml")).unwrap();
    let output = stdout(
        Command::new(executable())
            .arg("--config")
            .arg(&selected_config)
            .args(["agent", "status", "work"])
            .env("SAFEYOLO_NATIVE_CONFIG_PATH", a.join("config.toml"))
            .env("SAFEYOLO_CONFIG_DIR", &a)
            .env("SAFEYOLO_HOME", &a)
            .output()
            .unwrap(),
    );
    let resume = output.split("Resume: ").nth(1).unwrap().trim();
    assert!(resume.ends_with(" agent launch --name work"), "{output}");
    // Follow the emitted executable/config prefix through the actual shell,
    // inspecting the same agent before any launch or authentication effect.
    let inspect = resume.replace(" agent launch --name work", " agent status work --json");
    let selected: Value = serde_json::from_str(&stdout(
        Command::new("sh")
            .args(["-c", &inspect])
            .env("SAFEYOLO_NATIVE_CONFIG_PATH", a.join("config.toml"))
            .env("SAFEYOLO_CONFIG_DIR", &a)
            .env("SAFEYOLO_HOME", &a)
            .output()
            .unwrap(),
    ))
    .unwrap();
    let old: Value =
        serde_json::from_str(&stdout(cli(&a, &["agent", "status", "work", "--json"]))).unwrap();
    assert_ne!(selected["agent_id"], old["agent_id"]);
    assert_eq!(selected["runtime_state"], "stopped");
    assert_eq!(fs::read(a.join("policy.toml")).unwrap(), old_policy);
    assert!(!a.join("data/proxy-process.json").exists());
    assert!(!b.join("data/proxy-process.json").exists());
}

#[test]
fn doctor_recovery_keeps_the_selected_config_with_conflicting_environment() {
    let scratch = tempfile::tempdir().unwrap();
    let old = scratch.path().join("old instance");
    let selected = scratch.path().join("selected 'instance");
    for root in [&old, &selected] {
        stdout(cli(root, &["init"]));
    }
    let config = selected.join("selected config.toml");
    fs::rename(selected.join("config.toml"), &config).unwrap();
    let run = |arguments: &[&str]| {
        Command::new(executable())
            .arg("--config")
            .arg(&config)
            .args(arguments)
            .env("SAFEYOLO_NATIVE_CONFIG_PATH", old.join("config.toml"))
            .env("SAFEYOLO_CONFIG_DIR", &old)
            .env("SAFEYOLO_HOME", &old)
            // No runtime is installed in this fixture. Keep PATH independent
            // of any system runsc so its recovery advice is exercised too.
            .env("PATH", scratch.path().join("absent tools"))
            .output()
            .unwrap()
    };
    let output = run(&["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["root"], selected.to_str().unwrap());
    let checks = report["checks"].as_array().unwrap();
    let start = checks
        .iter()
        .find(|check| check["name"] == "Proxy process")
        .unwrap();
    assert!(start["next_action"].as_str().unwrap().contains("--config"));
    #[cfg(target_os = "linux")]
    {
        let runtime = checks
            .iter()
            .find(|check| check["name"] == "Linux runtime and namespaces")
            .unwrap();
        let next = runtime["next_action"].as_str().unwrap();
        assert_eq!(runtime["details"]["next_action"], next);
        let retry = next
            .split("then retry ")
            .nth(1)
            .unwrap()
            .strip_suffix('.')
            .unwrap();
        assert!(retry.contains("--config"), "{next}");
        let output = Command::new("/bin/sh")
            .args(["-c", &format!("{retry} --json")])
            .env("SAFEYOLO_NATIVE_CONFIG_PATH", old.join("config.toml"))
            .env("SAFEYOLO_CONFIG_DIR", &old)
            .env("SAFEYOLO_HOME", &old)
            .env("PATH", scratch.path().join("absent tools"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let retried: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(retried["root"], report["root"]);
        let human = String::from_utf8(run(&["doctor"]).stdout).unwrap();
        assert!(human.contains(next));
    }
    assert!(!old.join("data/proxy-process.json").exists());
    assert!(!selected.join("data/proxy-process.json").exists());
}

#[test]
fn doctor_explains_failed_prerequisites_and_counts_skips_without_starting() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("uninstalled instance");
    let output = cli(&root, &["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["checks"][0]["name"], "Configuration");
    assert_eq!(value["checks"][0]["status"], "fail");
    let checks = value["checks"].as_array().unwrap();
    for status in ["pass", "warn", "fail", "skip", "unknown"] {
        assert_eq!(
            value["counts"][status].as_u64().unwrap(),
            checks
                .iter()
                .filter(|check| check["status"] == status)
                .count() as u64
        );
    }
    assert!(
        checks
            .iter()
            .filter(|check| check["name"] != "Configuration")
            .all(|check| check["status"] == "skip")
    );
    assert!(!root.exists());
    let human = cli(&root, &["doctor"]);
    let output = String::from_utf8(human.stdout).unwrap();
    assert!(output.contains("FAIL") && output.contains("SKIP") && output.contains("failed"));
    assert!(!output.contains("\"checks\""));
}

#[test]
fn cooperative_umask_cannot_make_new_host_state_unsafe_and_existing_unsafe_state_is_refused() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("state");
    stdout(cli(&root, &["init"]));
    let command = |name: &str| {
        Command::new("bash")
            .args([
                "-c",
                "umask 002; exec \"$1\" --instance-dir \"$2\" agent configure \"$3\" --memory 8192",
                "probe",
            ])
            .arg(executable())
            .arg(&root)
            .arg(name)
            .output()
            .unwrap()
    };
    for _ in 0..2 {
        let output = command("new-agent");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("agent not found"), "{error}");
        assert_eq!(
            fs::metadata(root.join("agents/new-agent"))
                .unwrap()
                .permissions()
                .mode()
                & 0o022,
            0
        );
    }
    let unsafe_path = root.join("agents/unsafe-agent");
    fs::create_dir(&unsafe_path).unwrap();
    fs::set_permissions(&unsafe_path, fs::Permissions::from_mode(0o775)).unwrap();
    let output = command("unsafe-agent");
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("unsafe host state directory") && error.contains("0775"));
    assert_eq!(
        fs::metadata(&unsafe_path).unwrap().permissions().mode() & 0o777,
        0o775
    );
    symlink(&unsafe_path, root.join("agents/linked-agent")).unwrap();
    assert!(!command("linked-agent").status.success());
}

#[test]
fn tls_settings_preserve_other_configuration_and_report_activation() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("state");
    stdout(cli(&root, &["init"]));
    let before = fs::read_to_string(root.join("config.toml")).unwrap();
    let output = stdout(cli(
        &root,
        &["tls", "passthrough", "add", "EXAMPLE.COM:443"],
    ));
    assert!(output.contains("Restart the proxy"));
    let list = stdout(cli(&root, &["tls", "passthrough", "list"]));
    assert!(list.contains("example.com:443"));
    let after = fs::read_to_string(root.join("config.toml")).unwrap();
    assert!(after.starts_with(&before));
    stdout(cli(
        &root,
        &["tls", "passthrough", "remove", "example.com:443"],
    ));
    assert!(stdout(cli(&root, &["tls", "passthrough", "list"])).contains("No saved"));
    let invalid = cli(&root, &["tls", "upstream", "/missing-certificate"]);
    assert!(!invalid.status.success());
    assert!(!root.join("data/proxy-process.json").exists());
    let public = stdout(cli(&root, &["tls", "ca", "--pem"]));
    assert!(public.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!public.contains("PRIVATE KEY"));
    let original = fs::read_to_string(root.join("config.toml")).unwrap();
    fs::rename(
        root.join("certs/mitmproxy-ca.pem"),
        root.join("certs/selected-ca.pem"),
    )
    .unwrap();
    fs::write(
        root.join("config.toml"),
        original.replace("certs/mitmproxy-ca.pem", "certs/selected-ca.pem"),
    )
    .unwrap();
    assert_eq!(stdout(cli(&root, &["tls", "ca", "--pem"])), public);
}

#[test]
fn saved_policy_remains_useful_when_proxy_is_down_and_storage_listing_creates_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected instance");
    stdout(cli(&root, &["init"]));
    let policy = stdout(cli(&root, &["policy", "show"]));
    assert!(policy.contains("saved_only") && policy.contains("api.openai.com"));
    let record: Value =
        serde_json::from_str(&stdout(cli(&root, &["policy", "show", "--json"]))).unwrap();
    assert!(record.get("effective").is_none());
    assert!(record["saved"].is_object());
    let provider = policy
        .lines()
        .find(|line| line.starts_with("api.openai.com "))
        .unwrap();
    assert!(
        provider.contains("openai:*") && provider.matches("not set").count() == 3,
        "{provider}"
    );
    assert!(!provider.contains("unavailable"));
    assert!(
        record["saved"]["hosts"]["api.openai.com"]
            .get("egress")
            .is_none()
    );
    assert!(policy.contains("other matching rules and defaults still apply"));
    let credentials = stdout(cli(&root, &["credentials", "list"]));
    assert!(credentials.contains("storage is not configured"));
    assert!(!root.join("data/credentials.enc").exists());
}

#[test]
fn explicit_authentication_json_reads_state_without_entering_setup() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("selected instance");
    stdout(cli(&root, &["init"]));
    let scripts = root.join("assets/contrib");
    fs::create_dir_all(&scripts).unwrap();
    let setup = scripts.join("codex-host-setup.sh");
    fs::write(&setup, "#!/bin/sh\nexit 99\n").unwrap();
    fs::set_permissions(&setup, fs::Permissions::from_mode(0o755)).unwrap();
    let policy = root.join("policy.toml");
    let mut source = fs::read_to_string(&policy).unwrap();
    source.push_str(&format!("\n[agents.work]\nagent_id='ag-11111111111111111111111111111111'\nfolder='{}'\nhost_script='{}'\n",root.display(), setup.display()));
    fs::write(policy, source).unwrap();
    for arguments in [
        vec!["agent", "auth", "work", "--json"],
        vec!["--json", "agent", "auth", "work"],
    ] {
        let value: Value = serde_json::from_str(&stdout(cli(&root, &arguments))).unwrap();
        assert_eq!(value["agent"], "work");
        assert_eq!(value["provider_validity"], "unknown");
        assert_eq!(value["local_login"]["state"], "missing");
        assert!(value["next_action"].as_str().unwrap().contains("--config"));
        assert!(
            value["next_action"]
                .as_str()
                .unwrap()
                .contains(root.to_str().unwrap())
        );
        assert!(
            value["next_action"]
                .as_str()
                .unwrap()
                .ends_with("agent launch --name work")
        );
        assert!(
            value["recovery"]
                .as_str()
                .unwrap()
                .contains("inspect prior task effects")
        );
    }
    assert!(!root.join("data/credentials.enc").exists());
    assert!(!root.join("agents/work/home/.codex/auth.json").exists());
}
