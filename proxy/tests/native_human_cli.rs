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
fn approved_help_sequences_are_exact_and_create_no_instance() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("absent instance");
    let spec: Value = serde_json::from_str(include_str!("../operator-cli.json")).unwrap();
    // This digest covers the 100 literal approved text blocks at 78a0fd6b,
    // excluding the separately labelled historical debug capture (block 8).
    // It is computed from the approved input, never from product output.
    let mut approved = ring::digest::Context::new(&ring::digest::SHA256);
    let examples = spec["examples"].as_array().unwrap();
    assert_eq!(examples.len(), 103);
    assert_eq!(
        examples[100..]
            .iter()
            .map(|example| example["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "timeline-fixed-clock",
            "factory-report-snapshot",
            "timeline-event-identity"
        ]
    );
    for example in &examples[..100] {
        approved.update(example["transcript"].as_str().unwrap().as_bytes());
    }
    assert_eq!(
        approved
            .finish()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "596f3d0dbb4e92f7ef93d7512a038b5a78d05a267e5df997970745bbbdcb1587"
    );
    for (command, expected) in spec["outputs"]["help"].as_object().unwrap() {
        let arguments = shlex::split(command).unwrap();
        let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
        let output = cli(&root, &arguments);
        assert!(
            output.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "help emitted an error for {command}"
        );
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            expected.as_str().unwrap(),
            "{command}"
        );
        assert!(!root.exists(), "{command} created an instance");
    }
    for command in spec["commands"].as_array().unwrap() {
        let path = command["path"].as_str().unwrap();
        let mut arguments = path.split_whitespace().collect::<Vec<_>>();
        arguments.push("--help");
        let output = cli(&root, &arguments);
        assert!(
            output.status.success(),
            "{path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "{path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let expected = safeyolo_proxy::cli_spec::help(
            &arguments
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>(),
        );
        // Help requests reach the compiled leaf without loading an instance.
        // Native helper owners retain their deliberate delegated interfaces.
        if let Some(expected) = expected {
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                expected,
                "{path}"
            );
        }
        assert!(!root.exists(), "{path} created an instance");
    }
    // This compares the command's compiled input with the source under test;
    // an older binary cannot pass by returning a subset of familiar words.
    let compiled: Value = serde_json::from_str(&stdout(cli(&root, &["cli", "spec"]))).unwrap();
    assert_eq!(compiled, spec);
}

#[tokio::test]
async fn approved_key_entry_sequence_keeps_secret_bytes_and_commits_only_after_storage_choice() {
    let scratch = tempfile::tempdir().unwrap();
    stdout(cli(scratch.path(), &["init"]));
    let config = scratch.path().join("config.toml");
    fs::write(
        &config,
        format!(
            "preferred_credential_source='local'\n{}",
            fs::read_to_string(&config).unwrap()
        ),
    )
    .unwrap();
    let mut terminal = operator_pty::Terminal::start(scratch.path(), &["credentials", "add"]);
    terminal.until(0, "Credential name: ").await;
    terminal.send("docs\r\n");
    terminal.until(0, "Kind [1/2/3/s/q]: ").await;
    let spec: Value = serde_json::from_str(include_str!("../operator-cli.json")).unwrap();
    let kind = spec["outputs"]["credentials"]["kind"].as_str().unwrap();
    assert!(terminal.output().replace('\r', "").contains(kind));
    terminal.send("perhaps\n");
    terminal.until(0, "Choose 1, 2, 3, s or q.").await;
    terminal.send(" 1 \r");
    terminal.until(0, "API key (input hidden): ").await;
    terminal.send(" q secret value \r\n");
    terminal.until(0, "Storage [1/2/d/q]: ").await;
    assert!(!terminal.output().contains("q secret value"));
    assert!(!scratch.path().join("data/credentials.enc").exists());
    assert!(!scratch.path().join("data/credentials.key").exists());
    terminal.send("d\n");
    terminal
        .until(0, "Anyone with both files can decrypt the credentials.")
        .await;
    terminal.send("1\n");
    terminal.until(0, "Stored docs (API key).").await;
    terminal.wait_success().await;
    let vault = safeyolo_proxy::credentials::open_existing(&scratch.path().join("data"))
        .unwrap()
        .unwrap();
    assert_eq!(
        vault.get("docs").unwrap().unwrap().value.expose_secret(),
        " q secret value "
    );
    for name in ["credentials.enc", "credentials.key"] {
        assert_eq!(
            fs::metadata(scratch.path().join("data").join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let sequence = spec["examples"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|example| {
            let text = example["transcript"].as_str().unwrap();
            text.contains("Stored docs (API key).").then_some(text)
        })
        .unwrap();
    let expected_list = sequence
        .rsplit("$ safeyolo credentials list\n")
        .next()
        .unwrap()
        .split("$\n")
        .next()
        .unwrap();
    assert_eq!(
        stdout(cli(scratch.path(), &["credentials", "list"])),
        expected_list
    );
}

#[tokio::test]
async fn unavailable_reference_source_and_name_cancellation_create_no_store_or_preference() {
    let scratch = tempfile::tempdir().unwrap();
    stdout(cli(scratch.path(), &["init"]));
    let config = scratch.path().join("config.toml");
    fs::write(
        &config,
        format!(
            "onepassword_executable={:?}\n{}",
            scratch.path().join("absent-op").to_str().unwrap(),
            fs::read_to_string(&config).unwrap()
        ),
    )
    .unwrap();
    let before = fs::read(&config).unwrap();
    let mut terminal = operator_pty::Terminal::start(scratch.path(), &["credentials", "reference"]);
    terminal.until(0, "Source [1]: ").await;
    assert!(terminal.output().contains("Host credential source"));
    assert!(
        terminal
            .output()
            .contains("1Password - unavailable (op CLI not installed)")
    );
    terminal.send("2\n");
    terminal.until(0, "Choice [q]: ").await;
    let cancellation = terminal.mark();
    terminal.send(" Q \r\n");
    terminal
        .until(cancellation, "No source or vault was created.")
        .await;
    terminal.until(cancellation, "credentials reference").await;
    terminal.wait_success().await;

    let mut terminal = operator_pty::Terminal::start(scratch.path(), &["credentials", "reference"]);
    terminal.until(0, "Source [1]: ").await;
    terminal.send("1\n");
    terminal.until(0, "Credential name: ").await;
    terminal.send("docs\n");
    terminal.until(0, "Kind [1/2/3/s/q]: ").await;
    assert!(
        terminal
            .output()
            .contains("Source: SafeYOLO local vault (selected for this operation).")
    );
    terminal.send("q\n");
    terminal.wait_success().await;

    let mut terminal = operator_pty::Terminal::start(scratch.path(), &["credentials", "add"]);
    terminal.until(0, "Credential name: ").await;
    terminal.send(" Q \n");
    terminal.wait_success().await;
    assert_eq!(fs::read(&config).unwrap(), before);
    assert!(!scratch.path().join("data/credentials.enc").exists());
    assert!(!scratch.path().join("data/credentials.key").exists());
}

#[test]
fn approved_empty_inventory_and_vault_do_not_infer_stored_credentials() {
    let scratch = tempfile::tempdir().unwrap();
    stdout(cli(scratch.path(), &["init"]));
    let command = format!(
        "{} --instance-dir {}",
        shlex::try_quote(fs::canonicalize(executable()).unwrap().to_str().unwrap()).unwrap(),
        shlex::try_quote(scratch.path().to_str().unwrap()).unwrap()
    );
    assert_eq!(
        stdout(cli(scratch.path(), &["agent", "list"])),
        format!("No agents configured.\nFrom your project directory: {command} agent launch\n")
    );
    let absent = stdout(cli(scratch.path(), &["credentials", "list"]));
    assert!(absent.starts_with("No vault configured."), "{absent}");
    assert!(!scratch.path().join("data/credentials.enc").exists());
    assert_eq!(
        stdout(cli(
            scratch.path(),
            &["credentials", "init", "--storage", "local"]
        )),
        "Vault ready. No credentials stored.\n"
    );
    let empty = stdout(cli(scratch.path(), &["credentials", "list"]));
    assert!(empty.starts_with("Vault is empty."), "{empty}");
    let missing = cli(scratch.path(), &["credentials", "add"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
}

#[tokio::test]
async fn credential_hidden_q_is_a_value_and_cancellation_discards_pending_writes() {
    let scratch = tempfile::tempdir().unwrap();
    stdout(cli(scratch.path(), &["init"]));
    let path = scratch.path().join("config.toml");
    fs::write(
        &path,
        format!(
            "preferred_credential_source='local'\n{}",
            fs::read_to_string(&path).unwrap()
        ),
    )
    .unwrap();
    let mut terminal = operator_pty::Terminal::start(
        scratch.path(),
        &[
            "credentials",
            "add",
            "docs",
            "--type",
            "api_key",
            "--storage",
            "local",
        ],
    );
    terminal.until(0, "API key (input hidden):").await;
    terminal.send("q\r\n");
    terminal.until(0, "Stored docs (API key).").await;
    terminal.wait_success().await;
    let vault = safeyolo_proxy::credentials::open_existing(&scratch.path().join("data"))
        .unwrap()
        .unwrap();
    assert_eq!(
        vault.get("docs").unwrap().unwrap().value.expose_secret(),
        "q"
    );
    // A separate fresh store reaches protection selection only after reading
    // its value. Cancellation there must leave no key or encrypted placeholder.
    let fresh = scratch.path().join("fresh");
    stdout(cli(&fresh, &["init"]));
    let path = fresh.join("config.toml");
    fs::write(
        &path,
        format!(
            "preferred_credential_source='local'\n{}",
            fs::read_to_string(&path).unwrap()
        ),
    )
    .unwrap();
    let mut terminal = operator_pty::Terminal::start(
        &fresh,
        &["credentials", "add", "cancelled", "--type", "api_key"],
    );
    terminal.until(0, "API key (input hidden):").await;
    terminal.send("private fixture value\r\n");
    terminal.until(0, "Storage [1/2/d/q]:").await;
    assert!(!terminal.output().contains("private fixture value"));
    terminal.send("q\r\n");
    terminal.wait_success().await;
    assert!(!fresh.join("data/credentials.enc").exists());
    assert!(!fresh.join("data/credentials.key").exists());
    let mut terminal = operator_pty::Terminal::start(
        &fresh,
        &["credentials", "add", "interrupted", "--type", "api_key"],
    );
    terminal.until(0, "API key (input hidden):").await;
    terminal.send("\u{3}");
    terminal.wait_exit(130).await;
    assert!(!fresh.join("data/credentials.enc").exists());
    assert!(!fresh.join("data/credentials.key").exists());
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
    assert_eq!(human, "Vault ready. No credentials stored.\n");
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
        human.contains("Renamed demo-0123456789ab to demo"),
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
        (
            "demo",
            vec![
                "agent",
                "launch",
                project.to_str().unwrap(),
                "--harness",
                "claude",
                "--auth",
                "client",
            ],
        ),
        (
            "chosen",
            vec![
                "agent",
                "launch",
                project.to_str().unwrap(),
                "--name",
                "chosen",
                "--harness",
                "claude",
                "--auth",
                "client",
            ],
        ),
    ] {
        let mut terminal = operator_pty::Terminal::start(&root, &arguments);
        let human = terminal
            .until(0, "Create agent and share workspace? [y/N]:")
            .await;
        assert!(
            human.contains(&format!("Agent: {name}")) && human.contains("Shared read/write:"),
            "{human}"
        );
        let after = terminal.mark();
        terminal.send("n\r");
        terminal
            .until(after, "Launch cancelled. No agent was created.")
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
    let refused = cli(
        &root,
        &[
            "agent",
            "launch",
            project.to_str().unwrap(),
            "--harness",
            "claude",
            "--auth",
            "client",
        ],
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--name demo-review"));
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
    assert!(human.contains("  writer  Write saved notes\n"), "{human}");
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
            error.contains("--instance-dir '") && error.contains(" status"),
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
