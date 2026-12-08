//! Exercise the public discovery surface through the shipped executable, including paths
//! discovered via the group hierarchy rather than only entries with a literal help page.
use safeyolo_proxy::cli_spec::{self, COMMANDS};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn invoke(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .current_dir(root.parent().unwrap())
        .env("HOME", root.parent().unwrap())
        .env("TOKIO_WORKER_THREADS", "1")
        .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
        .arg("--instance-dir")
        .arg(root)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn files(path: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut snapshot = BTreeMap::new();
    for entry in fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            snapshot.insert(path.clone(), Vec::new());
            snapshot.extend(files(&path));
        } else {
            snapshot.insert(path.clone(), fs::read(path).unwrap());
        }
    }
    snapshot
}

#[test]
fn rendered_examples_and_details_belong_to_their_own_actions() {
    let spec: serde_json::Value = serde_json::from_str(cli_spec::source()).unwrap();
    let mut details = BTreeMap::new();
    for record in spec["commands"].as_array().unwrap() {
        let path = record["path"].as_str().unwrap();
        if let Some(text) = record["effects"].as_str() {
            assert_eq!(
                details.insert(text, path),
                None,
                "{path} repeats another action’s details"
            );
        }
    }

    let mut failures = Vec::new();
    for (record, command) in spec["commands"].as_array().unwrap().iter().zip(COMMANDS) {
        let help = command.help();
        if record["hidden"] != true {
            let options = help.split_once("\nOptions\n").unwrap().1;
            let labels: BTreeSet<_> = options
                .lines()
                .take_while(|line| !line.is_empty())
                .map(|line| line.trim_start().split("  ").next().unwrap())
                .filter(|label| label.starts_with('-') && !label.contains(" requires "))
                .flat_map(str::split_whitespace)
                .filter(|word| word.starts_with('-'))
                .map(|word| word.trim_end_matches(','))
                .collect();
            let mut expected = BTreeSet::from(["-h", "--help"]);
            for option in record["options"].as_array().unwrap() {
                expected.extend(
                    option[0]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|name| name.as_str().unwrap()),
                );
            }
            if record["json"] == true {
                expected.insert("--json");
            }
            assert_eq!(labels, expected, "help options for {}", command.path);
        }
        for heading in ["\nUsage\n", "\nOptions\n", "\nExample\n"] {
            assert!(help.contains(heading), "{}: {heading}", command.path);
        }
        if let Some(details) = help.find("\nDetails\n") {
            assert!(
                details < help.find("\nExample\n").unwrap(),
                "{}",
                command.path
            );
        }
        let example = help
            .split_once("\nExample\n")
            .unwrap()
            .1
            .lines()
            .next()
            .unwrap();
        let example = example.trim().strip_prefix("safeyolo ").unwrap();
        let args = shlex::split(example)
            .unwrap_or_else(|| panic!("malformed example for {}: {example}", command.path));
        assert_eq!(
            cli_spec::find(&args).map(|c| c.path),
            Some(command.path),
            "{example}"
        );
        let operands: Vec<OsString> = args
            .iter()
            .skip(command.path.split_whitespace().count())
            .map(Into::into)
            .collect();
        if let Err(e) = command.parse(
            &operands,
            args.iter()
                .take_while(|a| *a != "--")
                .any(|a| a == "--json"),
        ) {
            failures.push(format!("{example}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn options_and_unknown_actions_are_checked_without_an_instance() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("absent");
    for (args, reason) in [
        (vec!["guest", "kernel-assets"], "exactly one"),
        (
            vec![
                "guest",
                "kernel-assets",
                "--image-sha256",
                "digest",
                "--snapshot-metadata",
                "file",
            ],
            "exactly one",
        ),
        (vec!["help", "upgrade", "unknown-action"], "upgrade"),
        (vec!["agent", "watch", "work", "--json"], "--json"),
        (
            vec!["agent", "publish", "work", "--port", "8080"],
            "--audience",
        ),
        (vec!["coord", "mattermost", "check", "--once"], "--once"),
        (
            vec!["traffic", "list", "--unattributed", "--agent", "work"],
            "--unattributed",
        ),
        (vec!["job", "schedule", "surprise"], "job"),
        (vec!["agent", "mounts", "surprise"], "agent"),
        (vec!["agent", "diagnostics", "work", "dump"], "diagnostics"),
        (vec!["traffic", "list", "--not-a-flag"], "--not-a-flag"),
    ] {
        let output = invoke(&root, &args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(reason),
            "{args:?}"
        );
    }
    for line in [
        "guest kernel-assets --snapshot-metadata guest.json",
        "guest kernel-assets --image-sha256 digest",
        "agent config work --memory=256",
        "agent publish work --port 8080 --audience local --ttl 30m",
        "agent watch work --since 1 --max-text 100 --plain",
        "coord mattermost run --once",
        "traffic list --test smoke --intent read --role worker --expect allow --unattributed",
        "job schedule pause nightly",
        "agent lifecycle configure work lifecycle.json",
        "agent mounts remove work /data",
        "factory prepare backlog",
        "agent start work -- --help --json",
    ] {
        let words = shlex::split(line).unwrap();
        let cmd = cli_spec::find(&words).unwrap();
        let rest = words
            .iter()
            .skip(cmd.path.split_whitespace().count())
            .map(Into::into)
            .collect::<Vec<_>>();
        cmd.parse(&rest, false)
            .unwrap_or_else(|e| panic!("{line}: {e}"));
    }
    assert!(files(temp.path()).is_empty());
}

#[test]
fn json_mode_precedes_or_follows_its_owner() {
    let temp = tempfile::tempdir().unwrap();
    for (name, args) in [
        ("before", vec!["--json", "init"]),
        ("after", vec!["init", "--json"]),
    ] {
        let root = temp.path().join(name);
        let output = invoke(&root, &args);
        assert!(output.status.success(), "{:?}", output.stderr);
        let record: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(record["initialized"], true);
        assert_eq!(
            invoke(&root, &["cli", "spec", "--json"]).stdout,
            cli_spec::source().as_bytes()
        );
        assert_eq!(
            invoke(&root, &["--json", "cli", "spec"]).stdout,
            cli_spec::source().as_bytes()
        );
    }
}
