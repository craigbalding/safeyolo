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
fn existing_group_overviews_keep_their_approved_output() {
    use ring::digest::{SHA256, digest as hash};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unconfigured");
    for line in include_str!("fixtures/overview-hashes.txt").lines() {
        let (digest, path) = line.split_once(' ').unwrap();
        let args = if path == "<root>" {
            vec![]
        } else {
            path.split_whitespace().collect()
        };
        let output = invoke(&root, &args);
        assert!(output.status.success(), "{path}");
        assert_eq!(
            hash(&SHA256, &output.stdout)
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            digest,
            "{path}"
        );
    }
}

#[test]
fn all_help_spellings_resolve_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unconfigured");
    let spec: serde_json::Value = serde_json::from_str(cli_spec::source()).unwrap();
    let mut paths = BTreeSet::new();
    for cmd in spec["commands"].as_array().unwrap() {
        if cmd["hidden"] == true {
            continue;
        }
        for path in std::iter::once(cmd["path"].as_str().unwrap()).chain(
            cmd["aliases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap()),
        ) {
            let mut prefix = String::new();
            for word in path.split_whitespace() {
                if !prefix.is_empty() {
                    prefix.push(' ');
                }
                prefix.push_str(word);
                paths.insert(prefix.clone());
            }
        }
    }
    paths.extend(cli_spec::BARE_GROUPS.iter().map(|s| s.to_string()));
    assert_eq!(
        invoke(&root, &["approvals", "--help"]).stdout,
        include_bytes!("fixtures/approvals-overview.txt")
    );
    for path in paths {
        let words: Vec<_> = path.split_whitespace().collect();
        let mut expected = None;
        for (prefix, suffix) in [(&[][..], &["--help"][..]), (&[], &["-h"]), (&["help"], &[])] {
            let args = [prefix, &words, suffix].concat();
            let output = invoke(&root, &args);
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!output.stdout.is_empty(), "{args:?}");
            assert_eq!(
                expected.get_or_insert_with(|| output.stdout.clone()),
                &output.stdout,
                "{args:?}"
            );
        }
    }
    assert!(files(temp.path()).is_empty());
    assert!(invoke(&root, &["init"]).status.success());
    let before = files(temp.path());
    for args in [
        vec!["configure", "identity", "--help"],
        vec!["configure", "identity", "-h"],
        vec!["help", "configure", "identity"],
    ] {
        let output = invoke(&root, &args);
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("configure identity FILE")
        );
        assert_eq!(files(temp.path()), before);
    }
}

#[test]
fn every_example_parses_as_its_own_action_and_each_public_leaf_is_indexed() {
    let spec: serde_json::Value = serde_json::from_str(cli_spec::source()).unwrap();
    let html = cli_spec::reference();
    let mut failures = Vec::new();
    for (record, command) in spec["commands"].as_array().unwrap().iter().zip(COMMANDS) {
        let example = record["example"].as_str().unwrap();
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
        let section = format!("<section id=\"{}\">", command.path.replace(' ', "-"));
        assert_eq!(
            html.contains(&section),
            record["hidden"] != true,
            "{}",
            command.path
        );
        let help = command.help();
        for heading in ["\nUsage\n", "\nOptions\n", "\nExample\n"] {
            assert!(help.contains(heading), "{}: {heading}", command.path);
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
