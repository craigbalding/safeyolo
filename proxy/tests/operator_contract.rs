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

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[test]
fn public_help_tree_resolves_before_execution_in_terminal_and_html() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unconfigured");
    let spec: serde_json::Value = serde_json::from_str(cli_spec::source()).unwrap();
    let mut groups = BTreeMap::<String, BTreeSet<String>>::new();
    let mut commands = BTreeSet::new();
    let mut hidden = Vec::new();
    for cmd in spec["commands"].as_array().unwrap() {
        let path = cmd["path"].as_str().unwrap();
        if cmd["hidden"] == true {
            hidden.push(path);
            continue;
        }
        for path in std::iter::once(path).chain(
            cmd["aliases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|alias| alias.as_str().unwrap()),
        ) {
            commands.insert(path.to_owned());
            let mut prefix = String::new();
            for word in path.split_whitespace() {
                groups
                    .entry(prefix.clone())
                    .or_default()
                    .insert(word.to_owned());
                if !prefix.is_empty() {
                    prefix.push(' ');
                }
                prefix.push_str(word);
            }
        }
    }
    groups
        .entry(String::new())
        .or_default()
        .insert("helpers".into());
    groups.insert(
        "helpers".into(),
        spec["help"]["helpers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path.as_str().unwrap().to_owned())
            .collect(),
    );
    let html = invoke(&root, &["cli", "reference"]);
    assert!(
        html.status.success(),
        "{}",
        String::from_utf8_lossy(&html.stderr)
    );
    let html = String::from_utf8(html.stdout).unwrap();
    for path in &hidden {
        let anchor = path.replace(' ', "-");
        assert!(
            !html.contains(&format!("<section id=\"{anchor}\">")),
            "{path}"
        );
    }

    let paths: BTreeSet<_> = commands.iter().chain(groups.keys()).collect();
    let mut anchors = BTreeSet::new();
    for path in paths {
        let args: Vec<_> = path.split_whitespace().collect();
        let explicit = invoke(&root, &[&args[..], &["--help"]][..].concat());
        assert!(
            explicit.status.success() && explicit.stderr.is_empty(),
            "{path}: {}",
            String::from_utf8_lossy(&explicit.stderr)
        );
        let page = String::from_utf8(explicit.stdout.clone()).unwrap();
        assert!(!page.is_empty(), "{path}");

        let mut spellings = vec![
            [&args[..], &["-h"]][..].concat(),
            [&["help"][..], &args].concat(),
        ];
        if !commands.contains(path) {
            spellings.push(args);
        }
        for spelling in spellings {
            let output = invoke(&root, &spelling);
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{spelling:?}"
            );
            assert_eq!(output.stdout, explicit.stdout, "{spelling:?}");
        }

        let section = page.split_once("\nCommands\n").map(|(_, rows)| {
            rows.lines()
                .take_while(|line| !line.is_empty())
                .map(str::trim_start)
                .filter(|line| !line.is_empty())
                .filter_map(|line| line.split_once("  ").map(|(name, _)| name))
                .collect::<BTreeSet<_>>()
        });
        if let Some(children) = groups.get(path) {
            let expected = children.iter().map(String::as_str).collect::<BTreeSet<_>>();
            assert_eq!(section, Some(expected), "{path}");
        } else {
            assert!(section.is_none(), "{path}");
        }

        let anchor = if path.is_empty() {
            "overview".into()
        } else {
            path.replace(' ', "-")
        };
        assert!(
            anchors.insert(anchor.clone()),
            "{path} duplicates HTML anchor {anchor}"
        );
        assert!(html.contains(&format!("href=\"#{anchor}\"")), "{path}");
        let rendered = html
            .split_once(&format!("<section id=\"{anchor}\">"))
            .and_then(|(_, section)| section.split_once("<pre>"))
            .and_then(|(_, content)| content.split_once("</pre>"))
            .map(|(content, _)| content);
        assert_eq!(rendered, Some(html_escape(&page).as_str()), "{path}");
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
fn ordinary_discovery_reaches_actions_without_hiding_defaults() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unconfigured");
    for (args, required) in [
        (&["--help"][..], "Start here"),
        (&["coord"][..], "brief"),
        (&["coord", "brief"][..], "show"),
        (
            &["coord", "brief", "show", "backlog", "--help"][..],
            "coord brief show ROOM",
        ),
        (&["logs", "--help"][..], "connection"),
        (&["logs", "connection", "--help"][..], "--runtime ID"),
        (&["factory", "--help"][..], "report"),
        (&["factory", "report", "--help"][..], "factory report NAME"),
        (
            &["credentials", "add", "--type", "oauth2", "--help"][..],
            "OAuth 2.0",
        ),
    ] {
        let output = invoke(&root, args);
        assert!(output.status.success(), "{args:?}: {:?}", output.stderr);
        let page = String::from_utf8(output.stdout).unwrap();
        assert!(page.contains(required), "{args:?}: {page}");
        assert!(
            page.lines().all(|line| line.chars().count() <= 88),
            "{args:?}"
        );
    }
    for (args, target) in [
        (
            &["coord", "brief", "unknown", "--help"][..],
            "coord brief --help",
        ),
        (
            &["help", "coord", "brief", "unknown"][..],
            "coord brief --help",
        ),
        (&["logs", "unknown", "-h"][..], "logs --help"),
        (&["help", "logs", "unknown"][..], "logs --help"),
        (
            &["agent", "lifecycle", "work"][..],
            "agent lifecycle --help",
        ),
    ] {
        let output = invoke(&root, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(target),
            "{args:?}"
        );
    }

    for (group, first) in [
        (&["logs"][..], "list"),
        (&["coord", "brief"][..], "show"),
        (&["factory"][..], "setup"),
    ] {
        let output = invoke(&root, &[group, &["--help"]][..].concat());
        assert!(output.status.success());
        let page = String::from_utf8(output.stdout).unwrap();
        let commands = page.split_once("\nCommands\n").unwrap().1;
        assert_eq!(commands.split_whitespace().next(), Some(first), "{group:?}");
    }
    let signing = invoke(&root, &["signals", "sign-update", "--help"]);
    assert!(signing.status.success());
    let signing = String::from_utf8(signing.stdout).unwrap();
    let details = signing.split_once("\nDetails\n").unwrap().1;
    let details = details.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(details.contains("Reads BUNDLE.json and writes SIGNED.json."));
    assert!(details.contains("Publishing and adopting the update are separate steps."));
    for sibling in ["configure validates", "signals status", "NATS"] {
        assert!(!details.contains(sibling), "{details}");
    }

    let audit = temp.path().join("audit.jsonl");
    fs::write(&audit, "").unwrap();
    let bare_logs = invoke(
        &root,
        &["logs", "--file", audit.to_str().unwrap(), "--json"],
    );
    assert!(bare_logs.status.success(), "{:?}", bare_logs.stderr);
    let result: serde_json::Value = serde_json::from_slice(&bare_logs.stdout).unwrap();
    assert_eq!(result["inputs"][0]["events"], serde_json::json!([]));
    let context = invoke(
        &root,
        &["test-context", "--run", "sample", "--agent", "work"],
    );
    assert!(context.status.success(), "{:?}", context.stderr);
    assert!(String::from_utf8_lossy(&context.stdout).contains("sample"));
    assert!(!root.exists());
}

#[test]
fn scoped_options_match_native_execution_and_reference() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unconfigured");
    let help = invoke(&root, &["logs", "--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    let reference = invoke(&root, &["cli", "reference"]);
    assert!(reference.status.success());
    let reference = String::from_utf8(reference.stdout).unwrap();
    let logs_reference = reference
        .split_once("<section id=\"logs\">")
        .unwrap()
        .1
        .split_once("</section>")
        .unwrap()
        .0;
    for flag in ["--instance", "--runtime", "--sandbox-run", "--capture"] {
        assert!(!help.contains(flag), "{flag}");
        assert!(!logs_reference.contains(flag), "{flag}");
        let output = invoke(&root, &["logs", flag, "unused"]);
        assert_eq!(output.status.code(), Some(2), "{flag}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("Unknown option for logs"));
    }
    let connection = invoke(&root, &["logs", "connection", "--help"]);
    assert!(connection.status.success());
    assert!(String::from_utf8_lossy(&connection.stdout).contains("--capture FILE"));

    for (args, reason) in [
        (&["logs", "--raw", "--json"][..], "--raw, --json"),
        (
            &["observations", "--details", "--json"][..],
            "--details, --json",
        ),
        (
            &["coord", "catch-up", "room", "--since", "2"][..],
            "--since requires --prompt",
        ),
        (
            &["coord", "catch-up", "room", "--evidence"][..],
            "--evidence requires --summary",
        ),
        (
            &["coord", "watch", "--jsonl", "-", "--once"][..],
            "--jsonl, --once",
        ),
        (
            &[
                "coord",
                "brief",
                "set",
                "room",
                "--expected-revision",
                "0",
                "--file",
                "missing",
                "--stdin",
            ][..],
            "--file, --stdin",
        ),
        (
            &[
                "coord",
                "signal",
                "create",
                "room",
                "correction",
                "summary",
                "--basis",
                "observed",
                "--supersedes",
                "old",
            ][..],
            "--supersedes requires --expected-revision",
        ),
        (
            &[
                "guest",
                "kernel-assets",
                "--image-sha256",
                "sha256:digest",
                "--addr2line",
                "tool",
            ][..],
            "--addr2line requires --address",
        ),
        (
            &["credentials", "import-client", "login", "--client", "codex"][..],
            "--client requires --auth-file",
        ),
        (&["watch", "--follow"][..], "Unknown option for watch"),
        (&["watch", "--interactive"][..], "Unknown option for watch"),
    ] {
        let output = invoke(&root, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(reason),
            "{args:?}: {output:?}"
        );
    }

    let empty = temp.path().join("audit.jsonl");
    fs::write(&empty, "").unwrap();
    let filename = empty.to_str().unwrap();
    let options = [
        "--file",
        filename,
        "--instance",
        "selected",
        "--runtime",
        "runtime",
        "--sandbox-run",
        "run",
        "--json",
    ];
    let result = invoke(&root, &[&["logs", "list"][..], &options].concat());
    assert!(result.status.success(), "{result:?}");
    assert!(serde_json::from_slice::<serde_json::Value>(&result.stdout).is_ok());
    let replay = invoke(&root, &["coord", "watch", "--jsonl", filename]);
    assert!(replay.status.success(), "{replay:?}");
    assert!(!root.exists());
}

#[test]
fn paired_options_reach_the_handler_in_either_order() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unconfigured");
    fs::write(temp.path().join("job.json"), "invalid JSON").unwrap();
    for options in [
        ["--input", "input", "--console-file", "console"],
        ["--console-file", "console", "--input", "input"],
    ] {
        let output = invoke(&root, &[&["job", "run", "job.json"][..], &options].concat());
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("expected value at line 1"),
            "{output:?}"
        );
        assert!(!temp.path().join("console").exists());
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(b"archive contents\n").unwrap();
    let archive = gzip.finish().unwrap();
    fs::write(temp.path().join("input.gz"), &archive).unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, &archive)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    for (options, saved) in [
        (["--save", "first.gz", "--sha256", &digest], "first.gz"),
        (["--sha256", &digest, "--save", "second.gz"], "second.gz"),
    ] {
        let output = invoke(
            &root,
            &[&["host-package", "gunzip", "input.gz"][..], &options].concat(),
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"archive contents\n");
        assert_eq!(fs::read(temp.path().join(saved)).unwrap(), archive);
    }
    assert!(!root.exists());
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
