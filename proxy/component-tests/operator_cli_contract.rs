//! Generated CLI rendering and parsing assertions retain access to cli_spec.

use safeyolo_operator_cli::cli_spec::{self, COMMANDS};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
};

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
fn valid_options_parse_for_their_own_actions() {
    for line in [
        "guest kernel-assets --snapshot-metadata guest.json",
        "guest kernel-assets --image-sha256 digest",
        "agent config work --memory=256",
        "agent config work --cpus=8",
        "agent config work --add-disk /build-storage:128G",
        "agent config work --remove-disk /build-storage",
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
}
