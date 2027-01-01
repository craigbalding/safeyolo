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
        "configure connection verify --route buildbox",
        "configure connection import --from /tmp/handoff --route primary --yes",
        "configure connection broker --source /tmp/source.json --mode loopback --listen 127.0.0.1 --client-port 4222 --dry-run",
        "configure connection activate --client-port 4222 --monitor-port 8222 --yes",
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

#[test]
fn grouped_help_separates_everyday_from_advanced_and_plumbing() {
    let root = cli_spec::help_for_path("").unwrap();
    let everyday = root.find("\nEveryday\n").expect("root Everyday section");
    let configure = root
        .find("\nConfigure & security\n")
        .expect("root Configure & security section");
    let diagnostics = root
        .find("\nDiagnostics & evidence\n")
        .expect("root Diagnostics & evidence section");
    let internal = root
        .find("\nInternal & plumbing\n")
        .expect("root Internal & plumbing section");
    assert!(
        everyday < configure && configure < diagnostics && diagnostics < internal,
        "{root}"
    );
    assert!(!root.contains("\nCommands\n"), "{root}");
    assert!(root.contains("test-context"), "{root}");

    let agent = cli_spec::help_for_path("agent").unwrap();
    let agent_everyday = agent.find("\nEveryday\n").expect("agent Everyday section");
    let agent_config = agent
        .find("\nConfiguration & mounts\n")
        .expect("agent Configuration & mounts section");
    let agent_mgmt = agent
        .find("\nManagement & recovery\n")
        .expect("agent Management & recovery section");
    let agent_compat = agent
        .find("\nCompatibility aliases\n")
        .expect("agent Compatibility aliases section");
    assert!(
        agent_everyday < agent_config && agent_config < agent_mgmt && agent_mgmt < agent_compat,
        "{agent}"
    );
    assert!(!agent.contains("\nCommands\n"), "{agent}");

    let coord = cli_spec::help_for_path("coord").unwrap();
    let coord_everyday = coord.find("\nEveryday\n").expect("coord Everyday section");
    let coord_work = coord
        .find("\nWork & signals\n")
        .expect("coord Work & signals section");
    let coord_fed = coord
        .find("\nAccess & federation\n")
        .expect("coord Access & federation section");
    let coord_runtime = coord
        .find("\nBroker runtime\n")
        .expect("coord Broker runtime section");
    assert!(
        coord_everyday < coord_work && coord_work < coord_fed && coord_fed < coord_runtime,
        "{coord}"
    );
    assert!(!coord.contains("\nCommands\n"), "{coord}");
}
