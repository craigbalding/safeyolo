use serde_json::Value;
use std::{collections::BTreeSet, fmt::Write, path::PathBuf};

fn text(value: &Value) -> &str {
    value.as_str().expect("expected text in operator-cli.json")
}

fn list(value: &Value) -> &[Value] {
    value
        .as_array()
        .expect("expected array in operator-cli.json")
}

pub fn emit() {
    // A reused build script must read the current package's specification.
    let source =
        std::fs::read_to_string("../../operator-cli.json").expect("read operator-cli.json");
    let spec: Value = serde_json::from_str(&source).expect("parse operator-cli.json");
    assert_eq!(spec["version"], 2, "unsupported operator CLI specification");
    let mut rust = String::from("// Generated from operator-cli.json.\n");
    writeln!(rust, "const SOURCE: &str = {source:?};").unwrap();
    writeln!(
        rust,
        "const JSON_HELP: &str = {:?};",
        text(&spec["global_json"])
    )
    .unwrap();
    writeln!(
        rust,
        "const FLAG_HELP: &str = {:?};",
        text(&spec["global_help"])
    )
    .unwrap();
    rust.push_str("#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum Handler {\n");
    for command in list(&spec["commands"]) {
        writeln!(rust, "    {},", text(&command["handler"])).unwrap();
    }
    rust.push_str("}\n");
    rust.push_str("pub static COMMANDS: &[Command] = &[\n");
    let mut names = BTreeSet::new();
    for command in list(&spec["commands"]) {
        let path = text(&command["path"]);
        let aliases: Vec<_> = list(&command["aliases"]).iter().map(text).collect();
        for name in std::iter::once(path).chain(aliases.iter().copied()) {
            assert!(names.insert(name), "duplicate CLI path: {name}");
            assert_eq!(name.split_whitespace().collect::<Vec<_>>().join(" "), name);
        }
        let handler = text(&command["handler"]);
        let alternatives: Vec<_> = command["alternatives"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect();
        let constraints = |key| {
            command[key]
                .as_array()
                .into_iter()
                .flatten()
                .map(|rule| {
                    let flags: Vec<_> = list(rule).iter().map(text).collect();
                    for flag in &flags {
                        assert!(
                            *flag == "--json"
                                || list(&command["options"])
                                    .iter()
                                    .any(|o| text(&o[0][0]) == *flag),
                            "{path}: rule mentions unknown option {flag}"
                        );
                    }
                    format!("&{flags:?}")
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let conflicts = constraints("conflicts");
        let one_of = constraints("one_of");
        let requires = constraints("requires");
        writeln!(
            rust,
            "Command {{ path: {path:?}, aliases: &{aliases:?}, handler: Handler::{handler}, args: {:?}, purpose: {:?}, example: {:?}, trailing: {:?}, alternatives: &{alternatives:?}, effects: {:?}, hidden: {}, json: {}, passthrough: {}, positionals: ({}, {}), conflicts: &[{conflicts}], one_of: &[{one_of}], requires: &[{requires}], options: &[",
            text(&command["args"]),
            text(&command["purpose"]),
            text(&command["example"]),
            command["trailing"].as_str().unwrap_or_default(),
            command["effects"].as_str(),
            command["hidden"] == true,
            command["json"] == true,
            command["passthrough"] == true,
            command["positionals"][0].as_u64().unwrap(),
            command["positionals"][1].as_u64().unwrap(),
        ).unwrap();
        let mut flags = BTreeSet::new();
        for option in list(&command["options"]) {
            let forms: Vec<_> = list(&option[0]).iter().map(text).collect();
            assert!(forms.first().is_some_and(|flag| flag.starts_with("--")));
            for &flag in &forms {
                assert!(flags.insert(flag), "duplicate flag {flag} in {path}");
            }
            writeln!(
                rust,
                "OptionSpec {{ forms: &{forms:?}, operand: {:?}, purpose: {:?}, required: {}, repeatable: {} }},",
                option[1].as_str(),
                text(&option[2]),
                option[3]["required"] == true,
                option[3]["repeatable"] == true,
            )
            .unwrap();
        }
        rust.push_str("] },\n");
    }
    rust.push_str("];\n");
    let mut usage = std::collections::BTreeMap::new();
    for command in list(&spec["commands"]) {
        let path = text(&command["path"]);
        for (index, _) in path.match_indices(' ') {
            let group = &path[..index];
            usage
                .entry(group)
                .or_insert_with(|| format!("Run safeyolo {group} --help for available commands."));
        }
        let syntax = [command["args"].as_str(), command["trailing"].as_str()]
            .into_iter()
            .flatten()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        usage.insert(
            path,
            format!("Usage: safeyolo {path} {syntax}")
                .trim_end()
                .to_owned(),
        );
    }
    // Constants are also available to native owners returning usage through an error.
    rust.push_str("pub mod usage {\n");
    usage.insert("root", "Run safeyolo --help for available commands.".into());
    for (path, value) in usage {
        let name = path.replace([' ', '-'], "_").to_uppercase();
        writeln!(rust, "pub const {name}: &str = {value:?};").unwrap();
    }
    rust.push_str("}\n");
    let help = &spec["help"];
    let mut public_commands = BTreeSet::new();
    let mut public_paths = BTreeSet::new();
    for command in list(&spec["commands"])
        .iter()
        .filter(|cmd| cmd["hidden"] != true)
    {
        let path = text(&command["path"]);
        public_commands.insert(path);
        public_paths.insert(path);
        public_paths.extend(path.match_indices(' ').map(|(index, _)| &path[..index]));
    }
    assert!(!public_paths.contains("helpers"), "helpers is a help topic");
    for (key, valid) in [("start_here", &public_commands), ("helpers", &public_paths)] {
        let paths: Vec<_> = list(&help[key]).iter().map(text).collect();
        let unique: BTreeSet<_> = paths.iter().copied().collect();
        assert_eq!(unique.len(), paths.len(), "duplicate entry in help.{key}");
        assert!(unique.is_subset(valid), "unknown public path in help.{key}");
        let name = key.to_uppercase();
        writeln!(rust, "const {name}: &[&str] = &{paths:?};").unwrap();
    }
    rust.push_str("const FIRST_ACTIONS: &[(&str, &[&str])] = &[\n");
    for (path, actions) in help["first_actions"].as_object().unwrap() {
        let actions: Vec<_> = list(actions).iter().map(text).collect();
        let unique: BTreeSet<_> = actions.iter().copied().collect();
        assert_eq!(
            unique.len(),
            actions.len(),
            "duplicate first action for {path}"
        );
        for action in &actions {
            assert!(
                !action.contains(' ') && public_paths.contains(format!("{path} {action}").as_str()),
                "unknown child in help.first_actions: {path} {action}"
            );
        }
        writeln!(rust, "({path:?}, &{actions:?}),").unwrap();
    }
    rust.push_str("];\n");
    rust.push_str("const GROUP_PURPOSES: &[(&str, &str)] = &[\n");
    for (path, description) in help["group_purposes"].as_object().unwrap() {
        assert!(
            path == "helpers"
                || public_paths.contains(path.as_str()) && !public_commands.contains(path.as_str()),
            "unknown help group: {path}"
        );
        writeln!(rust, "({path:?}, {:?}),", text(description)).unwrap();
    }
    rust.push_str("];\n");
    let mut all_public_with_aliases = BTreeSet::new();
    for command in list(&spec["commands"])
        .iter()
        .filter(|cmd| cmd["hidden"] != true)
    {
        let path = text(&command["path"]);
        for name in std::iter::once(path).chain(list(&command["aliases"]).iter().map(text)) {
            all_public_with_aliases.insert(name);
            all_public_with_aliases
                .extend(name.match_indices(' ').map(|(index, _)| &name[..index]));
        }
    }
    rust.push_str(
        "type HelpSection = (&'static str, &'static [&'static str]);\n\
         const HELP_SECTIONS: &[(&str, &[HelpSection])] = &[\n",
    );
    if let Some(sections_map) = help.get("sections").and_then(Value::as_object) {
        for (path, sections) in sections_map {
            let expected: BTreeSet<&str> = all_public_with_aliases
                .iter()
                .filter_map(|&candidate| {
                    let (parent, name) = candidate.rsplit_once(' ').unwrap_or(("", candidate));
                    (parent == path.as_str() && !name.is_empty()).then_some(name)
                })
                .collect();
            let mut seen = BTreeSet::new();
            writeln!(rust, "({path:?}, &[").unwrap();
            for section in list(sections) {
                let pair = list(section);
                assert_eq!(
                    pair.len(),
                    2,
                    "help.sections[{path:?}] entry must be [heading, items]"
                );
                let heading = text(&pair[0]);
                let items: Vec<_> = list(&pair[1]).iter().map(text).collect();
                for &item in &items {
                    assert!(
                        expected.contains(item),
                        "unknown child {item:?} in help.sections[{path:?}]"
                    );
                    assert!(
                        seen.insert(item),
                        "duplicate child {item:?} in help.sections[{path:?}]"
                    );
                }
                writeln!(rust, "  ({heading:?}, &{items:?}),").unwrap();
            }
            assert_eq!(
                seen, expected,
                "help.sections[{path:?}] must list every non-hidden direct child"
            );
            rust.push_str("]),\n");
        }
    }
    rust.push_str("];\n");
    for (key, name) in [
        ("purpose", "ROOT_PURPOSE"),
        ("root_usage", "ROOT_USAGE"),
        ("group_usage", "GROUP_USAGE"),
        ("command_help", "COMMAND_HELP"),
        ("global_details", "GLOBAL_DETAILS"),
    ] {
        writeln!(rust, "const {name}: &str = {:?};", text(&help[key])).unwrap();
    }
    rust.push_str("const GLOBAL_OPTIONS: &[(&str, &str)] = &[\n");
    for (flag, operand) in spec["global_options"].as_object().unwrap() {
        let label = match operand.as_str() {
            Some(operand) => format!("{flag} {operand}"),
            None => flag.clone(),
        };
        writeln!(
            rust,
            "({label:?}, {:?}),",
            text(&help["global_descriptions"][flag])
        )
        .unwrap();
    }
    rust.push_str("];\n");
    let outputs = serde_json::to_string(&spec["outputs"]).unwrap();
    for (family, states) in spec["outputs"].as_object().expect("output families") {
        for (state, value) in states.as_object().expect("output states") {
            if let Some(mut value) = value.as_str() {
                while let Some((_, rest)) = value.split_once('{') {
                    let (field, remaining) = rest.split_once('}').expect("closed output binding");
                    assert!(
                        spec["bindings"][field]
                            .as_str()
                            .is_some_and(|source| !source.is_empty()),
                        "{family}.{state}: binding {field} needs an explicit source"
                    );
                    value = remaining;
                }
            }
        }
    }
    writeln!(rust, "const OUTPUTS: &str = {outputs:?};").unwrap();
    let decisions = serde_json::to_string(&spec["decisions"]).unwrap();
    writeln!(rust, "const DECISIONS: &str = {decisions:?};").unwrap();
    for (family, decisions) in spec["decisions"].as_object().expect("decision families") {
        if family == "watch" {
            continue;
        }
        for (state, decision) in decisions.as_object().expect("decision states") {
            assert!(
                spec["outputs"][family][text(&decision["prompt"])].is_string(),
                "{family}.{state}: prompt output missing"
            );
            let keys = list(&decision["keys"]);
            assert!(!keys.is_empty(), "{family}.{state}: no input choices");
            assert!(
                decision["default"].is_null() || keys.contains(&decision["default"]),
                "{family}.{state}: default is not offered"
            );
        }
    }
    let decisions = spec["decisions"]["watch"].as_object().unwrap();
    rust.push_str("pub const WATCH_DECISIONS: &[(&str, &str)] = &[\n");
    for (decision, key) in decisions {
        writeln!(rust, "({:?}, {decision:?}),", text(key)).unwrap();
    }
    rust.push_str("];\n");
    let output = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(output.join("operator_cli.rs"), rust).expect("write generated operator CLI");
}
