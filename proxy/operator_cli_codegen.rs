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
    let source = include_str!("operator-cli.json");
    let spec: Value = serde_json::from_str(source).expect("parse operator-cli.json");
    assert_eq!(spec["version"], 1, "unsupported operator CLI specification");
    let mut rust = String::from("// Generated from operator-cli.json.\n");
    writeln!(rust, "const SOURCE: &str = {source:?};").unwrap();
    writeln!(
        rust,
        "const JSON_HELP: &str = {:?};",
        text(&spec["global_json"])
    )
    .unwrap();
    rust.push_str("pub static COMMANDS: &[Command] = &[\n");
    let mut names = BTreeSet::new();
    for command in list(&spec["commands"]) {
        let path = text(&command["path"]);
        let aliases: Vec<_> = list(&command["aliases"]).iter().map(text).collect();
        for name in std::iter::once(path).chain(aliases.iter().copied()) {
            assert!(names.insert(name), "duplicate CLI path: {name}");
            assert_eq!(name.split_whitespace().collect::<Vec<_>>().join(" "), name);
        }
        let route = match text(&command["route"]) {
            "host" => "Host",
            "operator" => "Operator",
            "watch" => "Watch",
            "native" => "Native",
            route => panic!("unknown CLI route {route}"),
        };
        writeln!(
            rust,
            "Command {{ path: {path:?}, aliases: &{aliases:?}, route: Route::{route}, args: {:?}, purpose: {:?}, example: {:?}, trailing: {:?}, literal_help: {:?}, effects: {:?}, advanced: {}, hidden: {}, delegate_help: {}, options: &[",
            text(&command["args"]),
            text(&command["purpose"]),
            command["example"].as_str().unwrap_or_default(),
            command["trailing"].as_str().unwrap_or_default(),
            command["help"].as_str(),
            command["effects"].as_str(),
            command["advanced"] == true,
            command["hidden"] == true,
            command["delegate_help"] == true,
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
                "OptionSpec {{ forms: &{forms:?}, operand: {:?}, purpose: {:?} }},",
                option[1].as_str(),
                text(&option[2]),
            )
            .unwrap();
        }
        rust.push_str("] },\n");
    }
    rust.push_str("];\n");
    let outputs = serde_json::to_string(&spec["outputs"]).unwrap();
    for (family, states) in spec["outputs"].as_object().expect("output families") {
        // Help is emitted verbatim. Braces in its JSON examples are data.
        if family == "help" {
            continue;
        }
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
