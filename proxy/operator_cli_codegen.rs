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
    for (key, page) in spec["outputs"]["help"].as_object().unwrap() {
        if let Some(path) = key.strip_suffix(" --help") {
            usage.insert(path.to_owned(), text(page).to_owned());
        }
    }
    for command in list(&spec["commands"]) {
        let path = text(&command["path"]);
        usage.entry(path.to_owned()).or_insert_with(|| {
            format!("Usage: safeyolo {path} {}", text(&command["args"]))
                .trim_end()
                .to_owned()
        });
    }
    // Constants are also available to native owners returning usage through an error.
    rust.push_str("pub mod usage {\n");
    usage.insert(
        "root".into(),
        text(&spec["outputs"]["help"]["--help"]).to_owned(),
    );
    for (path, value) in usage {
        let name = path.replace([' ', '-'], "_").to_uppercase();
        writeln!(rust, "pub const {name}: &str = {value:?};").unwrap();
    }
    rust.push_str("}\n");
    let bare: Vec<_> = list(&spec["bare_groups"]).iter().map(text).collect();
    writeln!(rust, "pub const BARE_GROUPS: &[&str] = &{bare:?};").unwrap();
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
