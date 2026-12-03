//! Public command names and presentation compiled from the operator specification.

use serde_json::Value;
use std::{fmt::Write, sync::LazyLock};

#[derive(Debug)]
pub struct UsageError(pub String);
impl std::fmt::Display for UsageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl std::error::Error for UsageError {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Host,
    Operator,
    Watch,
    /// Keep the command's current parser, payload format and execution owner.
    Native,
}

pub struct Command {
    pub path: &'static str,
    aliases: &'static [&'static str],
    pub route: Route,
    args: &'static str,
    purpose: &'static str,
    example: &'static str,
    trailing: &'static str,
    literal_help: Option<&'static str>,
    effects: Option<&'static str>,
    advanced: bool,
    hidden: bool,
    delegate_help: bool,
    options: &'static [OptionSpec],
}

pub struct OptionSpec {
    forms: &'static [&'static str],
    pub operand: Option<&'static str>,
    purpose: &'static str,
}

impl OptionSpec {
    pub fn name(&self) -> &'static str {
        self.forms[0]
    }
}

include!(concat!(env!("OUT_DIR"), "/operator_cli.rs"));

pub fn source() -> &'static str {
    SOURCE
}

pub fn generated_rust() -> &'static str {
    include_str!(concat!(env!("OUT_DIR"), "/operator_cli.rs"))
}

pub fn watch_key(action: &str) -> &'static str {
    WATCH_DECISIONS
        .iter()
        .find_map(|(key, name)| (*name == action).then_some(*key))
        .expect("watch decision in the specification")
}

pub fn find(args: &[impl AsRef<str>]) -> Option<&'static Command> {
    COMMANDS
        .iter()
        .filter(|command| {
            std::iter::once(command.path)
                .chain(command.aliases.iter().copied())
                .any(|path| {
                    let words = path.split_whitespace().collect::<Vec<_>>();
                    args.len() >= words.len()
                        && words
                            .iter()
                            .zip(args)
                            .all(|(word, argument)| *word == argument.as_ref())
                })
        })
        .max_by_key(|command| command.path.split_whitespace().count())
}

impl Command {
    pub fn option(&self, flag: &str) -> Option<&'static OptionSpec> {
        self.options
            .iter()
            .find(|option| option.forms.contains(&flag))
    }

    pub fn help(&self) -> String {
        if let Some(help) = self.literal_help {
            return help.to_owned();
        }
        let mut output = format!("{}\n\nUsage: safeyolo {}", self.purpose, self.path);
        for token in [self.args, self.trailing] {
            if !token.is_empty() {
                write!(output, " {token}").unwrap();
            }
        }
        output.push('\n');
        if !self.aliases.is_empty() {
            writeln!(output, "Also accepts {}.", self.aliases.join(", ")).unwrap();
        }
        writeln!(output, "\nOptions\n  --json  {JSON_HELP}").unwrap();
        for option in self.options {
            let operand = option
                .operand
                .map_or(String::new(), |label| format!(" {label}"));
            writeln!(
                output,
                "  {}{operand}  {}",
                option.forms.join(", "),
                option.purpose
            )
            .unwrap();
        }
        if !self.example.is_empty() {
            writeln!(output, "\nExample: safeyolo {}", self.example).unwrap();
        }
        if let Some(effects) = self.effects {
            writeln!(output, "\n{effects}").unwrap();
        }
        output
    }
}

pub fn help(args: &[String]) -> Option<String> {
    if let Some(page) = output("help")[args.join(" ")].as_str() {
        return Some(page.to_owned());
    }
    if args == ["agent"] {
        let mut result = String::from("Agents\n\n");
        for advanced in [false, true] {
            if advanced {
                result.push_str("\nAdvanced\n");
            }
            for command in COMMANDS.iter().filter(|command| {
                command.advanced == advanced
                    && !command.hidden
                    && command.path.starts_with("agent ")
            }) {
                writeln!(
                    result,
                    "  {:<26} {}",
                    format!("{} {}", &command.path[6..], command.args).trim_end(),
                    command.purpose
                )
                .unwrap();
            }
        }
        result.push_str("\nUse agent COMMAND --help for options and examples.\n");
        return Some(result);
    }
    find(args)
        .filter(|command| !command.delegate_help || command.literal_help.is_some())
        .map(Command::help)
}

pub fn reference() -> String {
    fn escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }
    let mut html = String::from(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width\">\
         <style>pre{white-space:pre-wrap;overflow-wrap:anywhere}</style>\
         <title>SafeYOLO CLI specification</title><h1>SafeYOLO CLI specification</h1><nav>",
    );
    for command in COMMANDS.iter().filter(|command| !command.hidden) {
        let anchor = command.path.replace(' ', "-");
        write!(html, "<a href=\"#{anchor}\">{}</a> ", escape(command.path)).unwrap();
    }
    html.push_str("</nav>");
    for command in COMMANDS.iter().filter(|command| !command.hidden) {
        let anchor = command.path.replace(' ', "-");
        write!(
            html,
            "<section id=\"{anchor}\"><h2>{}</h2><pre>{}</pre></section>",
            escape(command.path),
            escape(&command.help())
        )
        .unwrap();
    }
    let spec: Value = serde_json::from_str(SOURCE).expect("validated CLI specification");
    html.push_str("<h2>Approved terminal sequences</h2>");
    for example in spec["examples"].as_array().unwrap() {
        write!(
            html,
            "<section id=\"{}\"><pre>{}</pre></section>",
            escape(example["id"].as_str().unwrap()),
            escape(example["transcript"].as_str().unwrap())
        )
        .unwrap();
    }
    html.push_str("<h2>Output templates and review notes</h2><pre>");
    for key in [
        "baseline",
        "outputs",
        "decisions",
        "bindings",
        "scenario_bindings",
    ] {
        writeln!(
            html,
            "{}",
            escape(&serde_json::to_string_pretty(&spec[key]).unwrap())
        )
        .unwrap();
    }
    html.push_str("</pre></html>\n");
    html
}

pub fn output(command: &str) -> &'static Value {
    static TEMPLATES: LazyLock<Value> =
        LazyLock::new(|| serde_json::from_str(OUTPUTS).expect("compiled output templates"));
    &TEMPLATES[command]
}

pub fn template(command: &str, state: &str, fields: &[(&str, &str)]) -> String {
    let mut template = output(command)[state]
        .as_str()
        .expect("compiled output template");
    let mut result = String::new();
    while let Some((literal, rest)) = template.split_once('{') {
        let (key, remaining) = rest.split_once('}').expect("closed template field");
        result.push_str(literal);
        result.push_str(
            fields
                .iter()
                .find(|(name, _)| *name == key)
                .expect("template field")
                .1,
        );
        template = remaining;
    }
    result.push_str(template);
    result
}

/// Input keys and defaults belong to the same compiled contract as the prompt.
/// Commands retain ownership of authorization and the selected action.
pub fn decision(family: &str, state: &str) -> &'static Value {
    static INPUTS: LazyLock<Value> =
        LazyLock::new(|| serde_json::from_str(DECISIONS).expect("compiled input choices"));
    &INPUTS[family][state]
}

pub fn choose(
    family: &str,
    state: &str,
    fields: &[(&str, &str)],
    default_override: Option<&str>,
) -> Result<Option<String>, crate::Error> {
    let decision = decision(family, state);
    let keys = decision["keys"]
        .as_array()
        .expect("compiled input keys")
        .iter()
        .map(|key| key.as_str().expect("input key"))
        .collect::<Vec<_>>();
    let default = default_override.or(decision["default"].as_str());
    assert!(
        default.is_none_or(|key| keys.contains(&key)),
        "default must be a displayed key"
    );
    Ok(crate::terminal_input::choice(
        &template(
            family,
            decision["prompt"].as_str().expect("prompt output"),
            fields,
        ),
        &keys,
        default,
        decision["invalid"]
            .as_str()
            .expect("invalid-input reminder"),
    )?)
}
