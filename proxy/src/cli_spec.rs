//! Public command names and presentation compiled from the operator specification.

use serde_json::Value;
use std::{fmt::Write, sync::LazyLock};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Host,
    Operator,
    Watch,
}

pub struct Command {
    pub path: &'static str,
    aliases: &'static [&'static str],
    pub route: Route,
    args: &'static str,
    purpose: &'static str,
    example: &'static str,
    trailing: &'static str,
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
    let first = args.first()?.as_ref();
    let second = args.get(1).map(AsRef::as_ref);
    COMMANDS.iter().find(|command| {
        std::iter::once(command.path)
            .chain(command.aliases.iter().copied())
            .any(|path| match path.split_once(' ') {
                Some((group, leaf)) => group == first && Some(leaf) == second,
                None => path == first,
            })
    })
}

impl Command {
    pub fn option(&self, flag: &str) -> Option<&'static OptionSpec> {
        self.options
            .iter()
            .find(|option| option.forms.contains(&flag))
    }

    pub fn help(&self) -> String {
        let mut output = format!("safeyolo {}", self.path);
        for token in [self.args, self.trailing, "[--json]"] {
            if !token.is_empty() {
                write!(output, " {token}").unwrap();
            }
        }
        writeln!(output, "\n\n{}", self.purpose).unwrap();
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
        output
    }
}

pub fn help(args: &[String]) -> Option<String> {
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
        .filter(|command| !command.delegate_help)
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
    html.push_str("<h2>Projected transcripts</h2>");
    for example in spec["examples"].as_array().unwrap() {
        let fields = example["fields"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str().unwrap()))
            .collect::<Vec<_>>();
        let projected = template(
            example["command"].as_str().unwrap(),
            example["state"].as_str().unwrap(),
            &fields,
        );
        write!(
            html,
            "<pre>$ {}\n{}</pre>",
            escape(example["input"].as_str().unwrap()),
            escape(&projected)
        )
        .unwrap();
        if !example["json"].is_null() {
            write!(
                html,
                "<details><summary>JSON example</summary><pre>{}</pre></details>",
                escape(&serde_json::to_string_pretty(&example["json"]).unwrap())
            )
            .unwrap();
        }
    }
    html.push_str("<h2>Output templates and review notes</h2><pre>");
    for key in [
        "baseline",
        "outputs",
        "decisions",
        "historical_gaps",
        "suggestions",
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
