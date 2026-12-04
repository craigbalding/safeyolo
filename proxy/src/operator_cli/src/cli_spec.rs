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

pub struct Command {
    pub path: &'static str,
    aliases: &'static [&'static str],
    pub handler: Handler,
    args: &'static str,
    purpose: &'static str,
    example: &'static str,
    trailing: &'static str,
    alternatives: &'static [&'static str],
    effects: Option<&'static str>,
    hidden: bool,
    json: bool,
    passthrough: bool,
    positionals: (usize, usize),
    one_of: &'static [&'static [&'static str]],
    conflicts: &'static [&'static [&'static str]],
    requires: &'static [&'static [&'static str]],
    options: &'static [OptionSpec],
}

pub struct OptionSpec {
    forms: &'static [&'static str],
    pub operand: Option<&'static str>,
    required: bool,
    repeatable: bool,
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
    resolve(args).map(|(command, _)| command)
}

pub fn resolve(args: &[impl AsRef<str>]) -> Option<(&'static Command, usize)> {
    COMMANDS
        .iter()
        .flat_map(|command| {
            std::iter::once(command.path)
                .chain(command.aliases.iter().copied())
                .map(move |path| (command, path))
        })
        .filter_map(|(command, path)| {
            let length = path.split_whitespace().count();
            (args.len() >= length
                && path
                    .split_whitespace()
                    .zip(args)
                    .all(|(word, arg)| word == arg.as_ref()))
            .then_some((command, length))
        })
        .max_by_key(|(_, length)| *length)
}

/// Keep descriptions aligned when they span more than one terminal line.
fn help_paragraph(output: &mut String, text: &str, first_column: usize) {
    let mut column = first_column;
    for word in text.split_whitespace() {
        let width = word.chars().count();
        if column > first_column && column + 1 + width > 88 {
            output.push('\n');
            output.push_str(&" ".repeat(first_column));
            column = first_column;
        }
        if column > first_column {
            output.push(' ');
            column += 1;
        }
        output.push_str(word);
        column += width;
    }
    output.push('\n');
}

impl Command {
    pub fn matches_path(&self, path: &str) -> bool {
        self.path == path || self.aliases.contains(&path)
    }

    pub fn option(&self, flag: &str) -> Option<&'static OptionSpec> {
        self.options
            .iter()
            .find(|option| option.forms.contains(&flag))
    }

    pub fn usage(&self) -> String {
        let mut usage = template("command_help", "usage", &[("help_path", self.path)]);
        for part in [self.args, self.trailing] {
            if !part.is_empty() {
                write!(usage, " {part}").unwrap();
            }
        }
        usage
    }

    pub fn help(&self) -> String {
        let mut output = template(
            "command_help",
            "page",
            &[("help_purpose", self.purpose), ("usage", &self.usage())],
        );
        for form in self.alternatives {
            output.push_str(&template(
                "command_help",
                "alternative",
                &[("help_path", self.path), ("help_alternative", form)],
            ));
        }
        if !self.aliases.is_empty() {
            output.push_str(&template(
                "command_help",
                "aliases",
                &[("help_aliases", &self.aliases.join(", "))],
            ));
        }
        output.push_str(&template("command_help", "options", &[]));
        let mut rows = Vec::new();
        if self.json {
            rows.push(("--json".to_owned(), JSON_HELP.to_owned()));
        }
        for option in self.options {
            let mut labels = option.forms.to_vec();
            labels.sort_by_key(|form| form.starts_with("--"));
            let mut label = labels.join(", ");
            if let Some(operand) = option.operand {
                write!(label, " {operand}").unwrap();
            }
            let mut description = option.purpose.to_owned();
            if option.required {
                description.push_str(&template("command_help", "required", &[]));
            }
            if option.repeatable {
                description.push_str(&template("command_help", "repeatable", &[]));
            }
            rows.push((label, description));
        }
        rows.push(("-h, --help".to_owned(), FLAG_HELP.to_owned()));
        let width = rows
            .iter()
            .map(|(label, _)| label.len())
            .max()
            .unwrap()
            .min(30);
        for (label, description) in rows {
            if label.len() > width {
                writeln!(output, "  {label}").unwrap();
                output.push_str(&" ".repeat(width + 4));
            } else {
                write!(output, "  {label:width$}  ").unwrap();
            }
            help_paragraph(&mut output, &description, width + 4);
        }
        for group in self.one_of {
            output.push_str(&template(
                "command_help",
                "one_of",
                &[("help_options", &group.join(", "))],
            ));
        }
        for group in self.conflicts {
            output.push_str(&template(
                "command_help",
                "conflicts",
                &[("help_options", &group.join(", "))],
            ));
        }
        for pair in self.requires {
            output.push_str(&template(
                "command_help",
                "requires",
                &[("help_option", pair[0]), ("help_required", pair[1])],
            ));
        }
        output.push_str(&template(
            "command_help",
            "example",
            &[("help_example", self.example)],
        ));
        if let Some(effects) = self.effects {
            output.push_str(&template("command_help", "details", &[]));
            for paragraph in effects.split("\n\n") {
                help_paragraph(&mut output, paragraph, 0);
            }
        }
        output
    }

    /// Check the operator-owned part of argv. Path and payload operands keep their OS bytes.
    pub fn parse(
        &self,
        args: &[std::ffi::OsString],
        mut json: bool,
    ) -> Result<(Vec<std::ffi::OsString>, bool), UsageError> {
        use std::{collections::BTreeSet, ffi::OsStr, os::unix::ffi::OsStrExt};
        let error = |message: String| {
            UsageError(format!("{message}\nOptions: safeyolo {} --help", self.path))
        };
        let mut seen = BTreeSet::new();
        let mut positional = 0;
        let mut parsed = Vec::new();
        let mut arguments = args.iter();
        while let Some(word) = arguments.next() {
            if word == "--" {
                if !self.passthrough {
                    positional += arguments.len();
                }
                parsed.push(word.clone());
                parsed.extend(arguments.cloned());
                break;
            }
            if word == "--json" {
                json = true;
                continue;
            }
            if word == "-" || !word.as_bytes().starts_with(b"-") {
                positional += 1;
                parsed.push(word.clone());
                continue;
            }
            let mut parts = word.as_bytes().splitn(2, |byte| *byte == b'=');
            let name = OsStr::from_bytes(parts.next().unwrap()).to_string_lossy();
            let inline = parts.next().map(OsStr::from_bytes);
            let option = self
                .option(&name)
                .ok_or_else(|| error(format!("Unknown option for {}: {name}.", self.path)))?;
            if !seen.insert(option.name()) && !option.repeatable {
                return Err(error(format!("Duplicate option {name}.")));
            }
            parsed.push(option.name().into());
            if option.operand.is_some() {
                let value = inline
                    .or_else(|| arguments.next().map(|arg| arg.as_os_str()))
                    .ok_or_else(|| error(format!("{name} requires a value.")))?;
                parsed.push(value.to_owned());
            } else if inline.is_some() {
                return Err(error(format!("{name} does not take a value.")));
            }
        }
        if json {
            if !self.json {
                return Err(error(format!("{} does not support --json.", self.path)));
            }
            seen.insert("--json");
        }
        for option in self.options {
            if option.required && !seen.contains(option.name()) {
                return Err(error(format!("{} requires {}.", self.path, option.name())));
            }
        }
        for group in self.one_of {
            if group.iter().filter(|flag| seen.contains(**flag)).count() != 1 {
                return Err(error(format!(
                    "Choose exactly one of {}.",
                    group.join(", ")
                )));
            }
        }
        for group in self.conflicts {
            if group.iter().filter(|flag| seen.contains(**flag)).count() > 1 {
                return Err(error(format!("Choose one of {}.", group.join(", "))));
            }
        }
        for rule in self.requires {
            if seen.contains(rule[0]) && !seen.contains(rule[1]) {
                return Err(error(format!("{} requires {}.", rule[0], rule[1])));
            }
        }
        if !(self.positionals.0..=self.positionals.1).contains(&positional) {
            return Err(UsageError(template(
                "errors",
                "incomplete",
                &[
                    ("family", self.path.split_whitespace().next().unwrap()),
                    ("path", self.path),
                    ("usage", &format!("Usage: {}", self.usage())),
                ],
            )));
        }
        Ok((parsed, json))
    }
}

pub fn help(args: &[String]) -> Option<String> {
    let path = args.join(" ");
    if let Some(page) = output("help")[&path].as_str() {
        return Some(page.to_owned());
    }
    if let Some(command) = find(args) {
        return Some(command.help());
    }
    None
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
