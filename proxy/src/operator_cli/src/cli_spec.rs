//! Public command names and presentation compiled from the operator specification.

use serde_json::Value;
use std::{collections::BTreeSet, fmt::Write, sync::LazyLock};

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

fn help_usage(output: &mut String, syntax: &str) {
    output.push_str("\nUsage\n  ");
    help_paragraph(output, syntax, 2);
}

fn help_rows_with_width(
    output: &mut String,
    rows: &[(impl AsRef<str>, impl AsRef<str>)],
    width: usize,
) {
    for (label, description) in rows {
        let label = label.as_ref();
        if label.len() > width {
            writeln!(output, "  {label}").unwrap();
            output.push_str(&" ".repeat(width + 4));
        } else {
            write!(output, "  {label:width$}  ").unwrap();
        }
        help_paragraph(output, description.as_ref(), width + 4);
    }
}

fn help_rows(output: &mut String, rows: &[(impl AsRef<str>, impl AsRef<str>)]) {
    let width = rows
        .iter()
        .map(|(label, _)| label.as_ref().len())
        .max()
        .unwrap_or_default()
        .min(30);
    help_rows_with_width(output, rows, width);
}

fn exact_command(path: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|command| command.matches_path(path))
}

fn public_paths() -> &'static BTreeSet<&'static str> {
    static PATHS: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
        let mut paths = BTreeSet::from(["", "helpers"]);
        for command in COMMANDS.iter().filter(|command| !command.hidden) {
            for path in std::iter::once(command.path).chain(command.aliases.iter().copied()) {
                paths.insert(path);
                paths.extend(path.match_indices(' ').map(|(index, _)| &path[..index]));
            }
        }
        paths
    });
    &PATHS
}

pub fn is_help_path(path: &str) -> bool {
    public_paths().contains(path) || exact_command(path).is_some()
}

pub fn is_help_group(path: &str) -> bool {
    public_paths().contains(path) && exact_command(path).is_none()
}

fn summary(path: &str) -> &str {
    exact_command(path).map_or_else(
        || {
            GROUP_PURPOSES
                .iter()
                .find_map(|&(group, purpose)| (group == path).then_some(purpose))
                .unwrap_or("See available subcommands.")
        },
        |command| command.purpose,
    )
}

fn command_rows(output: &mut String, path: &str) {
    if let Some((_, sections)) = HELP_SECTIONS.iter().find(|(group, _)| *group == path) {
        let width = sections
            .iter()
            .flat_map(|(_, items)| items.iter())
            .map(|name| name.len())
            .max()
            .unwrap_or_default()
            .min(30);
        for &(heading, items) in *sections {
            if items.is_empty() {
                continue;
            }
            let rows: Vec<_> = items
                .iter()
                .map(|&name| {
                    let full = if path.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{path} {name}")
                    };
                    (name, summary(&full).to_owned())
                })
                .collect();
            writeln!(output, "\n{heading}").unwrap();
            help_rows_with_width(output, &rows, width);
        }
        let prefix = if path.is_empty() || path == "helpers" {
            String::new()
        } else {
            format!(" {path}")
        };
        writeln!(output, "\n{}", COMMAND_HELP.replace("{path}", &prefix)).unwrap();
        return;
    }

    let mut rows: Vec<_> = if path == "helpers" {
        HELPERS.iter().map(|&name| (name, summary(name))).collect()
    } else {
        public_paths()
            .iter()
            .filter_map(|&candidate| {
                let (parent, name) = candidate.rsplit_once(' ').unwrap_or(("", candidate));
                (parent == path && !name.is_empty()).then(|| (name, summary(candidate)))
            })
            .collect()
    };
    if let Some((_, actions)) = FIRST_ACTIONS.iter().find(|(group, _)| *group == path) {
        rows.sort_by_key(|(name, _)| {
            actions
                .iter()
                .position(|action| action == name)
                .unwrap_or(actions.len())
        });
    }
    if rows.is_empty() {
        return;
    }
    output.push_str("\nCommands\n");
    help_rows(output, &rows);
    let prefix = if path.is_empty() || path == "helpers" {
        String::new()
    } else {
        format!(" {path}")
    };
    writeln!(output, "\n{}", COMMAND_HELP.replace("{path}", &prefix)).unwrap();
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
        let mut usage = format!("safeyolo {}", self.path);
        for part in [self.args, self.trailing] {
            if !part.is_empty() {
                write!(usage, " {part}").unwrap();
            }
        }
        usage
    }

    pub fn help(&self) -> String {
        let mut output = String::new();
        help_paragraph(&mut output, self.purpose, 0);
        help_usage(&mut output, &self.usage());
        for form in self.alternatives {
            let syntax = format!("safeyolo {} {form}", self.path);
            output.push_str("  ");
            help_paragraph(&mut output, syntax.trim_end(), 2);
        }
        if !self.aliases.is_empty() {
            writeln!(output, "\nAlso accepts {}.", self.aliases.join(", ")).unwrap();
        }
        command_rows(&mut output, self.path);
        output.push_str("\nOptions\n");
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
                description.push_str(" Required.");
            }
            if option.repeatable {
                description.push_str(" Repeatable.");
            }
            rows.push((label, description));
        }
        rows.push(("-h, --help".to_owned(), FLAG_HELP.to_owned()));
        help_rows(&mut output, &rows);
        for group in self.one_of {
            writeln!(output, "  Choose exactly one of {}.", group.join(", ")).unwrap();
        }
        for group in self.conflicts {
            writeln!(output, "  Choose at most one of {}.", group.join(", ")).unwrap();
        }
        for pair in self.requires {
            writeln!(output, "  {} requires {}.", pair[0], pair[1]).unwrap();
        }
        if let Some(effects) = self.effects {
            output.push_str("\nDetails\n");
            for (index, paragraph) in effects.split("\n\n").enumerate() {
                if index > 0 {
                    output.push('\n');
                }
                help_paragraph(&mut output, paragraph, 0);
            }
        }
        writeln!(output, "\nExample\n  safeyolo {}", self.example).unwrap();
        output
    }

    /// Check the operator-owned part of argv. Path and payload operands keep their OS bytes.
    pub fn parse(
        &self,
        args: &[std::ffi::OsString],
        json: bool,
    ) -> Result<(Vec<std::ffi::OsString>, bool), UsageError> {
        self.parse_options(args, json, false)
    }

    /// Help validates supplied operands without requiring a complete invocation.
    pub fn validate_help_operands(&self, args: &[std::ffi::OsString]) -> Result<(), UsageError> {
        self.parse_options(args, false, true).map(|_| ())
    }

    fn parse_options(
        &self,
        args: &[std::ffi::OsString],
        mut json: bool,
        help: bool,
    ) -> Result<(Vec<std::ffi::OsString>, bool), UsageError> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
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
        if help {
            return if positional <= self.positionals.1 {
                Ok((parsed, json))
            } else {
                Err(error(format!("Too many operands for {}.", self.path)))
            };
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
    help_for_path(&args.join(" "))
}

pub fn help_for_path(path: &str) -> Option<String> {
    if let Some(command) = exact_command(path) {
        return Some(command.help());
    }
    if !is_help_group(path) {
        return None;
    }
    let mut output = String::new();
    if path.is_empty() {
        help_paragraph(&mut output, ROOT_PURPOSE, 0);
        help_usage(&mut output, ROOT_USAGE);
        output.push_str("\nStart here\n");
        let rows: Vec<_> = START_HERE
            .iter()
            .map(|&name| (name, summary(name)))
            .collect();
        help_rows(&mut output, &rows);
    } else if path == "helpers" {
        writeln!(output, "{}", summary(path)).unwrap();
    } else {
        help_paragraph(&mut output, summary(path), 0);
        help_usage(&mut output, &GROUP_USAGE.replace("{path}", path));
    }
    command_rows(&mut output, path);
    if path.is_empty() {
        output.push_str("\nGlobal options\n");
        help_rows(&mut output, GLOBAL_OPTIONS);
        output.push_str("\nDetails\n");
        help_paragraph(&mut output, GLOBAL_DETAILS, 0);
    }
    Some(output)
}

pub fn reference() -> String {
    fn escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }
    fn anchor(path: &str) -> String {
        if path.is_empty() {
            "overview".into()
        } else {
            path.replace(' ', "-")
        }
    }
    let paths = public_paths();
    let mut html = String::from(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <style>pre{white-space:pre-wrap;overflow-wrap:anywhere}</style>\
         <title>SafeYOLO CLI reference</title><h1>SafeYOLO CLI reference</h1><nav aria-label=\"Commands\"><ul>",
    );
    for &path in paths {
        let label = if path.is_empty() { "Overview" } else { path };
        write!(
            html,
            "<li><a href=\"#{}\">{}</a></li>",
            anchor(path),
            escape(label)
        )
        .unwrap();
    }
    html.push_str("</ul></nav>");
    for &path in paths {
        let label = if path.is_empty() { "Overview" } else { path };
        write!(
            html,
            "<section id=\"{}\"><h2>{}</h2><pre>{}</pre></section>",
            anchor(path),
            escape(label),
            escape(&help_for_path(path).expect("public help path"))
        )
        .unwrap();
    }
    html.push_str("</html>\n");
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
