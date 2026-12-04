//! Resolve operator help before instance discovery or execution.

use safeyolo_proxy::cli_spec::{self, UsageError};
use std::ffi::OsString;

pub fn show(arguments: &[OsString]) -> Result<bool, UsageError> {
    let mut words: Vec<_> = arguments
        .iter()
        .take_while(|word| *word != "--")
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    let prefix = words.first().is_some_and(|word| word == "help");
    if prefix {
        words.remove(0);
    }
    let explicit = prefix
        || words
            .iter()
            .any(|word| matches!(word.as_str(), "--help" | "-h"));
    words.retain(|word| !matches!(word.as_str(), "--help" | "-h" | "--json"));
    let path = words.join(" ");
    let pages = cli_spec::output("help");
    if !explicit && !(words.is_empty() || cli_spec::BARE_GROUPS.contains(&path.as_str())) {
        return Ok(false);
    }
    let key = if explicit {
        format!("{path} --help").trim_start().to_owned()
    } else {
        path.clone()
    };
    if let Some(page) = pages[&key].as_str().or_else(|| pages[&path].as_str()) {
        print!("{page}");
        return Ok(true);
    }
    if let Some(command) = cli_spec::find(&words).filter(|c| !prefix || c.matches_path(&path)) {
        print!("{}", command.help());
        return Ok(true);
    }
    if let Some(page) = pages[format!("{path} --help")].as_str() {
        print!("{page}");
        return Ok(true);
    }
    Err(UsageError(usage_error(&words)))
}

pub fn usage_error(arguments: &[String]) -> String {
    let family = arguments.first().map_or("CLI", String::as_str);
    if let Some(command) = cli_spec::find(arguments) {
        cli_spec::template(
            "errors",
            "incomplete",
            &[
                ("family", family),
                ("usage", &format!("Usage: {}", command.usage())),
                ("path", command.path),
            ],
        )
    } else {
        cli_spec::template("errors", "unknown_command", &[("family", family)])
    }
}
