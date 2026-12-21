//! Resolve operator help before instance discovery or execution.

use safeyolo_operator_cli::cli_spec::{self, UsageError};
use std::ffi::OsString;

pub fn show(arguments: &[OsString]) -> Result<bool, UsageError> {
    if matches!(arguments, [command, help] if command == "logs" && help == "help") {
        return show(&["logs".into(), "--help".into()]);
    }
    let before_forwarding = arguments
        .iter()
        .take_while(|word| *word != "--")
        .map(|word| word.to_string_lossy())
        .collect::<Vec<_>>();
    let prefix = before_forwarding.first().is_some_and(|word| word == "help");
    let explicit = prefix
        || before_forwarding
            .iter()
            .any(|word| matches!(word.as_ref(), "--help" | "-h"));
    let indices: Vec<_> = before_forwarding
        .iter()
        .enumerate()
        .skip(usize::from(prefix))
        .filter_map(|(index, word)| {
            (!matches!(word.as_ref(), "--help" | "-h" | "--json")).then_some(index)
        })
        .collect();
    let words: Vec<_> = indices
        .iter()
        .map(|&index| before_forwarding[index].as_ref())
        .collect();
    let path = words.join(" ");

    if !explicit && (before_forwarding.len() != arguments.len() || !cli_spec::is_help_group(&path))
    {
        return Ok(false);
    }
    if let Some(page) = cli_spec::help_for_path(&path) {
        print!("{page}");
        return Ok(true);
    }
    if let Some((command, length)) = cli_spec::resolve(&words) {
        let operands: Vec<_> = indices[length..]
            .iter()
            .map(|&index| arguments[index].clone())
            .collect();
        command.validate_help_operands(&operands)?;
        print!("{}", command.help());
        return Ok(true);
    }
    Err(UsageError(usage_error(&words)))
}

pub fn usage_error(arguments: &[&str]) -> String {
    let path = (0..arguments.len())
        .rev()
        .map(|length| arguments[..length].join(" "))
        .find(|path| cli_spec::is_help_path(path))
        .unwrap_or_default();
    let help_path = if path.is_empty() {
        path
    } else {
        format!(" {path}")
    };
    cli_spec::template("errors", "unknown_command", &[("help_path", &help_path)])
}
