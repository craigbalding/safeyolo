use std::{ffi::OsStr, process::Command};
pub fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}
fn quote(argument: &OsStr) -> String {
    if let Some(text) = argument.to_str()
        && !text.chars().any(char::is_control)
    {
        return shell_quote(text);
    }
    // Bash byte escapes preserve non-UTF-8 paths and keep terminal controls
    // visible. This text is for disclosure only; execution always uses Command.
    let bytes = argument
        .as_encoded_bytes()
        .iter()
        .map(|byte| format!("\\x{byte:02x}"))
        .collect::<String>();
    format!("$'{bytes}'")
}

pub fn display_command(command: &Command) -> String {
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ")
}
