//! Display host elevation from the invocation that will actually execute.

#[cfg(test)]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::io::{self, Write};
#[cfg(any(target_os = "linux", test))]
use std::process::Command;

#[cfg(any(target_os = "linux", test))]
pub(crate) use safeyolo_audit_log::display_command as display;

#[cfg(target_os = "linux")]
pub(crate) fn preview(command: &Command, purpose: &str) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "Host command: {}\n  {purpose}", display(command))?;
    stderr.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn preview_round_trips_arguments_without_running_them() {
        let arguments = [
            OsStr::new(""),
            OsStr::new("a 'quote' $(touch forbidden); & *"),
            OsStr::new("line\nnext\u{1b}"),
            OsStr::from_bytes(b"non-utf8-\xff"),
        ];
        let mut command = Command::new("sudo");
        command.args(arguments);
        let printed = display(&command);
        let decoded = Command::new("bash")
            .args(["-c", &format!("set -- {printed}; printf '%s\\0' \"$@\"")])
            .output()
            .unwrap();
        assert!(decoded.status.success());
        let expected = std::iter::once(OsStr::new("sudo"))
            .chain(arguments)
            .flat_map(|argument| argument.as_bytes().iter().copied().chain([0]))
            .collect::<Vec<_>>();
        assert_eq!(decoded.stdout, expected);
        assert!(!printed.contains('\n') && !printed.contains('\u{1b}'));
    }
}
