use safeyolo_operator_cli::cli_spec;
use std::ffi::OsString;

#[test]
fn retained_incident_reads_preserve_selection_and_bounded_export() {
    let words = [
        "agent",
        "diagnostics",
        "incident",
        "work",
        "previous",
        "console",
    ];
    let (command, prefix) = cli_spec::resolve(&words).unwrap();
    assert_eq!(command.path, "agent diagnostics incident");
    let args: Vec<OsString> = words[prefix..]
        .iter()
        .copied()
        .chain([
            "--offset",
            "32",
            "--length",
            "4096",
            "--output",
            "saved evidence/console",
            "--json",
        ])
        .map(OsString::from)
        .collect();
    let (parsed, json) = command.parse(&args, false).unwrap();
    assert!(json);
    assert_eq!(parsed, args[..args.len() - 1]);
    assert!(command.parse(&[OsString::from("work")], false).is_err());
    assert!(command.parse(&args[..args.len() - 2], false).is_err());

    let (list, prefix) = cli_spec::resolve(&["agent", "diagnostics", "incidents", "work"]).unwrap();
    assert_eq!(prefix, 3);
    assert!(
        list.parse(&[OsString::from("work"), OsString::from("extra")], false)
            .is_err()
    );
}
