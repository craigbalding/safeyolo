use safeyolo_operator_cli::cli_spec;
use std::ffi::OsString;

#[test]
fn inline_and_separate_operands_preserve_native_os_units() {
    #[cfg(unix)]
    let value = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(b"project=\xff".to_vec())
    };
    #[cfg(windows)]
    let value = {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[b'p' as u16, b'=' as u16, 0xd800])
    };
    let command = cli_spec::find(&["agent", "launch"]).unwrap();
    let mut inline = OsString::from("--project=");
    inline.push(&value);
    let (parsed, json) = command.parse(&[inline], false).unwrap();
    assert!(!json);
    assert_eq!(parsed, [OsString::from("--project"), value.clone()]);
    let (parsed, _) = command
        .parse(&["--project".into(), value.clone()], false)
        .unwrap();
    assert_eq!(parsed, [OsString::from("--project"), value]);
}
