//! Exercise the separately installed entry points with an isolated instance.
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn fallback_selects_the_same_instance_while_main_cannot_start() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let main = bin.join("safeyolo");
    let direct = bin.join("safeyolo-troubleshoot");
    fs::copy(env!("CARGO_BIN_EXE_safeyolo"), &main).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_safeyolo-troubleshoot"), &direct).unwrap();
    let cli = |exe: &std::path::Path| {
        let mut cmd = Command::new(exe);
        for var in [
            "SAFEYOLO_CONFIG_DIR",
            "SAFEYOLO_NATIVE_CONFIG_PATH",
            "SAFEYOLO_HOME",
        ] {
            cmd.env_remove(var);
        }
        cmd
    };
    assert!(
        cli(&main)
            .arg("--instance-dir")
            .arg(root.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    // A configured, stopped guest proves both paths reach the real run check.
    let policy = root.path().join("policy.toml");
    let mut source = fs::read_to_string(&policy).unwrap();
    source.push_str("\n[agents.adviser]\nagent_id = 'ag-44444444444444444444444444444444'\n");
    fs::write(policy, source).unwrap();
    let normal = cli(&main)
        .args(["troubleshoot", "adviser"])
        .output()
        .unwrap();
    assert!(!normal.status.success());
    let expected = String::from_utf8(normal.stderr).unwrap();
    assert!(
        expected.contains("Cannot verify a running sandbox for adviser"),
        "{expected}"
    );
    assert!(
        expected.contains(root.path().to_str().unwrap()),
        "{expected}"
    );
    fs::set_permissions(&main, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        cli(&main).arg("--help").output().unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let fallback = cli(&direct).arg("adviser").output().unwrap();
    assert_eq!(fallback.status.code(), normal.status.code());
    assert_eq!(fallback.stderr, expected.as_bytes());
}
