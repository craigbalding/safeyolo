#![cfg(windows)]

use safeyolo_audit_log::host_state_lock;
use std::{fs, io, process::Command};

#[test]
fn native_lock_contention_release_and_hard_link_refusal() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("state.lock");
    let first = host_state_lock(&path, false).unwrap();
    assert_eq!(
        host_state_lock(&path, true).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    safeyolo_host_executor::windows::close_file(first).unwrap();
    let next = host_state_lock(&path, true).unwrap();
    drop(next);
    fs::hard_link(&path, root.path().join("alias.lock")).unwrap();
    assert!(host_state_lock(&path, false).is_err());
}

#[test]
fn native_lock_rejects_a_reparse_point_without_changing_its_target() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target.lock");
    drop(host_state_lock(&target, false).unwrap());
    fs::write(&target, b"retained target").unwrap();
    let alias = root.path().join("alias.lock");
    std::os::windows::fs::symlink_file(&target, &alias).unwrap();
    assert!(host_state_lock(&alias, false).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"retained target");
}

#[test]
fn native_lock_creation_does_not_inherit_public_readers() {
    let root = tempfile::tempdir().unwrap();
    let grant = Command::new("icacls.exe")
        .arg(root.path())
        .args(["/grant", "*S-1-1-0:(OI)(CI)(R)"])
        .output()
        .unwrap();
    assert!(
        grant.status.success(),
        "{}",
        String::from_utf8_lossy(&grant.stderr)
    );
    // Reopening validates the created file's DACL. Inheriting the parent's
    // public reader would make this fail instead of returning a lock.
    drop(host_state_lock(&root.path().join("state.lock"), false).unwrap());
}

#[test]
fn native_lock_rejects_another_accounts_write_access() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("state.lock");
    drop(host_state_lock(&path, false).unwrap());
    let grant = Command::new("icacls.exe")
        .arg(&path)
        .args(["/grant", "*S-1-1-0:(W)"])
        .output()
        .unwrap();
    assert!(
        grant.status.success(),
        "{}",
        String::from_utf8_lossy(&grant.stderr)
    );
    assert!(host_state_lock(&path, false).is_err());
}
