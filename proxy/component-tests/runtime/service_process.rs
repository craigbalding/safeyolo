use super::*;

#[test]
fn macos_reaped_child_is_absent_after_zombie_observation() {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("0")
        .spawn()
        .unwrap();
    let pid = child.id() as i32;
    let initially_absent = crate::host_runs::process_is_absent(pid);
    let zombie_observed = std::cell::Cell::new(false);
    let exited = macos_process_has_exited(
        pid,
        |observed_pid| {
            assert_eq!(observed_pid, pid);
            assert!(child.wait().unwrap().success());
            zombie_observed.set(true);
            false
        },
        |observed_pid| {
            assert!(zombie_observed.get());
            crate::host_runs::process_is_absent(observed_pid)
        },
    );
    assert!(!initially_absent);
    assert!(exited);
}

#[test]
fn macos_live_process_or_failed_inspection_does_not_establish_exit() {
    let pid = std::process::id() as i32;
    assert!(!macos_process_has_exited(
        pid,
        |_| false,
        crate::host_runs::process_is_absent,
    ));
}

#[test]
fn macos_zombie_does_not_need_another_absence_observation() {
    assert!(macos_process_has_exited(
        std::process::id() as i32,
        |_| true,
        |_| panic!("a positive zombie observation already establishes exit"),
    ));
}
