use safeyolo_operator_cli::terminal_input::read_line;
use std::{
    fs::File,
    io::Write,
    os::fd::{AsRawFd, FromRawFd},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn first_use_return_input_child() {
    if std::env::var_os("SAFEYOLO_TEST_RETURN_INPUT").is_none() {
        return;
    }
    let mut answer = String::new();
    read_line(&mut answer).unwrap();
    assert_eq!(answer, "yes\n");
    let mut restored = std::mem::MaybeUninit::<libc::termios>::uninit();
    assert_eq!(unsafe { libc::tcgetattr(0, restored.as_mut_ptr()) }, 0);
    let restored = unsafe { restored.assume_init() };
    assert_eq!(restored.c_iflag & libc::ICRNL, 0);
    assert_eq!(restored.c_lflag & libc::ECHO, 0);
}

#[test]
fn first_use_return_works_without_cr_translation_and_restores_secret_input_mode() {
    let (mut master, mut slave) = (-1, -1);
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    let mut master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    let mut mode = std::mem::MaybeUninit::<libc::termios>::uninit();
    assert_eq!(
        unsafe { libc::tcgetattr(master.as_raw_fd(), mode.as_mut_ptr()) },
        0
    );
    let mut mode = unsafe { mode.assume_init() };
    mode.c_iflag &= !libc::ICRNL;
    mode.c_lflag &= !libc::ECHO;
    assert_eq!(
        unsafe { libc::tcsetattr(master.as_raw_fd(), libc::TCSANOW, &mode) },
        0
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "first_use_return_input_child", "--nocapture"])
        .env("SAFEYOLO_TEST_RETURN_INPUT", "1")
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert_eq!(unsafe { libc::tcgetattr(master.as_raw_fd(), &mut mode) }, 0);
        if mode.c_lflag & libc::ICANON == 0 {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!(
                "child {} did not enable Return input (termios flags {})",
                child.id(),
                mode.c_lflag
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    master.write_all(b"yes\r").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
