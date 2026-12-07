#![cfg(unix)]

use safeyolo_operator_cli::terminal_input::{read_line, read_secret_line};
use std::{
    fs::File,
    io::{self, Write},
    os::fd::{AsRawFd, FromRawFd},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn line_input_child() {
    let Ok(input) = std::env::var("SAFEYOLO_TEST_RETURN_INPUT") else {
        return;
    };
    let mut answer = String::new();
    let prompt = || {
        let mut ready = std::mem::MaybeUninit::<libc::termios>::uninit();
        assert_eq!(unsafe { libc::tcgetattr(0, ready.as_mut_ptr()) }, 0);
        let ready = unsafe { ready.assume_init() };
        // A displayed prompt must already accept Ctrl-C as input, rather than
        // let the terminal discard it as a signal before the reader starts.
        assert_eq!(ready.c_lflag & (libc::ISIG | libc::ICANON | libc::ECHO), 0);
        Ok(())
    };
    let result = if input == "secret" {
        read_secret_line(&mut answer, prompt)
    } else {
        read_line(&mut answer, prompt)
    };
    match input.as_str() {
        "return" | "secret" => {
            assert_eq!(result.unwrap(), 4);
            assert_eq!(answer, "yes\n");
        }
        "interrupt" => {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert!(answer.is_empty());
        }
        "eof" => {
            assert_eq!(result.unwrap(), 0);
            assert!(answer.is_empty());
        }
        _ => panic!("unknown terminal fixture input"),
    }
    let mut restored = std::mem::MaybeUninit::<libc::termios>::uninit();
    assert_eq!(unsafe { libc::tcgetattr(0, restored.as_mut_ptr()) }, 0);
    let restored = unsafe { restored.assume_init() };
    assert_eq!(restored.c_iflag & libc::ICRNL, 0);
    assert_eq!(
        restored.c_lflag & libc::ECHO,
        if input == "secret" { libc::ECHO } else { 0 }
    );
    assert_eq!(restored.c_lflag & libc::ISIG, libc::ISIG);
    assert_eq!(restored.c_lflag & libc::ICANON, libc::ICANON);
}

#[test]
fn line_input_is_ready_before_prompt_and_restores_secret_input_mode() {
    for (input, bytes) in [
        ("return", &b"yes\r"[..]),
        ("secret", &b"yes\r"[..]),
        ("interrupt", &b"\x03"[..]),
        ("eof", &b"\x04"[..]),
    ] {
        check_line_input(input, bytes);
    }
}

fn check_line_input(input: &str, bytes: &[u8]) {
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
    if input == "secret" {
        mode.c_lflag |= libc::ECHO;
    }
    assert_eq!(
        unsafe { libc::tcsetattr(master.as_raw_fd(), libc::TCSANOW, &mode) },
        0
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "line_input_child", "--nocapture"])
        .env("SAFEYOLO_TEST_RETURN_INPUT", input)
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
    master.write_all(bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    if input == "secret" {
        assert!(!String::from_utf8_lossy(&output.stderr).contains("yes"));
    }
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
