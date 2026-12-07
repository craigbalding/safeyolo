#![cfg(windows)]

use safeyolo_operator_cli::terminal_input::{read_line, read_secret_line};
use std::{
    fs::File,
    io::{self, Write},
    os::windows::{io::AsRawHandle, process::CommandExt},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use windows_sys::Win32::System::{Console::*, Threading::DETACHED_PROCESS};

#[test]
fn windows_console_child() {
    let Ok(scenario) = std::env::var("SAFEYOLO_TEST_WINDOWS_INPUT") else {
        return;
    };
    if scenario == "redirected" {
        let mut answer = String::new();
        assert_eq!(read_line(&mut answer, || Ok(())).unwrap(), 11);
        assert_eq!(answer, "redirected\n");
        return;
    }
    let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    assert_ne!(unsafe { AllocConsole() }, 0);
    // Keep the parent's real observation pipes after allocating our console.
    assert_ne!(unsafe { SetStdHandle(STD_OUTPUT_HANDLE, stdout) }, 0);
    assert_ne!(unsafe { SetStdHandle(STD_ERROR_HANDLE, stderr) }, 0);
    let input = File::options()
        .read(true)
        .write(true)
        .open("CONIN$")
        .unwrap();
    let handle = input.as_raw_handle();
    assert_ne!(unsafe { SetStdHandle(STD_INPUT_HANDLE, handle) }, 0);
    let original = ENABLE_LINE_INPUT
        | ENABLE_PROCESSED_INPUT
        | if scenario == "echo" || scenario.starts_with("secret") {
            ENABLE_ECHO_INPUT
        } else {
            0
        };
    assert_ne!(unsafe { SetConsoleMode(handle, original) }, 0);
    let mut answer = String::new();
    let prompt = || {
        let mut mode = 0;
        assert_ne!(unsafe { GetConsoleMode(handle, &mut mode) }, 0);
        assert_eq!(
            mode & (ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_ECHO_INPUT),
            0
        );
        if matches!(scenario.as_str(), "prompt-error" | "secret-error") {
            return Err(io::Error::other("prompt refused"));
        }
        let text = match scenario.as_str() {
            "return" | "echo" | "secret" => "yesλ🦀\u{8}!\r",
            "interrupt" | "secret-interrupt" => "\u{3}",
            "eof" => "\u{4}",
            _ => panic!("unknown console input"),
        };
        let records = text
            .encode_utf16()
            .map(|unit| INPUT_RECORD {
                EventType: KEY_EVENT as u16,
                Event: INPUT_RECORD_0 {
                    KeyEvent: KEY_EVENT_RECORD {
                        bKeyDown: 1,
                        wRepeatCount: 1,
                        uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
                        ..Default::default()
                    },
                },
            })
            .collect::<Vec<_>>();
        let mut written = 0;
        assert_ne!(
            unsafe {
                WriteConsoleInputW(handle, records.as_ptr(), records.len() as u32, &mut written)
            },
            0
        );
        assert_eq!(written as usize, records.len());
        Ok(())
    };
    let result = if scenario.starts_with("secret") {
        read_secret_line(&mut answer, prompt)
    } else {
        read_line(&mut answer, prompt)
    };
    match scenario.as_str() {
        "return" | "echo" | "secret" => {
            assert_eq!(result.unwrap(), "yesλ!\n".len());
            assert_eq!(answer, "yesλ!\n");
        }
        "interrupt" | "secret-interrupt" => {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted)
        }
        "eof" => assert_eq!(result.unwrap(), 0),
        "prompt-error" | "secret-error" => {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other)
        }
        _ => unreachable!(),
    }
    let mut restored = 0;
    assert_ne!(unsafe { GetConsoleMode(handle, &mut restored) }, 0);
    assert_eq!(restored, original);
    eprintln!("native console observation complete");
}

#[test]
fn native_console_return_cancellation_eof_and_restore() {
    for scenario in [
        "return",
        "echo",
        "secret",
        "secret-interrupt",
        "secret-error",
        "interrupt",
        "eof",
        "prompt-error",
        "redirected",
    ] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "windows_console_child", "--nocapture"])
            .env("SAFEYOLO_TEST_WINDOWS_INPUT", scenario)
            .creation_flags(DETACHED_PROCESS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if scenario == "redirected" {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"redirected\n")
                .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{scenario}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let observed = String::from_utf8_lossy(&output.stderr);
        if scenario != "redirected" {
            assert!(observed.contains("native console observation complete"));
        }
        assert_eq!(observed.contains("yesλ"), scenario == "echo");
    }
}
