//! Line input for operator prompts, including terminals left in raw mode.

use std::{
    io::{self, IsTerminal, Write},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug)]
pub struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Input cancelled.")
    }
}
impl std::error::Error for Cancelled {}

struct Restore(libc::termios);

impl Drop for Restore {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) };
    }
}

/// Accept the terminal's Return key and restore the caller's input settings.
/// Echo is left to the caller so secret prompts can use the same reader.
pub fn read_line(answer: &mut String) -> io::Result<usize> {
    if io::stdin().is_terminal() {
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let original = unsafe { original.assume_init() };
        let mut line = original;
        line.c_iflag &= !(libc::ICRNL | libc::IGNCR | libc::INLCR);
        // Read cancellation ourselves, so every owner can report retained state
        // and restore hidden input before returning exit 130. No signal handler
        // is installed over Tokio's process-wide handlers.
        line.c_lflag &= !(libc::ICANON | libc::ISIG | libc::ECHO);
        line.c_cc[libc::VMIN] = 1;
        line.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &line) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let _restore = Restore(original);
        let echo = original.c_lflag & libc::ECHO != 0;
        static SKIP_LF: AtomicBool = AtomicBool::new(false);
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        loop {
            let mut byte = 0u8;
            let read = unsafe { libc::read(libc::STDIN_FILENO, (&mut byte as *mut u8).cast(), 1) };
            if read < 0 {
                return Err(io::Error::last_os_error());
            }
            if read == 0 {
                return Ok(0);
            }
            if SKIP_LF.swap(false, Ordering::Relaxed) && byte == b'\n' {
                continue;
            }
            match byte {
                3 => {
                    if echo {
                        eprintln!("^C");
                    }
                    return Err(io::ErrorKind::Interrupted.into());
                }
                4 => {
                    if echo {
                        eprintln!();
                    }
                    return Ok(0);
                }
                b'\r' | b'\n' => {
                    SKIP_LF.store(byte == b'\r', Ordering::Relaxed);
                    if echo {
                        eprintln!();
                    }
                    answer.push_str(
                        std::str::from_utf8(&bytes)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
                    );
                    answer.push('\n');
                    return Ok(bytes.len() + 1);
                }
                8 | 127 => {
                    if let Some(last) = bytes.pop() {
                        if last & 0xc0 == 0x80 {
                            while bytes.last().is_some_and(|byte| byte & 0xc0 == 0x80) {
                                bytes.pop();
                            }
                            bytes.pop();
                        }
                        if echo {
                            eprint!("\u{8} \u{8}");
                        }
                    }
                }
                _ => {
                    bytes.push(byte);
                    if echo {
                        io::stderr().write_all(&[byte])?;
                        io::stderr().flush()?;
                    }
                }
            }
        }
    }
    io::stdin().read_line(answer)
}

pub fn prompt(prompt: &str) -> io::Result<Option<String>> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut answer = String::new();
    Ok((read_line(&mut answer)? != 0).then(|| answer.trim().to_owned()))
}

/// Interpret displayed keys only. Secret input never uses this function.
pub fn choice(
    prompt_text: &str,
    keys: &[&str],
    default: Option<&str>,
    invalid: &str,
) -> io::Result<Option<String>> {
    loop {
        let Some(answer) = prompt(prompt_text)? else {
            return Ok(None);
        };
        let mut answer = answer.to_ascii_lowercase();
        if answer == "q" {
            return Ok(None);
        }
        if answer.is_empty()
            && let Some(default) = default
        {
            answer = default.into();
        }
        if answer == "q" {
            return Ok(None);
        }
        if keys.contains(&answer.as_str()) {
            return Ok(Some(answer));
        }
        eprintln!("{invalid}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::File,
        io::Write,
        os::fd::FromRawFd,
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
            .args([
                "--exact",
                "terminal_input::tests::first_use_return_input_child",
                "--nocapture",
            ])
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
                panic!("child did not enable Return input");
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
    use std::os::fd::AsRawFd;
}
