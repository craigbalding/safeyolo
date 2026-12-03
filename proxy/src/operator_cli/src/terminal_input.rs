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
/// Display the prompt only after cancellation and line input are ready.
pub fn read_line(
    answer: &mut String,
    show_prompt: impl FnOnce() -> io::Result<()>,
) -> io::Result<usize> {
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
        show_prompt()?;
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
    show_prompt()?;
    io::stdin().read_line(answer)
}

pub fn prompt(prompt: &str) -> io::Result<Option<String>> {
    let mut answer = String::new();
    Ok((read_line(&mut answer, || {
        eprint!("{prompt}");
        io::stderr().flush()
    })? != 0)
        .then(|| answer.trim().to_owned()))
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
