//! Host-observed process births and cancellation through a pinned kernel handle.
//! An inaccessible process is unavailable, never evidence that its PID is dead.

use super::security::Handle;
use std::{io, mem::zeroed, time::Duration};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::*,
};

pub struct HostProcess {
    handle: Handle,
    pid: u32,
}

impl HostProcess {
    fn with_access(pid: u32, access: u32) -> io::Result<Self> {
        // SAFETY: OpenProcess returns a process-wide kernel handle, uniquely
        // owned by Handle. It remains bound to this process across PID reuse.
        let handle = unsafe {
            OpenProcess(
                access | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            handle: Handle(handle),
            pid,
        })
    }

    pub fn open(pid: u32) -> io::Result<Self> {
        Self::with_access(pid, 0)
    }
    pub fn open_for_termination(pid: u32) -> io::Result<Self> {
        Self::with_access(pid, PROCESS_TERMINATE)
    }

    pub fn token(&self) -> io::Result<String> {
        let (created, _, _) = times(self.handle.0)?;
        Ok(format!(
            "windows:{}:{}:{}",
            self.pid, created.dwHighDateTime, created.dwLowDateTime
        ))
    }

    pub fn has_exited(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.handle.0, 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn executable(&self) -> io::Result<std::path::PathBuf> {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt};
        let mut path = vec![0u16; 32768];
        let mut length = path.len() as u32;
        if unsafe { QueryFullProcessImageNameW(self.handle.0, 0, path.as_mut_ptr(), &mut length) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(OsString::from_wide(&path[..length as usize]).into())
    }

    /// CIM supplies the command line; the pinned live process brackets that
    /// lookup so a recycled PID cannot supply another process's arguments.
    pub fn arguments(&self) -> io::Result<Vec<std::ffi::OsString>> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use std::{
            io::Read,
            process::{Command, Stdio},
            time::Instant,
        };
        if self.has_exited()? {
            return Err(io::Error::other("process exited before argument lookup"));
        }
        let powershell = std::path::PathBuf::from(
            std::env::var_os("SystemRoot")
                .ok_or_else(|| io::Error::other("SystemRoot is missing"))?,
        )
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let mut child = Command::new(powershell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &format!("$ErrorActionPreference='Stop'; $p=Get-CimInstance Win32_Process -Filter 'ProcessId = {}'; if ($null -eq $p.CommandLine) {{ exit 1 }}; $bytes=[byte[]]::new($p.CommandLine.Length * 2); [Buffer]::BlockCopy($p.CommandLine.ToCharArray(),0,$bytes,0,$bytes.Length); [Console]::Write([Convert]::ToBase64String($bytes))", self.pid)])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("argument lookup stdout missing"))?;
        let reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            // The Windows command-line limit is 32767 UTF-16 code units;
            // its base64-encoded bytes fit below one MiB.
            stdout
                .take(1024 * 1024)
                .read_to_end(&mut bytes)
                .map(|_| bytes)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = (|| {
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "process argument lookup timed out",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })();
        if status.is_err() {
            child.kill()?;
            child.wait()?;
        }
        let output = reader
            .join()
            .map_err(|_| io::Error::other("argument reader failed"))??;
        if !status?.success() || self.has_exited()? {
            return Err(io::Error::other("live process arguments are unavailable"));
        }
        let bytes = STANDARD.decode(&output).map_err(io::Error::other)?;
        if bytes.len() % 2 != 0 {
            return Err(io::Error::other(
                "argument lookup returned incomplete UTF-16",
            ));
        }
        // Copy the original UTF-16 units, including unpaired surrogates, into
        // the native parser. A UTF-8 conversion would change valid OsStrings.
        let command: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .chain([0])
            .collect();
        parse_command_line(&command)
    }

    /// Validate the saved birth on the handle that will receive termination.
    /// This terminates one process; descendants need their existing Job owner.
    pub fn terminate(&self, expected: &str) -> io::Result<()> {
        if self.token()? != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "host process birth changed; cancellation refused",
            ));
        }
        if unsafe { TerminateProcess(self.handle.0, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn parse_command_line(command: &[u16]) -> io::Result<Vec<std::ffi::OsString>> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
    if command.last() != Some(&0) || command[..command.len() - 1].contains(&0) {
        return Err(io::Error::other(
            "argument lookup returned an invalid command line",
        ));
    }
    let mut count = 0;
    let arguments = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
    if arguments.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _allocation = super::security::Local(arguments.cast());
    // The native parser owns count NUL-terminated UTF-16 strings until
    // LocalFree. Copy every complete argument before releasing that block.
    Ok((0..count as usize)
        .map(|index| {
            let argument = unsafe { *arguments.add(index) };
            let mut length = 0;
            while unsafe { *argument.add(length) } != 0 {
                length += 1;
            }
            OsString::from_wide(unsafe { std::slice::from_raw_parts(argument, length) })
        })
        .collect())
}

fn times(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<(FILETIME, FILETIME, FILETIME)> {
    let (mut created, mut exited, mut kernel, mut user) =
        unsafe { (zeroed(), zeroed(), zeroed(), zeroed()) };
    if unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((created, kernel, user))
}

pub fn process_cpu() -> io::Result<Duration> {
    let (_, kernel, user) = times(unsafe { GetCurrentProcess() })?;
    let ticks =
        |value: FILETIME| (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime);
    // FILETIME CPU accounting uses 100 ns units. Add durations without a
    // nanosecond multiplication that could overflow after a long-lived run.
    let duration =
        |ticks: u64| Duration::new(ticks / 10_000_000, (ticks % 10_000_000) as u32 * 100);
    Ok(duration(ticks(kernel)) + duration(ticks(user)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn command_line_preserves_quoted_arguments_and_unpaired_utf16() {
        use std::os::windows::ffi::OsStrExt;
        let command: Vec<u16> = "program.exe \"two words\" \""
            .encode_utf16()
            .chain([0xd800, b'"' as u16, 0])
            .collect();
        let arguments = parse_command_line(&command).unwrap();
        assert_eq!(arguments[1], "two words");
        assert_eq!(arguments[2].encode_wide().collect::<Vec<_>>(), [0xd800]);
    }

    #[test]
    fn process_birth_pins_cancellation_and_exit_observation() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows::host_process::tests::wait_for_controller",
                "--nocapture",
            ])
            .env("SAFEYOLO_WINDOWS_PROCESS_PROBE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let process = HostProcess::open_for_termination(child.id()).unwrap();
        let token = process.token().unwrap();
        assert_eq!(
            token,
            HostProcess::open(child.id()).unwrap().token().unwrap()
        );
        assert!(!process.has_exited().unwrap());
        assert_eq!(
            process.executable().unwrap().canonicalize().unwrap(),
            std::env::current_exe().unwrap().canonicalize().unwrap()
        );
        let arguments = process.arguments().unwrap();
        assert_eq!(arguments[1], "--exact");
        assert_eq!(
            arguments[2],
            "windows::host_process::tests::wait_for_controller"
        );
        assert_eq!(
            process.terminate("stale birth").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!process.has_exited().unwrap());
        process.terminate(&token).unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(process.has_exited().unwrap());
        assert!(process_cpu().is_ok());
    }

    #[test]
    fn wait_for_controller() {
        if std::env::var_os("SAFEYOLO_WINDOWS_PROCESS_PROBE").is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
    }
}
