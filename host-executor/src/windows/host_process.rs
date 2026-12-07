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

    /// Query arguments through this pinned process handle. An unavailable
    /// native information class remains an inspection error.
    pub fn arguments(&self) -> io::Result<Vec<std::ffi::OsString>> {
        if self.has_exited()? {
            return Err(io::Error::other("process exited before argument lookup"));
        }
        // ProcessCommandLineInformation (60) returns a local UNICODE_STRING
        // followed by its UTF-16 bytes. The buffer is aligned for that header.
        const CLASS: i32 = 60;
        // UNICODE_STRING lengths are u16 byte counts. Include the complete
        // header and the maximum string plus its terminator in one query.
        let capacity = size_of::<CommandLineString>() + u16::MAX as usize + 1;
        let mut buffer = vec![0usize; capacity.div_ceil(size_of::<usize>())];
        let mut written = 0;
        // The live handle identifies one process even if its PID is reused.
        // Windows writes within this owned, aligned allocation.
        let status = unsafe {
            NtQueryInformationProcess(
                self.handle.0,
                CLASS,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(buffer.as_slice()) as u32,
                &mut written,
            )
        };
        if status < 0 {
            return Err(nt_error(status));
        }
        if self.has_exited()? {
            return Err(io::Error::other("process exited during argument lookup"));
        }
        let mut command = command_line_units(&buffer, written as usize)?;
        if command.is_empty() {
            return Ok(Vec::new());
        }
        command.push(0);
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

    /// Send reload only to this pinned process's console group. The launcher
    /// must have created that group; no console-wide broadcast is used.
    pub fn console_break(&self, expected: &str) -> io::Result<()> {
        if self.token()? != expected || self.has_exited()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "host process birth changed; reload refused",
            ));
        }
        if unsafe {
            windows_sys::Win32::System::Console::GenerateConsoleCtrlEvent(
                windows_sys::Win32::System::Console::CTRL_BREAK_EVENT,
                self.pid,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[repr(C)]
struct CommandLineString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: windows_sys::Win32::Foundation::HANDLE,
        class: i32,
        information: *mut std::ffi::c_void,
        length: u32,
        written: *mut u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

fn nt_error(status: i32) -> io::Error {
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}

fn command_line_units(buffer: &[usize], written: usize) -> io::Result<Vec<u16>> {
    if written < size_of::<CommandLineString>() || written > std::mem::size_of_val(buffer) {
        return Err(io::Error::other("native command-line output is incomplete"));
    }
    // The aligned allocation includes this complete initialized header. Check
    // its pointed-to range before reading any UTF-16 units from the buffer.
    let command = unsafe { &*buffer.as_ptr().cast::<CommandLineString>() };
    let offset = (command.buffer as usize)
        .checked_sub(buffer.as_ptr() as usize)
        .filter(|offset| {
            *offset >= size_of::<CommandLineString>()
                && offset
                    .checked_add(command.length as usize)
                    .is_some_and(|end| end <= written)
        })
        .ok_or_else(|| io::Error::other("native command-line pointer is invalid"))?;
    if command.length % 2 != 0
        || command.length > command.maximum_length
        || command.buffer as usize % align_of::<u16>() != 0
    {
        return Err(io::Error::other("native command-line buffer is invalid"));
    }
    // Preserve unpaired UTF-16 units; conversion through UTF-8 loses OsStrings.
    let units = unsafe { buffer.as_ptr().cast::<u8>().add(offset).cast::<u16>() };
    Ok(unsafe { std::slice::from_raw_parts(units, command.length as usize / 2) }.to_vec())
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
    fn native_command_line_rejects_invalid_pointer_length_and_alignment() {
        let mut buffer = vec![0usize; 16];
        let bytes = std::mem::size_of_val(buffer.as_slice());
        let base = buffer.as_ptr() as usize;
        for (pointer, length, maximum) in [
            (base + bytes, 2, 2),
            (base + size_of::<CommandLineString>(), 3, 4),
            (base + size_of::<CommandLineString>() + 1, 2, 2),
            (base + size_of::<CommandLineString>(), 4, 2),
        ] {
            unsafe {
                buffer
                    .as_mut_ptr()
                    .cast::<CommandLineString>()
                    .write(CommandLineString {
                        length,
                        maximum_length: maximum,
                        buffer: pointer as *const u16,
                    });
            }
            assert!(command_line_units(&buffer, bytes).is_err());
        }
        assert!(command_line_units(&[], 0).is_err());
    }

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
        assert!(process.arguments().is_err());
        assert!(process_cpu().is_ok());
    }

    #[test]
    fn wait_for_controller() {
        if std::env::var_os("SAFEYOLO_WINDOWS_PROCESS_PROBE").is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
    }
}
