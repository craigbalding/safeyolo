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
