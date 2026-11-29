//! Per-job launchd coalitions keep daemonised descendants in the same kernel
//! ownership boundary. PID generations bind signals inside the kernel.
use super::*;
use std::{collections::BTreeMap, os::unix::net::UnixStream, process::Command};

#[repr(C)]
#[derive(Clone, Copy)]
struct UniqueInfo {
    uuid: [u8; 16],
    unique: u64,
    parent: u64,
    version: i32,
    original_parent_version: i32,
    reserved: [u64; 2],
}
#[repr(C)]
struct BsdUnique {
    bsd: libc::proc_bsdinfo,
    unique: UniqueInfo,
}

fn unique(pid: u32) -> Result<Option<BsdUnique>, Refusal> {
    let mut info = std::mem::MaybeUninit::<BsdUnique>::zeroed();
    let size = std::mem::size_of::<BsdUnique>() as i32;
    // PROC_PIDT_BSDINFOWITHUNIQID returns both identities under one proc ref.
    let count = unsafe { libc::proc_pidinfo(pid as i32, 18, 0, info.as_mut_ptr().cast(), size) };
    if count == size {
        Ok(Some(unsafe { info.assume_init() }))
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        Ok(None)
    } else {
        Err(unavailable(std::io::Error::last_os_error()))
    }
}

pub(super) fn process_coalition(pid: u32) -> Result<Option<u64>, Refusal> {
    // PROC_PIDCOALITIONINFO: resource, jetsam and three reserved u64 fields.
    let mut ids = [0u64; 5];
    let size = std::mem::size_of_val(&ids) as i32;
    let count = unsafe { libc::proc_pidinfo(pid as i32, 20, 0, ids.as_mut_ptr().cast(), size) };
    if count == size && ids[0] != 0 {
        Ok(Some(ids[0]))
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        Ok(None)
    } else {
        Err(unavailable(std::io::Error::last_os_error()))
    }
}

pub(super) fn peer_token(stream: &UnixStream) -> Result<[u32; 8], Refusal> {
    let mut token = [0u32; 8];
    let mut size = std::mem::size_of_val(&token) as libc::socklen_t;
    // LOCAL_PEERTOKEN binds the identity at connect time. A bare peer PID can
    // be reused if the helper exits before the subsequent libproc reads.
    require(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                0,
                6,
                token.as_mut_ptr().cast(),
                &mut size,
            )
        } == 0
            && size as usize == std::mem::size_of_val(&token)
            && token[5] != 0,
        RefusalCode::Unavailable,
        "launchd helper peer audit token unavailable",
    )?;
    Ok(token)
}

pub(super) fn captured_coalition(token: &[u32; 8]) -> Result<(NativeProcess, u64), Refusal> {
    let pid = token[5];
    let before = unique(pid)?.ok_or_else(|| unavailable("launchd peer has exited"))?;
    require(
        before.unique.version as u32 == token[7]
            && before.bsd.pbi_uid == unsafe { libc::geteuid() },
        RefusalCode::Unavailable,
        "launchd peer execution identity changed",
    )?;
    let id =
        process_coalition(pid)?.ok_or_else(|| unavailable("launchd helper coalition missing"))?;
    let after = unique(pid)?.ok_or_else(|| unavailable("launchd peer has exited"))?;
    require(
        after.unique.unique == before.unique.unique && after.unique.version as u32 == token[7],
        RefusalCode::Unavailable,
        "launchd peer changed during coalition capture",
    )?;
    Ok((process_birth(&after.bsd), id))
}

type Signal = unsafe extern "C" fn(*const u32, i32) -> i32;
type Usage = unsafe extern "C" fn(u64, *mut u64, usize) -> i32;
fn symbols() -> Result<(Signal, Usage), Refusal> {
    let signal =
        unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"proc_signal_with_audittoken".as_ptr()) };
    let usage = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            c"coalition_info_resource_usage".as_ptr(),
        )
    };
    require(
        !signal.is_null() && !usage.is_null(),
        RefusalCode::Unavailable,
        "macOS descendant ownership requires launchd coalitions and proc_signal_with_audittoken (macOS 14.4 or later)",
    )?;
    // Both symbols have the libproc/libcoalition C ABI declared above. Resolve
    // at runtime so a missing facility produces a diagnostic rather than a
    // dynamic-loader failure before the CLI can explain the boundary.
    Ok(unsafe {
        (
            std::mem::transmute::<*mut libc::c_void, Signal>(signal),
            std::mem::transmute::<*mut libc::c_void, Usage>(usage),
        )
    })
}

pub(super) fn validate() -> Result<(), Refusal> {
    symbols().map(|_| ())
}

pub(super) fn active(id: u64) -> Result<u64, Refusal> {
    let (_, usage) = symbols()?;
    // The stable prefix is tasks_started/tasks_exited. The kernel copies only
    // the requested prefix, under its coalition lock. IDs are never reused;
    // reaping requires termination after the last member has left.
    let mut counts = [0u64; 2];
    if unsafe { usage(id, counts.as_mut_ptr(), std::mem::size_of_val(&counts)) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(0);
        }
        return Err(unavailable(error));
    }
    counts[0]
        .checked_sub(counts[1])
        .ok_or_else(|| unavailable("invalid coalition task accounting"))
}

pub(super) struct Member {
    process: NativeProcess,
    version: i32,
}
pub(super) fn members(id: u64) -> Result<Vec<Member>, Refusal> {
    let mut result = Vec::new();
    for pid in processes::account_pids()? {
        let Some(before) = unique(pid)? else { continue };
        if before.bsd.pbi_status == 5 || before.bsd.pbi_uid != unsafe { libc::geteuid() } {
            continue;
        }
        if process_coalition(pid)? != Some(id) {
            continue;
        }
        let Some(after) = unique(pid)? else { continue };
        if before.unique.unique == after.unique.unique
            && before.unique.version == after.unique.version
            && after.bsd.pbi_status != 5
        {
            result.push(Member {
                process: process_birth(&after.bsd),
                version: after.unique.version,
            });
        }
    }
    Ok(result)
}

pub(super) fn memory(id: u64, helper: Option<u32>) -> Result<u64, Refusal> {
    let processes = members(id)?
        .into_iter()
        .map(|member| member.process)
        .filter(|process| Some(process.pid) != helper)
        .collect::<Vec<_>>();
    processes::group_memory(&processes)
}

pub(super) fn signal(id: u64) -> Result<(), Refusal> {
    let (signal, _) = symbols()?;
    for member in members(id)? {
        // audit_token_t's PID and pidversion are checked atomically by XNU.
        // A concurrent exec or PID replacement returns ESRCH; the next pass
        // rediscovers current members. No separate check-then-kill(pid) race.
        let mut token = [0u32; 8];
        token[5] = member.process.pid;
        token[7] = member.version as u32;
        let error = unsafe { signal(token.as_ptr(), libc::SIGKILL) };
        if error != 0 && error != libc::ESRCH {
            return Err(unavailable(std::io::Error::from_raw_os_error(error)));
        }
    }
    Ok(())
}

pub(super) fn stop(id: u64) -> Result<(), Refusal> {
    let deadline = Instant::now() + Duration::from_secs(2);
    while active(id)? != 0 {
        signal(id)?;
        require(
            Instant::now() < deadline,
            RefusalCode::Unavailable,
            "job coalition did not become quiescent; retain its reservation and snapshot",
        )?;
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

pub(super) struct LaunchdJob {
    pub scope: MacCoalition,
    stream: UnixStream,
    status: Vec<u8>,
}
impl LaunchdJob {
    pub fn status(&mut self) -> Result<Option<i32>, Refusal> {
        let mut data = [0u8; 4];
        loop {
            match self.stream.read(&mut data[..4 - self.status.len()]) {
                Ok(0) => break,
                Ok(n) => self.status.extend_from_slice(&data[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(unavailable(e)),
            }
            if self.status.len() == 4 {
                break;
            }
        }
        Ok((self.status.len() == 4)
            .then(|| i32::from_ne_bytes(self.status.as_slice().try_into().unwrap())))
    }
    pub fn new(scope: MacCoalition, stream: UnixStream) -> Result<Self, Refusal> {
        stream.set_nonblocking(true).map_err(unavailable)?;
        Ok(Self {
            scope,
            stream,
            status: Vec::new(),
        })
    }
}

pub(super) fn retire(scope: &MacCoalition, root: &Path, job: &str) -> Result<(), Refusal> {
    require(
        active(scope.id)? == 0,
        RefusalCode::Conflict,
        "cannot retire a live job coalition",
    )?;
    // LaunchOnlyOnce removes the launchd registration when the helper exits.
    // A retained registration is removed only after kernel quiescence.
    let read = Command::new("/bin/launchctl")
        .args(["print", &scope.service])
        .output()
        .map_err(unavailable)?;
    if read.status.success() {
        let result = Command::new("/bin/launchctl")
            .args(["bootout", &scope.service])
            .output()
            .map_err(unavailable)?;
        require(
            result.status.success(),
            RefusalCode::Unavailable,
            "quiescent launchd job could not be removed",
        )?;
    } else {
        // launchctl's documented no-such-process code, not a failed read of
        // the coalition, establishes an absent registration.
        require(
            read.status.code() == Some(3)
                || String::from_utf8_lossy(&read.stderr).contains("Could not find service"),
            RefusalCode::Unavailable,
            "could not inspect the job's launchd registration",
        )?;
    }
    for path in [
        root.join(format!("{job}.launch.plist")),
        root.join(format!("{job}.executable")),
    ] {
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(unavailable(e)),
        }
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
pub(super) struct Launch {
    pub args: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub cwd: String,
    pub listener: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_retired_launchd_handle_does_not_reap_a_reused_direct_child_pid() {
        let mut unrelated = Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        assert_eq!(
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    unrelated.id(),
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOWAIT,
                )
            },
            0
        );
        let (socket, _peer) = UnixStream::pair().unwrap();
        let (pipes, _writes) = output_pipes().unwrap();
        // A never-issued coalition ID models the old helper's retired scope.
        // The PID now belongs to a different direct child of this executor.
        let handle = MacChild {
            pid: unrelated.id(),
            pipes,
            reaped: false,
            birth: None,
            launch: Some(
                LaunchdJob::new(
                    MacCoalition {
                        id: u64::MAX,
                        service: "test-retired-scope".into(),
                    },
                    socket,
                )
                .unwrap(),
            ),
        };
        drop(handle);
        assert_eq!(unrelated.wait().unwrap().code(), Some(7));
    }
    #[test]
    fn helper_coalition_capture_uses_the_socket_peer_execution_generation() {
        let (socket, _peer) = UnixStream::pair().unwrap();
        let token = peer_token(&socket).unwrap();
        assert_eq!(token[5], std::process::id());
        let (process, id) = captured_coalition(&token).unwrap();
        assert_eq!(process.pid, std::process::id());
        assert_eq!(Some(id), process_coalition(std::process::id()).unwrap());
        let mut replaced = token;
        replaced[7] = replaced[7].wrapping_add(1);
        assert!(captured_coalition(&replaced).is_err());
    }
    #[test]
    fn stale_audit_token_cannot_signal_the_current_process_generation() {
        let mut child = Command::new("/bin/sleep").arg("10").spawn().unwrap();
        let info = unique(child.id()).unwrap().unwrap();
        let (signal, _) = symbols().unwrap();
        let mut token = [0u32; 8];
        token[5] = child.id();
        token[7] = (info.unique.version as u32).wrapping_add(1);
        assert_eq!(
            unsafe { signal(token.as_ptr(), libc::SIGKILL) },
            libc::ESRCH
        );
        assert!(child.try_wait().unwrap().is_none());
        token[7] = info.unique.version as u32;
        assert_eq!(unsafe { signal(token.as_ptr(), libc::SIGCONT) }, 0);
        assert_eq!(unsafe { signal(token.as_ptr(), libc::SIGKILL) }, 0);
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}
