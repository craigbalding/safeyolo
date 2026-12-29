//! Host-to-guest byte streams for native proxy features.
//!
//! Linux uses runsc's connected-FD port forwarding. macOS uses the existing
//! per-agent VZ shell bridge. Neither path opens a host TCP listener.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod command_output;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use command_output::wait_guest_command_output_bounded;

#[cfg(target_os = "linux")]
pub(crate) use safeyolo_boot::is_runsc_boot;
#[cfg(target_os = "macos")]
use safeyolo_boot::vz_boot_inputs;

#[cfg(all(test, target_os = "linux"))]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "linux")]
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, PermissionsExt},
};
#[cfg(target_os = "linux")]
use std::time::Duration;
use std::{io, path::PathBuf};
#[cfg(target_os = "macos")]
use std::{
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, PermissionsExt},
    },
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(target_os = "macos")]
#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut libc::c_void, size: i32) -> i32;
    fn proc_pidpath(pid: i32, buffer: *mut libc::c_void, size: u32) -> i32;
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_process_token(pid: i64) -> Option<String> {
    macos_process_token_detail(pid).ok()
}
#[cfg(target_os = "macos")]
fn macos_process_token_detail(pid: i64) -> Result<String, String> {
    #[cfg(test)]
    if let Ok((fault_pid, Ok(fault))) =
        VZ_TEST_IDENTITY_FAULT.try_with(|(pid, path)| (*pid, std::fs::read_to_string(path)))
        && i64::from(fault_pid) == pid
    {
        // Reproduce the retained lookup failure while the real helper and
        // its sockets remain live. Signal-zero still uses the operating system.
        return match fault.as_str() {
            "unavailable" => Err("stage=proc_pidinfo return=0 expected=136 errno=Some(3)".into()),
            "conflict" => Ok(format!("darwin:{pid}:1:0")),
            _ => panic!("invalid VZ test identity fault"),
        };
    }
    safeyolo_coord_client::process_identity::macos_process_token_detail(pid)
}

#[cfg(target_os = "macos")]
fn process_arguments(pid: i32, executable: &std::path::Path) -> Option<Vec<Vec<u8>>> {
    macos_process_arguments_detail(pid, executable).ok()
}

#[cfg(target_os = "macos")]
fn macos_process_arguments_detail(
    pid: i32,
    executable: &std::path::Path,
) -> Result<Vec<Vec<u8>>, String> {
    let mut buffer = [0u8; 4096];
    let size = unsafe { proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    if size <= 0 {
        return Err(format!(
            "stage=proc_pidpath return={size} errno={:?}",
            io::Error::last_os_error().raw_os_error()
        ));
    }
    let path = std::ffi::CStr::from_bytes_until_nul(&buffer)
        .map_err(|_| format!("stage=proc_pidpath_parse return={size} missing_terminator"))?;
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(path.to_bytes()));
    let actual = path.canonicalize().map_err(|error| {
        format!(
            "stage=actual_executable_canonicalize path={} errno={:?}",
            vz_diagnostic_path(path),
            error.raw_os_error()
        )
    })?;
    let expected = executable.canonicalize().map_err(|error| {
        format!(
            "stage=expected_executable_canonicalize actual_executable={} errno={:?}",
            vz_diagnostic_path(&actual),
            error.raw_os_error()
        )
    })?;
    if actual != expected {
        return Err(format!(
            "stage=executable_mismatch actual_executable={} expected_executable={}",
            vz_diagnostic_path(&actual),
            vz_diagnostic_path(&expected)
        ));
    }
    // A helper executable alone cannot identify an agent. Bind its actual
    // launch arguments to this instance's private control endpoint.
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size = 0;
    let returned = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if returned != 0 {
        return Err(format!(
            "stage=sysctl_argv_size return={returned} errno={:?}",
            io::Error::last_os_error().raw_os_error()
        ));
    }
    if size > 1024 * 1024 {
        return Err(format!(
            "stage=sysctl_argv_size observed_size={size} limit=1048576"
        ));
    }
    let mut bytes = vec![0u8; size];
    let returned = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            bytes.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if returned != 0 {
        return Err(format!(
            "stage=sysctl_argv return={returned} errno={:?}",
            io::Error::last_os_error().raw_os_error()
        ));
    }
    bytes.truncate(size);
    let malformed = || format!("stage=argv_parse size={size} malformed_arguments");
    let argc = i32::from_ne_bytes(
        bytes
            .get(..4)
            .ok_or_else(malformed)?
            .try_into()
            .map_err(|_| malformed())?,
    );
    if !(1..=1024).contains(&argc) {
        return Err(format!(
            "stage=argv_parse argc={argc} invalid_argument_count"
        ));
    }
    let mut offset = 4
        + bytes
            .get(4..)
            .ok_or_else(malformed)?
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(malformed)?
        + 1;
    while bytes.get(offset) == Some(&0) {
        offset += 1;
    }
    let mut arguments = Vec::new();
    for _ in 0..argc {
        let length = bytes
            .get(offset..)
            .ok_or_else(malformed)?
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(malformed)?;
        arguments.push(bytes[offset..offset + length].to_vec());
        offset += length + 1;
    }
    Ok(arguments)
}

#[cfg(target_os = "linux")]
fn process_arguments(pid: i32, executable: &std::path::Path) -> Option<Vec<Vec<u8>>> {
    let proc = PathBuf::from(format!("/proc/{pid}"));
    if std::fs::read_link(proc.join("exe"))
        .ok()?
        .canonicalize()
        .ok()?
        != executable.canonicalize().ok()?
    {
        return None;
    }
    Some(
        std::fs::read(proc.join("cmdline"))
            .ok()?
            .split(|byte| *byte == 0)
            .filter(|part| !part.is_empty())
            .map(<[u8]>::to_vec)
            .collect(),
    )
}

pub fn process_has_path_argument(
    pid: i64,
    executable: &std::path::Path,
    flag: &[u8],
    path: &std::path::Path,
) -> bool {
    i32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 0)
        .and_then(|pid| process_arguments(pid, executable))
        .is_some_and(|arguments| {
            arguments
                .windows(2)
                .any(|pair| pair[0] == flag && pair[1] == path.as_os_str().as_bytes())
        })
}

#[cfg(target_os = "linux")]
fn process_working_directory(pid: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

#[cfg(target_os = "macos")]
fn process_working_directory(pid: i32) -> Option<PathBuf> {
    let mut info = std::mem::MaybeUninit::<libc::proc_vnodepathinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_vnodepathinfo>();
    let returned = unsafe {
        proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            info.as_mut_ptr().cast(),
            size as i32,
        )
    };
    if returned != size as i32 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    let bytes: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .iter()
        .flatten()
        .map(|byte| *byte as u8)
        .collect();
    let path = std::ffi::CStr::from_bytes_until_nul(&bytes).ok()?;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(path.to_bytes())))
}

pub fn process_has_config_path(
    pid: i64,
    executable: &std::path::Path,
    config: &std::path::Path,
) -> bool {
    let Some(pid) = i32::try_from(pid).ok().filter(|pid| *pid > 0) else {
        return false;
    };
    let Ok(config) = config.canonicalize() else {
        return false;
    };
    process_arguments(pid, executable).is_some_and(|arguments| {
        arguments.windows(2).any(|pair| {
            if pair[0] != b"--config" {
                return false;
            }
            let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&pair[1]));
            // A relative launch argument belongs to the process's working
            // directory, which can differ from the current CLI caller's.
            let path = if path.is_absolute() {
                path.to_owned()
            } else if let Some(directory) =
                process_working_directory(pid).filter(|directory| directory.is_absolute())
            {
                directory.join(path)
            } else {
                return false;
            };
            path.canonicalize().is_ok_and(|path| path == config)
        })
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn vm_process_token(name: &str, pid: i32) -> Option<String> {
    vm_process_token_detail(name, pid).ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn vm_process_token_in(root: &std::path::Path, name: &str, pid: i32) -> Option<String> {
    vm_process_token_detail_in(root, name, pid).ok()
}

#[cfg(target_os = "macos")]
fn vz_diagnostic_path(path: &std::path::Path) -> String {
    let escaped = format!("{path:?}");
    if escaped.chars().count() <= 512 {
        escaped
    } else {
        format!(
            "{}...<truncated>",
            escaped.chars().take(512).collect::<String>()
        )
    }
}

#[cfg(target_os = "macos")]
fn vm_process_token_detail(name: &str, pid: i32) -> Result<String, String> {
    vm_process_token_detail_in(&config_dir(), name, pid)
}

#[cfg(target_os = "macos")]
fn vm_process_token_detail_in(
    root: &std::path::Path,
    name: &str,
    pid: i32,
) -> Result<String, String> {
    let executable = root.join("bin/safeyolo-vm");
    let control = root.join("data/vm-control").join(format!("{name}.sock"));
    let expected = format!(
        "expected_executable={} expected_control_argument={}",
        vz_diagnostic_path(&executable),
        vz_diagnostic_path(&control)
    );
    let token = macos_process_token_detail(i64::from(pid))
        .map_err(|error| format!("{error}; {expected}"))?;
    // A host upgrade retains the old executable while this VM keeps running.
    // Keep the same PID/birth and private control-argument checks for that file.
    let mut arguments = macos_process_arguments_detail(pid, &executable);
    if arguments.is_err()
        && let Ok(binaries) = crate::guest_acquisition::retained_host_binaries(root, "safeyolo-vm")
    {
        for binary in binaries.into_iter().skip(1) {
            if let Ok(retained) = macos_process_arguments_detail(pid, &binary) {
                arguments = Ok(retained);
                break;
            }
        }
    }
    let arguments =
        arguments.map_err(|error| format!("{error}; observed_birth={token}; {expected}"))?;
    if !arguments
        .windows(2)
        .any(|pair| pair[0] == b"--control-socket" && pair[1] == control.as_os_str().as_bytes())
    {
        // Only the control pathname is diagnostic. Do not include other argv
        // or the environment, which can contain credentials.
        let actual = arguments
            .windows(2)
            .find(|pair| pair[0] == b"--control-socket")
            .map(|pair| {
                vz_diagnostic_path(std::path::Path::new(std::ffi::OsStr::from_bytes(&pair[1])))
            });
        return Err(format!(
            "stage=control_argument_mismatch actual_control_argument={} observed_birth={token}; {expected}",
            actual.as_deref().unwrap_or("missing")
        ));
    }
    Ok(token)
}

#[cfg(target_os = "macos")]
fn vz_process_absence_detail(pid: i32) -> String {
    let returned = unsafe { libc::kill(pid, 0) };
    let errno = if returned != 0 {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    // Match host_runs::saved_backend_is_dead: denied inspection is not death.
    format!(
        "process_absent={} kill_zero_return={returned} errno={errno:?}",
        returned != 0 && errno == Some(libc::ESRCH)
    )
}

#[cfg(target_os = "macos")]
fn vz_helper_is_absent(
    name: &str,
    pid: i32,
    expected: &str,
    first_mismatch: &mut Option<String>,
) -> bool {
    let observed = vm_process_token_detail(name, pid);
    let matches = observed.as_deref() == Ok(expected);
    if !matches && first_mismatch.is_none() {
        let detail = match observed {
            Ok(token) => format!("stage=birth_mismatch observed_birth={token}"),
            Err(error) => error,
        };
        *first_mismatch = Some(format!("{detail}; {}", vz_process_absence_detail(pid)));
    }
    crate::host_runs::process_is_absent(pid)
}

#[cfg(target_os = "linux")]
use tokio::io::AsyncReadExt;
#[cfg(target_os = "macos")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::process::Command;
#[cfg(target_os = "macos")]
use tokio::process::{Child, ChildStdin, ChildStdout};

use crate::tunnels::BoxStream;

pub fn config_dir() -> PathBuf {
    if let Ok(root) = INSTANCE_ROOT.try_with(Clone::clone) {
        return root;
    }
    std::env::var_os("SAFEYOLO_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".safeyolo")
        })
}

tokio::task_local! { static INSTANCE_ROOT: PathBuf; }
tokio::task_local! { static INSTANCE_CONFIG: PathBuf; }
#[cfg(all(test, target_os = "macos"))]
tokio::task_local! { static VZ_TEST_IDENTITY_FAULT: (i32, PathBuf); }

pub fn config_path() -> PathBuf {
    if let Ok(path) = INSTANCE_CONFIG.try_with(Clone::clone) {
        return path;
    }
    if let Ok(root) = INSTANCE_ROOT.try_with(Clone::clone) {
        return root.join("config.toml");
    }
    std::env::var_os("SAFEYOLO_NATIVE_CONFIG_PATH")
        .map(PathBuf::from)
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "toml")
        })
        .unwrap_or_else(|| config_dir().join("config.toml"))
}

pub async fn in_config<T>(path: PathBuf, work: impl std::future::Future<Output = T>) -> T {
    let root = path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_owned();
    INSTANCE_ROOT
        .scope(root, INSTANCE_CONFIG.scope(path, work))
        .await
}

pub async fn in_instance<T>(root: PathBuf, work: impl std::future::Future<Output = T>) -> T {
    INSTANCE_ROOT.scope(root, work).await
}

pub fn with_config<T>(path: PathBuf, work: impl FnOnce() -> T) -> T {
    let root = path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_owned();
    INSTANCE_ROOT.sync_scope(root, || INSTANCE_CONFIG.sync_scope(path, work))
}

/// Only this directory is mounted into the Linux guest's proxy share.
pub(crate) fn agent_proxy_dir(name: &str) -> PathBuf {
    config_dir().join("agents").join(name).join("proxy")
}

pub fn agent_proxy_listener(name: &str, ip: &str) -> crate::AgentListener {
    crate::AgentListener {
        agent_id: name.into(),
        source_id: Some(ip.into()),
        socket_path: agent_proxy_dir(name).join("proxy.sock"),
    }
}

pub(crate) fn is_managed_agent_listener(listener: &crate::AgentListener) -> bool {
    let path = &listener.socket_path;
    if path == &agent_proxy_dir(&listener.agent_id).join("proxy.sock") {
        return true;
    }
    // Keep a running guest's older read-only proxy mount usable until stop.
    // New starts use the agent directory; no directory scan supplies identity.
    path.file_name().is_some_and(|name| name == "proxy.sock")
        && path.parent().and_then(std::path::Path::parent)
            == Some(config_dir().join("data/sockets").as_path())
        && path
            .parent()
            .and_then(std::path::Path::file_name)
            .and_then(|name| name.to_str())
            .and_then(|name| name.split_once('_'))
            .is_some_and(|(ip, name)| {
                ip.parse::<std::net::Ipv4Addr>().is_ok() && valid_agent_name(name)
            })
}

pub fn lock_host_state(path: &std::path::Path) -> io::Result<HostStateLock> {
    host_state_lock(path, false)
}

pub fn try_lock_host_state(path: &std::path::Path) -> io::Result<HostStateLock> {
    host_state_lock(path, true)
}

pub(crate) async fn lock_host_state_async(path: &std::path::Path) -> io::Result<HostStateLock> {
    loop {
        match try_lock_host_state(path) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
}

pub use safeyolo_audit_log::HostStateLock;
use safeyolo_audit_log::host_state_lock;

pub fn valid_agent_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "provider sandbox or guest port is unavailable",
    )
}

#[cfg(target_os = "linux")]
fn provider_runtime_not_ready() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "provider runtime is not ready; run agent status",
    )
}

#[cfg(target_os = "linux")]
fn provider_namespace_unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "provider namespace control is unavailable or recovery failed; run agent diagnostics",
    )
}

#[cfg(target_os = "linux")]
fn provider_runsc_failed() -> io::Error {
    io::Error::other(
        "provider runsc command, state or port forwarding failed; check runsc installation and agent diagnostics",
    )
}

#[cfg(target_os = "linux")]
fn provider_timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "provider transport timed out; run agent diagnostics",
    )
}

#[cfg(target_os = "linux")]
async fn port_forward_failure(child: &mut tokio::process::Child) -> io::Error {
    let mut detail = Vec::new();
    if let Some(stderr) = child.stderr.take()
        && tokio::time::timeout(
            Duration::from_secs(1),
            stderr.take(4096).read_to_end(&mut detail),
        )
        .await
        .is_err()
    {
        return provider_timeout();
    }
    // Stderr is used only to classify refusal. Never propagate guest/tool
    // output, which can contain credentials or host paths, into diagnostics.
    let detail = String::from_utf8_lossy(&detail).to_ascii_lowercase();
    if detail.contains("connection was refused") || detail.contains("connection refused") {
        io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "provider guest port refused the connection; check the guest listener",
        )
    } else {
        provider_runsc_failed()
    }
}

/// A guest command's byte pipes with the child lifetime tied to the stream.
#[cfg(target_os = "macos")]
struct ChildStream {
    _child: Child,
    input: ChildStdin,
    output: ChildStdout,
}

#[cfg(target_os = "macos")]
impl AsyncRead for ChildStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.output).poll_read(cx, buf)
    }
}

#[cfg(target_os = "macos")]
impl AsyncWrite for ChildStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.input).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.input).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.input).poll_shutdown(cx)
    }
}

#[cfg(target_os = "macos")]
fn child_stream(mut child: Child) -> io::Result<BoxStream> {
    let input = child.stdin.take().ok_or_else(unavailable)?;
    let output = child.stdout.take().ok_or_else(unavailable)?;
    Ok(Box::new(ChildStream {
        _child: child,
        input,
        output,
    }))
}

#[cfg(target_os = "macos")]
fn macos_guest_command(command: &str) -> String {
    // OpenSSH can give the unprivileged session a lower file-descriptor
    // ceiling than guest PID 1. Preserve the CLI's session prelude.
    format!(
        "/usr/local/bin/sudo -n /usr/bin/prlimit --pid 1 --nofile=65536:65536 || exit 1; \
         /usr/local/bin/sudo -n /usr/bin/prlimit --pid \"$$\" --nofile=65536:65536 || exit 1; \
         if [ \"$(ulimit -Sn)\" != 65536 ] || [ \"$(ulimit -Hn)\" != 65536 ]; then exit 1; fi; \
         . /etc/environment 2>/dev/null; \
         if [ -f /etc/mise-activate.sh ]; then . /etc/mise-activate.sh; fi; {command}"
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn userns_pid(name: &str) -> Option<u32> {
    let path = config_dir().join("agents").join(name).join("userns.pid");
    let pid = std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let run = crate::host_runs::read(name).ok()??;
    let token = crate::host_lifecycle::process_token(i64::from(pid))?;
    if run["holder_pid"].as_u64() != Some(u64::from(pid))
        || Some(token.as_str()) != run["holder_token"].as_str()
        || run["run_id"].as_str().map(|id| format!("safeyolo-{id}"))
            != crate::host_runs::id(name).ok()
    {
        return None;
    }
    checked_namespace(pid)
}

#[cfg(target_os = "linux")]
pub(crate) fn checked_namespace(pid: u32) -> Option<u32> {
    // A stale PID can point at another process. Verify the namespace and
    // subordinate mappings established by SafeYolo before nsenter or signal.
    let own_userns = std::fs::metadata("/proc/self/ns/user").ok()?.ino();
    let own_netns = std::fs::metadata("/proc/self/ns/net").ok()?.ino();
    let holder_userns = std::fs::metadata(format!("/proc/{pid}/ns/user"))
        .ok()?
        .ino();
    let holder_netns = std::fs::metadata(format!("/proc/{pid}/ns/net")).ok()?.ino();
    if holder_userns == own_userns || holder_netns == own_netns {
        return None;
    }
    let mapping = crate::linux_host::selected_mapping().ok()?;
    for (file, base, operator) in [
        ("uid_map", mapping.uid_base, unsafe { libc::getuid() }),
        ("gid_map", mapping.gid_base, unsafe { libc::getgid() }),
    ] {
        let expected = crate::linux_host::Mapping::entries(base, operator);
        let mappings = std::fs::read_to_string(format!("/proc/{pid}/{file}")).ok()?;
        let actual = mappings
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                Some((
                    fields.next()?.parse::<u32>().ok()?,
                    fields.next()?.parse::<u32>().ok()?,
                    fields.next()?.parse::<u32>().ok()?,
                ))
            })
            .collect::<Vec<_>>();
        let mut legacy = expected;
        // Older owned namespaces omitted the final subordinate ID. Keep
        // those live namespaces controllable while new starts map all IDs.
        legacy[2].2 -= 1;
        if actual != expected && actual != legacy {
            return None;
        }
    }
    Some(pid)
}

#[cfg(target_os = "linux")]
pub(crate) fn control_pid(name: &str) -> Option<u32> {
    if let Some(pid) = userns_pid(name) {
        return Some(pid);
    }
    // The live sentry retains the run's network namespace after holder loss.
    // Validate the incarnation, process birth, command and mapping before
    // recovering its owning user namespace. Never use direct runsc here.
    checked_namespace(backend_pid(name)?)
}

#[cfg(target_os = "linux")]
pub(crate) fn backend_pid(name: &str) -> Option<u32> {
    let run = crate::host_runs::read(name).ok()??;
    let pid = u32::try_from(run["backend_pid"].as_u64()?).ok()?;
    let token = crate::host_lifecycle::process_token(i64::from(pid))?;
    if Some(token.as_str()) != run["backend_token"].as_str() {
        return None;
    }
    let id = crate::host_runs::id(name).ok()?;
    if run["run_id"].as_str().map(|id| format!("safeyolo-{id}")) != Some(id.clone()) {
        return None;
    }
    let command = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if !is_runsc_boot(&command, &id, &runsc_root()) {
        return None;
    }
    Some(pid)
}

#[cfg(target_os = "linux")]
#[cfg(target_os = "linux")]
pub(crate) fn runsc_command(name: &str) -> io::Result<Command> {
    let mut command = userns_command(name, "runsc")?;
    command.arg("--root").arg(runsc_root());
    Ok(command)
}

#[cfg(target_os = "linux")]
pub fn runsc_root() -> PathBuf {
    std::env::var_os("SAFEYOLO_RUNSC_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| config_dir().join("run"))
}

#[cfg(target_os = "linux")]
pub(crate) fn userns_command(name: &str, program: &str) -> io::Result<Command> {
    let mut command = Command::new("nsenter");
    if let Some(pid) = userns_pid(name) {
        command.args(["--user", "--net", "--target", &pid.to_string(), "--"]);
    } else {
        pin_namespace_arguments(name, &mut command)?;
    }
    if program == "runsc" {
        command.arg(crate::linux_host::runtime_path()?);
    } else {
        command.arg(program);
    }
    Ok(command)
}

#[cfg(target_os = "linux")]
pub(crate) fn pinned_namespaces(name: &str) -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let unverified = || {
        io::Error::other(
            "sandbox namespace control is unavailable or changed; run agent diagnostics or stop the owned backend",
        )
    };
    let run = crate::host_runs::read(name)
        .ok()
        .flatten()
        .ok_or_else(unverified)?;
    let pid = control_pid(name).ok_or_else(unverified)?;
    let token = crate::host_lifecycle::process_token(i64::from(pid)).ok_or_else(unverified)?;
    let net = std::fs::File::open(format!("/proc/{pid}/ns/net"))?;
    // The sentry may inhabit a child user namespace while retaining the
    // holder's network namespace. Enter that network namespace's owner,
    // rather than losing entry authority in the sentry's child namespace.
    let fd = unsafe { libc::ioctl(net.as_raw_fd(), libc::NS_GET_USERNS) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { std::fs::File::from_raw_fd(fd) };
    if user.metadata()?.ino() == std::fs::metadata("/proc/self/ns/user")?.ino()
        || net.metadata()?.ino() != std::fs::metadata(format!("/proc/{pid}/ns/net"))?.ino()
        || crate::host_lifecycle::process_token(i64::from(pid)).as_deref() != Some(&token)
        || control_pid(name) != Some(pid)
        || crate::host_runs::read(name).ok().flatten().as_ref() != Some(&run)
    {
        return Err(unverified());
    }
    Ok((user, net))
}

#[cfg(target_os = "linux")]
pub(crate) fn pin_namespace_arguments(name: &str, command: &mut Command) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let (user, net) = pinned_namespaces(name)?;
    command.args([
        format!("--user=/proc/self/fd/{}", user.as_raw_fd()),
        format!("--net=/proc/self/fd/{}", net.as_raw_fd()),
        "--".into(),
    ]);
    // Keep both descriptors pinned through spawn. Only this child inherits
    // them; nsenter keeps its usual UID, GID and supplementary-group setup.
    // No subsequent lookup of a possibly reused process PID selects entry.
    unsafe {
        command.as_std_mut().pre_exec(move || {
            for fd in [user.as_raw_fd(), net.as_raw_fd()] {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn systemd_user_scope_available() -> bool {
    if std::fs::read_to_string("/proc/1/comm")
        .ok()
        .is_none_or(|value| value.trim() != "systemd")
        || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
            && std::env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        return false;
    }
    let probe = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("systemctl")
            .args(["--user", "show-environment"])
            .output(),
    )
    .await;
    if !probe
        .ok()
        .and_then(Result::ok)
        .is_some_and(|output| output.status.success())
    {
        return false;
    }
    tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("systemd-run").arg("--version").output(),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .is_some_and(|output| output.status.success())
}

#[cfg(target_os = "linux")]
fn scoped_runsc_create(name: &str, memory_mb: u64) -> io::Result<Command> {
    let pid = control_pid(name)
        .ok_or_else(|| io::Error::other("sandbox namespace control is unavailable"))?;
    let mut command = Command::new("systemd-run");
    command.args([
        "--user",
        "--scope",
        "-p",
        "Delegate=yes",
        "-p",
        &format!("MemoryMax={memory_mb}M"),
        "-p",
        "CPUQuota=400%",
        "-p",
        &format!("Description=safeyolo-{name}"),
        "--",
        "nsenter",
        "--user",
        "--net",
        "--target",
        &pid.to_string(),
        "--",
    ]);
    command.arg(crate::linux_host::runtime_path()?);
    Ok(command)
}

#[cfg(target_os = "linux")]
async fn start_userns(name: &str) -> io::Result<u32> {
    let mapping = crate::linux_host::selected_mapping().map_err(io::Error::other)?;
    let mut holder = Command::from(crate::linux_host::namespace_command(
        &config_dir(),
        "unshare",
    )?);
    holder.args(["-Un", "tail", "-f", "/dev/null"]);
    unsafe {
        holder.as_std_mut().pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = holder
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let pid = child
        .id()
        .ok_or(io::Error::other("user namespace holder has no PID"))?;
    let prepared: io::Result<()> = async {
        let parent_user = std::fs::metadata("/proc/self/ns/user")?.ino();
        let parent_net = std::fs::metadata("/proc/self/ns/net")?.ino();
        let entered = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if child.try_wait()?.is_some() {
                    return Err(io::Error::other(
                        "user namespace holder exited before setup",
                    ));
                }
                let user = std::fs::metadata(format!("/proc/{pid}/ns/user")).map(|info| info.ino());
                let net = std::fs::metadata(format!("/proc/{pid}/ns/net")).map(|info| info.ino());
                if user.is_ok_and(|inode| inode != parent_user)
                    && net.is_ok_and(|inode| inode != parent_net)
                {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        if !matches!(entered, Ok(Ok(()))) {
            return Err(io::Error::other(
                "user namespace holder did not become ready",
            ));
        }
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        for (program, base, operator) in [
            ("newuidmap", mapping.uid_base, uid),
            ("newgidmap", mapping.gid_base, gid),
        ] {
            let mut arguments = vec![pid.to_string()];
            for (guest, host, count) in crate::linux_host::Mapping::entries(base, operator) {
                arguments.extend([guest.to_string(), host.to_string(), count.to_string()]);
            }
            let map = Command::new(program).args(arguments).output().await?;
            if !map.status.success() {
                return Err(io::Error::other(format!(
                    "{program} failed: {}",
                    String::from_utf8_lossy(&map.stderr)
                )));
            }
        }

        std::fs::write(
            config_dir().join("agents").join(name).join("userns.pid"),
            pid.to_string(),
        )?;
        crate::host_runs::remember_process(name, "holder", pid).map_err(io::Error::other)?;
        Ok(())
    }
    .await;
    if let Err(error) = prepared {
        if let Err(cleanup) = child.kill().await {
            return Err(io::Error::other(format!(
                "{error}; user namespace holder cleanup failed: {cleanup}"
            )));
        }
        return Err(error);
    }
    Ok(pid)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) enum LinuxStartError {
    BeforeBackend(io::Error),
    Backend(io::Error),
}

#[cfg(target_os = "linux")]
impl LinuxStartError {
    fn into_error(self) -> io::Error {
        match self {
            Self::BeforeBackend(error) | Self::Backend(error) => error,
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn start_sandbox(
    name: &str,
    ip: &str,
    memory_mb: u64,
    ephemeral: bool,
) -> Result<(), LinuxStartError> {
    start_linux_sandbox(name, ip, memory_mb, ephemeral, false).await
}

#[cfg(target_os = "linux")]
pub(crate) async fn start_job_sandbox(name: &str, memory_mb: u64) -> io::Result<()> {
    // Job result interpretation uses the tested runtime's raw wait-status log.
    crate::linux_host::verify_selected_runtime().map_err(io::Error::other)?;
    start_linux_sandbox(name, "127.0.0.1", memory_mb, true, true)
        .await
        .map_err(LinuxStartError::into_error)
}

#[cfg(target_os = "linux")]
async fn prepare_linux_sandbox(name: &str) -> io::Result<crate::linux_host::Mapping> {
    if !valid_agent_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent name",
        ));
    }
    let mapping = crate::linux_host::selected_mapping().map_err(io::Error::other)?;
    crate::linux_host::verify_selected_runtime().map_err(io::Error::other)?;
    let directory = config_dir().join("agents").join(name);
    let bundle = directory.join("config.json");
    let share = directory.join("config-share");
    if !share.join("guest-init").is_file() || !bundle.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "agent boot configuration was not staged by the CLI",
        ));
    }
    let root = runsc_root();
    std::fs::create_dir_all(&root)?;
    let acl = Command::new("setfacl")
        .args(["-m", &format!("u:{}:rwx", mapping.uid_base)])
        .arg(&root)
        .output()
        .await?;
    if !acl.status.success() {
        return Err(io::Error::other(format!(
            "setfacl failed on runsc state directory {}: {}",
            root.display(),
            String::from_utf8_lossy(&acl.stderr).trim()
        )));
    }
    Ok(mapping)
}

#[cfg(target_os = "linux")]
async fn start_linux_sandbox(
    name: &str,
    ip: &str,
    memory_mb: u64,
    ephemeral: bool,
    job: bool,
) -> Result<(), LinuxStartError> {
    let mapping = prepare_linux_sandbox(name)
        .await
        .map_err(LinuxStartError::BeforeBackend)?;
    // From namespace creation onward an error alone cannot prove that no
    // backend/control was created. Preserve the existing cleanup and guards.
    start_prepared_linux_sandbox(name, ip, memory_mb, ephemeral, job, mapping)
        .await
        .map_err(LinuxStartError::Backend)
}

#[cfg(target_os = "linux")]
async fn start_prepared_linux_sandbox(
    name: &str,
    ip: &str,
    memory_mb: u64,
    ephemeral: bool,
    job: bool,
    mapping: crate::linux_host::Mapping,
) -> io::Result<()> {
    if userns_pid(name).is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "existing sandbox control must be reconciled before start",
        ));
    }
    let directory = config_dir().join("agents").join(name);
    let bundle = directory.join("config.json");
    let share = directory.join("config-share");
    let root = runsc_root();
    let pid = start_userns(name).await?;
    let result = async {
        let use_scope = systemd_user_scope_available().await;
        if !use_scope {
            crate::linux_host::worker_memory::prepare(name, memory_mb)?;
        }
        let mut spec: serde_json::Value = serde_json::from_slice(&std::fs::read(&bundle)?)?;
        let namespaces = spec
            .pointer_mut("/linux/namespaces")
            .and_then(serde_json::Value::as_array_mut)
            .ok_or(io::Error::other("agent OCI namespaces missing"))?;
        namespaces.retain(|entry| {
            entry.get("type").and_then(serde_json::Value::as_str) != Some("network")
        });
        namespaces.push(serde_json::json!({"type":"network","path":format!("/proc/{pid}/ns/net")}));
        let mode = std::fs::metadata(&bundle)?.permissions().mode();
        let mut file = tempfile::NamedTempFile::new_in(&directory)?;
        serde_json::to_writer_pretty(&mut file, &spec)?;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.persist(&bundle)?;
        let status_dir = directory.join("status");
        std::fs::create_dir_all(&status_dir)?;
        for marker in ["static-init-done", "per-run-started", "vm-status"] {
            let _ = std::fs::remove_file(status_dir.join(marker));
        }
        match std::fs::remove_file(share.join("per-run-go")) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let set_loopback = userns_command(name, "ip")?
            .args(["link", "set", "lo", "up"])
            .status()
            .await?;
        if !set_loopback.success() {
            return Err(io::Error::other("could not activate sandbox loopback"));
        }
        if !job {
            let address = userns_command(name, "ip")?
                .args(["addr", "add", &format!("{ip}/32"), "dev", "lo"])
                .status()
                .await?;
            if !address.success() {
                return Err(io::Error::other(
                    "could not assign sandbox attribution address",
                ));
            }
        }
        let id = crate::host_runs::id(name).map_err(io::Error::other)?;
        let _ = runsc_command(name)?
            .args(["delete", "--force", &id])
            .status()
            .await;
        let overlay = if ephemeral {
            "--overlay2=root:memory".to_owned()
        } else {
            let path = directory.join("overlay");
            std::fs::create_dir_all(&path)?;
            format!("--overlay2=root:dir={}", path.display())
        };
        let platform = crate::linux_host::runsc_platform(mapping).map_err(io::Error::other)?;
        // runsc create forks a sandbox and gofer. A pipe inherited by either
        // child can keep Command::output waiting after create itself exits.
        let stderr = tempfile::tempfile()?;
        let mut create = if use_scope {
            scoped_runsc_create(name, memory_mb)?
        } else {
            let mut command = userns_command(name, "runsc")?;
            crate::linux_host::worker_memory::attach(name, &mut command)?;
            command
        };
        let create = create
            .arg("--root")
            .arg(&root)
            .arg(&overlay)
            .args([
                "--host-uds=open",
                // Host sockets in the workspace or other mounts stay out of reach.
                "--host-uds-paths=/safeyolo/proxy",
                // The patched version suffix is outside upstream's release
                // pattern. Preserve its release-build companion checks.
                "--sidecar-release-enforcement-policy=ALWAYS",
                "--sidecar-usage-policy=STRICT",
                "--ignore-cgroups",
                "--network=sandbox",
                &format!("--platform={platform}"),
                "create",
                "--bundle",
            ])
            .arg(&directory)
            .arg(&id)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(stderr.try_clone()?)
            .status()
            .await.map_err(|error| io::Error::other(format!(
                "worker {name} could not enter its memory boundary or execute runsc (requested {memory_mb} MiB): {error}; inspect agent diagnostics {name} and the delegated cgroup; no workload was released"
            )))?;
        if !create.success() {
            use std::io::{Read, Seek};
            let mut stderr = stderr;
            stderr.rewind()?;
            let mut detail = String::new();
            stderr.take(4096).read_to_string(&mut detail)?;
            return Err(io::Error::other(format!("runsc create failed: {}", detail)));
        }
        let state = runsc_command(name)?.args(["state", &id]).output().await?;
        if !state.status.success() {
            return Err(io::Error::other(
                "runsc could not identify the created backend",
            ));
        }
        let value: serde_json::Value = serde_json::from_slice(&state.stdout)?;
        let backend = value
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or(io::Error::other("runsc did not identify its backend"))?;
        crate::host_runs::remember_process(name, "backend", backend).map_err(io::Error::other)?;
        std::fs::write(directory.join("container.pid"), backend.to_string())?;
        if use_scope {
            crate::linux_host::worker_memory::adopt_scope(name, memory_mb, backend)?;
        }
        crate::linux_host::worker_memory::verify(name, backend)?;
        // Status and shell calls do not hold the startup lock. Publish this
        // gate before runsc can report running, including while start awaits.
        let mut run = crate::host_runs::read(name)
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("sandbox runtime record disappeared"))?;
        run["linux"] = crate::linux_host::runsc_report();
        run["linux"]["platform"] = platform.into();
        run["linux"]["extra_share_startup"] = "starting".into();
        crate::host_runs::save(name, &run).map_err(io::Error::other)?;
        let start = userns_command(name, "runsc")?
            .arg("--ignore-cgroups")
            .arg("--root")
            .arg(&root)
            .args(["start", &id])
            .output()
            .await?;
        if !start.status.success() {
            return Err(io::Error::other(format!(
                "runsc start failed: {}",
                String::from_utf8_lossy(&start.stderr)
            )));
        }
        if !job {
            crate::linux_host::shares::attach_startup(name)
                .await
                .map_err(io::Error::other)?;
        }
        // Linux extras must be mounted before guest-init performs static
        // setup or launches any workload. The OCI entry shell waits here.
        crate::linux_host::worker_memory::verify(name, backend)?;
        std::fs::write(share.join("per-run-go"), b"")?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        while tokio::time::Instant::now() < deadline && backend_pid(name).is_some() {
            let ready = if job {
                runsc_command(name)?
                    .args(["exec", &id, "/usr/bin/test", "-f", "/run/job-ready"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .status()
                    .await?
                    .success()
            } else {
                status_dir.join("per-run-started").is_file()
            };
            if ready {
                let mut run = crate::host_runs::read(name)
                    .map_err(io::Error::other)?
                    .ok_or_else(|| {
                        io::Error::other("sandbox record disappeared before readiness")
                    })?;
                if run["run_id"]
                    .as_str()
                    .map(|generation| format!("safeyolo-{generation}"))
                    != Some(id.clone())
                {
                    return Err(io::Error::other(
                        "sandbox incarnation changed before readiness",
                    ));
                }
                run["linux"]["extra_share_startup"] = "ready".into();
                crate::host_runs::save(name, &run).map_err(io::Error::other)?;
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(io::Error::other("guest did not reach per-run startup"))
    }
    .await;
    if let Err(error) = result {
        let failed_run = crate::host_runs::read(name).map_err(io::Error::other)?;
        if let Err(cleanup) = stop_sandbox(name).await {
            return Err(io::Error::other(format!(
                "{error}; sandbox cleanup failed: {cleanup}"
            )));
        }
        if let (Some(failed), Some(mut run)) = (
            failed_run,
            crate::host_runs::read(name).map_err(io::Error::other)?,
        ) && ["run_id", "agent_id", "holder_token", "backend_token"]
            .iter()
            .all(|key| failed[key] == run[key])
            && run["run_id"].as_str().map(|id| format!("safeyolo-{id}"))
                == Some(crate::host_runs::id(name).map_err(io::Error::other)?)
        {
            // Cleanup proved this attempt stopped, including a failure before
            // runsc create could produce a backend receipt. Keep the updated
            // share cleanup receipts rather than restoring the pre-stop copy.
            run["state"] = "stopped".into();
            crate::host_runs::save(name, &run).map_err(io::Error::other)?;
        }
        return Err(error);
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) async fn guest_exec_available(name: &str) -> bool {
    let observed = crate::host_runs::observe(name).await;
    observed["exec"] == true
}

#[cfg(target_os = "linux")]
pub async fn open_guest_port(name: &str, port: u16) -> io::Result<BoxStream> {
    use tokio::net::UnixListener;

    if !valid_agent_name(name) || port == 0 {
        return Err(provider_runtime_not_ready());
    }
    let observed = crate::host_runs::observe(name).await;
    if observed["port_forward"] != true {
        return Err(
            if observed["runtime_state"] == "stopped" || observed["runtime_state"] == "starting" {
                provider_runtime_not_ready()
            } else if userns_command(name, "runsc").is_err() {
                provider_namespace_unavailable()
            } else {
                provider_runsc_failed()
            },
        );
    }
    let directory = tempfile::Builder::new()
        .prefix("sy-port-")
        .tempdir()
        .map_err(|_| provider_runsc_failed())?;
    let path = directory.path().join("stream.sock");
    let listener = UnixListener::bind(&path).map_err(|_| provider_runsc_failed())?;
    let mut command = runsc_command(name).map_err(|_| provider_namespace_unavailable())?;
    let mut child = command
        .args([
            "port-forward",
            "--stream",
            path.to_str().unwrap_or_default(),
            &crate::host_runs::id(name).map_err(|_| provider_runtime_not_ready())?,
            &port.to_string(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| provider_runsc_failed())?;
    // runsc donates the connected descriptor, then exits. Require success
    // before exposing the stream so a closed port remains unavailable.
    let stream = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            biased;
            accepted = listener.accept() => accepted.map(|(stream, _)| stream).map_err(|_| provider_runsc_failed()),
            status = child.wait() => {
                if !status.map_err(|_| provider_runsc_failed())?.success() {
                    return Err(port_forward_failure(&mut child).await);
                }
                tokio::time::timeout(Duration::from_secs(1), listener.accept())
                    .await.map_err(|_| provider_timeout())?
                    .map(|(stream, _)| stream)
                    .map_err(|_| provider_runsc_failed())
            }
        }
    })
    .await
    .map_err(|_| provider_timeout())??;
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .map_err(|_| provider_timeout())?
        .map_err(|_| provider_runsc_failed())?;
    if !status.success() {
        return Err(port_forward_failure(&mut child).await);
    }
    Ok(Box::new(stream))
}

#[cfg(target_os = "linux")]
pub async fn exec_guest_command(name: &str, command: &str) -> io::Result<i32> {
    // runsc changes donated stdio ownership and open-file flags. Donate
    // pipes, then stream diagnostics to the caller's private descriptors.
    let mut child = spawn_guest_command_with_output(name, command, true, false).await?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or(io::Error::other("guest stdout is not captured"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or(io::Error::other("guest stderr is not captured"))?;
    let mut host_stdout = tokio::io::stdout();
    let mut host_stderr = tokio::io::stderr();
    let (status, _, _) = tokio::try_join!(
        child.wait(),
        tokio::io::copy(&mut stdout, &mut host_stdout),
        tokio::io::copy(&mut stderr, &mut host_stderr),
    )?;
    Ok(status.code().unwrap_or(1))
}

/// The diagnostic has fixed arguments and must not run agent login scripts.
#[cfg(target_os = "linux")]
pub(crate) async fn spawn_desktop_probe(name: &str) -> io::Result<tokio::process::Child> {
    if !valid_agent_name(name) || !guest_exec_available(name).await {
        return Err(unavailable());
    }
    guest_command_stdio(
        runsc_command(name)?.args([
            "exec",
            "--user",
            "1000:1000",
            "--cwd",
            "/workspace",
            &crate::host_runs::id(name).map_err(io::Error::other)?,
            "/safeyolo/safeyolo-guest",
            "desktop-probe",
        ]),
        true,
        false,
    )
    .spawn()
}

#[cfg(target_os = "macos")]
pub(crate) async fn spawn_desktop_probe(name: &str) -> io::Result<tokio::process::Child> {
    spawn_macos_guest_command(
        name,
        "exec /safeyolo/safeyolo-guest desktop-probe",
        true,
        false,
        &mut || Ok(()),
    )
    .await
    .map_err(guest_command_io_error)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn spawn_desktop_probe(_name: &str) -> io::Result<tokio::process::Child> {
    Err(unavailable())
}

#[cfg(target_os = "linux")]
async fn spawn_guest_command_with_output_authorized(
    name: &str,
    command: &str,
    capture: bool,
    inherit_stdin: bool,
    check: &mut (dyn FnMut() -> Result<(), crate::Error> + Send),
) -> Result<tokio::process::Child, crate::Error> {
    if !valid_agent_name(name) || !guest_exec_available(name).await {
        return Err(unavailable().into());
    }
    let wrapped = format!(
        ". /etc/environment 2>/dev/null; if [ -f /etc/mise-activate.sh ]; then . /etc/mise-activate.sh; fi; {command}"
    );
    let mut transport = runsc_command(name)?;
    guest_command_stdio(
        transport.args([
            "exec",
            "--user",
            "1000:1000",
            "--cwd",
            "/workspace",
            &crate::host_runs::id(name).map_err(io::Error::other)?,
            "/bin/bash",
            "-lc",
            &wrapped,
        ]),
        capture,
        inherit_stdin,
    );
    // Availability probes can wait for control. Use current host authority
    // after that wait, immediately before starting the guest transport.
    check()?;
    Ok(transport.spawn()?)
}

pub(crate) async fn check_stop_sandbox(name: &str) -> io::Result<()> {
    if !valid_agent_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent name",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        if userns_pid(name).is_none() {
            crate::host_runs::verified_stop_backend(name).map_err(io::Error::other)?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let pid = vz_stop_pid(name).await?;
        match vm_process_token_detail(name, pid) {
            Ok(_) => Ok(()),
            Err(_) if crate::host_runs::process_is_absent(pid) => Ok(()),
            Err(detail) => Err(io::Error::other(format!(
                "VM PID does not identify this agent's helper; {detail}; {}",
                vz_process_absence_detail(pid)
            ))),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Err(unavailable())
}

#[cfg(target_os = "linux")]
pub(crate) async fn stop_sandbox(name: &str) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    if !valid_agent_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent name",
        ));
    }
    let id = crate::host_runs::id(name).map_err(io::Error::other)?;
    // A surviving sentry can be identified without providing usable network
    // namespace control. Stop it through the verified process handle when
    // the original holder is gone; never run runsc outside its namespaces.
    if userns_pid(name).is_none() {
        crate::host_runs::stop_without_holder(name)
            .await
            .map_err(io::Error::other)?;
        crate::linux_host::worker_memory::cleanup(name).await?;
        return crate::linux_host::shares::cleanup_stopped(name)
            .await
            .map_err(io::Error::other);
    }
    let unverified = || {
        io::Error::other(
            "holder birth, run or namespaces changed or are unverified; no holder was signalled; state was preserved; run agent diagnostics",
        )
    };
    let run = crate::host_runs::read(name)
        .ok()
        .flatten()
        .ok_or_else(unverified)?;
    let pid = userns_pid(name).ok_or_else(unverified)?;
    // Pin the original holder before running stop commands. A reused PID or
    // a changed incarnation cannot acquire authority during the stop.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::other(format!(
            "could not open the verified holder: {}; no holder was signalled; state was preserved; run agent diagnostics",
            io::Error::last_os_error()
        )));
    }
    let holder = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let revalidate_holder = || {
        let current = crate::host_runs::read(name)
            .ok()
            .flatten()
            .ok_or_else(unverified)?;
        if userns_pid(name) != Some(pid)
            || run["run_id"].as_str() != Some(id.trim_start_matches("safeyolo-"))
            || current["holder_token"] != run["holder_token"]
            || current["run_id"] != run["run_id"]
        {
            return Err(unverified());
        }
        Ok(())
    };
    revalidate_holder()?;
    if guest_exec_available(name).await {
        let _ = runsc_command(name)?
            .args(["kill", &id, "SIGTERM"])
            .status()
            .await;
        for _ in 0..50 {
            if !guest_exec_available(name).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if guest_exec_available(name).await {
            let _ = runsc_command(name)?
                .args(["kill", "--all", &id, "SIGKILL"])
                .status()
                .await;
        }
    }
    if userns_pid(name).is_none() {
        crate::host_runs::stop_without_holder(name)
            .await
            .map_err(io::Error::other)?;
        crate::linux_host::worker_memory::cleanup(name).await?;
        return crate::linux_host::shares::cleanup_stopped(name)
            .await
            .map_err(io::Error::other);
    }
    let status = runsc_command(name)?
        .args(["delete", "--force", &id])
        .status()
        .await?;
    if !status.success() && guest_exec_available(name).await {
        return Err(io::Error::other("runsc could not delete the sandbox"));
    }
    crate::linux_host::worker_memory::cleanup(name).await?;
    revalidate_holder()?;
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            holder.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } != 0
    {
        return Err(io::Error::other(format!(
            "could not stop the verified holder: {}; state was preserved; run agent diagnostics",
            io::Error::last_os_error()
        )));
    }
    crate::host_runs::wait_for_pidfd_exit(&holder, Duration::from_secs(5))
        .await
        .map_err(|error| {
            io::Error::other(format!(
                "could not observe the verified holder exit: {error}; state was preserved; run agent diagnostics {name}"
            ))
        })?;
    let directory = config_dir().join("agents").join(name);
    let _ = std::fs::remove_file(directory.join("userns.pid"));
    let _ = std::fs::remove_file(directory.join("container.pid"));
    crate::linux_host::shares::cleanup_stopped(name)
        .await
        .map_err(io::Error::other)?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) async fn guest_exec_available(name: &str) -> bool {
    crate::host_runs::observe(name).await["exec"] == true
}

#[cfg(target_os = "macos")]
pub async fn open_guest_port(name: &str, port: u16) -> io::Result<BoxStream> {
    if !valid_agent_name(name)
        || port == 0
        || crate::host_runs::observe(name).await["port_forward"] != true
    {
        return Err(unavailable());
    }
    let shell_socket = config_dir()
        .join("data/shell-sockets")
        .join(format!("{name}.sock"));
    if !shell_socket.exists() {
        return Err(unavailable());
    }
    let key = config_dir().join("data/vm_ssh_key");
    // OpenSSH runs ProxyCommand through a shell; quote the configured path.
    let socket = shell_socket.display().to_string().replace('\'', "'\\''");
    let proxy_command = format!("nc -U '{socket}'");
    // The guest Bash build has no /dev/tcp support. Socat reports its own
    // successful connection on stderr before forwarding any bytes on stdout.
    // Wait for that report so a closed port cannot be mistaken for a stream.
    const CONNECTED: &[u8] = b"starting data transfer loop with FDs";
    let open = format!("exec socat -d -d - TCP4:127.0.0.1:{port}");
    let mut child = Command::new("ssh")
        .args([
            "-i",
            key.to_str().unwrap_or_default(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ControlMaster=no",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "BatchMode=yes",
            "-o",
            "ControlPath=none",
            "-o",
            &format!("ProxyCommand={proxy_command}"),
            "agent@sandbox",
            &macos_guest_command(&open),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = child.stderr.take().ok_or_else(unavailable)?;
    let mut diagnostics = Vec::with_capacity(1024);
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while diagnostics.len() < 8192 {
            let mut chunk = [0u8; 512];
            let count = stderr.read(&mut chunk).await?;
            if count == 0 {
                return Ok::<bool, io::Error>(false);
            }
            diagnostics.extend_from_slice(&chunk[..count]);
            if diagnostics
                .windows(CONNECTED.len())
                .any(|part| part == CONNECTED)
            {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await;
    if !matches!(result, Ok(Ok(true))) {
        return Err(unavailable());
    }
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
    });
    child_stream(child)
}

#[cfg(target_os = "macos")]
pub async fn exec_guest_command(name: &str, command: &str) -> io::Result<i32> {
    if !valid_agent_name(name) || !guest_exec_available(name).await {
        return Err(unavailable());
    }
    let shell_socket = config_dir()
        .join("data/shell-sockets")
        .join(format!("{name}.sock"));
    if !shell_socket.exists() {
        return Err(unavailable());
    }
    let key = config_dir().join("data/vm_ssh_key");
    let socket = shell_socket.display().to_string().replace('\'', "'\\''");
    let proxy_command = format!("nc -U '{socket}'");
    let wrapped = macos_guest_command(command);
    let status = Command::new("ssh")
        .args([
            "-i",
            key.to_str().unwrap_or_default(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ControlMaster=no",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "BatchMode=yes",
            "-o",
            "ControlPath=none",
            "-o",
            &format!("ProxyCommand={proxy_command}"),
            "agent@sandbox",
            &wrapped,
        ])
        .stdin(std::process::Stdio::null())
        .status()
        .await?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(target_os = "macos")]
async fn spawn_guest_command_with_output_authorized(
    name: &str,
    command: &str,
    capture: bool,
    inherit_stdin: bool,
    check: &mut (dyn FnMut() -> Result<(), crate::Error> + Send),
) -> Result<tokio::process::Child, crate::Error> {
    spawn_macos_guest_command(
        name,
        &macos_guest_command(command),
        capture,
        inherit_stdin,
        check,
    )
    .await
}

#[cfg(target_os = "macos")]
async fn spawn_macos_guest_command(
    name: &str,
    command: &str,
    capture: bool,
    inherit_stdin: bool,
    check: &mut (dyn FnMut() -> Result<(), crate::Error> + Send),
) -> Result<tokio::process::Child, crate::Error> {
    if !valid_agent_name(name) || !guest_exec_available(name).await {
        return Err(unavailable().into());
    }
    let shell = config_dir()
        .join("data/shell-sockets")
        .join(format!("{name}.sock"));
    if !shell.exists() {
        return Err(unavailable().into());
    }
    let key = config_dir().join("data/vm_ssh_key");
    let socket = shell.display().to_string().replace('\'', "'\\''");
    let mut transport = Command::new("ssh");
    guest_command_stdio(
        transport.args([
            "-i",
            key.to_str().unwrap_or_default(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ControlMaster=no",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "BatchMode=yes",
            "-o",
            "ControlPath=none",
            "-o",
            &format!("ProxyCommand=nc -U '{socket}'"),
            if inherit_stdin && !capture {
                "-t"
            } else {
                "-T"
            },
            "agent@sandbox",
            command,
        ]),
        capture,
        inherit_stdin,
    );
    check()?;
    Ok(transport.spawn()?)
}

#[cfg(target_os = "macos")]
async fn vz_stop_pid(name: &str) -> io::Result<i32> {
    // The private socket independently identifies this agent's helper when
    // the saved PID projection is missing or stale.
    let control = crate::host_runs::control(name, serde_json::json!({"operation":"status"}))
        .await
        .ok();
    let controlled = control
        .as_ref()
        .filter(|value| value["agent"] == name)
        .and_then(|value| value["pid"].as_i64())
        .and_then(|pid| i32::try_from(pid).ok());
    let saved = std::fs::read_to_string(config_dir().join("agents").join(name).join("vm.pid"))
        .ok()
        .and_then(|value| value.trim().parse::<i32>().ok());
    let saved = saved.filter(|pid| {
        vm_process_token(name, *pid).is_some_and(|token| {
            std::fs::read_to_string(config_dir().join("agents").join(name).join("vm.token"))
                .is_ok_and(|saved| saved.trim() == token)
        })
    });
    controlled.or(saved).ok_or(io::Error::other(
        "VZ helper identity is missing; inspect agent diagnostics",
    ))
}

#[cfg(target_os = "macos")]
pub(crate) async fn stop_sandbox(name: &str) -> io::Result<()> {
    if !valid_agent_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent name",
        ));
    }
    let invocation = uuid::Uuid::new_v4();
    let root = config_dir();
    let mut helper_pid = None;
    let mut expected_birth = None;
    let mut first_wait_mismatch = None;
    let result = async {
        let path = config_dir().join("agents").join(name).join("vm.pid");
        let pid = vz_stop_pid(name).await?;
        helper_pid = Some(pid);
        let token = vm_process_token_detail(name, pid);
        let token = match token {
            Ok(token) => token,
            Err(detail) => {
                if crate::host_runs::process_is_absent(pid) {
                    std::fs::remove_file(path)?;
                    let _ = std::fs::remove_file(
                        config_dir().join("agents").join(name).join("vm.token"),
                    );
                    return Ok(());
                }
                return Err(io::Error::other(format!(
                    "VM PID does not identify this agent's helper; {detail}; {}",
                    vz_process_absence_detail(pid)
                )));
            }
        };
        expected_birth = Some(token.clone());
        if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
        }
        for _ in 0..100 {
            if vz_helper_is_absent(name, pid, &token, &mut first_wait_mismatch) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if !vz_helper_is_absent(name, pid, &token, &mut first_wait_mismatch) {
            // A failed lookup or a different birth does not authorize a
            // further signal. Only positive absence permits retirement.
            let observed = vm_process_token_detail(name, pid);
            if observed.as_deref() != Ok(token.as_str()) {
                return Err(io::Error::other(format!(
                    "VZ helper absence is unconfirmed; refusing SIGKILL without the expected helper identity; observed={observed:?}; {}",
                    vz_process_absence_detail(pid)
                )));
            }
            if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            for _ in 0..50 {
                if vz_helper_is_absent(name, pid, &token, &mut first_wait_mismatch) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if !vz_helper_is_absent(name, pid, &token, &mut first_wait_mismatch) {
                return Err(io::Error::other(
                    "owned VZ helper did not stop; process absence is unconfirmed",
                ));
            }
        }
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        };
        let _ = std::fs::remove_file(config_dir().join("agents").join(name).join("vm.token"));
        remove_stopped_vz_sockets(name)?;
        Ok(())
    }
    .await;
    result.map_err(|error| io::Error::new(error.kind(), format!(
        "VZ stop invocation={invocation} root={} agent={name} pid={helper_pid:?} expected_birth={} first_wait_mismatch={}: {error}",
        vz_diagnostic_path(&root), expected_birth.as_deref().unwrap_or("not_observed"), first_wait_mismatch.as_deref().unwrap_or("not_observed")
    )))
}

#[cfg(target_os = "macos")]
pub(crate) fn remove_stopped_vz_sockets(name: &str) -> io::Result<()> {
    let paths = ["data/vm-control", "data/shell-sockets"]
        .map(|directory| config_dir().join(directory).join(format!("{name}.sock")));
    // Called under the lifecycle lock after backend absence is established.
    // A stale pathname alone must not confer authority over another listener.
    for path in &paths {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.file_type().is_socket() => {
                return Err(io::Error::other("VZ socket path is not a socket"));
            }
            Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
                Ok(socket) => {
                    use std::os::fd::AsRawFd;
                    let mut pid: libc::pid_t = 0;
                    let mut length = std::mem::size_of_val(&pid) as libc::socklen_t;
                    // Inspect the guard's existing connection; do not open
                    // another connection or infer signal authority from it.
                    let returned = unsafe {
                        libc::getsockopt(
                            socket.as_raw_fd(),
                            0,
                            2,
                            (&mut pid as *mut libc::pid_t).cast(),
                            &mut length,
                        )
                    };
                    let peer = if returned == 0
                        && length as usize == std::mem::size_of_val(&pid)
                        && pid > 0
                    {
                        match macos_process_token_detail(i64::from(pid)) {
                            Ok(birth) => format!("peer_pid={pid} peer_birth={birth}"),
                            Err(error) => {
                                format!("peer_pid={pid} peer_birth_unavailable=({error})")
                            }
                        }
                    } else {
                        let errno = if returned != 0 {
                            io::Error::last_os_error().raw_os_error()
                        } else {
                            None
                        };
                        format!(
                            "stage=LOCAL_PEERPID return={returned} errno={errno:?} length={length} observed_pid={pid}"
                        )
                    };
                    return Err(io::Error::other(format!(
                        "VZ socket still has a live listener; socket={} {peer}",
                        vz_diagnostic_path(path)
                    )));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) => {}
                Err(error) => return Err(error),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    for path in paths {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// The installed helper remains the direct child of an optional host-owned
/// deadline runner. This opt-in is supplied by the physical VZ test account,
/// never by an Admin request or guest configuration.
#[cfg(any(target_os = "macos", test))]
fn vz_helper_command(
    helper: &std::path::Path,
    runner: Option<&std::ffi::OsStr>,
    timeout: Option<&std::ffi::OsStr>,
) -> io::Result<Command> {
    match (runner, timeout) {
        (None, None) => Ok(Command::new(helper)),
        (Some(runner), Some(timeout)) => {
            let timeout = timeout
                .to_str()
                .filter(|value| {
                    !value.is_empty()
                        && value.bytes().all(|byte| byte.is_ascii_digit())
                        && value.parse::<u64>().is_ok_and(|seconds| seconds > 0)
                })
                .ok_or(io::Error::other(
                    "VZ test supervision needs a positive whole-number timeout",
                ))?;
            let runner = std::path::Path::new(runner);
            if !runner.is_absolute()
                || !runner.is_file()
                || runner.metadata()?.permissions().mode() & 0o111 == 0
            {
                return Err(io::Error::other(
                    "VZ test runner must be an absolute executable file",
                ));
            }
            let mut command = Command::new(runner);
            command
                .args(["--timeout-seconds", timeout, "--"])
                .arg(helper);
            Ok(command)
        }
        _ => Err(io::Error::other(
            "VZ test supervision needs both a runner and a timeout",
        )),
    }
}

#[cfg(any(target_os = "macos", test))]
async fn stop_vz_launch_owner(child: &mut tokio::process::Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    // Tokio owns this unreaped child, including a runner whose helper failed
    // before publishing control. TERM lets the runner clean up its child.
    if let Some(pid) = child.id() {
        if unsafe { libc::kill(pid as i32, libc::SIGTERM) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
            .await
            .map_err(|_| {
                io::Error::other(
                    "VZ launch owner did not finish cleanup; preserve the disposable instance",
                )
            })??;
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
async fn cleanup_failed_vz_start(
    startup: io::Error,
    sandbox_stop: io::Result<()>,
    child: &mut tokio::process::Child,
) -> io::Error {
    let owner_stop = stop_vz_launch_owner(child).await;
    match (sandbox_stop, owner_stop) {
        (Ok(()), Ok(())) => startup,
        (Err(sandbox), Ok(())) => io::Error::other(format!(
            "{startup}; sandbox stop failed: {sandbox}; owned VZ launch process stopped"
        )),
        (Ok(()), Err(owner)) => io::Error::other(format!(
            "{startup}; VZ launch-owner cleanup failed: {owner}"
        )),
        (Err(sandbox), Err(owner)) => io::Error::other(format!(
            "{startup}; sandbox cleanup failed: {sandbox}; VZ launch-owner cleanup failed: {owner}"
        )),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn spawn_vz_helper(
    name: &str,
    _ip: &str,
    memory_mb: u64,
    ephemeral: bool,
) -> io::Result<tokio::process::Child> {
    spawn_vz(name, memory_mb, ephemeral, false)
}

#[cfg(target_os = "macos")]
fn spawn_vz(
    name: &str,
    memory_mb: u64,
    ephemeral: bool,
    job: bool,
) -> io::Result<tokio::process::Child> {
    if !valid_agent_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid agent name",
        ));
    }
    let config = config_dir();
    let directory = config.join("agents").join(name);
    let share = directory.join("config-share");
    let status_dir = directory.join("status");
    let launch_context: serde_json::Value =
        serde_json::from_slice(&std::fs::read(share.join("host-launch-context.json"))?)?;
    let workspace = launch_context
        .get("workspace")
        .and_then(serde_json::Value::as_str)
        .ok_or(io::Error::other(
            "agent workspace missing from host launch context",
        ))?;
    let (rootfs, kernel, initrd) = vz_boot_inputs(&config, &directory, &launch_context);
    for path in [&rootfs, &kernel, &initrd, &share] {
        if !path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing agent boot input: {}", path.display()),
            ));
        }
    }
    if !job {
        std::fs::create_dir_all(&status_dir)?;
        std::fs::create_dir_all(directory.join("home"))?;
    }
    let shell = config
        .join("data/shell-sockets")
        .join(format!("{name}.sock"));
    let control = config.join("data/vm-control").join(format!("{name}.sock"));
    for socket in [&shell, &control] {
        let parent = socket
            .parent()
            .ok_or(io::Error::other("VM socket has no parent"))?;
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        match std::fs::remove_file(socket) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if !job {
        for marker in ["static-init-done", "per-run-started", "vm-status"] {
            let _ = std::fs::remove_file(status_dir.join(marker));
        }
        std::fs::write(share.join("per-run-go"), b"")?;
    }
    let proxy = agent_proxy_dir(name).join("proxy.sock");
    let runner = std::env::var_os("SAFEYOLO_VZ_TEST_RUNNER");
    let runner_timeout = std::env::var_os("SAFEYOLO_VZ_TEST_TIMEOUT_SECONDS");
    let host_package = launch_context
        .get("host_package")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| config.clone());
    let mut command = vz_helper_command(
        &host_package.join("bin/safeyolo-vm"),
        runner.as_deref(),
        runner_timeout.as_deref(),
    )?;
    let mut cmdline = crate::kernel_kfence::vz_kernel_command_line(&launch_context, ephemeral);
    if !job {
        cmdline = cmdline.replacen(" quiet", " loglevel=5 printk.time=1", 1);
    }
    let cpus = vz_cpus(&launch_context).to_string();
    command.arg("run").args([
        "--kernel",
        kernel.to_str().unwrap_or_default(),
        "--initrd",
        initrd.to_str().unwrap_or_default(),
        "--rootfs",
        rootfs.to_str().unwrap_or_default(),
        "--cpus",
        &cpus,
        "--memory",
        &memory_mb.to_string(),
        "--share",
        &format!("{workspace}:workspace:{}", if job { "ro" } else { "rw" }),
        "--share",
        &format!("{}:config:ro", share.display()),
        "--serial-log",
        &directory.join("console.log").display().to_string(),
        "--cmdline",
        &cmdline,
        "--shell-socket",
        shell.to_str().unwrap_or_default(),
        "--control-socket",
        control.to_str().unwrap_or_default(),
        "--no-terminal",
    ]);
    if !job {
        let agent_id = launch_context["agent_id"].as_str().ok_or(io::Error::other(
            "incident capture requires a durable agent identity",
        ))?;
        let run_id = launch_context["generation"]
            .as_str()
            .ok_or(io::Error::other(
                "incident capture requires a sandbox run identity",
            ))?;
        let base = crate::vm_incidents::directory(&config, agent_id)
            .map_err(|e| io::Error::other(e.to_string()))?;
        std::fs::create_dir_all(&base)?;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))?;
        if run_id.len() != 32 || !run_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("invalid incident run identity"));
        }
        let retained = base.join("runs").join(run_id);
        std::fs::create_dir_all(base.join("runs"))?;
        // A reused generation must never truncate evidence from an earlier
        // attempt. The lifecycle owner supplies a fresh run for a new start.
        std::fs::create_dir(&retained)?;
        std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o700))?;
        let context = retained.join("boot.json");
        let console = retained.join("console.log");
        let latest = directory.join("console.log.next");
        match std::fs::remove_file(&latest) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        std::os::unix::fs::symlink(&console, &latest)?;
        std::fs::rename(&latest, directory.join("console.log"))?;
        command.arg("--serial-log").arg(&console);
        crate::guest_commands::write_json(&context,&serde_json::json!({
            "instance_id":crate::vm_incidents::instance(&config).map_err(|e|io::Error::other(e.to_string()))?,
            "agent":name,"agent_id":agent_id,"run_id":run_id,
            "mounts":launch_context["extra_shares"],"failure_domain":"outer managed VZ guest; nested workers share this kernel"}))
            .map_err(|e|io::Error::other(e.to_string()))?;
        let settings = crate::native_config::host_settings()
            .map_err(|e| io::Error::other(e.to_string()))?
            .vm_incidents;
        command
            .arg("--incident-context")
            .arg(context)
            .arg("--incident-options")
            .arg(serde_json::to_string(&settings)?);
    }
    if launch_context["vmcore"]["enabled"] == true {
        let directory = launch_context["vmcore"]["host_directory"]
            .as_str()
            .ok_or(io::Error::other("selected vmcore destination is missing"))?;
        command.arg("--share").arg(format!("{directory}:vmcore:rw"));
    }
    if !job || share.join("network").is_dir() {
        command.arg("--proxy-socket").arg(proxy);
    }
    if !job {
        command
            .arg("--share")
            .arg(format!("{}:status:rw", status_dir.display()))
            .arg("--share")
            .arg(format!("{}:home:rw", directory.join("home").display()));
    }
    if let Some(shares) = launch_context
        .get("extra_shares")
        .and_then(serde_json::Value::as_array)
    {
        for (index, entry) in shares.iter().enumerate() {
            let host = entry
                .get("host_path")
                .and_then(serde_json::Value::as_str)
                .ok_or(io::Error::other("invalid staged extra share"))?;
            let read_only = entry
                .get("read_only")
                .and_then(serde_json::Value::as_bool)
                .ok_or(io::Error::other("invalid staged extra share mode"))?;
            if !std::path::Path::new(host).is_absolute() {
                return Err(io::Error::other("staged extra share must be absolute"));
            }
            command.arg("--share").arg(format!(
                "{host}:extra{index}:{}",
                if read_only { "ro" } else { "rw" }
            ));
        }
    }
    if !ephemeral {
        let overlay = directory.join("overlay.img");
        if !overlay.is_file() || overlay.metadata()?.len() == 0 {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&overlay)?;
            file.set_len(256 * 1024 * 1024 * 1024)?;
            std::fs::set_permissions(&overlay, std::fs::Permissions::from_mode(0o600))?;
        }
        command.arg("--overlay").arg(overlay);
    }
    if !job {
        for (disk_path, id) in prepare_vz_disks(&directory, &launch_context)? {
            command
                .arg("--disk")
                .arg(format!("{}:{id}:rw", disk_path.display()));
        }
    }
    let serial = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(directory.join("serial.log"))?;
    let stderr = serial.try_clone()?;
    command
        .stdin(std::process::Stdio::null())
        .stdout(serial)
        .stderr(stderr)
        .spawn()
}

#[cfg(target_os = "macos")]
pub(crate) async fn wait_vz_start(name: &str, mut child: tokio::process::Child) -> io::Result<()> {
    wait_vz(name, &mut child, true).await
}

#[cfg(target_os = "macos")]
pub(crate) async fn start_job_sandbox(name: &str, memory_mb: u64) -> io::Result<()> {
    let mut child = spawn_vz(name, memory_mb, true, true)?;
    // Identity comes from the private VM control socket. Job readiness is
    // subsequently established by authenticated SSH, without a writable share.
    wait_vz(name, &mut child, false).await
}

#[cfg(target_os = "macos")]
async fn wait_vz(
    name: &str,
    child: &mut tokio::process::Child,
    require_guest_marker: bool,
) -> io::Result<()> {
    let config = config_dir();
    let directory = config.join("agents").join(name);
    let status_dir = directory.join("status");
    let control = config.join("data/vm-control").join(format!("{name}.sock"));
    let started = async {
        let mut identity = None;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
        while tokio::time::Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                break;
            }
            if identity.is_none() && control.exists() {
                // The peer PID and installed executable/control arguments are
                // verified by control(). The runner PID is not a VM handle.
                if let Ok(observed) =
                    crate::host_runs::control(name, serde_json::json!({"operation":"status"})).await
                    && observed["agent"] == name
                    && let Some(pid) = observed["pid"]
                        .as_i64()
                        .and_then(|pid| u32::try_from(pid).ok())
                    && let Some(token) = vm_process_token(name, pid as i32)
                {
                    std::fs::write(directory.join("vm.pid"), pid.to_string())?;
                    std::fs::write(directory.join("vm.token"), token)?;
                    crate::host_runs::remember_process(name, "backend", pid)
                        .map_err(io::Error::other)?;
                    let mut run = crate::host_runs::read(name)
                        .map_err(io::Error::other)?
                        .ok_or(io::Error::other("sandbox record is missing"))?;
                    run["helper_instance"] = observed["instance"].clone();
                    crate::host_runs::save(name, &run).map_err(io::Error::other)?;
                    identity = Some(observed);
                }
            }
            if identity.is_some()
                && (!require_guest_marker || status_dir.join("per-run-started").is_file())
            {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err(io::Error::other("VM did not reach per-run startup"))
    }
    .await;
    if let Err(error) = started {
        // Stop the independently verified helper when available. Also stop
        // the owned launch process if identity persistence itself failed.
        let sandbox_stop = stop_sandbox(name).await;
        return Err(cleanup_failed_vz_start(error, sandbox_stop, child).await);
    }
    started
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn guest_command_stdio(command: &mut Command, capture: bool, inherit_stdin: bool) -> &mut Command {
    // runsc can set O_NONBLOCK on a donated descriptor's shared open-file
    // description. A guest-side redirect happens too late to protect a caller
    // that owns operator input; disconnect that input before spawning runsc.
    command
        .stdin(if capture && inherit_stdin {
            // A structured host supervisor owns this pipe; operator stdin
            // is never donated to runsc in this mode.
            std::process::Stdio::piped()
        } else if inherit_stdin {
            std::process::Stdio::inherit()
        } else {
            std::process::Stdio::null()
        })
        .stdout(if capture {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        })
        .stderr(if capture {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        })
        .kill_on_drop(capture)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn spawn_guest_command(
    name: &str,
    command: &str,
    inherit_stdin: bool,
) -> io::Result<tokio::process::Child> {
    spawn_guest_command_with_output(name, command, false, inherit_stdin).await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn guest_command_io_error(error: crate::Error) -> io::Error {
    match error.downcast::<io::Error>() {
        Ok(error) => *error,
        Err(error) => io::Error::other(error),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn spawn_guest_command_with_output(
    name: &str,
    command: &str,
    capture: bool,
    inherit_stdin: bool,
) -> io::Result<tokio::process::Child> {
    spawn_guest_command_with_output_authorized(
        name,
        command,
        capture,
        inherit_stdin,
        &mut || Ok(()),
    )
    .await
    .map_err(guest_command_io_error)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn guest_command_output(
    name: &str,
    command: &str,
    timeout: std::time::Duration,
) -> io::Result<std::process::Output> {
    let child = spawn_guest_command_with_output(name, command, true, false).await?;
    wait_guest_command_output(child, timeout).await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn guest_command_output_authorized(
    name: &str,
    command: &str,
    timeout: std::time::Duration,
    check: &mut (dyn FnMut() -> Result<(), crate::Error> + Send),
) -> Result<std::process::Output, crate::Error> {
    let child =
        spawn_guest_command_with_output_authorized(name, command, true, false, check).await?;
    Ok(wait_guest_command_output(child, timeout).await?)
}

/// Capture a bounded prefix while draining both pipes. A deadline concerns the
/// host transport; it is not evidence that guest descendants have terminated.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn guest_command_output_bounded(
    name: &str,
    command: &str,
    timeout: std::time::Duration,
    limit: usize,
    check: &mut (dyn FnMut() -> Result<(), crate::Error> + Send),
) -> Result<serde_json::Value, crate::Error> {
    let child =
        spawn_guest_command_with_output_authorized(name, command, true, false, check).await?;
    Ok(command_output::wait_guest_command_output_bounded(child, timeout, limit).await?)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn wait_guest_command_output(
    child: tokio::process::Child,
    timeout: std::time::Duration,
) -> io::Result<std::process::Output> {
    tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "guest command timed out"))?
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn coding_agent_observation(name: &str) -> io::Result<String> {
    let output = guest_command_output(
        name,
        "/safeyolo/safeyolo-guest observe check",
        std::time::Duration::from_secs(5),
    )
    .await
    .map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "coding-agent observation timed out",
            )
        } else {
            error
        }
    })?;
    if !output.status.success() {
        return Err(io::Error::other("coding-agent observation failed"));
    }
    let state = String::from_utf8(output.stdout).map_err(io::Error::other)?;
    match state.trim() {
        "running" | "stopped" => Ok(state.trim().into()),
        _ => Err(io::Error::other("coding-agent observation is unverified")),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn guest_exec_available(_name: &str) -> bool {
    false
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub async fn open_guest_port(_name: &str, _port: u16) -> io::Result<BoxStream> {
    Err(unavailable())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn exec_guest_command(_name: &str, _command: &str) -> io::Result<i32> {
    Err(unavailable())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub async fn spawn_guest_command(
    _name: &str,
    _command: &str,
    _inherit_stdin: bool,
) -> io::Result<tokio::process::Child> {
    Err(unavailable())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn stop_sandbox(_name: &str) -> io::Result<()> {
    Err(unavailable())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn start_sandbox(
    _name: &str,
    _ip: &str,
    _memory_mb: u64,
    _ephemeral: bool,
) -> io::Result<()> {
    Err(unavailable())
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn vz_cpus(launch_context: &serde_json::Value) -> u64 {
    launch_context
        .get("cpus")
        .and_then(serde_json::Value::as_u64)
        .filter(|&count| count > 0)
        .unwrap_or(crate::host_agents::DEFAULT_CPUS as u64)
}

#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
pub(crate) fn prepare_vz_disks(
    agent_dir: &std::path::Path,
    launch_context: &serde_json::Value,
) -> io::Result<Vec<(PathBuf, String)>> {
    use std::os::unix::fs::OpenOptionsExt;

    let Some(entries) = launch_context
        .get("block_disks")
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(Vec::new());
    };
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let disks_dir = agent_dir.join("disks");
    match std::fs::symlink_metadata(&disks_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "agent disks path is not a directory: {}",
                    disks_dir.display()
                ),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir(&disks_dir)?;
            std::fs::set_permissions(&disks_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Err(error) => return Err(error),
    }
    let mut attached = Vec::with_capacity(entries.len());
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        let id = entry
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| io::Error::other("invalid staged block disk identifier"))?;
        if id.is_empty()
            || id.len() > 20
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid staged block disk identifier",
            ));
        }
        if !seen.insert(id.to_owned()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("duplicate staged block disk identifier: {id}"),
            ));
        }
        let size_bytes = entry
            .get("size_bytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| io::Error::other("invalid staged block disk size"))?;
        if size_bytes < crate::host_boot::MIN_DISK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "staged block disk size must be at least 64 MiB",
            ));
        }
        let image = disks_dir.join(format!("{id}.img"));
        match std::fs::symlink_metadata(&image) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "block disk image must be a regular file: {}",
                            image.display()
                        ),
                    ));
                }
                if meta.len() == 0 {
                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&image)?;
                    if !file.metadata()?.file_type().is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "block disk image must be a regular file: {}",
                                image.display()
                            ),
                        ));
                    }
                    file.set_len(size_bytes)?;
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                } else if meta.len() != size_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "existing block disk image {} is {} bytes, but configured size is {} bytes; keep the existing size or remove the image file before recreating",
                            image.display(),
                            meta.len(),
                            size_bytes
                        ),
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&image)?;
                file.set_len(size_bytes)?;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            Err(error) => return Err(error),
        }
        attached.push((image, id.to_owned()));
    }
    Ok(attached)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/owned_run.rs"]
pub(crate) mod guest_command_test_run;

#[cfg(test)]
mod tests;
