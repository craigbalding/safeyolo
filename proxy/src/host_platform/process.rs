//! Cross-platform OS process argument and working-directory inspection.

#[cfg(target_os = "macos")]
use std::io;
use std::{os::unix::ffi::OsStrExt, path::PathBuf};

#[cfg(target_os = "macos")]
#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut libc::c_void, size: i32) -> i32;
    fn proc_pidpath(pid: i32, buffer: *mut libc::c_void, size: u32) -> i32;
}

#[cfg(target_os = "macos")]
pub fn vz_diagnostic_path(path: &std::path::Path) -> String {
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
fn process_arguments(pid: i32, executable: &std::path::Path) -> Option<Vec<Vec<u8>>> {
    macos_process_arguments_detail(pid, executable).ok()
}

#[cfg(target_os = "macos")]
pub fn macos_process_arguments_detail(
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
