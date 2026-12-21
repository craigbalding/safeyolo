use std::{
    ffi::CString,
    fs::{self, File, Metadata},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use crate::operator_actions::service_triage::linux::read;

const NO_XDEV: u64 = 0x01;
const NO_SYMLINKS: u64 = 0x04;
const BENEATH: u64 = 0x08;
const ENTRY_LIMIT: usize = 2048;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn open(dir: i32, path: &Path, resolve: u64) -> io::Result<File> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // openat2 resolves and opens the complete path in one kernel operation.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            path.as_ptr(),
            &how,
            size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn root(path: &Path) -> Option<File> {
    let fd = open(libc::AT_FDCWD, path, NO_SYMLINKS).ok()?;
    let metadata = fd.metadata().ok()?;
    (metadata.is_dir() || metadata.is_file()).then_some(fd)
}

fn fd_path(fd: &File) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

fn mount_id(fd: &File) -> Option<u64> {
    let info = read(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
}

fn identity(fd: &File, account: Option<&str>) -> Option<Value> {
    let metadata = fd.metadata().ok()?;
    let boot = read("/proc/sys/kernel/random/boot_id")?;
    let uid = account
        .map(lookup_account)
        .transpose()
        .ok()?
        .map(|account| account.uid);
    Some(
        json!({"device":metadata.dev(),"inode":metadata.ino(),"mount_id":mount_id(fd)?,
        "boot_id":boot.trim(),"account_uid":uid}),
    )
}

pub(super) fn pin(path: &Path, account: Option<&str>) -> Option<Value> {
    identity(&root(path)?, account)
}

struct Account {
    uid: u32,
    groups: Vec<u32>,
}

fn lookup_account(name: &str) -> io::Result<Account> {
    let name = CString::new(name)?;
    let mut buffer = vec![0_u8; 65536];
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let status = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            entry.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Account unavailable",
        ));
    }
    let entry = unsafe { entry.assume_init() };
    let mut groups = vec![0; 256];
    let mut length = groups.len() as i32;
    let status = unsafe {
        libc::getgrouplist(
            name.as_ptr(),
            entry.pw_gid,
            groups.as_mut_ptr(),
            &mut length,
        )
    };
    if status < 0 || length < 0 || length as usize > groups.len() {
        return Err(io::Error::other("Account group membership unavailable"));
    }
    groups.truncate(length as usize);
    Ok(Account {
        uid: entry.pw_uid,
        groups,
    })
}

fn acl(fd: &File) -> io::Result<Vec<AclEntry>> {
    let name = c"system.posix_acl_access";
    let path = CString::new(fd_path(fd))?;
    let mut bytes = vec![0_u8; 4096];
    let count = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if count < 0 {
        let error = io::Error::last_os_error();
        return if matches!(error.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) {
            Ok(vec![])
        } else {
            Err(error)
        };
    }
    bytes.truncate(count as usize);
    if !bytes.starts_with(&[2, 0, 0, 0]) || !(bytes.len() - 4).is_multiple_of(8) {
        return Err(io::Error::other("Invalid POSIX ACL"));
    }
    bytes[4..]
        .chunks_exact(8)
        .map(|entry| {
            let tag = match u16::from_le_bytes([entry[0], entry[1]]) {
                1 => "owner",
                2 => "user",
                4 => "owning_group",
                8 => "group",
                16 => "mask",
                32 => "other",
                _ => return Err(io::Error::other("Unknown POSIX ACL entry")),
            };
            let perms = u16::from_le_bytes([entry[2], entry[3]]);
            if perms > 7 {
                return Err(io::Error::other("Invalid POSIX ACL permissions"));
            }
            let id = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
            Ok(AclEntry {
                tag,
                id: (id != u32::MAX).then_some(id),
                permissions: perms as u8,
            })
        })
        .collect()
}

#[derive(serde::Serialize)]
struct AclEntry {
    tag: &'static str,
    id: Option<u32>,
    permissions: u8,
}

fn permissions(account: &Account, meta: &Metadata, entries: &[AclEntry]) -> u8 {
    let mode = meta.mode();
    if account.uid == meta.uid() {
        return ((mode >> 6) & 7) as u8;
    }
    let mask = entries
        .iter()
        .find(|entry| entry.tag == "mask")
        .map_or(7, |entry| entry.permissions);
    if let Some(user) = entries
        .iter()
        .find(|entry| entry.tag == "user" && entry.id == Some(account.uid))
    {
        return user.permissions & mask;
    }
    let mut group_perm = account
        .groups
        .contains(&meta.gid())
        .then_some(((mode >> 3) & 7) as u8);
    if group_perm.is_some()
        && let Some(group) = entries.iter().find(|entry| entry.tag == "owning_group")
    {
        group_perm = Some(group.permissions);
    }
    for entry in entries.iter().filter(|entry| {
        entry.tag == "group" && entry.id.is_some_and(|id| account.groups.contains(&id))
    }) {
        group_perm = Some(group_perm.unwrap_or(0) | entry.permissions);
    }
    group_perm.map_or((mode & 7) as u8, |permissions| permissions & mask)
}

fn account_access(path: &Path, fd: &File, account: &Account) -> io::Result<Value> {
    let mut ancestors: Vec<_> = path.ancestors().skip(1).collect();
    ancestors.reverse();
    for ancestor in ancestors {
        let parent = open(libc::AT_FDCWD, ancestor, NO_SYMLINKS)?;
        let meta = parent.metadata()?;
        if !meta.is_dir() {
            return Err(io::Error::other("Ancestor changed during inspection"));
        }
        if permissions(account, &meta, &acl(&parent)?) & 1 == 0 {
            return Ok(
                json!({"can_read":false,"blocked_at":ancestor,"reason":"directory search permission denied by mode or access ACL"}),
            );
        }
    }
    let metadata = fd.metadata()?;
    let access = permissions(account, &metadata, &acl(fd)?);
    let can_read = if metadata.is_dir() {
        access & 5 == 5
    } else {
        access & 4 == 4
    };
    Ok(
        json!({"can_read":can_read,"reason":if can_read {"mode and access ACL permit read"} else {"target mode or access ACL denies read"}}),
    )
}

fn capacity(fd: &File) -> Option<Value> {
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(fd.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    Some(
        json!({"total_bytes":stats.f_blocks.saturating_mul(stats.f_frsize),
        "available_bytes":stats.f_bavail.saturating_mul(stats.f_frsize),
        "total_inodes":stats.f_files,"available_inodes":stats.f_favail}),
    )
}

fn mount(fd: &File) -> Option<Value> {
    let id = mount_id(fd)?;
    let info = read("/proc/self/mountinfo")?;
    info.lines().find_map(|line| {
        let (before, after) = line.split_once(" - ")?;
        let mut fields = before.split_whitespace();
        if fields.next()?.parse::<u64>().ok()? != id { return None; }
        Some(json!({"mount_point_escaped":fields.nth(3)?,"filesystem_type":after.split_whitespace().next()?}))
    })
}

#[derive(Default)]
struct Usage {
    examined: usize,
    bytes: u64,
    complete: bool,
    large: Vec<(u64, PathBuf)>,
    links: Vec<Value>,
}

fn walk(root: &File, directory: &File, relative: &Path, depth: u8, usage: &mut Usage) {
    if depth >= 16 {
        usage.complete = false;
        return;
    }
    let Ok(entries) = fs::read_dir(fd_path(directory)) else {
        usage.complete = false;
        return;
    };
    for entry in entries {
        if usage.examined == ENTRY_LIMIT {
            usage.complete = false;
            return;
        }
        usage.examined += 1;
        let Ok(entry) = entry else {
            usage.complete = false;
            continue;
        };
        let path = relative.join(entry.file_name());
        let Ok(fd) = open(root.as_raw_fd(), &path, BENEATH | NO_SYMLINKS | NO_XDEV) else {
            usage.complete = false;
            continue;
        };
        let Ok(meta) = fd.metadata() else {
            usage.complete = false;
            continue;
        };
        if meta.is_dir() {
            walk(root, &fd, &path, depth + 1, usage);
        } else if meta.is_file() {
            usage.bytes = usage.bytes.saturating_add(meta.len());
            usage.large.push((meta.len(), path));
            usage.large.sort_unstable_by(|a, b| b.cmp(a));
            usage.large.truncate(8);
        } else if meta.file_type().is_symlink() && usage.links.len() < 32 {
            let mut buffer = [0_u8; 4096];
            let length = unsafe {
                libc::readlinkat(
                    fd.as_raw_fd(),
                    c"".as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if length >= 0 {
                usage.links.push(json!({"path":path.to_string_lossy(),"target":String::from_utf8_lossy(&buffer[..length as usize])}));
            }
        }
    }
}

pub(super) fn observe(
    path: &Path,
    name: Option<&str>,
    approved: &Value,
    view: &str,
) -> Result<Value, &'static str> {
    let fd = root(path).ok_or("Approved path unavailable or contains a symlink")?;
    if identity(&fd, name).as_ref() != Some(approved) {
        return Err("Approved path or account identity changed");
    }
    let metadata = fd.metadata().map_err(|_| "Path metadata unavailable")?;
    let result = if view == "disk_usage" {
        let mut usage = Usage {
            complete: true,
            ..Usage::default()
        };
        if metadata.is_dir() {
            walk(&fd, &fd, Path::new(""), 0, &mut usage);
        } else {
            usage.bytes = metadata.len();
            usage.examined = 1;
        }
        json!({"examined":usage.examined,"complete":usage.complete,"apparent_file_bytes":usage.bytes,
            "largest_files":usage.large.into_iter().map(|(bytes,path)| json!({"path":path.to_string_lossy(),"bytes":bytes})).collect::<Vec<_>>(),
            "symlinks_sample":usage.links})
    } else {
        let access = name.map(|name| {
            let inspection = (|| {
                let account = lookup_account(name).map_err(|_| "Account unavailable")?;
                if Some(u64::from(account.uid)) != approved["account_uid"].as_u64() {
                    return Err("Approved account identity changed");
                }
                if account.uid == 0 {
                    return Ok(json!({"can_read":null,"reason":"root access depends on effective capabilities"}));
                }
                account_access(path, &fd, &account).map_err(|_| "Account permission evidence unavailable")
            })();
            inspection.unwrap_or_else(|reason| json!({"can_read":null,"reason":reason}))
        });
        json!({"mode":format!("{:04o}",metadata.mode() & 0o7777),"uid":metadata.uid(),"gid":metadata.gid(),
            "acl":acl(&fd).ok(),"mount":mount(&fd),"capacity":capacity(&fd),"account_access":access,
            "access_basis":"POSIX modes and access ACLs; additional enforcement may apply"})
    };
    if pin(path, name).as_ref() != Some(approved) {
        return Err("Approved path or account identity changed during inspection");
    }
    Ok(result)
}
