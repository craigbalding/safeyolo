//! Files selected by a VM pipe client retain that client's NTFS authority.
use super::security;
use crate::vm::{VmOperation, VmRequest};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    Storage::FileSystem::*,
    System::{
        SystemServices::PRIVILEGE_SET_ALL_NECESSARY,
        WindowsProgramming::{DRIVE_NO_ROOT_DIR, DRIVE_REMOTE, DRIVE_UNKNOWN},
    },
};

fn bypasses_traverse(token: &security::Handle) -> io::Result<bool> {
    let name = security::wide("SeChangeNotifyPrivilege").map_err(io::Error::other)?;
    let mut luid = LUID::default();
    if unsafe { LookupPrivilegeValueW(null(), name.as_ptr(), &mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut privileges = PRIVILEGE_SET {
        PrivilegeCount: 1,
        Control: PRIVILEGE_SET_ALL_NECESSARY,
        Privilege: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let mut allowed = 0;
    if unsafe { PrivilegeCheck(token.0, &mut privileges, &mut allowed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(allowed != 0)
}

/// Lock each component from the drive root onwards before resolving its child.
/// Checking only a canonical path or a leaf allows an ancestor junction swap.
struct SelectedPath {
    _handles: Vec<File>,
    path: PathBuf,
}

impl SelectedPath {
    fn open(path: &str, directory: bool, token: &security::Handle) -> io::Result<Self> {
        let path = Path::new(path);
        security::absolute_local(path).map_err(io::Error::other)?;
        let traverse = bypasses_traverse(token)?;
        let mut handles = Vec::new();
        let ancestors: Vec<_> = path.ancestors().collect();
        let root = security::path_wide(ancestors.last().unwrap()).map_err(io::Error::other)?;
        if matches!(
            unsafe { GetDriveTypeW(root.as_ptr()) },
            DRIVE_REMOTE | DRIVE_NO_ROOT_DIR | DRIVE_UNKNOWN
        ) {
            return Err(io::Error::other(
                "VM paths require an available local drive, not a mapped network drive",
            ));
        }
        for component in ancestors.iter().rev() {
            let leaf = *component == path;
            let name = security::path_wide(component).map_err(io::Error::other)?;
            let access = READ_CONTROL
                | FILE_READ_ATTRIBUTES
                | if leaf && directory {
                    FILE_LIST_DIRECTORY
                } else {
                    0
                };
            // No write/delete sharing: also prevent an in-place reparse-tag or
            // VHDX parent-header change while the privileged consumer uses it.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    access,
                    FILE_SHARE_READ,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                    null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let file = unsafe { File::from_raw_handle(handle) };
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != (!leaf || directory)
            {
                return Err(io::Error::other(
                    "selected VM path has a reparse point or the wrong file type",
                ));
            }
            // A directory listing exposes names only. A disk will be writable
            // by the VM and therefore requires both data rights, not just metadata.
            let rights = if leaf {
                if directory {
                    FILE_LIST_DIRECTORY
                } else {
                    FILE_READ_DATA | FILE_WRITE_DATA
                }
            } else {
                FILE_TRAVERSE
            };
            if (leaf || !traverse)
                && security::granted(&file, token).map_err(io::Error::other)? & rights != rights
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "connected Windows user lacks access to the selected VM path",
                ));
            }
            handles.push(file);
        }
        Ok(Self {
            _handles: handles,
            path: path.into(),
        })
    }

    fn list(&self, after: Option<&str>) -> io::Result<Value> {
        // Keep only the next page, including for large directories. The byte
        // bound leaves room for the pipe envelope within its existing 4 KiB frame.
        let mut names = BTreeSet::new();
        let mut more = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        for entry in std::fs::read_dir(&self.path)? {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "project listing timed out; no complete page available",
                ));
            }
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| io::Error::other("project name is not valid Unicode"))?;
            if after.is_some_and(|after| name.as_str() <= after) {
                continue;
            }
            names.insert(name);
            if names.len() > 16 {
                names.pop_last();
                more = true;
            }
        }
        let mut names: Vec<_> = names.into_iter().collect();
        while serde_json::to_vec(&names)?.len() > 3000 {
            names.pop();
            more = true;
        }
        Ok(json!({"names":names,"more":more}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::state::tests::Scratch;
    use std::{cell::Cell, os::windows::fs::OpenOptionsExt};

    #[test]
    fn owner_lists_real_project_pages_without_following_entries() {
        let root = Scratch::new();
        let project = root.0.join("project");
        std::fs::create_dir(&project).unwrap();
        for n in 0..21 {
            std::fs::write(project.join(format!("file-{n:02}")), b"owner content").unwrap();
        }
        let token = security::token().unwrap();
        let selected = SelectedPath::open(project.to_str().unwrap(), true, &token).unwrap();
        let first = selected.list(None).unwrap();
        assert_eq!(first["names"].as_array().unwrap().len(), 16);
        assert_eq!(first["names"][0], "file-00");
        assert_eq!(first["more"], true);
        let second = selected.list(Some("file-15")).unwrap();
        assert_eq!(second["names"].as_array().unwrap().len(), 5);
        assert_eq!(second["names"][0], "file-16");
        assert_eq!(second["more"], false);
        assert_eq!(
            selected.list(Some("file-20")).unwrap(),
            json!({"names":[],"more":false})
        );
    }

    #[test]
    fn selection_holds_leaf_and_ancestors_against_rename_and_write() {
        let root = Scratch::new();
        let parent = root.0.join("disks");
        std::fs::create_dir(&parent).unwrap();
        let path = parent.join("disk.vhdx");
        std::fs::write(&path, b"disk control; no VM or real VHDX").unwrap();
        let token = security::token().unwrap();
        let selected = SelectedPath::open(path.to_str().unwrap(), false, &token).unwrap();
        for (from, to) in [
            (&path, parent.join("replacement")),
            (&parent, root.0.join("moved")),
        ] {
            assert_eq!(
                std::fs::rename(from, to).unwrap_err().raw_os_error(),
                Some(32)
            );
        }
        assert_eq!(
            File::options()
                .write(true)
                .share_mode(FILE_SHARE_READ)
                .open(&path)
                .unwrap_err()
                .raw_os_error(),
            Some(32)
        );
        drop(selected);
        std::fs::rename(&parent, root.0.join("moved")).unwrap();
    }

    #[test]
    fn missing_and_wrong_type_paths_do_not_reach_hyperv() {
        let root = Scratch::new();
        let token = security::token().unwrap();
        let calls = Cell::new(0);
        for disk in [root.0.join("missing.vhdx"), root.0.clone()] {
            let request: VmRequest = serde_json::from_value(json!({
                "vm_id":"00112233-4455-6677-8899-aabbccddeeff",
                "operation":"attach_disk", "disk":disk.to_str().unwrap()
            }))
            .unwrap();
            let result = execute(&request, &token, |_| {
                calls.set(calls.get() + 1);
                json!({})
            });
            assert!(result["error"].is_string());
            assert_eq!(result["uncertain"], false);
        }
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn disk_data_access_is_checked_even_when_service_can_open_metadata() {
        use windows_sys::Win32::Security::Authorization::*;
        let root = Scratch::new();
        let path = root.0.join("denied.vhdx");
        std::fs::write(&path, b"disk control; no VM").unwrap();
        let token = security::token().unwrap();
        let sid = security::identity(&token).unwrap().principal;
        let sddl = security::wide(&format!("D:P(D;;0x3;;;{sid})(A;;FA;;;{sid})")).unwrap();
        let mut raw = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut raw,
                    null_mut(),
                )
            },
            0
        );
        let descriptor = security::Local(raw);
        let (mut present, mut acl, mut defaulted) = (0, null_mut(), 0);
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted)
            },
            0
        );
        let file = File::options()
            .access_mode(WRITE_DAC)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&path)
            .unwrap();
        assert_eq!(
            unsafe {
                SetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    acl,
                    null_mut(),
                )
            },
            0
        );
        drop(file);
        let request: VmRequest = serde_json::from_value(json!({
            "vm_id":"00112233-4455-6677-8899-aabbccddeeff", "operation":"attach_disk",
            "disk":path.to_str().unwrap()
        }))
        .unwrap();
        let result = execute(&request, &token, |_| {
            panic!("access-denied path reached Hyper-V")
        });
        assert!(result["error"].as_str().unwrap().contains("lacks access"));
        assert_eq!(result["uncertain"], false);
    }
}

pub(super) fn execute(
    request: &VmRequest,
    token: &security::Handle,
    hyperv: impl FnOnce(&VmRequest) -> Value,
) -> Value {
    let result = match request.operation {
        VmOperation::AttachDisk => {
            SelectedPath::open(request.disk.as_deref().unwrap(), false, token)
                .map(|_selected| hyperv(request))
        }
        VmOperation::ListProject => {
            SelectedPath::open(request.project.as_deref().unwrap(), true, token)
                .and_then(|selected| selected.list(request.after.as_deref()))
        }
        _ => return hyperv(request),
    };
    result.unwrap_or_else(|error| json!({"error":error.to_string(),"uncertain":false}))
}
