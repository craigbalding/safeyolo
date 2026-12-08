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
    Storage::FileSystem::*,
    System::WindowsProgramming::{DRIVE_NO_ROOT_DIR, DRIVE_REMOTE, DRIVE_UNKNOWN},
};

/// Lock each component from the drive root onwards before resolving its child.
/// Checking only a canonical path or a leaf allows an ancestor junction swap.
struct SelectedPath {
    _handles: Vec<File>,
    path: PathBuf,
}

fn open_component(
    path: &Path,
    access: u32,
    directory: bool,
) -> io::Result<(File, BY_HANDLE_FILE_INFORMATION)> {
    let name = security::path_wide(path).map_err(io::Error::other)?;
    // Data/traverse opens participate in sharing checks. Metadata-only opens
    // cannot themselves hold a name against replacement. Only directory opens
    // need backup semantics; a disk access check must use ordinary file access.
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            flags,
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
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
    {
        return Err(io::Error::other(
            "selected VM path has a reparse point or the wrong file type",
        ));
    }
    Ok((file, info))
}

impl SelectedPath {
    fn open(path: &str, directory: bool, token: &security::Handle) -> io::Result<Self> {
        let path = Path::new(path);
        security::absolute_local(path).map_err(io::Error::other)?;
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
            // Hold ancestors in the service's namespace without requiring the
            // caller to list them. The caller's actual leaf open below applies
            // Windows traversal, DACL and mandatory-integrity rules itself.
            let (file, info) = open_component(
                component,
                if leaf && !directory {
                    FILE_READ_ATTRIBUTES
                } else {
                    FILE_TRAVERSE | FILE_READ_ATTRIBUTES
                },
                !leaf || directory,
            )?;
            if leaf {
                let revert = security::impersonate(token).map_err(io::Error::other)?;
                let (caller_file, caller_info) = open_component(
                    path,
                    FILE_READ_ATTRIBUTES
                        | if directory {
                            FILE_LIST_DIRECTORY
                        } else {
                            FILE_READ_DATA | FILE_WRITE_DATA
                        },
                    directory,
                )?;
                drop(revert);
                // Per-logon drive aliases must not authorize one file and pass
                // a different service-namespace file to the privileged consumer.
                if (
                    info.dwVolumeSerialNumber,
                    info.nFileIndexHigh,
                    info.nFileIndexLow,
                ) != (
                    caller_info.dwVolumeSerialNumber,
                    caller_info.nFileIndexHigh,
                    caller_info.nFileIndexLow,
                ) {
                    return Err(io::Error::other(
                        "caller and service resolve the selected path to different files",
                    ));
                }
                handles.push(caller_file);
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
    use windows_sys::Win32::{
        Security::*,
        System::{SystemServices::SE_GROUP_INTEGRITY, Threading::*},
    };

    #[test]
    fn disk_selection_reverts_before_calling_hyperv() {
        let root = Scratch::new();
        let path = root.0.join("disk.vhdx");
        std::fs::write(&path, b"disk control; no VM").unwrap();
        let request: VmRequest = serde_json::from_value(json!({
            "vm_id":"00112233-4455-6677-8899-aabbccddeeff", "operation":"attach_disk",
            "disk":path.to_str().unwrap()
        }))
        .unwrap();
        let result = execute(&request, &security::token().unwrap(), |_| {
            let mut raw = null_mut();
            assert_eq!(
                unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) },
                0
            );
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(ERROR_NO_TOKEN as i32)
            );
            json!({"called":true})
        });
        assert_eq!(result, json!({"called":true}));
    }

    #[test]
    fn low_integrity_caller_cannot_attach_a_medium_integrity_disk() {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        let root = Scratch::new();
        let path = root.0.join("disk.vhdx");
        std::fs::write(&path, b"medium integrity disk control; no VM").unwrap();
        let source = security::token().unwrap();
        let mut raw = null_mut();
        assert_ne!(
            unsafe {
                DuplicateTokenEx(
                    source.0,
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_ADJUST_DEFAULT,
                    null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut raw,
                )
            },
            0
        );
        let low = security::Handle::new(raw, "low integrity test token").unwrap();
        let sid_text = security::wide("S-1-16-4096").unwrap();
        let mut raw = null_mut();
        assert_ne!(
            unsafe { ConvertStringSidToSidW(sid_text.as_ptr(), &mut raw) },
            0
        );
        let sid = security::Local(raw);
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid.0,
                Attributes: SE_GROUP_INTEGRITY as u32,
            },
        };
        assert_ne!(
            unsafe {
                SetTokenInformation(
                    low.0,
                    TokenIntegrityLevel,
                    (&label as *const TOKEN_MANDATORY_LABEL).cast(),
                    (size_of::<TOKEN_MANDATORY_LABEL>() as u32) + GetLengthSid(sid.0),
                )
            },
            0
        );
        {
            let _revert = security::impersonate(&low).unwrap();
            File::open(&path).unwrap();
            assert_eq!(
                File::options()
                    .write(true)
                    .open(&path)
                    .unwrap_err()
                    .raw_os_error(),
                Some(5)
            );
        }
        let request: VmRequest = serde_json::from_value(json!({
            "vm_id":"00112233-4455-6677-8899-aabbccddeeff", "operation":"attach_disk",
            "disk":path.to_str().unwrap()
        }))
        .unwrap();
        let result = execute(&request, &low, |_| {
            panic!("integrity denial reached Hyper-V")
        });
        assert_eq!(result["win32_error"], 5, "{result}");
        assert_eq!(result["uncertain"], false);
    }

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
        // Match the protected-DACL setup rights used by state permissions.
        let file = File::options()
            .access_mode(READ_CONTROL | WRITE_DAC)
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
        // Establish that setup succeeded and distinguish metadata access from
        // the actual read/write authority required by disk attachment.
        let metadata = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&path)
            .unwrap();
        assert!(metadata.metadata().unwrap().is_file());
        drop(metadata);
        assert_eq!(
            File::options()
                .read(true)
                .write(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(&path)
                .unwrap_err()
                .raw_os_error(),
            Some(ERROR_ACCESS_DENIED as i32)
        );
        {
            // Match selection's token and exact rights without backup intent.
            let _revert = security::impersonate(&token).unwrap();
            assert_eq!(
                File::options()
                    .access_mode(FILE_READ_ATTRIBUTES | FILE_READ_DATA | FILE_WRITE_DATA)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .open(&path)
                    .unwrap_err()
                    .raw_os_error(),
                Some(ERROR_ACCESS_DENIED as i32)
            );
        }
        let request: VmRequest = serde_json::from_value(json!({
            "vm_id":"00112233-4455-6677-8899-aabbccddeeff", "operation":"attach_disk",
            "disk":path.to_str().unwrap()
        }))
        .unwrap();
        let result = execute(&request, &token, |_| {
            panic!("access-denied path reached Hyper-V")
        });
        assert_eq!(result["win32_error"], 5, "{result}");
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
    result.unwrap_or_else(|error| json!({"error":error.to_string(),"win32_error":error.raw_os_error(),"uncertain":false}))
}
