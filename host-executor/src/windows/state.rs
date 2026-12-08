//! Native Windows state files. Check the opened handle; create with a protected
//! DACL before writing bytes. Filesystem identity is the volume/file ID, not a UID.

use super::security;
use std::{
    fs::File,
    io,
    mem::zeroed,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
};

fn open(path: &Path, access: u32, disposition: u32, share: u32) -> io::Result<File> {
    let path = std::path::absolute(path)?;
    let path = path.as_path();
    security::absolute_local(path).map_err(io::Error::other)?;
    security::protected_parent(
        path.parent()
            .ok_or_else(|| io::Error::other("state file has no parent"))?,
    )
    .map_err(io::Error::other)?;
    let descriptor = security::private_descriptor().map_err(io::Error::other)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let path_wide = security::path_wide(path).map_err(io::Error::other)?;
    // SAFETY: path/descriptor/output remain live. File adopts the only handle.
    let handle = unsafe {
        CreateFileW(
            path_wide.as_ptr(),
            access | READ_CONTROL,
            share,
            &attributes,
            disposition,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_handle(handle) };
    let info = information(&file)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private state requires a regular file with one link and no reparse point",
        ));
    }
    security::private_acl(&file, path, true).map_err(io::Error::other)?;
    Ok(file)
}

/// Exclusive creation preserves AlreadyExists, including an existing reparse leaf.
pub fn create_private_state_file(path: &Path) -> io::Result<File> {
    open(
        path,
        GENERIC_READ | GENERIC_WRITE,
        CREATE_NEW,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

/// Read and validate the same handle. This never creates, repairs or truncates state.
pub fn read_private_state_file(path: &Path) -> io::Result<File> {
    open(
        path,
        GENERIC_READ,
        OPEN_EXISTING,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

pub(super) fn open_private_state_file(path: &Path) -> io::Result<File> {
    // Lock files keep the existing no-delete sharing contract for their lifetime.
    open(
        path,
        GENERIC_READ | GENERIC_WRITE,
        OPEN_ALWAYS,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )
}

/// Append through the kernel's append-only access, including concurrent writers.
/// Creation and every existing handle pass the same private-state validation.
pub fn append_private_state_file(path: &Path) -> io::Result<File> {
    open(
        path,
        GENERIC_READ | FILE_APPEND_DATA,
        OPEN_ALWAYS,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )
}

/// Selected ordinary inputs need leaf/type checks, without adopting private
/// storage's account ACL or local-path requirements. Ancestors retain normal
/// Windows path resolution, just as Unix O_NOFOLLOW applies only to the leaf.
pub fn open_regular_file(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let info = information(&file)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "selected input must be a regular non-reparse file",
        ));
    }
    Ok(file)
}

/// Observe the selected object itself, including a symlink, without reading its target.
pub fn open_metadata(path: &Path) -> io::Result<File> {
    File::options()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Account-available and total bytes on the filesystem containing this path.
pub fn disk_space(path: &Path) -> io::Result<(u64, u64)> {
    let path = security::path_wide(path).map_err(io::Error::other)?;
    let (mut available, mut total) = (0, 0);
    // SAFETY: the terminated path and both integer outputs remain live.
    if unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut available, &mut total, null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((available, total))
}

fn information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut information = unsafe { zeroed() };
    // SAFETY: the File owns the live handle and information is writable/aligned.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(information)
}

/// Stable identity also detects replacement with the same length and timestamps.
pub fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    let info = information(file)?;
    Ok((
        u64::from(info.dwVolumeSerialNumber),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

/// Native change time includes metadata edits that leave length and mtime alone.
pub fn file_change_time(file: &File) -> io::Result<i128> {
    let mut basic = std::mem::MaybeUninit::<FILE_BASIC_INFO>::uninit();
    // SAFETY: the live handle is borrowed and the output has its ABI's size.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            basic.as_mut_ptr().cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(i128::from(unsafe { basic.assume_init() }.ChangeTime) * 100 - 11_644_473_600_000_000_000)
}

/// Apply the equivalent of an explicit chmod(0600) to this existing handle.
/// The caller must do this before writing secret bytes to a temporary file.
pub fn set_private_state_permissions(file: &File, path: &Path) -> io::Result<()> {
    // Reopen the same filesystem object with WRITE_DAC. A normal tempfile
    // handle need not have requested that right; reopening by path could race.
    let handle = unsafe {
        ReOpenFile(
            file.as_raw_handle(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handle = security::Handle(handle);
    let descriptor = security::private_descriptor().map_err(io::Error::other)?;
    let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
    // SAFETY: the descriptor allocation owns the ACL through SetSecurityInfo.
    if unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    let status = unsafe {
        SetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    security::private_acl(file, path, true).map_err(io::Error::other)
}

/// Create missing directories privately, and validate existing ones without
/// changing their ACL. Inheritable entries protect ordinary child creation too.
pub fn create_private_state_directory(path: &Path) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    let path = path.as_path();
    security::absolute_local(path).map_err(io::Error::other)?;
    if path.try_exists()? {
        return security::protected(path, true)
            .map(|_| ())
            .map_err(io::Error::other);
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("state directory has no parent"))?;
    if parent.try_exists()? {
        security::protected_parent(parent).map_err(io::Error::other)?;
    } else {
        create_private_state_directory(parent)?;
    }
    let owner = security::identity(&security::token().map_err(io::Error::other)?)
        .map_err(io::Error::other)?
        .principal;
    let text = security::wide(&format!(
        "O:{owner}D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;{owner})"
    ))
    .map_err(io::Error::other)?;
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = security::Local(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let path_wide = security::path_wide(path).map_err(io::Error::other)?;
    if unsafe { CreateDirectoryW(path_wide.as_ptr(), &attributes) } == 0 {
        let error = io::Error::last_os_error();
        // A concurrent creator is acceptable only after the normal ACL/type check.
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    security::protected(path, true)
        .map(|_| ())
        .map_err(io::Error::other)
}

/// The owner comparison uses the process token SID, including ordinary accounts.
pub fn path_owned_by_current_user(path: &Path) -> io::Result<bool> {
    let file = File::options()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = security::Local(descriptor);
    let token = security::token().map_err(io::Error::other)?;
    // Use the canonical token SID conversion already used by the executor.
    let actual = security::sid(owner).map_err(io::Error::other)?;
    let expected = security::identity(&token)
        .map_err(io::Error::other)?
        .principal;
    drop(descriptor);
    Ok(actual == expected)
}

/// Validate existing operator-owned staging paths without changing their ACL.
/// Public configuration may be readable by others; secret state must be private.
pub fn validate_owned_path(path: &Path, directory: bool, private: bool) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    security::protected_path(&path, directory, private).map_err(io::Error::other)?;
    if !path_owned_by_current_user(&path)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path is not owned by the current operator",
        ));
    }
    if !directory && information(&open_regular_file(&path)?)?.nNumberOfLinks != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "operator state must have one link",
        ));
    }
    Ok(())
}

/// Rename the flushed source handle, preserving already-open destination readers.
/// The caller marks publication committed before flushing metadata with sync_all,
/// so a later flush error cannot be reported as a pre-publication failure.
pub fn replace_state_file(source: &File, destination: &Path) -> io::Result<()> {
    let destination = std::path::absolute(destination)?;
    let name = security::path_wide(&destination).map_err(io::Error::other)?;
    let bytes = (name.len() - 1)
        .checked_mul(size_of::<u16>())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "state path is too long"))?;
    let size = std::mem::offset_of!(FILE_RENAME_INFO, FileName) + bytes as usize + size_of::<u16>();
    let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // FILE_RENAME_FLAG_REPLACE_IF_EXISTS and FILE_RENAME_FLAG_POSIX_SEMANTICS
    // (Win32 FILE_RENAME_INFO / FileRenameInfoEx). Existing readers keep their
    // old file; subsequent opens select the replacement. No cross-volume copy.
    const REPLACE_IF_EXISTS: u32 = 0x1;
    const POSIX_SEMANTICS: u32 = 0x2;
    // SAFETY: the aligned zeroed buffer includes the complete variable-length
    // UTF-16 name, including its terminator. Windows consumes it synchronously.
    unsafe {
        (*info).Anonymous.Flags = REPLACE_IF_EXISTS | POSIX_SEMANTICS;
        (*info).FileNameLength = bytes;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            name.len(),
        );
    }
    // Reopen this exact source object with rename rights; never resolve its
    // pathname again after writing. Keep write-through on the metadata handle.
    let handle = unsafe {
        ReOpenFile(
            source.as_raw_handle(),
            DELETE | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_WRITE_THROUGH,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handle = security::Handle(handle);
    if unsafe { SetFileInformationByHandle(handle.0, FileRenameInfoEx, info.cast(), size as u32) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::{
        io::{Read, Seek, Write},
        path::PathBuf,
        process::Command,
    };

    pub(in crate::windows) struct Scratch(pub(in crate::windows) PathBuf);
    impl Scratch {
        pub(in crate::windows) fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "safeyolo-state-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            create_private_state_directory(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn grant_access(path: &Path, entry: &str) {
        let output = Command::new("icacls.exe")
            .arg(path)
            .args(["/grant", entry])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn grant_public_read(path: &Path) {
        grant_access(path, "*S-1-1-0:(R)");
    }

    #[test]
    fn owner_rights_is_private_on_leaves_and_ancestors() {
        let root = Scratch::new();
        let path = root.0.join("secret");
        let mut file = create_private_state_file(&path).unwrap();
        file.write_all(b"retained").unwrap();
        drop(file);
        grant_access(&path, "*S-1-3-4:(F)");
        let mut contents = Vec::new();
        read_private_state_file(&path)
            .unwrap()
            .read_to_end(&mut contents)
            .unwrap();
        assert_eq!(contents, b"retained");
        drop(open_private_state_file(&path).unwrap());
        drop(append_private_state_file(&path).unwrap());
        validate_owned_path(&path, false, true).unwrap();

        grant_access(&root.0, "*S-1-3-4:(F)");
        create_private_state_directory(&root.0).unwrap();
        // New state validates the same owner-relative entry as an ancestor,
        // where replacement rights rather than leaf read rights matter.
        drop(create_private_state_file(&root.0.join("new-secret")).unwrap());
        drop(read_private_state_file(&path).unwrap());
    }

    #[test]
    fn owner_rights_does_not_hide_unrelated_leaf_or_ancestor_access() {
        let root = Scratch::new();
        let path = root.0.join("secret");
        let mut file = create_private_state_file(&path).unwrap();
        file.write_all(b"retained").unwrap();
        drop(file);
        grant_access(&path, "*S-1-3-4:(F)");
        grant_public_read(&path);
        assert!(read_private_state_file(&path).is_err());
        assert!(open_private_state_file(&path).is_err());
        assert!(append_private_state_file(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"retained");

        grant_access(&root.0, "*S-1-3-4:(F)");
        grant_access(&root.0, "*S-1-1-0:(F)");
        let new_path = root.0.join("new-secret");
        assert!(create_private_state_file(&new_path).is_err());
        assert!(!new_path.try_exists().unwrap());
    }

    #[test]
    fn readable_configuration_is_distinct_from_private_secret_state() {
        let root = Scratch::new();
        let path = root.0.join("configuration");
        drop(create_private_state_file(&path).unwrap());
        validate_owned_path(&path, false, true).unwrap();
        grant_public_read(&path);
        validate_owned_path(&path, false, false).unwrap();
        assert!(validate_owned_path(&path, false, true).is_err());
        let alias = root.0.join("hard-link");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(validate_owned_path(&path, false, false).is_err());
    }

    #[test]
    fn metadata_open_observes_a_link_and_storage_query_reports_real_capacity() {
        let root = Scratch::new();
        let path = root.0.join("input");
        drop(create_private_state_file(&path).unwrap());
        let alias = root.0.join("alias");
        std::os::windows::fs::symlink_file(&path, &alias).unwrap();
        let original = open_metadata(&path).unwrap();
        let link = open_metadata(&alias).unwrap();
        assert_ne!(
            file_identity(&original).unwrap(),
            file_identity(&link).unwrap()
        );
        assert!(link.metadata().unwrap().file_type().is_symlink());
        let (available, total) = disk_space(&root.0).unwrap();
        assert!(total > 0 && available <= total);
    }

    #[test]
    fn exclusive_creation_identity_and_write_through_replacement() {
        let root = Scratch::new();
        let path = root.0.join("secret");
        let mut original = create_private_state_file(&path).unwrap();
        original.write_all(b"original").unwrap();
        original.sync_all().unwrap();
        assert_eq!(
            create_private_state_file(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(path_owned_by_current_user(&path).unwrap());
        let original_id = file_identity(&original).unwrap();
        let temporary = root.0.join("replacement");
        let mut replacement = create_private_state_file(&temporary).unwrap();
        replacement.write_all(b"replaced").unwrap();
        replacement.sync_all().unwrap();
        let replacement_id = file_identity(&replacement).unwrap();
        assert_ne!(original_id, replacement_id);
        replace_state_file(&replacement, &path).unwrap();
        replacement.sync_all().unwrap();
        assert_eq!(
            file_identity(&read_private_state_file(&path).unwrap()).unwrap(),
            replacement_id
        );
        let mut bytes = String::new();
        // The original handle remains bound to its old file, even after rename.
        original.rewind().unwrap();
        original.read_to_string(&mut bytes).unwrap();
        assert_eq!(bytes, "original");
        drop((original, replacement));
    }

    #[test]
    fn metadata_change_time_is_independent_of_length_and_write_time() {
        let root = Scratch::new();
        let path = root.0.join("version");
        let mut file = create_private_state_file(&path).unwrap();
        file.write_all(b"record").unwrap();
        file.sync_all().unwrap();
        let identity = file_identity(&file).unwrap();
        let modified = file.metadata().unwrap().modified().unwrap();
        let before = file_change_time(&file).unwrap();
        let changed = before + 1_000_000_000;
        let basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: ((changed + 11_644_473_600_000_000_000) / 100) as i64,
            FileAttributes: 0,
        };
        // Change only native metadata, reproducing a cache-invalidating edit
        // whose content length, write timestamp and file identity stay fixed.
        assert_ne!(
            unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileBasicInfo,
                    std::ptr::from_ref(&basic).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                )
            },
            0
        );
        assert_eq!(file_change_time(&file).unwrap(), changed);
        assert_eq!(file.metadata().unwrap().len(), 6);
        assert_eq!(file.metadata().unwrap().modified().unwrap(), modified);
        assert_eq!(file_identity(&file).unwrap(), identity);
    }

    #[test]
    fn append_ignores_seek_and_retains_private_state_validation() {
        let root = Scratch::new();
        let path = root.0.join("events");
        let mut first = append_private_state_file(&path).unwrap();
        let mut second = append_private_state_file(&path).unwrap();
        first.write_all(b"one").unwrap();
        second.rewind().unwrap();
        second.write_all(b"two").unwrap();
        first.rewind().unwrap();
        first.write_all(b"three").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"onetwothree");
        drop((first, second));
        grant_public_read(&path);
        assert!(append_private_state_file(&path).is_err());
    }

    #[test]
    fn private_lock_keeps_its_name_and_excludes_another_open() {
        let root = Scratch::new();
        let path = root.0.join("host-setup.lock");
        let first = open_private_state_file(&path).unwrap();
        let second = open_private_state_file(&path).unwrap();
        first.lock().unwrap();
        let error: io::Error = second.try_lock().unwrap_err().into();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(std::fs::remove_file(&path).is_err());
        assert_eq!(
            create_private_state_file(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let duplicate = first.try_clone().unwrap();
        drop(duplicate);
        assert!(second.try_lock().is_err());
        drop(first);
        second.try_lock().unwrap();
        drop(second);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn private_creation_and_existing_state_acl_are_distinct() {
        let root = Scratch::new();
        grant_public_read(&root.0);
        let path = root.0.join("secret");
        let file = create_private_state_file(&path).unwrap();
        // File creation installs a protected DACL even below a readable parent.
        drop(read_private_state_file(&path).unwrap());
        grant_public_read(&path);
        assert!(read_private_state_file(&path).is_err());
        assert!(open_regular_file(&path).is_ok());
        assert!(create_private_state_directory(&root.0).is_err());
        // An explicit permission change uses the already-open handle.
        set_private_state_permissions(&file, &path).unwrap();
        drop(read_private_state_file(&path).unwrap());
    }

    #[test]
    fn hard_links_and_reparse_leaves_are_not_private_files() {
        let root = Scratch::new();
        let path = root.0.join("secret");
        drop(create_private_state_file(&path).unwrap());
        std::fs::write(&path, b"retained").unwrap();
        let alias = root.0.join("hard-link");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(read_private_state_file(&path).is_err());
        assert!(open_regular_file(&alias).is_ok());
        std::fs::remove_file(alias).unwrap();
        let alias = root.0.join("reparse");
        std::os::windows::fs::symlink_file(&path, &alias).unwrap();
        assert!(read_private_state_file(&alias).is_err());
        assert!(open_regular_file(&alias).is_err());
        assert!(open_regular_file(&root.0).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"retained");
    }

    #[test]
    fn another_account_cannot_replace_the_parent_of_new_private_state() {
        let root = Scratch::new();
        let output = Command::new("icacls.exe")
            .arg(&root.0)
            .args(["/grant", "*S-1-1-0:(F)"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let path = root.0.join("secret");
        assert!(create_private_state_file(&path).is_err());
        assert!(!path.try_exists().unwrap());
    }
}
