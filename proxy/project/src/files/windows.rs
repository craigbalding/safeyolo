//! Resolve each component from its open parent without following replacement reparse points.
use std::{
    fs::File,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path},
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            INVALID_HANDLE_VALUE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

/// Reverse the Windows path encoding used by project file references, including
/// unpaired UTF-16 units. Invalid bytes cannot select a different local file.
pub fn reference_path(bytes: &[u8]) -> io::Result<std::ffi::OsString> {
    use std::os::windows::ffi::OsStringExt;
    let mut remaining = bytes;
    let mut wide = Vec::new();
    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(text) => {
                wide.extend(text.encode_utf16());
                break;
            }
            Err(error) => {
                let (valid, rest) = remaining.split_at(error.valid_up_to());
                wide.extend(
                    std::str::from_utf8(valid)
                        .map_err(io::Error::other)?
                        .encode_utf16(),
                );
                // WTF-8 preserves an unpaired surrogate as one three-byte unit.
                if rest.len() < 3
                    || rest[0] != 0xed
                    || !(0xa0..=0xbf).contains(&rest[1])
                    || !(0x80..=0xbf).contains(&rest[2])
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Windows file reference encoding",
                    ));
                }
                wide.push(
                    (u16::from(rest[0] & 15) << 12)
                        | (u16::from(rest[1] & 63) << 6)
                        | u16::from(rest[2] & 63),
                );
                remaining = &rest[3..];
            }
        }
    }
    Ok(std::ffi::OsString::from_wide(&wide))
}

pub(crate) fn open_resolved(selected: &Path) -> io::Result<File> {
    open_path(selected, true)
}

/// Hold a non-reparse directory for subsequent relative file reads.
pub fn open_directory(selected: &Path) -> io::Result<File> {
    open_path(&std::path::absolute(selected)?, false)
}

fn open_path(selected: &Path, leaf: bool) -> io::Result<File> {
    if selected
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path must resolve parent components before opening",
        ));
    }
    let root = selected
        .ancestors()
        .last()
        .ok_or_else(|| io::Error::other("definition path has no root"))?;
    let mut directory = File::options()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root)?;
    reject_reparse(&directory)?;
    let components = selected
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect::<Vec<_>>();
    for (index, name) in components.iter().enumerate() {
        directory = open_child(&directory, name, leaf && index + 1 == components.len())?;
    }
    Ok(directory)
}

fn reject_reparse(file: &File) -> io::Result<()> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "definition path changed to a reparse point",
        ))
    } else {
        Ok(())
    }
}

/// Open one child from the held parent. `leaf` selects a regular file instead
/// of a directory; neither lookup follows a reparse point.
pub fn open_child(parent: &File, name: &std::ffi::OsStr, leaf: bool) -> io::Result<File> {
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected one relative file name",
        ));
    }
    let mut wide = name.encode_wide().collect::<Vec<_>>();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains NUL",
        ));
    }
    let length = u16::try_from(wide.len() * size_of::<u16>())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the parent handle, UTF-16 component, attributes and output buffers
    // remain live. Relative lookup uses the held parent, not a reconstructed path.
    // Synchronous I/O completes before adopting the returned unique handle.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE | if leaf { FILE_READ_DATA } else { FILE_TRAVERSE },
            &attributes,
            &mut status_block,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | if leaf {
                    FILE_NON_DIRECTORY_FILE
                } else {
                    FILE_DIRECTORY_FILE
                },
            null(),
            0,
        )
    };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::other(
            "definition lookup returned no file handle",
        ));
    }
    // SAFETY: successful NtCreateFile returned one owned handle.
    let file = unsafe { File::from_raw_handle(handle) };
    reject_reparse(&file)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Read};
    #[test]
    fn references_preserve_non_unicode_windows_names() {
        use std::os::windows::ffi::OsStringExt;
        let name =
            std::ffi::OsString::from_wide(&[b'a' as u16, 0xd800, b'%' as u16, 0xdc00, 0x03bb]);
        assert_eq!(reference_path(name.as_encoded_bytes()).unwrap(), name);
        assert!(reference_path(b"invalid\xff").is_err());
    }
    #[test]
    fn held_parent_survives_path_replacement_and_reparse_children_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let selected = root.path().join("selected");
        fs::create_dir(&selected).unwrap();
        fs::write(selected.join("role.md"), b"selected").unwrap();
        let parent = File::options()
            .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&selected)
            .unwrap();
        fs::rename(&selected, root.path().join("retained")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("role.md"), b"outside").unwrap();
        std::os::windows::fs::symlink_dir(outside.path(), &selected).unwrap();
        let mut bytes = Vec::new();
        open_child(&parent, "role.md".as_ref(), true)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"selected");
        assert!(open_child(&parent, "../outside".as_ref(), true).is_err());
        assert!(open_child(&parent, selected.as_os_str(), false).is_err());
        std::os::windows::fs::symlink_file(
            outside.path().join("role.md"),
            root.path().join("retained/alias.md"),
        )
        .unwrap();
        assert!(open_child(&parent, "alias.md".as_ref(), true).is_err());
        assert_eq!(
            fs::read(outside.path().join("role.md")).unwrap(),
            b"outside"
        );
    }
}
