//! Protected, local-only byte pipes for asynchronous host connections.

use super::security;
use std::{
    ffi::OsStr,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, INVALID_HANDLE_VALUE},
    Security::{SECURITY_ATTRIBUTES, TOKEN_QUERY},
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    },
    System::{
        Pipes::*,
        Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
    },
};

pub fn create_private_byte_pipe(name: &OsStr, first: bool) -> io::Result<OwnedHandle> {
    let descriptor = security::private_descriptor().map_err(io::Error::other)?;
    create_byte_pipe(name, first, PIPE_UNLIMITED_INSTANCES, &descriptor)
}

pub(super) fn create_byte_pipe(
    name: &OsStr,
    first: bool,
    instances: u32,
    descriptor: &security::Local,
) -> io::Result<OwnedHandle> {
    let name: Vec<_> = name.encode_wide().chain([0]).collect();
    if name[..name.len() - 1].contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in pipe name",
        ));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // Both buffers remain live for creation. Install the existing private DACL
    // before accepting bytes; never inherit a default/public pipe descriptor.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX
                | FILE_FLAG_OVERLAPPED
                | if first {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                },
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            instances,
            65536,
            65536,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // The returned kernel handle has one owner and supports overlapped I/O.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub fn pipe_peer_process(handle: BorrowedHandle<'_>, server: bool) -> io::Result<u32> {
    let mut pid = 0;
    let result = unsafe {
        if server {
            GetNamedPipeClientProcessId(handle.as_raw_handle(), &mut pid)
        } else {
            GetNamedPipeServerProcessId(handle.as_raw_handle(), &mut pid)
        }
    };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(pid)
    }
}

pub fn pipe_peer_is_current_user(handle: BorrowedHandle<'_>, server: bool) -> io::Result<bool> {
    let pid = pipe_peer_process(handle, server)?;
    let process = security::Handle::new(
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) },
        "pipe peer process",
    )
    .map_err(io::Error::other)?;
    let mut raw = null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let peer = security::Handle::new(raw, "pipe peer token").map_err(io::Error::other)?;
    let current = security::token().map_err(io::Error::other)?;
    Ok(security::identity(&peer)
        .map_err(io::Error::other)?
        .principal
        == security::identity(&current)
            .map_err(io::Error::other)?
            .principal)
}

pub fn pipe_disconnected(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    // Peek never consumes bytes from the HTTP reader. Overlapped handles avoid
    // a synchronous wait on an otherwise idle pipe.
    let result = unsafe {
        PeekNamedPipe(
            handle.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    if result != 0 {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error().map(|value| value as u32) {
        Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => Ok(true),
        _ => Err(error),
    }
}

/// Observe a redirected stdout writer without writing or reading pipe bytes.
/// PeekNamedPipe requires a read handle; stdout normally has write access only.
pub fn pipe_writer_disconnected(handle: BorrowedHandle<'_>) -> io::Result<Option<bool>> {
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_PIPE_CLOSING_STATE, FILE_PIPE_DISCONNECTED_STATE, FILE_PIPE_LOCAL_INFORMATION,
            FilePipeLocalInformation, NtQueryInformationFile,
        },
        Win32::{
            Foundation::RtlNtStatusToDosError,
            Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
            System::IO::IO_STATUS_BLOCK,
        },
    };
    if unsafe { GetFileType(handle.as_raw_handle()) } != FILE_TYPE_PIPE {
        return Ok(None);
    }
    let mut information = FILE_PIPE_LOCAL_INFORMATION::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // FilePipeLocalInformation (24) returns this fixed ten-DWORD structure.
    // The query borrows the live handle and does not consume or produce bytes.
    let status = unsafe {
        NtQueryInformationFile(
            handle.as_raw_handle(),
            &mut status_block,
            std::ptr::from_mut(&mut information).cast(),
            size_of::<FILE_PIPE_LOCAL_INFORMATION>() as u32,
            FilePipeLocalInformation,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    if status_block.Information < size_of::<FILE_PIPE_LOCAL_INFORMATION>() {
        return Err(io::Error::other(
            "pipe state query returned an incomplete result",
        ));
    }
    Ok(Some(matches!(
        information.NamedPipeState,
        FILE_PIPE_DISCONNECTED_STATE | FILE_PIPE_CLOSING_STATE
    ))) // disconnected or closing
}

#[cfg(test)]
mod writer_tests {
    use super::*;
    use std::os::windows::io::{AsHandle, FromRawHandle, OwnedHandle};
    #[test]
    fn write_only_pipe_observes_reader_exit_without_writing() {
        let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
        assert_ne!(
            unsafe {
                windows_sys::Win32::System::Pipes::CreatePipe(
                    &mut read,
                    &mut write,
                    std::ptr::null(),
                    0,
                )
            },
            0
        );
        let read = unsafe { OwnedHandle::from_raw_handle(read) };
        let write = unsafe { OwnedHandle::from_raw_handle(write) };
        assert_eq!(
            pipe_writer_disconnected(write.as_handle()).unwrap(),
            Some(false)
        );
        drop(read);
        assert_eq!(
            pipe_writer_disconnected(write.as_handle()).unwrap(),
            Some(true)
        );
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(pipe_writer_disconnected(file.as_handle()).unwrap(), None);
    }
}

/// Observe a duplicated nonblocking TCP socket without consuming its bytes.
pub fn socket_disconnected(socket: std::os::windows::io::BorrowedSocket<'_>) -> io::Result<bool> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        MSG_PEEK, POLLERR, POLLHUP, POLLRDNORM, SOCKET, SOCKET_ERROR, WSAGetLastError, WSAPOLLFD,
        WSAPoll, recv,
    };
    let raw = socket.as_raw_socket() as SOCKET;
    let mut poll = WSAPOLLFD {
        fd: raw,
        events: POLLRDNORM,
        revents: 0,
    };
    if unsafe { WSAPoll(&mut poll, 1, 0) } == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let mut byte = 0u8;
    let eof = unsafe { recv(raw, &mut byte, 1, MSG_PEEK) } == 0;
    Ok(poll.revents & (POLLERR | POLLHUP) != 0 || eof)
}
