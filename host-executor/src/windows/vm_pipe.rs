//! Narrow prototype for an explicitly installed privileged Windows VM service.
//! Pipe tokens identify callers; an operator-owned config selects VM GUIDs.
use super::{local_pipe, security, service, vm_storage};
use crate::{
    Refusal, RefusalCode, native, require,
    vm::{VmConfig, VmRequest},
};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStringExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
        },
        OWNER_SECURITY_INFORMATION, TOKEN_DUPLICATE, TOKEN_QUERY,
    },
    Storage::FileSystem::*,
    System::{IO::*, Pipes::*, SystemInformation::GetSystemDirectoryW, Threading::*},
};

const MAX_FRAME: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn pipe_path(name: &str) -> io::Result<Vec<u16>> {
    if name.is_empty() || name.contains(['\\', '/', '\0']) || name.len() > 200 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "select one local pipe name, without slashes or NUL",
        ));
    }
    security::wide(&format!(r"\\.\pipe\SafeYolo.Vm.{name}")).map_err(io::Error::other)
}

fn create_pipe(name: &str) -> io::Result<OwnedHandle> {
    let path = pipe_path(name)?;
    let path = std::ffi::OsString::from_wide(&path[..path.len() - 1]);
    let owner = security::identity(&security::token().map_err(io::Error::other)?)
        .map_err(io::Error::other)?
        .principal;
    // Authenticated local users may exchange bytes, but not create another
    // server instance. FILE_GENERIC_WRITE also grants FILE_CREATE_PIPE_INSTANCE
    // (0x4), so use individual rights with that bit removed. No remote clients.
    let text = security::wide(&format!(
        "O:{owner}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner})(A;;0x0012019b;;;AU)"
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
    local_pipe::create_byte_pipe(&path, true, 1, &descriptor)
}

/// Keep the event, OVERLAPPED and I/O buffers live until completion, including
/// cancellation. Stop only the selected pipe operation, never another client.
fn overlapped(
    handle: BorrowedHandle<'_>,
    timeout: Option<Duration>,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<u32> {
    let event = security::Handle::new(
        unsafe { CreateEventW(null(), 1, 0, null()) },
        "VM pipe event",
    )
    .map_err(io::Error::other)?;
    let mut operation = OVERLAPPED {
        hEvent: event.0,
        ..Default::default()
    };
    let result = start(&mut operation);
    if result == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(error);
        }
    }
    let deadline = timeout.map(|timeout| Instant::now() + timeout);
    loop {
        let remaining = deadline.map_or(Duration::from_millis(100), |deadline| {
            deadline.saturating_duration_since(Instant::now())
        });
        let wait = unsafe { WaitForSingleObject(event.0, remaining.as_millis().min(100) as u32) };
        if wait == WAIT_OBJECT_0 {
            let mut transferred = 0;
            if unsafe {
                GetOverlappedResult(handle.as_raw_handle(), &operation, &mut transferred, 0)
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            return Ok(transferred);
        }
        if wait == WAIT_FAILED
            || deadline.is_some_and(|deadline| Instant::now() >= deadline)
            || service::stopping()
        {
            let error = if wait == WAIT_FAILED {
                io::Error::last_os_error()
            } else {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "VM pipe wait ended; inspect VM status before retrying a sent operation",
                )
            };
            unsafe {
                CancelIoEx(handle.as_raw_handle(), &operation);
                let mut transferred = 0;
                GetOverlappedResult(handle.as_raw_handle(), &operation, &mut transferred, 1);
            }
            return Err(error);
        }
    }
}

fn connect(pipe: BorrowedHandle<'_>) -> io::Result<()> {
    match overlapped(pipe, None, |operation| unsafe {
        ConnectNamedPipe(pipe.as_raw_handle(), operation)
    }) {
        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => Ok(()),
        result => result.map(|_| ()),
    }
}

fn read_frame(pipe: BorrowedHandle<'_>, timeout: Duration) -> io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    let deadline = Instant::now() + timeout;
    loop {
        let mut bytes = [0u8; 512];
        let length = overlapped(
            pipe,
            Some(deadline.saturating_duration_since(Instant::now())),
            |operation| unsafe {
                ReadFile(
                    pipe.as_raw_handle(),
                    bytes.as_mut_ptr(),
                    bytes.len() as u32,
                    null_mut(),
                    operation,
                )
            },
        )? as usize;
        if length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "VM pipe closed before a complete request",
            ));
        }
        frame.extend_from_slice(&bytes[..length]);
        if frame.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VM pipe JSON frame exceeds 4096 bytes",
            ));
        }
        if frame.last() == Some(&b'\n') {
            return Ok(frame);
        }
    }
}

fn write_frame(pipe: BorrowedHandle<'_>, bytes: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut offset = 0;
    while offset < bytes.len() {
        let written = overlapped(
            pipe,
            Some(deadline.saturating_duration_since(Instant::now())),
            |operation| unsafe {
                WriteFile(
                    pipe.as_raw_handle(),
                    bytes[offset..].as_ptr(),
                    (bytes.len() - offset) as u32,
                    null_mut(),
                    operation,
                )
            },
        )? as usize;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "VM pipe did not accept the response",
            ));
        }
        offset += written;
    }
    Ok(())
}

fn caller_token(pipe: BorrowedHandle<'_>) -> io::Result<security::Handle> {
    // Read the complete request before impersonating: Windows binds this token
    // to the last message actually read, including client thread impersonation.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let revert = security::Revert;
    let mut raw = null_mut();
    let result = if unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            1,
            &mut raw,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        security::Handle::new(raw, "VM pipe client token").map_err(io::Error::other)
    };
    drop(revert);
    result
}

fn reply(
    config: &VmConfig,
    caller: &str,
    bytes: &[u8],
    run: impl FnOnce(&VmRequest) -> Value,
) -> Value {
    let request = match serde_json::from_slice::<VmRequest>(bytes) {
        Ok(request) => request,
        Err(error) => {
            return json!({"ok":false,"caller_sid":caller,"uncertain":false,"error":format!("invalid VM request: {error}")});
        }
    };
    match config.execute(caller, &request, run) {
        Ok(result) => {
            json!({"ok":result["error"].is_null(),"caller_sid":caller,"vm_id":request.vm_id,"operation":request.operation,"uncertain":result["uncertain"].as_bool().unwrap_or(false),"result":result})
        }
        Err(error) => json!({"ok":false,"caller_sid":caller,"uncertain":false,"error":error}),
    }
}

fn serve_one(
    pipe: BorrowedHandle<'_>,
    config: &VmConfig,
    run: impl FnOnce(&VmRequest, &security::Handle) -> Value,
) -> io::Result<()> {
    let frame = read_frame(pipe, IO_TIMEOUT)?;
    let token = caller_token(pipe)?;
    let caller = security::identity(&token)
        .map_err(io::Error::other)?
        .principal;
    let response = reply(config, &caller, &frame, |request| run(request, &token));
    let mut bytes = serde_json::to_vec(&response)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME {
        // The operation has already run. Do not misreport an oversized status
        // response as a known refusal of a mutation.
        bytes = serde_json::to_vec(&json!({"ok":false,"caller_sid":caller,
            "vm_id":response["vm_id"],"operation":response["operation"],
            "uncertain":response["operation"] == "power_off" || response["operation"] == "attach_disk",
            "error":"VM result exceeds the pipe frame; inspect the selected VM and disk attachments before retrying"}))?;
        bytes.push(b'\n');
    }
    write_frame(pipe, &bytes)?;
    // DisconnectNamedPipe discards unread output. A bounded acknowledgement
    // confirms the client consumed this response without an unbounded flush.
    if read_frame(pipe, IO_TIMEOUT)? != b"\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid VM response acknowledgement",
        ));
    }
    Ok(())
}

fn system_directory() -> io::Result<PathBuf> {
    let mut path = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= path.len() {
        return Err(io::Error::other(
            "Windows system directory exceeds native path buffer",
        ));
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(
        &path[..length],
    )))
}

/// A pipe/setup/read error must not leave the privileged command running.
struct HyperVCommand(std::process::Child);
impl Drop for HyperVCommand {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            // This is the child handle we created, never a PID lookup. A failed
            // cleanup still leaves the operation uncertain in the response.
            let _ = self.0.kill();
        }
    }
}

fn hyperv(request: &VmRequest) -> Value {
    let result = (|| -> io::Result<Value> {
        let system = system_directory()?;
        let powershell = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
        let mut payload = serde_json::to_vec(request)?;
        payload.push(b'\n');
        let mut child = HyperVCommand(
            Command::new(powershell)
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    include_str!("vm_operation.ps1"),
                ])
                .current_dir(&system)
                .env(
                    "PSModulePath",
                    system.join(r"WindowsPowerShell\v1.0\Modules"),
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let mut input = child
            .0
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing VM command stdin"))?;
        let sent = input.write_all(&payload);
        drop(input);
        // Drain both streams while waiting. Fixed code emits a small response;
        // a faulty provider cannot make the privileged process allocate forever.
        let stdout = child
            .0
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing VM command stdout"))?;
        let stderr = child
            .0
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing VM command stderr"))?;
        let capture = |stream: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                stream.take(65537).read_to_end(&mut bytes).map(|_| bytes)
            })
        };
        let out = capture(Box::new(stdout));
        let err = capture(Box::new(stderr));
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            match child.0.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {}
                Err(error) => {
                    let _ = child.0.kill();
                    break Err(error);
                }
            }
            if Instant::now() >= deadline || service::stopping() || sent.is_err() {
                let _ = child.0.kill();
                let _ = child.0.wait();
                break Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Hyper-V outcome is uncertain; query status before retrying",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let stdout = out
            .join()
            .map_err(|_| io::Error::other("VM stdout reader failed"))??;
        let stderr = err
            .join()
            .map_err(|_| io::Error::other("VM stderr reader failed"))??;
        let status = status?;
        if !status.success() || stdout.len() > 65536 || stderr.len() > 65536 {
            return Err(io::Error::other(format!(
                "Hyper-V command failed ({status}): {}",
                String::from_utf8_lossy(&stderr[..stderr.len().min(2048)])
            )));
        }
        let response: Value = serde_json::from_slice(&stdout)?;
        if response["vm_id"]
            .as_str()
            .is_none_or(|id| !id.eq_ignore_ascii_case(&request.vm_id))
            || !response["state"].is_string()
        {
            return Err(io::Error::other(
                "Hyper-V response does not identify the selected VM and state",
            ));
        }
        Ok(response)
    })();
    match result {
        Ok(result) => result,
        Err(error) => {
            json!({"error":error.to_string(),"uncertain":matches!(request.operation, crate::vm::VmOperation::PowerOff | crate::vm::VmOperation::AttachDisk)})
        }
    }
}

pub(super) fn serve(config_path: &str, name: &str) -> Result<(), Refusal> {
    let path = Path::new(config_path);
    security::protected(path, false)?;
    let file = security::read_file(path)?;
    // Hold the protected file without write/delete sharing for the full service
    // lifetime. Config is one snapshot; edits become effective after restart.
    let mut bytes = Vec::new();
    (&file)
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(native::unavailable)?;
    require(
        bytes.len() <= 65536,
        RefusalCode::Arguments,
        "VM ownership config exceeds 64 KiB",
    )?;
    let mut config: VmConfig = serde_json::from_slice(&bytes).map_err(native::unavailable)?;
    config.validate().map_err(native::unavailable)?;
    for owner in &config.vms {
        let mut sid = null_mut();
        let text = security::wide(&owner.owner_sid)?;
        security::check(
            unsafe {
                windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW(
                    text.as_ptr(),
                    &mut sid,
                )
            },
            "VM owner SID",
        )?;
        let sid = security::Local(sid);
        require(
            security::sid(sid.0)? == owner.owner_sid,
            RefusalCode::Arguments,
            "VM owner SID must use canonical Windows SID text",
        )?;
    }
    let pipe = create_pipe(name).map_err(native::unavailable)?;
    service::ready()?;
    while !service::stopping() {
        match connect(pipe.as_handle()) {
            Ok(()) => {
                if let Err(error) = serve_one(pipe.as_handle(), &config, |request, token| {
                    vm_storage::execute(request, token, hyperv)
                }) {
                    eprintln!("VM pipe request failed: {error}");
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::TimedOut
                    || matches!(
                        error.raw_os_error().map(|code| code as u32),
                        Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA)
                    ) => {}
            Err(error) => return Err(native::unavailable(error)),
        }
        if unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_NOT_CONNECTED as i32) {
                return Err(native::unavailable(error));
            }
        }
    }
    Ok(())
}

fn exchange(name: &str, server_sid: &str, frame: &[u8], qos: u32) -> io::Result<Vec<u8>> {
    let path = pipe_path(name)?;
    if unsafe { WaitNamedPipeW(path.as_ptr(), 5000) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Path operations explicitly delegate local file access to the authenticated
    // service. Status and power control need only identification.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_APPEND_DATA,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | qos,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let pipe = unsafe { OwnedHandle::from_raw_handle(handle) };
    // Authenticate the connected kernel pipe object, not a supplied server ID
    // or a process ID that can be reused. An ordinary user cannot assign its
    // pipe to the selected privileged service SID.
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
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
    let _descriptor = security::Local(descriptor);
    if security::sid(owner).map_err(io::Error::other)? != server_sid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VM pipe owner SID differs from the selected service identity",
        ));
    }
    write_frame(pipe.as_handle(), frame)?;
    let response = read_frame(pipe.as_handle(), Duration::from_secs(30))?;
    write_frame(pipe.as_handle(), b"\n")?;
    Ok(response)
}

pub(super) fn request(args: &[String]) -> Result<(), Refusal> {
    if args == ["--help"] {
        println!(
            "vm-request --pipe LOCAL_PIPE_NAME --server-sid SERVICE_SID < request.json\nJSON: {{\"vm_id\":\"HYPER_V_GUID\",\"operation\":\"status\"}}\noperation power_off removes power immediately; guest writes can be lost.\noperation attach_disk requires disk: an existing local fixed/dynamic VHDX you can read/write; it adds that disk to your enrolled VM.\noperation list_project requires project: a local directory you can list. It returns names and more; pass the last name as after for the next page. Entries are not followed.\nPaths and ancestors must have no reparse points; substitution during the request is refused.\nThe service derives the VM owner and path access from your Windows token.\nInspect status and attached disks before retrying an uncertain operation. Output is JSON; refusal exits nonzero."
        );
        return Ok(());
    }
    require(
        args.len() == 4 && args[0] == "--pipe" && args[2] == "--server-sid",
        RefusalCode::Arguments,
        "vm-request --pipe LOCAL_PIPE_NAME --server-sid SERVICE_SID < request.json; JSON operations: status, power_off, attach_disk (disk), list_project (project, optional after). Inspect status and disks before retrying an uncertain result.",
    )?;
    let mut frame = Vec::new();
    io::stdin()
        .take((MAX_FRAME + 1) as u64)
        .read_to_end(&mut frame)
        .map_err(native::unavailable)?;
    if !frame.ends_with(b"\n") {
        frame.push(b'\n');
    }
    require(
        frame.len() <= MAX_FRAME,
        RefusalCode::Arguments,
        "VM request exceeds 4096 bytes",
    )?;
    let qos = if serde_json::from_slice::<VmRequest>(&frame).is_ok_and(|request| {
        matches!(
            request.operation,
            crate::vm::VmOperation::AttachDisk | crate::vm::VmOperation::ListProject
        )
    }) {
        SECURITY_IMPERSONATION
    } else {
        SECURITY_IDENTIFICATION
    };
    let response = exchange(&args[1], &args[3], &frame, qos).map_err(native::unavailable)?;
    io::stdout()
        .write_all(&response)
        .map_err(native::unavailable)?;
    let response: Value = serde_json::from_slice(&response).map_err(native::unavailable)?;
    require(
        response["ok"] == true,
        RefusalCode::Unavailable,
        "VM service refused or did not complete the request; inspect the JSON result",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::state::tests::Scratch;

    fn vm_script_with_module_fixture(root: &Path, operation: &str) -> std::process::Output {
        // Redirect only the asserted system-directory lookup to real scratch
        // modules. PowerShell still discovers and imports their actual files.
        let script = format!(
            r#"
function Get-Module {{
    [CmdletBinding()]
    param([string]$Name, [switch]$ListAvailable)
    if (-not $ListAvailable -or $Name -ne "$PSHOME\Modules\Hyper-V") {{
        throw 'Hyper-V discovery must select the Windows system module directory'
    }}
    Microsoft.PowerShell.Core\Get-Module -ListAvailable -Name "$env:SAFEYOLO_TEST_VM_MODULES\system\Hyper-V"
}}
{}
"#,
            include_str!("vm_operation.ps1")
        );
        let system = system_directory().unwrap();
        // The generated modules are local unsigned fixture files. Permit them
        // only in this test process. No persistent policy is written; Group
        // Policy still wins, and production module loading is unchanged.
        let mut child = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-Command",
                &script,
            ])
            .env("SAFEYOLO_TEST_VM_MODULES", root)
            .env(
                "PSModulePath",
                format!(
                    "{};{}",
                    root.join("user").display(),
                    system.join(r"WindowsPowerShell\v1.0\Modules").display()
                ),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut request = json!({
            "vm_id":"00112233-4455-6677-8899-aabbccddeeff",
            "operation":operation,
        });
        if operation == "attach_disk" {
            request["disk"] = root.join("disk.vhdx").to_str().unwrap().into();
        }
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{request}").unwrap();
        drop(input);
        child.wait_with_output().unwrap()
    }

    fn write_hyperv_module(directory: &Path, version: &str) {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(
            directory.join("Hyper-V.psd1"),
            format!("@{{ ModuleVersion = '{version}'; RootModule = 'Hyper-V.psm1' }}"),
        )
        .unwrap();
        std::fs::write(
            directory.join("Hyper-V.psm1"),
            format!(
                r#"
[IO.File]::AppendAllText("$env:SAFEYOLO_TEST_VM_MODULES\module-imports", '{version}' + [Environment]::NewLine)
$script:state = '{version}'
function Get-VM {{
    [CmdletBinding()]
    param([guid]$Id)
    if ($Id -ne [guid]'00112233-4455-6677-8899-aabbccddeeff') {{ throw 'Wrong VM' }}
    [pscustomobject]@{{ Id = $Id; State = $script:state }}
}}
function Stop-VM {{
    [CmdletBinding()]
    param($VM, [switch]$TurnOff, [switch]$Confirm)
    if ($VM.Id -ne [guid]'00112233-4455-6677-8899-aabbccddeeff' -or -not $TurnOff -or $Confirm) {{
        throw 'Wrong power-off request'
    }}
    $script:state = 'Off'
}}
function Get-VMHardDiskDrive {{
    [CmdletBinding()]
    param($VM)
    if ($VM.Id -ne [guid]'00112233-4455-6677-8899-aabbccddeeff') {{ throw 'Wrong disk VM' }}
    $record = "$env:SAFEYOLO_TEST_VM_MODULES\attachments"
    if ([IO.File]::Exists($record)) {{
        foreach ($path in [IO.File]::ReadAllLines($record)) {{ [pscustomobject]@{{ Path = $path }} }}
    }}
}}
function Get-VHD {{
    [CmdletBinding()]
    param([string]$Path)
    if ($Path -ne "$env:SAFEYOLO_TEST_VM_MODULES\disk.vhdx") {{ throw 'Wrong selected disk' }}
    $type = [IO.File]::ReadAllText($Path)
    [pscustomobject]@{{ Path = $Path; VhdFormat = 'VHDX'; VhdType = $type
        ParentPath = $(if ($type -eq 'Differencing') {{ 'C:\private\parent.vhdx' }} else {{ '' }}) }}
}}
function Add-VMHardDiskDrive {{
    [CmdletBinding()]
    param($VM, [string]$Path)
    if ($VM.Id -ne [guid]'00112233-4455-6677-8899-aabbccddeeff' -or
        $Path -ne "$env:SAFEYOLO_TEST_VM_MODULES\disk.vhdx") {{ throw 'Wrong disk attachment' }}
    [IO.File]::AppendAllText("$env:SAFEYOLO_TEST_VM_MODULES\attachments", $Path + [Environment]::NewLine)
}}
"#
            ),
        )
        .unwrap();
    }

    #[test]
    fn embedded_script_discovers_versioned_system_modules_and_preserves_vm_selection() {
        let root = Scratch::new();
        let system_module = root.0.join("system/Hyper-V");
        write_hyperv_module(&system_module, "1.0.0.0");
        let direct = vm_script_with_module_fixture(&root.0, "status");
        assert!(
            direct.status.success(),
            "{}",
            String::from_utf8_lossy(&direct.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&direct.stdout).unwrap()["state"],
            "1.0.0.0"
        );
        std::fs::remove_file(system_module.join("Hyper-V.psd1")).unwrap();
        std::fs::remove_file(system_module.join("Hyper-V.psm1")).unwrap();
        write_hyperv_module(&system_module.join("2.0.0.0"), "2.0.0.0");
        write_hyperv_module(&system_module.join("1.1.0.0"), "1.1.0.0");
        write_hyperv_module(&root.0.join("user/Hyper-V/99.0.0.0"), "99.0.0.0");
        for (operation, state) in [("status", "2.0.0.0"), ("power_off", "Off")] {
            let result = vm_script_with_module_fixture(&root.0, operation);
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let response: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(response["vm_id"], "00112233-4455-6677-8899-aabbccddeeff");
            assert_eq!(response["state"], state);
        }
    }

    #[test]
    fn embedded_script_refuses_unavailable_system_module_without_user_fallback() {
        let root = Scratch::new();
        std::fs::create_dir_all(root.0.join("system/Hyper-V")).unwrap();
        write_hyperv_module(&root.0.join("user/Hyper-V/99.0.0.0"), "99.0.0.0");
        let result = vm_script_with_module_fixture(&root.0, "power_off");
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!result.stderr.is_empty());
        assert!(!root.0.join("module-imports").try_exists().unwrap());
    }

    #[test]
    fn embedded_script_attaches_the_selected_disk_once_and_refuses_parent_images() {
        let root = Scratch::new();
        write_hyperv_module(&root.0.join("system/Hyper-V"), "1.0.0.0");
        let disk = root.0.join("disk.vhdx");
        std::fs::write(&disk, "Dynamic").unwrap();
        for _ in 0..2 {
            let result = vm_script_with_module_fixture(&root.0, "attach_disk");
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let result: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(result["disks"], json!([disk.to_str().unwrap()]));
        }
        let record = std::fs::read(root.0.join("attachments")).unwrap();
        assert_eq!(
            String::from_utf8(record.clone()).unwrap().lines().count(),
            1
        );
        std::fs::write(&disk, "Differencing").unwrap();
        let result = vm_script_with_module_fixture(&root.0, "attach_disk");
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(std::fs::read(root.0.join("attachments")).unwrap(), record);
    }

    #[test]
    fn wrong_service_identity_is_refused_before_sending_bytes() {
        let name = format!("wrong-owner-{}", std::process::id());
        let pipe = create_pipe(&name).unwrap();
        let thread = std::thread::spawn(move || {
            match connect(pipe.as_handle()) {
                Ok(()) => assert!(read_frame(pipe.as_handle(), IO_TIMEOUT).is_err()),
                // Owner validation can close the client before this accept is
                // observed. A disconnected empty request is the same refusal;
                // unrelated accept errors must still fail the control.
                Err(error)
                    if matches!(
                        error.raw_os_error().map(|code| code as u32),
                        Some(ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
                    ) => {}
                Err(error) => panic!("unexpected accept failure: {error}"),
            }
        });
        let error = exchange(&name, "S-1-0-0", b"{}\n", SECURITY_IDENTIFICATION).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        thread.join().unwrap();
    }

    #[test]
    fn local_pipe_derives_caller_and_refuses_substitution_before_backend() {
        let caller = security::identity(&security::token().unwrap())
            .unwrap()
            .principal;
        let id = "00112233-4455-6677-8899-aabbccddeeff";
        for (index, (owner, extra, allowed)) in [
            (caller.as_str(), json!({}), true),
            ("S-1-5-21-1-2-3-1002", json!({}), false),
            (caller.as_str(), json!({"owner_sid":caller}), false),
            (caller.as_str(), json!({"disk":"C:\\other.vhdx"}), false),
            (caller.as_str(), json!({"project":"C:\\other"}), false),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("test-{}-{index}", std::process::id());
            let pipe = create_pipe(&name).unwrap();
            let mut config: VmConfig =
                serde_json::from_value(json!({"vms":[{"vm_id":id,"owner_sid":owner}]})).unwrap();
            config.validate().unwrap();
            let thread = std::thread::spawn(move || {
                connect(pipe.as_handle()).unwrap();
                let mut called = false;
                serve_one(pipe.as_handle(), &config, |request, _token| {
                    called = true;
                    assert_eq!(request.vm_id, id);
                    json!({"vm_id":id,"state":"Off"})
                })
                .unwrap();
                assert_eq!(called, allowed);
            });
            let mut request = json!({"vm_id":id,"operation":"status"});
            request
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let mut frame = serde_json::to_vec(&request).unwrap();
            frame.push(b'\n');
            let response = exchange(&name, &caller, &frame, SECURITY_IDENTIFICATION).unwrap();
            let response: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(response["caller_sid"], caller);
            assert_eq!(response["ok"], allowed);
            thread.join().unwrap();
        }
    }

    #[test]
    fn project_listing_requires_and_uses_file_impersonation() {
        for (qos, allowed) in [
            (SECURITY_IDENTIFICATION, false),
            (SECURITY_IMPERSONATION, true),
        ] {
            let root = Scratch::new();
            let project = root.0.join("project");
            std::fs::create_dir(&project).unwrap();
            std::fs::write(project.join("owner.txt"), b"ordinary project").unwrap();
            let caller = security::identity(&security::token().unwrap())
                .unwrap()
                .principal;
            let id = "00112233-4455-6677-8899-aabbccddeeff";
            let name = format!("project-test-{}-{qos}", std::process::id());
            let pipe = create_pipe(&name).unwrap();
            let mut config: VmConfig =
                serde_json::from_value(json!({"vms":[{"vm_id":id,"owner_sid":caller}]})).unwrap();
            config.validate().unwrap();
            let thread = std::thread::spawn(move || {
                connect(pipe.as_handle()).unwrap();
                serve_one(pipe.as_handle(), &config, |request, token| {
                    vm_storage::execute(request, token, |_| {
                        panic!("project listing called Hyper-V")
                    })
                })
                .unwrap();
            });
            let mut frame = serde_json::to_vec(
                &json!({"vm_id":id,"operation":"list_project","project":project.to_str().unwrap()}),
            )
            .unwrap();
            frame.push(b'\n');
            let response: Value =
                serde_json::from_slice(&exchange(&name, &caller, &frame, qos).unwrap()).unwrap();
            assert_eq!(response["caller_sid"], caller);
            assert_eq!(response["ok"], allowed, "{response}");
            if allowed {
                assert_eq!(
                    response["result"],
                    json!({"names":["owner.txt"],"more":false})
                );
            } else {
                assert!(response["result"]["error"].is_string());
                assert_eq!(response["uncertain"], false);
            }
            thread.join().unwrap();
        }
    }
}
