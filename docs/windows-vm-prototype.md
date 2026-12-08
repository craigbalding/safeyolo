# Native Windows VM ownership prototype

This is the narrow privileged-operation prototype for [#1847](https://github.com/craigbalding/safeyolo/issues/1847).
It is not a complete Windows agent backend. The native host executor exposes
local `status`, `power_off`, `attach_disk` and `list_project` operations for
operator-enrolled Hyper-V VM GUIDs. `power_off` removes power immediately and
can lose guest writes. Disk attachment and project listing use the connected
caller's filesystem permissions. The prototype does not mount projects,
create guests or boot an agent. The new path operations still need native
Windows compilation and the selected two-account service observation.

The operator installs the service under an account with Hyper-V authority.
The ordinary caller needs neither administrator nor Hyper-V administrator
membership. Installation needs Windows Service Control Manager (SCM) rights;
recurring calls use the ordinary caller's Windows token. This prototype does
not enable Hyper-V, elevate callers, change groups, or install itself.

## Authority and current limits

The service reads one private JavaScript Object Notation (JSON) config at
startup. The config assigns each actual VM GUID to one canonical Windows
security identifier (SID):

```json
{"vms":[{"vm_id":"00112233-4455-6677-8899-aabbccddeeff","owner_sid":"S-1-5-21-1-2-3-1001"}]}
```

Those values illustrate the format. The protected consumer must obtain the
real GUID from `Get-VM` and the real owner SID from Windows. Display names do
not establish identity. Removing a VM and creating another with its display
name does not enroll the new GUID. Duplicate GUIDs refuse service startup.
The config and its ancestors must pass the existing protected-path checks.
The service retains the config handle without write/delete sharing and uses
the loaded snapshot until restart.

The pipe rejects remote clients. Its protected discretionary access control
list (DACL) permits authenticated local users to exchange bytes without
granting them another server instance. After reading a request, the service
impersonates that pipe client, reads its token SID and reverts before any
privileged work. A request cannot supply its own owner. Only an enrolled
GUID with that caller SID reaches Hyper-V. Unknown and other-user GUIDs are
refused before the operation. `attach_disk` requires `disk`; `list_project`
requires `project` and accepts an optional `after` page position. Other
operations refuse these fields. Supplied owners, remote hosts, commands and
unknown JSON fields are refused.

The client checks the connected pipe object's owner against the selected
service SID before sending its request. Status and power control use
identification-level security quality of service. Path operations explicitly
permit local impersonation so Windows can enforce the caller's file access.
An identification-only client cannot perform a path operation. The service runs fixed,
embedded PowerShell code through the Windows system executable and Hyper-V
module. It selects `Get-VM -Id` and passes that VM object to `Stop-VM -TurnOff`.
Client text never becomes a script or command argument. `attach_disk` passes
the selected VM object and checked path to `Add-VMHardDiskDrive`. Status
returns the VM state and current attached disk paths.

For path operations, the service opens the selected objects while impersonating
the connected caller, then reverts before invoking Hyper-V. Listing requires
directory-list access; attaching a disk requires file data read and write
access. Windows applies DACLs, mandatory integrity labels and traversal rules
to those actual opens, using [named-pipe client impersonation](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client).
VM ownership does not grant filesystem access.

The service opens each local path component from the drive root and retains
the handles until the operation completes. Ancestor traversal handles are
opened by the service; the caller's separate data open enforces its own
traversal rules without requiring ancestor listing. The selected leaf must
have the same volume and file identity in both contexts, so a per-logon drive
alias cannot authorize a different file. Reparse components, alternate data
streams, remote/device paths and relative aliases refuse through the existing
local-path checks. Handles exclude write/delete sharing to prevent rename,
reparse-tag replacement and disk-header changes during privileged use.
An incompatible existing open returns a native sharing error; it does not
count as an access denial. These short-lived locks can prevent concurrent
writes while the operation runs. Their compatibility with the actual Hyper-V
consumer remains part of the unrun native observation.

The service accepts existing fixed/dynamic VHDX files without parent images.
A differencing image could select a parent outside the caller's authority;
this prototype has no parent-chain access check. It refuses that case before
attachment. Attachment adds the selected disk and leaves existing attachments
in place. Repeating the same path observes its existing attachment.
`list_project` returns a sorted page of names and `more`. Pass the last name
as `after` to continue. Pages fit the existing 4 KiB pipe frame. Directory
entries are not followed. Each page is a current read, not a directory snapshot.

The service account, native executor, Windows PowerShell, Hyper-V module and
Hyper-V management service are trusted code. This is additional privileged
code beside the ordinary proxy. A local user can occupy a request slot until
its timeout. Bounded I/O limits that wait; it does not establish fairness or
an availability guarantee. A failed or interrupted Hyper-V call may already
have changed the VM. Inspect its status and disk paths before selecting another
mutation. A lost attachment reply does not authorize an automatic retry.
There is no automatic replay or durable operation recovery in this prototype.

The existing proxy/secret boundary is unchanged. OWNER RIGHTS `S-1-3-4`
compatibility has separate hosted component acceptance. The two-account
physical power-control witness used a VM without disks. Separately accepted
direct NTFS storage access does not establish these new service path operations,
Hyper-V socket identity, two-guest isolation or the combined coding journey.

## Build and component controls

Use the assigned clean source, Rust 1.94.0 and the existing component build.
On a native Windows x64 build machine with Microsoft Visual C++ (MSVC), run
from the repository root with a disk-backed Cargo target above its reserve:

```powershell
cargo test --locked --manifest-path host-executor/Cargo.toml --lib vm:: --target x86_64-pc-windows-msvc
cargo test --locked --manifest-path host-executor/Cargo.toml --lib windows::vm_pipe:: --target x86_64-pc-windows-msvc
cargo test --locked --manifest-path host-executor/Cargo.toml --lib windows::vm_storage:: --target x86_64-pc-windows-msvc
cargo build --locked --manifest-path host-executor/Cargo.toml --bin safeyolo-host-executor --target x86_64-pc-windows-msvc
```

The first controls exercise ownership and substitution with an observed
backend callback. The Windows controls use real local pipes and token reads,
with a simulated Hyper-V operation. Storage controls exercise real files, access
checks, locking and pagination. A low-integrity token can read the medium-integrity
control file but cannot select it as a writable disk. Other controls require
local impersonation for project listing and observe reversion before Hyper-V.
Module controls simulate disk attachment and
parent-image refusal. None is physical Hyper-V attachment proof. The
existing standalone Windows GNU package lane can also produce a native x64
executor; keep its actual compiler, target and profile distinct from MSVC.
Retain the build revision, binary digest, command, duration and results.
Do not relabel the accepted proxy binaries as this changed executor.

## Protected consumer preparation

The assigned protected consumer owns this setup and its cleanup. This document
does not select a Fanboy run or reopen a host-policy window. Before execution,
inspect the current physical Windows 11 Pro x64 Hyper-V capability, active
owned VMs, exact executable admission and the existing two ordinary accounts.
Retain any missing input or failed setup before choosing another attempt.

Prepare one disposable Generation 2 VM, with no disks or network adapters,
under a new owned test directory. Start that VM and observe `Running` through
Hyper-V. Use its GUID, never a display-name lookup in a caller request.
Keep the VM separate from existing agents. The empty firmware VM is only a
power-control fixture; it does not prove a Linux boot or isolation.

Prepare the private config with that GUID and the first ordinary account's
SID. Use explicit SYSTEM/Administrators/service-account permissions, preserving
the existing private-path checks. Do not weaken the ACL to pass them. Place the
service executable in a directory ordinary users can read and execute, with
write/replace access restricted to the service account, SYSTEM and administrators.
Keep the config private. Verify the executable digest before registration.
The ordinary client can use the same executable; it contains no stored secret.

In an authorized elevated Windows PowerShell session, bind `$ServiceBinary`
and `$Config` to the verified absolute paths. Bind `$ServiceName` and `$PipeName`
to fresh simple test names containing letters, digits and hyphens. The command
registers a demand-start Windows service under LocalSystem, SID `S-1-5-18`,
and then starts that selected service. Registration requires administrator
rights. It changes no account membership and reads no account password.

```powershell
$ErrorActionPreference = 'Stop'
$ImagePath = '"{0}" vm-service --name "{1}" --config "{2}" --pipe "{3}"' -f $ServiceBinary, $ServiceName, $Config, $PipeName
New-Service -Name $ServiceName -BinaryPathName $ImagePath -StartupType Manual
Start-Service -Name $ServiceName
Get-Service -Name $ServiceName
```

Expected final status is `Running`. Registration and activation are separate
SCM operations. If either fails, inspect the selected service and retain the
result before another attempt. Verify its actual account and image path before
handing the ordinary sessions to the fixture. Protect the exact executable
under the existing host admission procedure when required. No account password
belongs in an argument, config, log or handoff.

## Ordinary-user fixture

Use the retained native Python 3.12 runtime and the exact
`tests/proxy_contracts/test_native_windows_vm.py` from the candidate. Run the
`other` phase as the second ordinary account before the `owner` phase as the
enrolled account. In each account's PowerShell session, bind these values:

- `$Python`, `$Fixture` and `$ClientBinary`: verified absolute input paths.
- `$BinaryHash` and `$Source`: the executor's actual SHA-256 and full source commit.
- `$PipeName`: the installed endpoint's selected name.
- `$OwnerSid` and `$CallerSid`: the enrolled SID and this session's actual SID.
- `$VmId`: the prepared disposable VM's actual GUID.
- `$Mode`: `other` for the first phase; `owner` for the second.
- `$Result`: a new writable, account-private result directory outside the inputs.

```powershell
& $Python $Fixture --binary $ClientBinary --binary-sha256 $BinaryHash --source $Source --pipe $PipeName --server-sid S-1-5-18 --owner-sid $OwnerSid --caller-sid $CallerSid --vm-id $VmId --mode $Mode --result $Result
if ($LASTEXITCODE -ne 0) { throw 'Fixture failed; preserve this result before another effect' }
```

The fixture observes the actual ordinary token and rejects an enabled
administrator or Hyper-V administrator membership. It verifies executable
identity and the new help paths. It captures each command's stdout/stderr and
exit code, including failed or timed-out calls, and writes `result.json`.

The other-user phase must refuse status, power-off, owner/path/command
substitution and an unknown GUID. The owner phase must first observe the
same VM still `Running`, including after its own substitution refusals.
Only then does it request power-off and verify `Off` through a fresh status
call. These phases together are needed for the real unauthorized no-effect
claim. One phase or a passing component mock is insufficient. Path-field
refusals cover this interface's lack of path selection; they do not prove a
future disk or workspace implementation.

The direct ordinary command remains available without the fixture. From that
same ordinary PowerShell session, the read-only request is:

```powershell
@{ vm_id = $VmId; operation = 'status' } | ConvertTo-Json -Compress | & $ClientBinary vm-request --pipe $PipeName --server-sid S-1-5-18
```

It returns JSON with the token-derived `caller_sid`, actual GUID and state.
Use `vm-request --help` for the explicit hard power-off operation. Refused or
uncertain results exit nonzero. A lost response leaves the effect unknown;
use status rather than repeating the mutation.

After retaining the result and host-side VM observations, the protected
consumer stops only the selected service, removes that service through the
existing `service-remove --name` command, and verifies that the pipe is gone.
Remove only the selected disposable VM by its recorded GUID and its owned
test directory. Retain the original result on failure. Restore any explicitly
authorized temporary admission change through its existing owner and record
the actual restoration. No proof follows from these instructions alone.

## Service disk and project selection

This is a prepared procedure, not a selected or completed physical run. The
assigned protected consumer must first build the candidate on the authorized
Fanboy MSVC route, retain the compiler/profile/target and binary SHA-256, and
run the component controls above. Production inputs changed; the older CLI
cannot exercise these operations. The standalone host executor is sufficient;
these controls do not require proxy unit-test compilation. Keep the existing
private-storage and no-disk VM results at their accepted scope.

The protected consumer prepares two disposable Generation 2 VMs with no disks
or network adapters. Keep both Off throughout. Enroll one VM to each of the
existing distinct ordinary accounts in the service's protected config. Do
not add either account to Administrators or Hyper-V Administrators. Prepare a
fresh private owner directory, a small dynamic VHDX inside it, and a project
directory with `owner.txt` and a `child` subdirectory. Use the existing private
NTFS permissions and preserve the ordinary owner's useful access. The other
account must lack data/list access to these actual objects. Install/start only
this run's service through the existing protected preparation above. Inspect
current shared resource use and executable admission before any effect.

Retain privileged before/after observations for both VM GUIDs, Off states,
zero adapters, disk attachments, selected file/disk hashes and observed DACLs.
The other account cannot supply the private-file hashes. Record original
stdout, stderr and exits, including failures. Do not repair or replay an
uncertain attachment merely to finish the fixture.

In each ordinary account's Windows PowerShell, use the existing native Python
runtime. Bind `$Python`, `$Fixture`, `$ClientBinary`, `$BinaryHash`, `$Source`,
`$PipeName` and `$OwnerSid` to the verified runtime, this candidate's
`tests/proxy_contracts/test_native_windows_vm.py`, executor, binary SHA-256,
commit, selected pipe and owner SID. Bind `$VmId` to the owner's actual VM GUID,
`$OtherVmId` to the other account's actual enrolled VM GUID, `$Disk` and
`$Project` to the prepared owner's absolute local paths. Bind `$Result` to a
fresh account-writable result directory outside the owner's private root.
First, as the other ordinary account, derive its SID and run:

```powershell
$CallerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& $Python $Fixture --binary $ClientBinary --binary-sha256 $BinaryHash --source $Source --pipe $PipeName --server-sid S-1-5-18 --owner-sid $OwnerSid --caller-sid $CallerSid --vm-id $VmId --own-vm-id $OtherVmId --disk $Disk --project $Project --project-entry owner.txt --mode storage-other --result $Result
```

Expected result: `passed: true`. The service identifies the actual ordinary
token. It refuses the owner's VM operations before opening paths. The other
account can read status for its own enrolled VM, but cannot attach the owner's
disk or list the owner's project through that VM. Its own VM remains Off with
no disks. This distinguishes path authorization from VM enrollment refusal.

Then, as the ordinary owner, use a different fresh `$Result` directory and run:

```powershell
$CallerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& $Python $Fixture --binary $ClientBinary --binary-sha256 $BinaryHash --source $Source --pipe $PipeName --server-sid S-1-5-18 --owner-sid $OwnerSid --caller-sid $CallerSid --vm-id $VmId --disk $Disk --project $Project --project-entry owner.txt --mode storage-owner --result $Result
```

Expected result: `passed: true`. Project pages contain `owner.txt`. Wrong-type,
missing and junction paths refuse without attachment. The fixture creates and
removes only its own junction; both reparse-leaf and reparse-ancestor selections
must refuse. Attachment adds the actual selected VHDX once. A repeated request
does not add another drive. Status remains Off and reports that disk. The disk
and project file hashes remain unchanged. The protected consumer reconciles
these results with both VMs and the before/after observations. A failed native
sharing check remains a failed operation, even if access-check controls pass.

For a direct operator walkthrough in the owner's ordinary PowerShell, use the
same bound values. The first command lists a real project; the second adds a
real disk to the selected VM:

```powershell
@{ vm_id = $VmId; operation = 'list_project'; project = $Project } | ConvertTo-Json -Compress | & $ClientBinary vm-request --pipe $PipeName --server-sid S-1-5-18
@{ vm_id = $VmId; operation = 'attach_disk'; disk = $Disk } | ConvertTo-Json -Compress | & $ClientBinary vm-request --pipe $PipeName --server-sid S-1-5-18
```

After results are retained, the protected consumer stops/removes only this
service and the two owned VMs, removes their disk/private/result fixture paths,
verifies their absence, and restores any temporary admission through its
existing owner. Keep compact results outside disposable roots. If setup or
cleanup fails, retain the exact reached state for the next selected action.
No Linux boot, live project mount, secret access or full coding journey is
proved by a passing service-selection result. No person is currently being
asked to run this prepared procedure.

## Attached disk, project and private-storage probe

The separate [storage fixture](../tests/proxy_contracts/test_native_windows_storage.py)
checks real host files through two ordinary Windows tokens. It uses the
native CLI to create an instance, CA key, tokens and a local vault. The owner
also creates the selected NTFS project directory. The protected consumer
then attaches a real disposable virtual hard disk (VHDX) inside that owner's
storage directory. No scratch ACL stands in for these files.

This fixture tests direct NTFS access to the selected files, separately from
the service operations. Its accepted physical observation does not prove
service disk selection or project listing. A guest workspace, Linux boot and
access through a future file server remain unproved. Reuse accepted direct
storage proof; the service procedure below addresses the remaining boundary.

Use the existing native Python runtime and exact reviewed fixture. Reuse
the accepted native CLI when its production inputs match; changing this
external fixture needs no Rust build. Keep each result outside the private
test root. Retain the source commit, binary version, SHA-256, commands and
each phase's original result. Do not copy private files into the result.

Before preparing real storage, check the probes in an ordinary Windows
PowerShell session. Bind `$Python` and `$StorageFixture` to the verified
runtime and candidate fixture. Bind `$ControlResult` to a new absolute,
caller-writable result directory. The control creates seven disposable files
and directories under that result. For each object, it grants the caller
one individual data right and removes inherited permissions. The same probes
must detect that allowed right while generic read and write requests refuse.
The control restores inherited permissions and removes each disposable object,
including after a probe failure. It retains command output and access results.
It uses no SafeYOLO binary, private storage or VM:

```powershell
& $Python $StorageFixture --mode control --result $ControlResult
if ($LASTEXITCODE -ne 0) { throw 'ACL control failed; inspect the retained result and restoration before continuing' }
```

Expected result: `result.json` has `passed: true` and seven `acl_control`
entries. Each entry records the one allowed data right and access-denied
error 5 for generic read and write. Each access result retains the native
status and its mapped Windows error. The `acl-control` scratch directory is
gone. A failure leaves `passed: false`; inspect the retained commands before
another attempt. The `prepare` phase also runs this control before creating
the project or instance. This control proves probe sensitivity only; the
two-account checks against actual storage remain required.

To check the exclusive-create probe separately, use the same ordinary
PowerShell session, `$Python` and `$StorageFixture`. Set `$CreateResult` to
a new absolute, caller-writable result directory. This control creates a
disposable directory with list-only access for the caller. It restores that
directory's inherited permissions before returning. It needs no CLI, VM or
real private storage, and does not repeat the seven narrow-rights controls:

```powershell
& $Python $StorageFixture --mode create-control --result $CreateResult
if ($LASTEXITCODE -ne 0) { throw 'Create control failed; inspect the retained result and restoration' }
```

Expected result: `passed: true` and four `create-project-file` steps with
native errors 0 (created), 80 (already exists), 3 (missing parent) and 5
(access denied). The successful handle was closed. Successful controls remove
the `create-control` scratch directory. A failed control retains its files
for diagnosis. Portable regression tests separately check that error 32
(sharing violation) fails and only error 5 reaches the existing vault-list
step. Those modeled results do not prove native Windows behavior.

In the enrolled owner's ordinary PowerShell session, bind `$Python`,
`$StorageFixture` and `$Cli` to the verified executables and fixture.
Bind `$CliHash` and `$BinarySource` to that CLI's SHA-256 and full build
revision. Bind `$OwnerSid` to the actual owner SID. Select `$StorageRoot`
as a fresh absolute directory under the owner's private local application
data directory. Its parent must already exist. Bind `$PrepareResult` to a
fresh absolute result directory outside that root. The following command
creates disposable project and instance files; it does not create a VM:

```powershell
& $Python $StorageFixture --mode prepare --cli $Cli --cli-sha256 $CliHash --binary-source $BinarySource --owner-sid $OwnerSid --caller-sid $OwnerSid --root $StorageRoot --result $PrepareResult
if ($LASTEXITCODE -ne 0) { throw 'Preparation failed; inspect the retained result before another attempt' }
```

The protected consumer checks that preparation passed before creating a
disposable Generation 2 VM with zero network adapters. Create a small dynamic
VHDX at the exact path `$StorageRoot\vm\agent.vhdx` and attach it to that VM.
Keep the VM `Off` throughout the storage phases. A running VM can lock its
disk, and a sharing violation does not prove another user lacks file access.
Preserve the owner's access and grant the actual VM identity the disk access
Hyper-V needs. Do not make the owner's project or secrets public.

Retain the actual host `Get-VM`, `Get-VMHardDiskDrive` and
`Get-VMNetworkAdapter` observations, VM GUID, attached disk path, NTFS volume
identity, file owner and DACLs. Verify that the attachment points to this
exact VHDX, then compute its SHA-256 while the VM is Off. Record before/after
attachments and state. Merely passing a disk path to the fixture does not
prove that Hyper-V attached it. Missing preparation or attachment is a
failed setup, not an ordinary-user refusal.

In that protected Windows PowerShell session, bind `$VmId` to the actual
disposable VM GUID and `$Attachment` to a new report path outside the private
root. Record the attachment from Hyper-V before either access phase:

```powershell
$ErrorActionPreference = 'Stop'
$vm = Get-VM -Id ([guid]$VmId) -ErrorAction Stop
$disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
$adapters = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
if ($vm.State.ToString() -ne 'Off' -or $disks.Count -ne 1) { throw 'Expected one attached disk on the stopped disposable VM' }
@{ vm_id = $vm.Id.ToString(); state = $vm.State.ToString()
   generation = $vm.Generation; network_adapters = $adapters.Count
   disk_count = $disks.Count; disk_path = $disks[0].Path
   disk_sha256 = (Get-FileHash -LiteralPath $disks[0].Path -Algorithm SHA256).Hash
} | ConvertTo-Json | Set-Content -LiteralPath $Attachment -Encoding UTF8
```

Copy only `result.json` from preparation to an explicit read-only handoff
path accessible to both accounts. It contains paths, sizes and hashes, not
key or token contents. Bind `$Prepared` to that file and make `$Attachment`
read-only for both ordinary accounts. The fixture binds its access probes
to that observed GUID, exact disk path and digest. Do not grant the other
account access to `$StorageRoot` to share these reports.

Run the next command first as the second ordinary account with `$Mode`
equal to `other` and `$CallerSid` equal to that account's actual SID. Then
run it as the owner with `$Mode` equal to `owner` and `$CallerSid` equal to
`$OwnerSid`. Use a fresh `$StorageResult` outside the private root for each
phase. Keep all other values bound to the same prepared objects:

```powershell
& $Python $StorageFixture --mode $Mode --cli $Cli --cli-sha256 $CliHash --binary-source $BinarySource --owner-sid $OwnerSid --caller-sid $CallerSid --root $StorageRoot --prepared $Prepared --attachment $Attachment --result $StorageResult
if ($LASTEXITCODE -ne 0) { throw 'Storage probe failed; preserve this result before another effect' }
```

Both sessions must lack enabled Administrators and Hyper-V Administrators
membership. The other account must receive Windows access-denied error 5
when opening the actual disk, project file, private files and their
directories for generic read, generic write, delete or DACL changes. Separate
file requests check read-data, write-data and append-data access. Separate
directory requests check listing, adding a file, adding a subdirectory and
deleting a child. These requests use
[`NtOpenFile`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntopenfile)
with the exact access mask and no synchronous or backup options.
[`CreateFileW` adds `SYNCHRONIZE` and `FILE_READ_ATTRIBUTES`](https://github.com/python/cpython/issues/118802)
even for overlapped handles;
those additional rights can hide an allowed individual data right. The probe
does not add those rights or perform I/O through its handles.
[Generic rights contain multiple permissions](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights);
refusing a generic bundle alone does not establish data-access refusal.
Directory enumeration,
project-file creation and the native vault-list command must also refuse.
A missing path or sharing violation fails the fixture.
The exclusive-create probe calls
[`CreateFileW`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
with write access and `CREATE_NEW`. It records the native error before checking
for access-denied 5. It does not infer a Windows error from the C runtime's
`errno`, which the Windows `os.open` path in
[CPython 3.12.10](https://github.com/python/cpython/blob/v3.12.10/Modules/posixmodule.c#L9555-L9586)
uses. Unexpected creation closes the handle, fails the fixture and leaves
the file for diagnosis. Only genuine access denial continues to the vault check.

The owner must retain those access rights, read the vault's stored metadata,
and edit then restore the project file. The owner compares the prepared
files and attached-disk hash before and after the probes. The fixture never
writes the VHDX or private key/token contents. Only the sensitivity control's
disposable objects have their ACLs changed; real storage ACLs stay unchanged.

After saving both account results and the final host observations, the
protected consumer removes only the recorded disposable VM and VHDX, then
the disposable owner root and result handoff. Preserve original failures
and any unauthorized file for diagnosis before cleanup. Restore any selected
temporary host admission window through its existing owner. The earlier
accepted no-disk VM witness remains separate; do not replay it solely for
bookkeeping or count this host-file probe as a live guest workspace.
