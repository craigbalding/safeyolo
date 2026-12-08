# Native Windows VM ownership prototype

This is the narrow privileged-operation prototype for [#1847](https://github.com/craigbalding/safeyolo/issues/1847).
It is not a complete Windows agent backend. The native host executor exposes
local `status` and `power_off` operations for operator-enrolled Hyper-V VM
GUIDs. `power_off` removes power immediately and can lose guest writes.
It does not select disks, mount projects, create guests, or boot an agent.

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
refused before the operation. Unknown JSON fields, including owner, disk,
project, host and command selections, are refused.

The client checks the connected pipe object's owner against the selected
service SID before sending its request. It uses identification-level
security quality of service so the endpoint can identify the caller without
borrowing the caller's file or network authority. The service runs fixed,
embedded PowerShell code through the Windows system executable and Hyper-V
module. It selects `Get-VM -Id` and passes that VM object to `Stop-VM -TurnOff`.
Client text never becomes a script or command argument.

The service account, native executor, Windows PowerShell, Hyper-V module and
Hyper-V management service are trusted code. This is additional privileged
code beside the ordinary proxy. A local user can occupy a request slot until
its timeout. Bounded I/O limits that wait; it does not establish fairness or
an availability guarantee. A failed or interrupted Hyper-V call may already
have changed the VM. Inspect its status before selecting another power-off.
There is no automatic replay or durable operation recovery in this prototype.

The existing proxy/secret boundary is unchanged. OWNER RIGHTS `S-1-3-4`
compatibility has separate hosted component acceptance. The two-account
physical power-control witness used a VM without disks. Neither result
establishes attached-disk/project containment, Hyper-V socket identity,
two-guest isolation, or the combined coding journey.

## Build and component controls

Use the assigned clean source, Rust 1.94.0 and the existing component build.
On a native Windows x64 build machine with Microsoft Visual C++ (MSVC), run
from the repository root with a disk-backed Cargo target above its reserve:

```powershell
cargo test --locked --manifest-path host-executor/Cargo.toml --lib vm:: --target x86_64-pc-windows-msvc
cargo test --locked --manifest-path host-executor/Cargo.toml --lib windows::vm_pipe:: --target x86_64-pc-windows-msvc
cargo build --locked --manifest-path host-executor/Cargo.toml --bin safeyolo-host-executor --target x86_64-pc-windows-msvc
```

The first controls exercise ownership and substitution with an observed
backend callback. The Windows controls use real local pipes and token reads,
with a simulated Hyper-V operation. Neither is privileged VM proof. The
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

## Attached disk, project and private-storage probe

The separate [storage fixture](../tests/proxy_contracts/test_native_windows_storage.py)
checks real host files through two ordinary Windows tokens. It uses the
native CLI to create an instance, CA key, tokens and a local vault. The owner
also creates the selected NTFS project directory. The protected consumer
then attaches a real disposable virtual hard disk (VHDX) inside that owner's
storage directory. No scratch ACL stands in for these files.

This fixture is prepared for physical execution. It supplies no passing
Windows result by itself. The prototype has no disk-selection or project-share
operation. The fixture therefore tests direct NTFS access to the selected
files, separately from the service's accepted VM controls. A guest workspace,
Linux boot and access through a future file server remain unproved.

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
