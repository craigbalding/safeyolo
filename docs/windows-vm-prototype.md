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

The existing proxy/secret boundary is unchanged. The separate OWNER RIGHTS
`S-1-3-4` protected-path compatibility defect remains open. This interface
does not establish disk/project containment, Hyper-V socket identity,
two-guest isolation, or any of the combined coding journey.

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
