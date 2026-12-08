# Embedded in the native executable. The client cannot supply script or paths.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
# Installed versions stay beneath the protected Windows module directory.
$module = Get-Module -ListAvailable -Name "$PSHOME\Modules\Hyper-V" |
    Sort-Object Version -Descending | Select-Object -First 1
if ($null -eq $module) { throw 'Hyper-V module is unavailable in the Windows system module directory' }
Import-Module -Name $module.Path -ErrorAction Stop
$request = [Console]::In.ReadLine() | ConvertFrom-Json
$vm = Get-VM -Id ([guid]$request.vm_id) -ErrorAction Stop
if ($request.operation -eq 'power_off') {
    # This is an explicit hard power-off, not guest shutdown. Only the enrolled
    # GUID reaches this program; a recreated display name cannot select a VM.
    if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Confirm:$false -ErrorAction Stop }
} elseif ($request.operation -ne 'status') {
    throw 'Unsupported VM operation'
}
$vm = Get-VM -Id ([guid]$request.vm_id) -ErrorAction Stop
[Console]::WriteLine((@{ vm_id = $vm.Id.ToString(); state = $vm.State.ToString() } | ConvertTo-Json -Compress))
