# Embedded in the native executable. The client cannot supply script or paths.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Import-Module -Name "$PSHOME\Modules\Hyper-V\Hyper-V.psd1" -ErrorAction Stop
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
