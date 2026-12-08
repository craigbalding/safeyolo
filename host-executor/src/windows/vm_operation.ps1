# Embedded in the native executable. Paths arrive only after native access checks.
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
    if ($request.operation -ne 'attach_disk') { throw 'Unsupported VM operation' }
    $disk = Get-VHD -Path $request.disk -ErrorAction Stop
    # A differencing image can open a parent outside the caller's authority.
    # This prototype has no parent-chain access check, so do not adopt one.
    if ($disk.VhdFormat.ToString() -ne 'VHDX' -or
        $disk.VhdType.ToString() -notin @('Dynamic', 'Fixed') -or
        -not [string]::IsNullOrEmpty($disk.ParentPath)) {
        throw 'Disk attachment requires a fixed or dynamic VHDX without a parent image'
    }
    $attached = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if (-not ($attached | Where-Object { $_.Path -ieq $disk.Path })) {
        Add-VMHardDiskDrive -VM $vm -Path $request.disk -ErrorAction Stop
    }
}
$vm = Get-VM -Id ([guid]$request.vm_id) -ErrorAction Stop
$paths = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop | ForEach-Object { $_.Path })
if ($request.operation -eq 'attach_disk' -and @($paths | Where-Object { $_ -ieq $disk.Path }).Count -ne 1) {
    throw 'The selected disk attachment could not be confirmed; inspect status before retrying'
}
[Console]::WriteLine((@{ vm_id = $vm.Id.ToString(); state = $vm.State.ToString(); disks = $paths } | ConvertTo-Json -Compress))
