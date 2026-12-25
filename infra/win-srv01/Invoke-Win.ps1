<#
.SYNOPSIS
  Run a PowerShell script inside WIN-SRV01 through VMware guest operations (VMware Tools) and return its output.
  No remoting or host configuration change is needed. Credentials are read from the secrets folder and never printed.
.EXAMPLE
  .\Invoke-Win.ps1 -Command 'Get-Service Sysmon64, WazuhSvc'
  .\Invoke-Win.ps1 -File .\provision-win.ps1 -Arguments '-AcceptSysinternalsEula' -CopyFiles C:\path\a.msi
#>
param(
    [string]$Command,
    [string]$File,
    [string]$Arguments = '',
    [string[]]$CopyFiles = @(),
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab"
)
$ErrorActionPreference = 'Stop'
$vmrun = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
$vmx = "$LabRoot\vms\WIN-SRV01\WIN-SRV01.vmx"
$pw = [IO.File]::ReadAllText("$LabRoot\secrets\win-srv01-admin.pass").Trim()
$g = @('-T', 'ws', '-gu', 'Administrator', '-gp', $pw)
$work = 'C:\SentinelOps'
& $vmrun @g createDirectoryInGuest $vmx $work 2>$null | Out-Null
foreach ($f in $CopyFiles) {
    & $vmrun @g copyFileFromHostToGuest $vmx $f "$work\$(Split-Path $f -Leaf)"
    if ($LASTEXITCODE) { throw "copy $f failed" }
}
$tmp = Join-Path $env:TEMP 'so-win-step.ps1'
if ($File) { Copy-Item $File $tmp -Force } else { [IO.File]::WriteAllText($tmp, $Command) }
& $vmrun @g copyFileFromHostToGuest $vmx $tmp "$work\step.ps1"
# The wrapper keeps quotes out of the vmrun command line (Windows PowerShell 5.1 mangles embedded double quotes).
$wrap = "try { & '$work\step.ps1' $Arguments *> '$work\step.out'; `$rc = if (`$?) { [int]`$LASTEXITCODE } else { 1 } }" +
    " catch { `$_ | Out-File -Append '$work\step.out'; `$rc = 1 }`r`nexit `$rc"
[IO.File]::WriteAllText($tmp, $wrap)
& $vmrun @g copyFileFromHostToGuest $vmx $tmp "$work\run.ps1"
Remove-Item $tmp -Force
& $vmrun @g runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -File "$work\run.ps1" | Out-Null
$rc = $LASTEXITCODE
$out = Join-Path $env:TEMP 'so-win-step.out'
& $vmrun @g copyFileFromGuestToHost $vmx "$work\step.out" $out 2>$null | Out-Null
if (Test-Path $out) { Get-Content $out -Encoding Unicode -ErrorAction SilentlyContinue; Remove-Item $out -Force }
& $vmrun @g deleteFileInGuest $vmx "$work\step.ps1" 2>$null | Out-Null
& $vmrun @g deleteFileInGuest $vmx "$work\run.ps1" 2>$null | Out-Null
& $vmrun @g deleteFileInGuest $vmx "$work\step.out" 2>$null | Out-Null
exit $rc
