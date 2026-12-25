<#
.SYNOPSIS
  Console fallback for WIN-SRV01 when VMware Tools is not running: type text or keys into the VM console through
  "vmcli MKS sendKeyEvent" (USB HID codes, en-US guest layout) and optionally capture the console screen.
  Secrets are typed from a file (-SecretFile) and never printed.
.EXAMPLE
  .\Send-WinKeys.ps1 -Keys CtrlAltDel
  .\Send-WinKeys.ps1 -SecretFile "$env:USERPROFILE\SentinelOps-lab\secrets\win-srv01-admin.pass" -Enter
  .\Send-WinKeys.ps1 -Text 'Get-Service vm3dservice' -Enter -Screenshot C:\temp\s.png
#>
param(
    [string]$Text,
    [string]$SecretFile,
    [ValidateSet('CtrlAltDel', 'Enter', 'Esc', 'Tab')][string[]]$Keys = @(),
    [switch]$Enter,
    [string]$Screenshot,
    [int]$DelayMs = 150,
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab"
)
$ErrorActionPreference = 'Stop'
$vmcli = 'C:\Program Files (x86)\VMware\VMware Workstation\vmcli.exe'
$vmx = "$LabRoot\vms\WIN-SRV01\WIN-SRV01.vmx"
$shift = 0x02
$map = @{ ' ' = 0x2c; '-' = 0x2d; '=' = 0x2e; '[' = 0x2f; ']' = 0x30; '\' = 0x31; ';' = 0x33; "'" = 0x34; '`' = 0x35
    ',' = 0x36; '.' = 0x37; '/' = 0x38 }
$shifted = @{ '!' = 0x1e; '@' = 0x1f; '#' = 0x20; '$' = 0x21; '%' = 0x22; '^' = 0x23; '&' = 0x24; '*' = 0x25; '(' = 0x26
    ')' = 0x27; '_' = 0x2d; '+' = 0x2e; '{' = 0x2f; '}' = 0x30; '|' = 0x31; ':' = 0x33; '"' = 0x34; '~' = 0x35; '<' = 0x36
    '>' = 0x37; '?' = 0x38 }

function Send-Key([int]$Hid, [int]$Mod = 0) {
    # vmcli expects the vSphere PutUsbScanCodes encoding: (HID usage << 16) | 7; modifier bits 1=Ctrl 2=Shift 4=Alt.
    & $vmcli $vmx MKS sendKeyEvent (($Hid -shl 16) -bor 7) $Mod *> $null
    if ($LASTEXITCODE) { throw "sendKeyEvent failed (rc=$LASTEXITCODE)" }
    Start-Sleep -Milliseconds $DelayMs
}
function Send-Text([string]$s) {
    foreach ($c in $s.ToCharArray()) {
        $k = [string]$c
        if ($c -ge 'a' -and $c -le 'z') { Send-Key (0x04 + [int]$c - [int][char]'a') }
        elseif ($c -ge 'A' -and $c -le 'Z') { Send-Key (0x04 + [int]$c - [int][char]'A') $shift }
        elseif ($c -ge '1' -and $c -le '9') { Send-Key (0x1e + [int]$c - [int][char]'1') }
        elseif ($c -eq '0') { Send-Key 0x27 }
        elseif ($map.ContainsKey($k)) { Send-Key $map[$k] }
        elseif ($shifted.ContainsKey($k)) { Send-Key $shifted[$k] $shift }
        else { throw "unsupported character code $([int]$c)" }
    }
}

foreach ($k in $Keys) {
    switch ($k) { 'CtrlAltDel' { Send-Key 0x4c 0x05 } 'Enter' { Send-Key 0x28 } 'Esc' { Send-Key 0x29 } 'Tab' { Send-Key 0x2b } }
    Start-Sleep -Milliseconds 800
}
if ($SecretFile) { Send-Text ([IO.File]::ReadAllText($SecretFile).Trim()) }
if ($Text) { Send-Text $Text }
if ($Enter) { Send-Key 0x28 }
if ($Screenshot) {
    Start-Sleep 2
    & $vmcli $vmx MKS captureScreenshot $Screenshot *> $null
    if ($LASTEXITCODE) { throw 'captureScreenshot failed' }
}
