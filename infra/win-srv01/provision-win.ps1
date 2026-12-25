# SentinelOps WIN-SRV01 provisioning (runs inside the guest as Administrator via Invoke-Win.ps1). Idempotent.
#  - dedicated lab locations (empty, no OS function): C:\SentinelOpsLab and HKLM\SOFTWARE\SentinelOpsLab
#  - Sysmon 15 with the low-noise SentinelOps policy (requires -AcceptSysinternalsEula: the operator's licence decision)
#  - Wazuh agent 4.14.12 enrolled with the manager password in group win-srv
# Expects in C:\SentinelOps: sysmon64.exe, sysmon-sentinelops.xml, wazuh-agent-4.14.12-1.msi, enroll.pass (deleted here)
param([switch]$AcceptSysinternalsEula)
$ErrorActionPreference = 'Stop'
$w = 'C:\SentinelOps'
# Native tools (Sysmon) print their banner on stderr: run them outside "Stop" and check the exit code instead.
function Invoke-Native([string]$Exe) {
    $ErrorActionPreference = 'Continue'
    $out = & $Exe @args 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'error|installed|configuration|updated' }
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path $Exe -Leaf) failed ($LASTEXITCODE): $($out -join ' / ')" }
    $out
}
New-Item -ItemType Directory -Force C:\SentinelOpsLab | Out-Null
if (-not (Test-Path 'HKLM:\SOFTWARE\SentinelOpsLab')) { New-Item -Path 'HKLM:\SOFTWARE\SentinelOpsLab' | Out-Null }

# Sysmon
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    if (-not $AcceptSysinternalsEula) { throw 'Sysmon not installed: the Sysinternals licence must be accepted explicitly (-AcceptSysinternalsEula)' }
    Invoke-Native "$w\sysmon64.exe" -accepteula -i "$w\sysmon-sentinelops.xml"
} else {
    Invoke-Native "$w\sysmon64.exe" -c "$w\sysmon-sentinelops.xml"   # refresh policy
}
"sysmon service: $((Get-Service Sysmon64).Status)"

# Wazuh agent
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    $pw = (Get-Content "$w\enroll.pass" -Raw).Trim()
    $msiArgs = "/i `"$w\wazuh-agent-4.14.12-1.msi`" /q WAZUH_MANAGER=10.10.10.10 WAZUH_AGENT_NAME=win-srv01 " +
            "WAZUH_AGENT_GROUP=win-srv WAZUH_REGISTRATION_PASSWORD=$pw"
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    Remove-Variable pw, msiArgs
    if ($p.ExitCode -ne 0) { throw "msiexec failed: $($p.ExitCode)" }
}
Remove-Item "$w\enroll.pass" -Force -ErrorAction SilentlyContinue
Start-Service WazuhSvc
Start-Sleep 20
"wazuh agent service: $((Get-Service WazuhSvc).Status)"
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'Connected to the server|Valid key|ERROR' | Select-Object -Last 3 | ForEach-Object { $_.Line }
"time source: $(w32tm /query /source)"
