<#
.SYNOPSIS
  P4.6 harmless registry validation, orchestrated from the host: each step runs in WIN-SRV01 (registry-test.ps1),
  then an immediate FIM scan is requested on the manager (registry FIM is scan based; Sysmon is real time).
  Writes the step log to evidence\P4.6\registry-steps.jsonl and prints the time window for p46-validate.py.
#>
param(
    [string]$AgentId = '002',
    [int]$ScanWaitSec = 40,
    [string]$Evidence = (Join-Path $PSScriptRoot '..\..\evidence\P4.6')
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Evidence | Out-Null
$log = Join-Path $Evidence 'registry-steps.jsonl'
$utf8 = New-Object Text.UTF8Encoding $false
$lines = New-Object Collections.Generic.List[string]
$start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')
foreach ($s in 'CreateKey', 'CreateValue', 'ModifyValue', 'DeleteValue', 'DeleteKey', 'Negative', 'FailedAuth') {
    $out = & "$PSScriptRoot\Invoke-Win.ps1" -File "$PSScriptRoot\registry-test.ps1" -Arguments "-Step $s"
    if ($LASTEXITCODE) { throw "step $s failed: $out" }
    $state = ($out | Where-Object { $_ -like '{*' } | Select-Object -Last 1)
    $scan = & "$PSScriptRoot\..\host\Invoke-Lab.ps1" soc "sudo /var/ossec/bin/agent_control -r -u $AgentId"
    $scanUtc = (Get-Date).ToUniversalTime().ToString('o')
    $lines.Add("{`"guest`":$state,`"fim_scan_requested_utc`":`"$scanUtc`",`"manager`":`"$(($scan -join ' ').Trim())`"}")
    Write-Host "$s -> $state"
    Start-Sleep $ScanWaitSec
}
[IO.File]::WriteAllLines($log, $lines, $utf8)
$end = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')
Write-Host "window: $start $end"
