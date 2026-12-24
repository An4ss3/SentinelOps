<#
.SYNOPSIS
  Run the SentinelOps incident exercise INC-2026-0001 end to end and store sanitized evidence in evidence\P4\.
.DESCRIPTION
  1 baseline counts, 2 containment safety tests, 3 incident activity on WEB-LNX01 (replayed + lab + genuine local actions),
  4 validation of alerts/enrichment/containment, 5 post-incident counts and recovery checks. Does not push anything.
  Takes about 6 minutes (the containment timeout is 120 s). Prerequisite: Deploy-Lab.ps1 -Step DeployContainment
  and DeployDetection. Evidence files are written as UTF-8 without BOM.
#>
param(
    [string]$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path,
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab",
    [string]$Prefix = 'exercise'
)
$ErrorActionPreference = 'Continue'
$sec = "$LabRoot\secrets"; $ev = "$RepoRoot\evidence\P4"; New-Item -ItemType Directory -Force $ev | Out-Null
$lab = "$PSScriptRoot\..\host\Invoke-Lab.ps1"
$utf8 = New-Object Text.UTF8Encoding $false
function Soc([string]$c) { & $lab soc $c }
function Web([string]$c) { & $lab web $c }
function Save([string]$name, $lines) { [IO.File]::WriteAllLines("$ev\$Prefix-$name", [string[]]@($lines), $utf8) }
function IsoNow { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ") }

# stage repository on both VMs
$tgz = "$env:TEMP\so-repo.tgz"; tar -czf $tgz -C $RepoRoot infra wazuh cti
$keys = @{ '10.10.10.10' = @('wazuh-user', "$sec\lab_ecdsa"); '10.10.10.20' = @('sentinel', "$sec\lab_ed25519") }
foreach ($h in $keys.Keys) {
    $u, $k = $keys[$h]
    & scp -i $k -o IdentitiesOnly=yes -o BatchMode=yes -o "UserKnownHostsFile=$sec\known_hosts" $tgz "${u}@${h}:/tmp/so-repo.tgz" 2>&1 | Out-Null
}
Remove-Item $tgz
foreach ($t in 'soc', 'web') { & $lab $t 'sudo rm -rf ~/sentinelops; mkdir ~/sentinelops; tar -xzf /tmp/so-repo.tgz -C ~/sentinelops; rm -f /tmp/so-repo.tgz' | Out-Null }

Write-Host '== 1. baseline'
$from = '2026-12-22T00:00:00.000Z'; $baseTo = IsoNow
Save 'baseline-counts.json' (Soc "sudo python3 ~/sentinelops/infra/exercise/collect-counts.py $from $baseTo")
Save 'baseline-agents.txt' (Soc 'sudo /var/ossec/bin/agent_control -l | grep -E "ID: 00[01]"')
Get-Content "$ev\$Prefix-baseline-counts.json"

Write-Host '== 2. containment safety tests'
$tests = Web 'sudo bash ~/sentinelops/infra/containment/test-containment.sh'
Save 'containment-safety-tests.txt' $tests
"safety tests: {0} PASS, {1} FAIL" -f @($tests | Select-String '^PASS').Count, @($tests | Select-String '^FAIL').Count
Start-Sleep 20   # let the agent ship the test records before the incident starts

Write-Host '== 3. incident activity'
# Detached on WEB-LNX01 so that an SSH hiccup cannot abort the scenario (run 6: the controlling SSH channel stalled
# and the script was killed by SIGPIPE). The host polls the output and, while the block is active, opens a NEW
# SSH connection from the admin host to prove that administrator access is preserved.
Web 'rm -f /tmp/inc0001.out; nohup bash ~/sentinelops/infra/exercise/incident-activity.sh > /tmp/inc0001.out 2>&1 < /dev/null & echo started' | Out-Null
$deadline = (Get-Date).AddMinutes(12); $adminChecked = $false; $act = @()
while ((Get-Date) -lt $deadline) {
    Start-Sleep 10
    $act = @(Web 'cat /tmp/inc0001.out 2>/dev/null')
    if (-not $adminChecked -and ($act -match 'S5-blocked-check')) {
        $t0 = Get-Date; $ok = (Web 'echo admin-ssh-ok') -contains 'admin-ssh-ok'
        $adminChecked = $true
        $adminLine = "INFO admin_ssh_fresh_connection_during_block=$(if ($ok) { 'yes' } else { 'no' }) connect_ms=$([int]((Get-Date) - $t0).TotalMilliseconds)"
    }
    if ($act -match 'incident exercise activity done') { break }
}
if ($adminLine) { $act += $adminLine }
Save 'activity.txt' $act
$act | Select-String 'INFO|done'
Start-Sleep 30

Write-Host '== 4. validation'
$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes("$ev\$Prefix-activity.txt"))
$tmp = Join-Path $env:TEMP 'so-validate-exercise.sh'
[IO.File]::WriteAllText($tmp, "echo '$b64' | base64 -d | sudo python3 ~/sentinelops/infra/exercise/validate-exercise.py`n")
$val = & $lab soc -File $tmp
Remove-Item $tmp
Save 'validate.jsonl' $val
$val | ? { $_ -notmatch '"timeline"|enrichment detail' } | % { try { $j = $_ | ConvertFrom-Json; if ($j.summary) { "SUMMARY checks=$($j.summary.checks) failed=$($j.summary.failed)" } else { "{0} | {1}" -f $j.result, $j.check } } catch { $_ } }

Write-Host '== 5. post-incident'
$afterTo = IsoNow
Save 'after-counts.json' (Soc "sudo python3 ~/sentinelops/infra/exercise/collect-counts.py $from $afterTo")
Save 'after-agents.txt' (Soc 'sudo /var/ossec/bin/agent_control -l | grep -E "ID: 00[01]"')
Save 'recovery-state.txt' (Web 'echo "sentinelops iptables rules: $(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"; sudo sentinelops-contain-mode status | head -3; ls /var/ossec/etc/sentinelops-containment.enabled 2>&1 | tail -1')
Save 'containment-log.jsonl' (Web 'sudo tail -14 /var/ossec/logs/sentinelops-containment.log')
Save 'windows.json' (@{ baseline_to = $baseTo; after_to = $afterTo; from = $from } | ConvertTo-Json)
Get-Content "$ev\$Prefix-after-counts.json"
