<#
.SYNOPSIS
  Import (overwrite) the SentinelOps dashboards into the Wazuh dashboard. Idempotent; credentials never leave the SOC.
.DESCRIPTION
  Copies dashboards\sentinelops-dashboards.ndjson to SOC-WAZUH and calls the saved-objects import API locally
  (admin password read from /etc/sentinelops on the SOC and passed to curl on stdin, never on the command line).
  Prints the import result without secrets.
#>
param(
    [string]$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path,
    [string]$Ndjson = "$RepoRoot\dashboards\sentinelops-dashboards.ndjson"
)
$ErrorActionPreference = 'Stop'
$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($Ndjson))
$script = @"
set -euo pipefail
echo '$b64' | base64 -d > /tmp/sentinelops-dashboards.ndjson
sudo bash -c '
P="`$(sed -n "s/^admin=//p" /etc/sentinelops/wazuh-passwords.txt)"
printf "user = \"admin:%s\"\n" "`$P" | curl -sk -K - -H "osd-xsrf: true" -X POST "https://127.0.0.1/api/saved_objects/_import?overwrite=true" \
  -F file=@/tmp/sentinelops-dashboards.ndjson | python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps({k:d.get(k) for k in (\"success\",\"successCount\",\"errors\")})[:1500])"
rm -f /tmp/sentinelops-dashboards.ndjson'
"@
$tmp = Join-Path $env:TEMP 'so-import-dashboards.sh'
[IO.File]::WriteAllText($tmp, $script.Replace("`r", ''))
& "$PSScriptRoot\Invoke-Lab.ps1" soc -File $tmp
Remove-Item $tmp -Force
