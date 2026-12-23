<#
.SYNOPSIS
  Run a bash snippet (from -Command or stdin of a file) on a lab VM over SSH with the lab keys. Never prints secrets itself.
.EXAMPLE
  .\Invoke-Lab.ps1 soc 'systemctl is-active wazuh-manager'
  .\Invoke-Lab.ps1 web -File .\script.sh
#>
param(
    [Parameter(Mandatory)][ValidateSet('soc', 'web')][string]$Target,
    [string]$Command,
    [string]$File,
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab"
)
$ErrorActionPreference = 'Continue'
$sec = "$LabRoot\secrets"
$map = @{ soc = @('wazuh-user@10.10.10.10', "$sec\lab_ecdsa"); web = @('sentinel@10.10.10.20', "$sec\lab_ed25519") }
$dest, $key = $map[$Target]
$body = if ($File) { [IO.File]::ReadAllText((Resolve-Path $File)) } else { $Command }
$body.Replace("`r", '') | & ssh -i $key -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 `
    -o "UserKnownHostsFile=$sec\known_hosts" $dest "tr -d '\r' | bash -s" 2>&1 | ForEach-Object { "$_" }
exit $LASTEXITCODE
