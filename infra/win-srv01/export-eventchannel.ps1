# Export real WIN-SRV01 events in the Wazuh agent eventchannel format ({"Message": <rendered text>, "Event": <XML>}),
# the payload the manager's windows_eventchannel decoder receives. Used to build wazuh/tests/windows-cases.json.
# Runs inside the guest through Invoke-Win.ps1.
param(
    [Parameter(Mandatory)][string]$LogName,
    [Parameter(Mandatory)][int]$Id,
    [string]$Contains = '',
    [int]$Max = 1
)
$ErrorActionPreference = 'Stop'
Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Id } -MaxEvents 200 -ErrorAction SilentlyContinue |
    Where-Object { -not $Contains -or $_.ToXml() -match [regex]::Escape($Contains) } | Select-Object -First $Max |
    ForEach-Object { [ordered]@{ Message = [string]$_.Message; Event = $_.ToXml() } | ConvertTo-Json -Compress }
