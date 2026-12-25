# WIN-SRV01 evaluation activation diagnostics (runs inside the guest through Invoke-Win.ps1).
# Official methods only: slmgr.vbs (/dlv, /xpr, /ato) and a restart of the Software Protection service (sppsvc).
# No licensing bypass, no rearm, no third-party service. -Online assumes the NAT NIC is connected by the host; a
# temporary static address is used (the host VMware DHCP service is disabled) and removed at the end.
param([switch]$Online)
$ErrorActionPreference = 'Continue'
function Cut([string]$s, [int]$n) { $s = $s -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
function Slmgr([string]$a) { (cscript //nologo C:\Windows\System32\slmgr.vbs $a 2>&1 | Where-Object { $_ }) }
'== licence (slmgr /dlv, /xpr)'
Slmgr '/dlv' | Select-String 'Name:|Description:|License Status|Time remaining|Remaining Windows rearm|Trusted time|Evaluation End|Activation ID|Partial Product Key' | ForEach-Object { $_.Line.Trim() }
Slmgr '/xpr'
'== clock'
"utc_now=$((Get-Date).ToUniversalTime().ToString('o'))"
(w32tm /query /status | Select-String 'Source|Last Successful|Phase Offset|Stratum') -join ' | '
'== software protection service and recent licensing events'
Get-Service sppsvc | ForEach-Object { "sppsvc=$($_.Status) start=$($_.StartType)" }
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-Security-SPP'; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 40 -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -in 8198, 8200, 8208, 12288, 12289, 1014, 16394, 16384, 1003 } | Select-Object -First 12 |
    ForEach-Object { '{0:o} id={1} {2}' -f $_.TimeCreated.ToUniversalTime(), $_.Id, (Cut $_.Message 160) }
'== winhttp proxy'
(netsh winhttp show proxy | Where-Object { $_ -match 'Direct|Proxy' }) -join ' '
if (-not $Online) { return }

'== temporary NAT configuration'
$i = (Get-NetAdapter Ethernet1).ifIndex
"nat_nic=$((Get-NetAdapter Ethernet1).Status)"
Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
New-NetIPAddress -InterfaceIndex $i -IPAddress 192.168.80.30 -PrefixLength 24 -DefaultGateway 192.168.80.2 | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses 192.168.80.2
Start-Sleep 5
try {
    'default_route=' + ((Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NextHop) if$($_.ifIndex)" }) -join ',')
    foreach ($h in 'activation-v2.sls.microsoft.com', 'validation-v2.sls.microsoft.com', 'go.microsoft.com', 'crl.microsoft.com') {
        $dns = Resolve-DnsName $h -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1
        $port = if ($h -like 'crl.*') { 80 } else { 443 }
        $tcp = if ($dns) { (Test-NetConnection $h -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded } else { $false }
        "dns $h -> $(if ($dns) { $dns.IPAddress } else { 'FAILED' }) tcp$port=$tcp"
    }
    '== activation attempt 1 (slmgr /ato)'
    Slmgr '/ato'
    '== restart of the Software Protection service, then activation attempt 2'
    Restart-Service sppsvc -Force; Start-Sleep 10; "sppsvc=$((Get-Service sppsvc).Status)"
    Slmgr '/ato'
    '== result'
    Slmgr '/dlv' | Select-String 'License Status|Time remaining|Evaluation End' | ForEach-Object { $_.Line.Trim() }
    Slmgr '/xpr'
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-Security-SPP'; StartTime = (Get-Date).AddMinutes(-5) } -MaxEvents 10 -ErrorAction SilentlyContinue |
        ForEach-Object { '{0:o} id={1} {2}' -f $_.TimeCreated.ToUniversalTime(), $_.Id, (Cut $_.Message 200) }
} finally {
    '== rollback of the temporary NAT configuration'
    Remove-NetRoute -InterfaceIndex $i -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses
    Set-NetIPInterface -InterfaceIndex $i -Dhcp Enabled
    'rollback done'
}
