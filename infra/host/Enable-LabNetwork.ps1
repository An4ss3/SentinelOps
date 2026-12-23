#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Minimal VMware host network changes for SentinelOps. Run ONCE in an elevated PowerShell after approval.
.DESCRIPTION
  - VMnet2: host-only 10.10.10.0/24, host adapter 10.10.10.1, no DHCP (lab network).
  - VMnet8: NAT 192.168.80.0/24, gateway 192.168.80.2, no DHCP, no host adapter (outbound only).
  - "VMware NAT Service" startup: Disabled -> Manual, then started. VMnetDHCP stays Disabled.
  Does not touch VBS, Hyper-V, Defender, Docker, WSL, VirtualBox or other VMnets.
  Rollback: Restore-LabNetwork section at the end of docs/INSTALL.md.
#>
$ErrorActionPreference = 'Stop'
$vnetlib = 'C:\Program Files (x86)\VMware\VMware Workstation\vnetlib64.exe'
function VNet([string[]]$a) {
    # vnetlib64 is not a console app and returns 1 even on success: run it, then verify the end state below
    $p = Start-Process -FilePath $vnetlib -ArgumentList (@('--') + $a) -Wait -PassThru -WindowStyle Hidden
    Write-Host "vnetlib $($a -join ' ') -> $($p.ExitCode)"
}

# VMnet2 host-only
if (-not (Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match 'Adapter for VMnet2$')) { VNet 'add','adapter','vmnet2' }
VNet 'set','vnet','vmnet2','addr','10.10.10.0'
VNet 'set','vnet','vmnet2','mask','255.255.255.0'
VNet 'set','adapter','vmnet2','addr','10.10.10.1'
VNet 'update','adapter','vmnet2'

# VMnet8 NAT without DHCP and without host adapter
Set-Service -Name 'VMware NAT Service' -StartupType Manual
VNet 'set','vnet','vmnet8','addr','192.168.80.0'
VNet 'set','vnet','vmnet8','mask','255.255.255.0'
VNet 'add','nat','vmnet8'
VNet 'update','nat','vmnet8'
VNet 'start','nat'

# vnetlib does not always generate the NAT config: write the minimal file if missing, then start the service
$natConf = 'C:\ProgramData\VMware\vmnetnat.conf'
if (-not (Test-Path $natConf)) {
    @'
[host]
ip = 192.168.80.2
netmask = 255.255.255.0
device = vmnet8
activeFTP = 1
allowAnyOUI = 1
natIp6Enable = 0

[tcp]
timeWaitTimeout = 30

[udp]
timeout = 60

[netbios]
nbnsTimeout = 2
nbnsRetries = 3
nbdsTimeout = 3

[incomingtcp]

[incomingudp]
'@ | Set-Content -Path $natConf -Encoding ASCII
}
Start-Service -Name 'VMware NAT Service'

# Verification (fallback: set the host adapter address directly if vnetlib did not apply it)
$if = Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match 'Adapter for VMnet2$'
if (-not (Get-NetIPAddress -InterfaceIndex $if.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq '10.10.10.1')) {
    netsh interface ipv4 set address name="$($if.Name)" static 10.10.10.1 255.255.255.0 | Out-Host
}
Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $if.ifIndex | Format-Table InterfaceAlias, IPAddress, PrefixLength
Get-Service 'VMware NAT Service', VMnetDHCP | Format-Table Name, Status, StartType
