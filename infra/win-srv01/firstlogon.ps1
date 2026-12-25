# SentinelOps WIN-SRV01 first logon (runs once as Administrator from the setup floppy A:).
# Static lab IP (no gateway: lab only), private profile, ICMP from the lab, NTP from SOC-WAZUH, VMware Tools.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\SentinelOps | Out-Null
Start-Transcript -Path C:\SentinelOps\firstlogon.log -Force
$lab = Get-NetAdapter | Where-Object { $_.MacAddress -eq '00-50-56-10-10-30' }
if ($lab) {
    Rename-NetAdapter -Name $lab.Name -NewName 'LAB'
    Get-NetIPAddress -InterfaceIndex $lab.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceIndex $lab.ifIndex -IPAddress 10.10.10.30 -PrefixLength 24 | Out-Null
    Start-Sleep 5
    Set-NetConnectionProfile -InterfaceIndex $lab.ifIndex -NetworkCategory Private
}
New-NetFirewallRule -DisplayName 'SentinelOps lab ICMPv4 echo' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 `
    -RemoteAddress 10.10.10.0/24 -Action Allow | Out-Null
w32tm /config /manualpeerlist:10.10.10.10 /syncfromflags:manual /reliable:no /update
Restart-Service w32time
$tools = Get-CimInstance Win32_CDROMDrive | Where-Object { $_.VolumeName -eq 'VMware Tools' } | Select-Object -First 1
# Tools 12.5+ ISOs ship only setup.exe (64-bit); older ones ship setup64.exe.
$setup = if ($tools) { @('setup64.exe', 'setup.exe') | ForEach-Object { "$($tools.Drive)\$_" } | Where-Object { Test-Path $_ } |
        Select-Object -First 1 }
if ($setup) {
    Start-Process -FilePath $setup -ArgumentList '/S /v "/qn REBOOT=R"' -Wait
} else { Write-Output 'VMware Tools media not found' }
Get-Date -Format o | Set-Content C:\SentinelOps\firstlogon.done
Stop-Transcript
shutdown.exe /r /t 15 /c "SentinelOps first logon complete"
