# P1 host assessment (read-only, Windows host, not WSL/containers)

Commands: Get-CimInstance (Win32_OperatingSystem, Win32_ComputerSystem, Win32_Processor, Win32_LogicalDisk, Win32_DeviceGuard), Get-Service, Get-NetAdapter, Get-NetIPAddress, wsl -l -v, VBoxManage, Invoke-WebRequest.

- OS: Microsoft Windows 11 Home 10.0.26300 build 26300 64-bit
- CPU: 13th Gen Intel Core i7-13650HX, 14 cores / 20 logical. WMI VirtualizationFirmwareEnabled=False and SLAT=False (expected when a hypervisor is already running); HypervisorPresent=True; VBS status=2 (running)
- RAM: 15.7 GB total, 2.4 GB free at measure time (remainder used by desktop applications); pagefile 20 GB
- Disk: C: 923 GB total, 55 GB free (single fixed disk)
- VMware Workstation 17.6.4 build-24832109 installed; VMAuthdService and VMUSBArbService Running; VMware NAT Service and VMnetDHCP Disabled; no VMnet adapters present
- VirtualBox 7.1.4r165100 installed; VBoxSDS Disabled (VBoxManage fails); VirtualBox host-only adapter 192.168.56.1/24 up
- Docker Desktop installed, com.docker.service Stopped; WSL2 default distro docker-desktop Stopped; vmcompute Stopped; HvHost Running
- Hyper-V / VirtualMachinePlatform / HypervisorPlatform feature states: not readable without elevation
- Host LAN: private /24, no overlap with the planned 10.10.10.0/24

CTI reachability from host:
- feodotracker.abuse.ch ipblocklist.txt: 200
- stamparm/ipsum levels/3.txt: 200
- urlhaus hostfile, text_online, csv_online; bazaar sha256 recent; threatfox json recent: 410 Gone
- otx.alienvault.com API without key: 403

Wazuh releases (GitHub API): v4.14.12 2026-12-21, v5.0.0 2026-12-15.
