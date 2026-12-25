<#
.SYNOPSIS
  Create WIN-SRV01 (Windows Server 2022 Evaluation, Server Core) in VMware Workstation and start the unattended
  installation. No admin rights needed. Idempotent: an existing VM is never overwritten.
.DESCRIPTION
  -Create   : 2 vCPU, 2048 MB (official install minimum 800 MB, Server Core 1 GB), 40 GB thin LSI SAS disk
              (official minimum 32 GB), BIOS firmware (avoids the UEFI "press any key" prompt), NIC0 e1000e on VMnet2
              (10.10.10.30, inbox driver), NIC1 e1000e NAT present but DISCONNECTED (offline install).
              Builds autounattend.xml + firstlogon.ps1 into a FAT12 floppy with a generated Administrator password
              stored in the secrets folder, then powers the VM on WITH the VMware console so the operator can
              accept the Microsoft licence terms (the only manual step).
  -Finalize : after installation, removes the floppy (it contains the password) and disconnects the install media.
#>
param(
    [switch]$Create,
    [switch]$Finalize,
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab"
)
$ErrorActionPreference = 'Stop'
$vmw = 'C:\Program Files (x86)\VMware\VMware Workstation'
$vmrun = "$vmw\vmrun.exe"
$dir = "$LabRoot\vms\WIN-SRV01"; $vmx = "$dir\WIN-SRV01.vmx"
$iso = "$LabRoot\media\SERVER_EVAL_x64FRE_en-us.iso"
$sec = "$LabRoot\secrets"; $passFile = "$sec\win-srv01-admin.pass"
$utf8 = New-Object Text.UTF8Encoding $false

function New-Password {
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+-=?@^_'
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] 1
    $pick = { param($s) $rng.GetBytes($b); $s[$b[0] % $s.Length] }
    $chars = foreach ($s in $sets) { 1..4 | ForEach-Object { & $pick $s } }
    $chars += 1..8 | ForEach-Object { & $pick ($sets -join '') }
    -join ($chars | Sort-Object { $rng.GetBytes($b); $b[0] })
}

if ($Create) {
    if (Test-Path $vmx) { throw "WIN-SRV01 already exists ($vmx); remove it manually if a rebuild is intended" }
    if (-not (Test-Path $iso)) { throw "missing $iso" }
    New-Item -ItemType Directory -Force $dir | Out-Null
    & "$vmw\vmware-vdiskmanager.exe" -c -s 40GB -a lsisas1068 -t 0 "$dir\WIN-SRV01.vmdk" | Out-Host
    if (-not (Test-Path $passFile)) { [IO.File]::WriteAllText($passFile, (New-Password), $utf8) }
    $pw = [IO.File]::ReadAllText($passFile).Trim()
    $tmpl = [IO.File]::ReadAllText("$PSScriptRoot\autounattend.template.xml")
    $seed = "$dir\seed"; New-Item -ItemType Directory -Force $seed | Out-Null
    [IO.File]::WriteAllText("$seed\autounattend.xml", $tmpl.Replace('__ADMIN_PASSWORD__', $pw), $utf8)
    Copy-Item "$PSScriptRoot\firstlogon.ps1" "$seed\firstlogon.ps1"
    & python "$PSScriptRoot\make_floppy.py" "$dir\seed.flp" "$seed\autounattend.xml" "$seed\firstlogon.ps1" | Out-Host
    Remove-Item $seed -Recurse -Force
    $cfg = [ordered]@{
        '.encoding' = 'windows-1252'; 'config.version' = '8'; 'virtualHW.version' = '21'
        'displayName' = 'WIN-SRV01'; 'guestOS' = 'windows2019srvnext-64'; 'firmware' = 'bios'
        'numvcpus' = '2'; 'cpuid.coresPerSocket' = '2'; 'memsize' = '2048'
        'mainMem.useNamedFile' = 'FALSE'; 'sched.mem.pshare.enable' = 'FALSE'; 'tools.syncTime' = 'FALSE'
        'scsi0.present' = 'TRUE'; 'scsi0.virtualDev' = 'lsisas1068'
        'scsi0:0.present' = 'TRUE'; 'scsi0:0.fileName' = 'WIN-SRV01.vmdk'
        'sata0.present' = 'TRUE'
        'sata0:0.present' = 'TRUE'; 'sata0:0.deviceType' = 'cdrom-image'; 'sata0:0.fileName' = $iso; 'sata0:0.startConnected' = 'TRUE'
        'sata0:1.present' = 'TRUE'; 'sata0:1.deviceType' = 'cdrom-image'; 'sata0:1.fileName' = "$vmw\windows.iso"; 'sata0:1.startConnected' = 'TRUE'
        'floppy0.present' = 'TRUE'; 'floppy0.fileType' = 'file'; 'floppy0.fileName' = 'seed.flp'; 'floppy0.startConnected' = 'TRUE'
        'bios.bootOrder' = 'cdrom,hdd'
        'ethernet0.present' = 'TRUE'; 'ethernet0.virtualDev' = 'e1000e'; 'ethernet0.connectionType' = 'custom'; 'ethernet0.vnet' = 'VMnet2'
        'ethernet0.addressType' = 'static'; 'ethernet0.address' = '00:50:56:10:10:30'; 'ethernet0.startConnected' = 'TRUE'
        'ethernet1.present' = 'TRUE'; 'ethernet1.virtualDev' = 'e1000e'; 'ethernet1.connectionType' = 'nat'
        'ethernet1.addressType' = 'static'; 'ethernet1.address' = '00:50:56:10:80:30'; 'ethernet1.startConnected' = 'FALSE'
        'usb.present' = 'FALSE'; 'sound.present' = 'FALSE'; 'svga.vramSize' = '16777216'
        # LSI SAS and e1000e are PCIe devices: without root ports VMware fails with "No PCIe slot available".
        'pciBridge0.present' = 'TRUE'
    }
    foreach ($n in 4..7) {
        $cfg["pciBridge$n.present"] = 'TRUE'; $cfg["pciBridge$n.virtualDev"] = 'pcieRootPort'; $cfg["pciBridge$n.functions"] = '8'
    }
    [IO.File]::WriteAllLines($vmx, [string[]]($cfg.GetEnumerator() | ForEach-Object { '{0} = "{1}"' -f $_.Key, $_.Value }),
        [Text.Encoding]::GetEncoding(1252))
    & $vmrun -T ws start $vmx gui
    if ($LASTEXITCODE) { throw 'start WIN-SRV01 failed' }
    Write-Host 'WIN-SRV01 started with its console: accept the Microsoft licence terms in the VMware window.'
}

if ($Finalize) {
    & $vmrun -T ws stop $vmx soft | Out-Null
    $keep = Get-Content $vmx | Where-Object { $_ -notmatch '^(floppy0\.|sata0:0\.startConnected|sata0:1\.startConnected|bios\.bootOrder)' }
    $keep += 'floppy0.present = "FALSE"', 'sata0:0.startConnected = "FALSE"', 'sata0:1.startConnected = "FALSE"', 'bios.bootOrder = "hdd"'
    [IO.File]::WriteAllLines($vmx, [string[]]$keep, [Text.Encoding]::GetEncoding(1252))
    Remove-Item "$dir\seed.flp" -Force -ErrorAction SilentlyContinue
    & $vmrun -T ws start $vmx nogui
    Write-Host 'WIN-SRV01 finalized: seed floppy deleted, install media disconnected.'
}
