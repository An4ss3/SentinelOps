<#
.SYNOPSIS
  Import and configure the SentinelOps VMs in VMware Workstation. No admin rights needed; does not power on.
.DESCRIPTION
  SOC-WAZUH : official wazuh-4.14.12.ova, 4 vCPU, 8 GB, NIC0 VMnet2 (lab), NIC1 NAT (egress).
  WEB-LNX01 : Ubuntu 24.04 cloud image OVA, 2 vCPU, 1536 MB, disk grown to 25 GB, cloud-init seed
              (hostname, static IPs, SSH key) passed through guestinfo.
  Idempotent: an existing VM is not re-imported, only its settings are re-applied while powered off.
#>
param(
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab",
    [string]$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
)
$ErrorActionPreference = 'Stop'
$vmw = 'C:\Program Files (x86)\VMware\VMware Workstation'
$ovftool = "$vmw\OVFTool\ovftool.exe"
$media = "$LabRoot\media"; $vms = "$LabRoot\vms"; $secrets = "$LabRoot\secrets"
New-Item -ItemType Directory -Force $vms | Out-Null

function Set-VmxOptions([string]$Vmx, [hashtable]$Options, [string[]]$RemovePrefixes = @()) {
    $keys = $Options.Keys | ForEach-Object { $_.ToLower() }
    $kept = Get-Content $Vmx | Where-Object {
        $k = ($_ -split '=', 2)[0].Trim().ToLower()
        ($keys -notcontains $k) -and -not ($RemovePrefixes | Where-Object { $k.StartsWith($_) })
    }
    $new = $Options.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0} = "{1}"' -f $_.Name, $_.Value }
    Set-Content -Path $Vmx -Value (@($kept) + @($new)) -Encoding ASCII
}

function Get-NicOptions([int]$Index, [string]$Mac, [string]$Type, [string]$VNet) {
    $p = "ethernet$Index"
    $o = @{ "$p.present" = 'TRUE'; "$p.virtualDev" = 'vmxnet3'; "$p.connectionType" = $Type
            "$p.addressType" = 'static'; "$p.address" = $Mac; "$p.startConnected" = 'TRUE' }
    if ($VNet) { $o["$p.vnet"] = $VNet }
    $o
}

function Import-Ova([string]$Ova, [string]$Name) {
    $vmx = "$vms\$Name\$Name.vmx"
    if (-not (Test-Path $vmx)) {
        if (-not (Test-Path $Ova)) { throw "Missing $Ova" }
        & $ovftool --acceptAllEulas --lax --allowExtraConfig "--name=$Name" $Ova "$vms\" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "ovftool failed for $Name" }
    }
    $vmx
}

function To-B64([string]$Text) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text.Replace("`r`n", "`n"))) }

$common = @{ 'virtualHW.version' = '21'; 'floppy0.present' = 'FALSE'; 'tools.syncTime' = 'FALSE'; 'mainMem.useNamedFile' = 'FALSE'; 'sched.mem.pshare.enable' = 'FALSE' }

# SOC-WAZUH
$soc = Import-Ova "$media\wazuh-4.14.12.ova" 'SOC-WAZUH'
$o = $common.Clone(); $o += @{ 'ide1:0.startConnected' = 'FALSE'; 'displayName' = 'SOC-WAZUH'; 'memsize' = '8192'; 'numvcpus' = '4'; 'cpuid.coresPerSocket' = '4' }
$o += Get-NicOptions 0 '00:50:56:10:10:10' 'custom' 'VMnet2'
$o += Get-NicOptions 1 '00:50:56:10:80:10' 'nat' $null
Set-VmxOptions $soc $o @('ethernet')

# WEB-LNX01
$web = Import-Ova "$media\ubuntu-24.04-server-cloudimg-amd64.ova" 'WEB-LNX01'
$pub = (Get-Content "$secrets\lab_ed25519.pub" -Raw).Trim()
$ci = "$RepoRoot\infra\web-lnx01\cloud-init"
$userData = (Get-Content "$ci\user-data.yaml" -Raw).Replace('__SSH_PUBKEY__', $pub)
$metaData = Get-Content "$ci\meta-data.yaml" -Raw
$disk = Get-ChildItem "$vms\WEB-LNX01" -Filter *.vmdk | Where-Object { $_.Name -notmatch '-s\d{3}\.vmdk$' } | Select-Object -First 1
& "$vmw\vmware-vdiskmanager.exe" -x 25GB $disk.FullName | Out-Host   # grow only; no-op if already 25 GB
$o = $common.Clone(); $o += @{ 'displayName' = 'WEB-LNX01'; 'memsize' = '1536'; 'numvcpus' = '2'; 'cpuid.coresPerSocket' = '2'
    'serial0.present' = 'TRUE'; 'serial0.fileType' = 'file'; 'serial0.fileName' = 'serial0.log'
    'guestinfo.metadata' = (To-B64 $metaData); 'guestinfo.metadata.encoding' = 'base64'
    'guestinfo.userdata' = (To-B64 $userData); 'guestinfo.userdata.encoding' = 'base64' }
$o += Get-NicOptions 0 '00:50:56:10:10:20' 'custom' 'VMnet2'
$o += Get-NicOptions 1 '00:50:56:10:80:20' 'nat' $null
Set-VmxOptions $web $o @('ethernet', 'serial0', 'guestinfo.')

Write-Host "Configured: $soc"
Write-Host "Configured: $web"
