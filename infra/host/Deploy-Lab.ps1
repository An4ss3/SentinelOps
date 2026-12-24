<#
.SYNOPSIS
  End-to-end P2 deployment from the Windows host (no admin rights). Each step is idempotent.
.PARAMETER Step
  All | Start | BootstrapSoc | ConfigureSoc | ProvisionWeb | Validate
.NOTES
  Prerequisites: Enable-LabNetwork.ps1 applied (admin, once) and New-LabVMs.ps1 run.
  Secrets are kept in $LabRoot\secrets (outside the repository) and never printed.
#>
param(
    [ValidateSet('All', 'Start', 'BootstrapSoc', 'SwitchSocDisk', 'ConfigureSoc', 'ProvisionWeb', 'DeployDetection', 'Validate', 'ValidateP3', 'DeployContainment')]
    [string]$Step = 'All',
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab",
    [string]$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
)
$ErrorActionPreference = 'Stop'
$vmrun = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
$sec = "$LabRoot\secrets"
$socVmx = "$LabRoot\vms\SOC-WAZUH\SOC-WAZUH.vmx"; $webVmx = "$LabRoot\vms\WEB-LNX01\WEB-LNX01.vmx"
$soc = 'wazuh-user@10.10.10.10'; $web = 'sentinel@10.10.10.20'
# The Wazuh OVA sshd only accepts ECDSA P-256 keys; Ubuntu uses the ed25519 key seeded by cloud-init
$keyFor = @{ $soc = "$sec\lab_ecdsa"; $web = "$sec\lab_ed25519" }
function Get-SshOpts([string]$Target) {
    @('-i', $keyFor[$Target], '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
      '-o', 'StrictHostKeyChecking=accept-new', '-o', "UserKnownHostsFile=$sec\known_hosts")
}
function Write-Secret([string]$Path, [string]$Value) { [IO.File]::WriteAllText($Path, $Value, (New-Object Text.UTF8Encoding $false)) }

function Invoke-Ssh([string]$Target, [string]$Cmd) { $ErrorActionPreference = 'Continue'; & ssh @(Get-SshOpts $Target) $Target $Cmd; if ($LASTEXITCODE) { throw "ssh $Target failed: $Cmd" } }
function Test-Ssh([string]$Target) { $ErrorActionPreference = 'Continue'; & ssh @(Get-SshOpts $Target) $Target 'true' 2>$null | Out-Null; $LASTEXITCODE -eq 0 }
function Wait-Ssh([string]$Target, [int]$Seconds = 600) {
    $t = (Get-Date).AddSeconds($Seconds)
    while (-not (Test-Ssh $Target)) { if ((Get-Date) -gt $t) { throw "timeout waiting for SSH on $Target" }; Start-Sleep 10 }
}
function New-Secret([int]$Bytes = 18) {
    $b = New-Object byte[] $Bytes; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    [Convert]::ToBase64String($b).Replace('+', 'A').Replace('/', 'b').TrimEnd('=')
}
function Copy-Repo([string]$Target) {
    $tgz = "$env:TEMP\sentinelops-repo.tgz"
    # Linux files must be LF (.gitattributes); refuse to copy CRLF instead of rewriting remotely
    $crlf = Get-ChildItem "$RepoRoot\infra", "$RepoRoot\wazuh", "$RepoRoot\cti" -Recurse -File -Include *.sh, *.xml, *.conf, *.rules, *.yaml, *.txt |
        Where-Object { [IO.File]::ReadAllText($_.FullName).Contains("`r") }
    if ($crlf) { throw "CRLF line endings in: $($crlf.FullName -join ', ')" }
    tar -czf $tgz -C $RepoRoot infra wazuh cti
    & scp @(Get-SshOpts $Target) $tgz "${Target}:/tmp/sentinelops-repo.tgz"; if ($LASTEXITCODE) { throw "scp to $Target failed" }
    Remove-Item $tgz
    Invoke-Ssh $Target 'sudo rm -rf ~/sentinelops && mkdir ~/sentinelops && tar -xzf /tmp/sentinelops-repo.tgz -C ~/sentinelops && rm /tmp/sentinelops-repo.tgz'
}

if ($Step -in 'All', 'Start') {
    $running = & $vmrun -T ws list
    # SOC first; WEB-LNX01 is started by ProvisionWeb once the SOC is healthy
    if ($running -notcontains $socVmx) { & $vmrun -T ws start $socVmx nogui; if ($LASTEXITCODE) { throw 'start SOC-WAZUH failed' } }
}

if ($Step -in 'All', 'BootstrapSoc') {
    if (Test-Ssh $soc) { Write-Host 'SOC already reachable by SSH, bootstrap skipped' }
    else {
        $osPassFile = "$sec\soc-wazuh-user.pass"
        if (-not (Test-Path $osPassFile)) { Write-Secret $osPassFile (New-Secret) }
        $gp = 'wazuh'   # public OVA default, replaced by this step
        $g = @('-T', 'ws', '-gu', 'wazuh-user', '-gp', $gp)
        $t = (Get-Date).AddMinutes(10)
        while ((& $vmrun @g fileExistsInGuest $socVmx /etc/hostname) -notmatch 'exists') {
            if ((Get-Date) -gt $t) { throw 'VMware Tools guest operations unavailable on SOC-WAZUH; use the console fallback in docs/INSTALL.md' }
            Start-Sleep 15
        }
        & $vmrun @g copyFileFromHostToGuest $socVmx "$RepoRoot\infra\soc-wazuh\bootstrap-soc.sh" /tmp/bootstrap-soc.sh
        & $vmrun @g copyFileFromHostToGuest $socVmx "$($keyFor[$soc]).pub" /tmp/so-pubkey
        & $vmrun @g copyFileFromHostToGuest $socVmx $osPassFile /tmp/so-ospass
        & $vmrun @g runProgramInGuest $socVmx /bin/bash -c "sed -i 's/\r$//' /tmp/bootstrap-soc.sh && echo $gp | sudo -S bash /tmp/bootstrap-soc.sh > /tmp/bootstrap-soc.log 2>&1"
        if ($LASTEXITCODE) { throw 'bootstrap-soc.sh failed (see /tmp/bootstrap-soc.log in guest)' }
        Wait-Ssh $soc 120
    }
}

if ($Step -in 'All', 'SwitchSocDisk') {
    # Move the SOC disk from emulated IDE to PVSCSI (driver added to the initramfs by bootstrap-soc.sh)
    if (Select-String -Path $socVmx -Pattern '^ide0:0\.fileName' -Quiet) {
        & $vmrun -T ws stop $socVmx soft
        Copy-Item $socVmx "$socVmx.ide-backup" -Force
        $lines = Get-Content $socVmx | Where-Object { $_ -notmatch '^ide0:0\.' -and $_ -notmatch '^scsi0' }
        $lines += 'scsi0.present = "TRUE"', 'scsi0.virtualDev = "pvscsi"', 'scsi0:0.present = "TRUE"', 'scsi0:0.fileName = "SOC-WAZUH-disk1.vmdk"'
        Set-Content $socVmx $lines -Encoding ASCII
        & $vmrun -T ws start $socVmx nogui; if ($LASTEXITCODE) { throw 'restart SOC-WAZUH failed (restore .ide-backup)' }
        Wait-Ssh $soc 600
    }
}

if ($Step -in 'All', 'ConfigureSoc') {
    Wait-Ssh $soc
    Copy-Repo $soc
    Invoke-Ssh $soc 'sudo bash ~/sentinelops/infra/soc-wazuh/configure-soc.sh'
    # Pull secrets to the host secrets folder without printing them
    Write-Secret "$sec\wazuh-passwords.txt" ((& ssh @(Get-SshOpts $soc) $soc 'sudo cat /etc/sentinelops/wazuh-passwords.txt') -join "`n")
    Write-Secret "$sec\authd.pass" ((& ssh @(Get-SshOpts $soc) $soc 'sudo cat /etc/sentinelops/authd.pass') -join '').Trim()
}

if ($Step -in 'All', 'ProvisionWeb') {
    if ((& $vmrun -T ws list) -notcontains $webVmx) { & $vmrun -T ws start $webVmx nogui; if ($LASTEXITCODE) { throw 'start WEB-LNX01 failed' } }
    Wait-Ssh $web
    Copy-Repo $web
    [IO.File]::ReadAllText("$sec\authd.pass") | & ssh @(Get-SshOpts $web) $web 'sudo bash ~/sentinelops/infra/web-lnx01/provision.sh'
    if ($LASTEXITCODE) { throw 'provision.sh failed' }
}

if ($Step -in 'All', 'DeployDetection') {
    # P3: CTI pipeline (lists + integration + timer), then SentinelOps decoders/rules with validation/rollback
    Wait-Ssh $soc
    Copy-Repo $soc
    Invoke-Ssh $soc 'sudo bash ~/sentinelops/cti/install.sh && sudo bash ~/sentinelops/wazuh/deploy.sh'
}

if ($Step -in 'All', 'Validate') {
    $ev = "$RepoRoot\evidence\P2"; New-Item -ItemType Directory -Force $ev | Out-Null
    $ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $ErrorActionPreference = 'Continue'; & ssh @(Get-SshOpts $web) -o PreferredAuthentications=publickey "nouser-p2test@10.10.10.20" true 2>$null; $ErrorActionPreference = 'Stop'  # harmless failed login
    Invoke-Ssh $web 'bash ~/sentinelops/infra/validate/p2-benign-activity.sh' | Tee-Object "$ev\activity-$ts.txt"
    Start-Sleep 60
    Copy-Repo $soc
    Invoke-Ssh $soc 'sudo bash ~/sentinelops/infra/validate/validate-p2.sh 30' | Tee-Object "$ev\validate-$ts.txt"
}

if ($Step -eq 'ValidateP3') {
    # P3: logtest suite (SOC), then genuine/synthetic e2e activity (WEB) and indexed-alert checks (SOC)
    $ev = "$RepoRoot\evidence\P3"; New-Item -ItemType Directory -Force $ev | Out-Null
    $ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    Copy-Repo $soc; Copy-Repo $web
    $ErrorActionPreference = 'Continue'
    & ssh @(Get-SshOpts $soc) $soc 'cd ~/sentinelops/wazuh/tests && sudo python3 run_logtest.py correlation-cases.json' | Set-Content "$ev\logtest-$ts.jsonl"
    $feed = (& ssh @(Get-SshOpts $soc) $soc "sudo head -1 /var/ossec/etc/lists/sentinelops/ioc-ip | cut -d: -f1").Trim()
    & ssh @(Get-SshOpts $web) $web "bash ~/sentinelops/infra/validate/p3-e2e-activity.sh $feed" | Tee-Object "$ev\e2e-activity-$ts.txt"
    Start-Sleep 30
    Get-Content "$ev\e2e-activity-$ts.txt" | & ssh @(Get-SshOpts $soc) $soc 'sudo python3 ~/sentinelops/infra/validate/validate-p3.py' | Tee-Object "$ev\e2e-validate-$ts.jsonl"
}

if ($Step -eq 'DeployContainment') {
    # P4: reversible containment. Demonstration mode stays OFF; enable it explicitly with sentinelops-contain-mode.
    Wait-Ssh $soc; Wait-Ssh $web
    Copy-Repo $soc; Copy-Repo $web
    Invoke-Ssh $web 'sudo bash ~/sentinelops/infra/containment/install-agent.sh'
    Invoke-Ssh $soc 'sudo bash ~/sentinelops/wazuh/deploy.sh && sudo bash ~/sentinelops/infra/containment/install-manager.sh'
}
