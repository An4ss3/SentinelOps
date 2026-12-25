# SentinelOps P4.6 harmless registry validation step (runs inside WIN-SRV01 through Invoke-Win.ps1).
# Only touches the dedicated lab key HKLM\SOFTWARE\SentinelOpsLab\P46Test and, for the negative control,
# HKCU\Software\SentinelOpsNegative (watched by neither Sysmon nor FIM). No startup, policy or credential location.
param([Parameter(Mandatory)][ValidateSet('CreateKey', 'CreateValue', 'ModifyValue', 'DeleteValue', 'DeleteKey',
        'Negative', 'FailedAuth', 'Status')][string]$Step)
$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SOFTWARE\SentinelOpsLab\P46Test'
$neg = 'HKCU:\Software\SentinelOpsNegative'
switch ($Step) {
    'CreateKey' { New-Item -Path $key -Force | Out-Null }
    'CreateValue' { New-ItemProperty -Path $key -Name P46Value -Value 'benign-1' -PropertyType String -Force | Out-Null }
    'ModifyValue' { Set-ItemProperty -Path $key -Name P46Value -Value 'benign-2' }
    'DeleteValue' { Remove-ItemProperty -Path $key -Name P46Value }
    'DeleteKey' { Remove-Item -Path $key -Recurse }
    'Negative' {
        New-Item -Path $neg -Force | Out-Null
        New-ItemProperty -Path $neg -Name NegValue -Value 'benign' -PropertyType String -Force | Out-Null
        Remove-Item -Path $neg -Recurse
    }
    'FailedAuth' {
        # one failed network logon for a non-existent local account (Security 4625), no lockout impact
        $ErrorActionPreference = 'Continue'
        cmd /c 'net use \\127.0.0.1\IPC$ /user:p46-nouser p46-wrong-password 2>&1' | Out-Null
        $global:LASTEXITCODE = 0
    }
}
$state = [ordered]@{
    step = $Step; utc = (Get-Date).ToUniversalTime().ToString('o')
    lab_key = (Test-Path $key); value = $(if (Test-Path $key) { (Get-ItemProperty $key).P46Value } else { $null })
    negative_key = (Test-Path $neg)
}
$state | ConvertTo-Json -Compress
