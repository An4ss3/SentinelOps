# SentinelOps Windows demonstration sequence (runs alone inside WIN-SRV01, started once by scripts\demo.ps1).
# Same harmless steps as registry-test.ps1, spaced 40 s apart so that the host can request a registry FIM scan after
# each step without further guest operations. Only HKLM\SOFTWARE\SentinelOpsLab\P46Demo (lab key) and
# HKCU\Software\SentinelOpsNegative (negative control) are touched. Output: C:\SentinelOps\registry-demo.out (JSON lines).
$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SOFTWARE\SentinelOpsLab\P46Demo'; $neg = 'HKCU:\Software\SentinelOpsNegative'
$out = 'C:\SentinelOps\registry-demo.out'
function Note([string]$step) {
    [ordered]@{ step = $step; utc = (Get-Date).ToUniversalTime().ToString('o'); lab_key = (Test-Path $key)
        value = $(if (Test-Path $key) { (Get-ItemProperty $key).P46Value } else { $null }); negative_key = (Test-Path $neg)
    } | ConvertTo-Json -Compress | Add-Content -Path $out -Encoding UTF8
}
Remove-Item $out -ErrorAction SilentlyContinue
$t0 = Get-Date
$steps = @(
    @{ n = 'CreateKey'; a = { New-Item -Path $key -Force | Out-Null } },
    @{ n = 'CreateValue'; a = { New-ItemProperty -Path $key -Name P46Value -Value 'benign-1' -PropertyType String -Force | Out-Null } },
    @{ n = 'ModifyValue'; a = { Set-ItemProperty -Path $key -Name P46Value -Value 'benign-2' } },
    @{ n = 'DeleteValue'; a = { Remove-ItemProperty -Path $key -Name P46Value } },
    @{ n = 'DeleteKey'; a = { Remove-Item -Path $key -Recurse } },
    @{ n = 'Negative'; a = { New-Item -Path $neg -Force | Out-Null
            New-ItemProperty -Path $neg -Name NegValue -Value 'benign' -PropertyType String -Force | Out-Null
            Remove-Item -Path $neg -Recurse } }
)
try {
    for ($i = 0; $i -lt $steps.Count; $i++) {
        while (((Get-Date) - $t0).TotalSeconds -lt (10 + 40 * $i)) { Start-Sleep -Milliseconds 250 }
        & $steps[$i].a; Note $steps[$i].n
    }
} finally {
    if (Test-Path $key) { Remove-Item -Path $key -Recurse }
    if (Test-Path $neg) { Remove-Item -Path $neg -Recurse }
    Note 'cleanup'
}
