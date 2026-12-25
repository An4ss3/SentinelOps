<#
.SYNOPSIS
  SentinelOps - point d'entrée unique de la démonstration (P5).
.DESCRIPTION
  Étapes : Status, Preflight, Prepare, Baseline, Scenario, Containment, Investigation, Recovery, Verify, Cleanup,
  Full (enchaîne Preflight -> Cleanup) et WindowsEvidence (séquence Windows, WIN-SRV01 allumée et WEB-LNX01 éteinte).
  Chaque exercice reçoit un identifiant unique INC-2026-NNNN ; les preuves vont dans evidence\P5\<INC>\ (les preuves
  existantes ne sont jamais écrasées). Aucun mot de passe n'est affiché. Le scénario n'utilise pas Internet.
  Reprise : l'état courant est dans %USERPROFILE%\SentinelOps-lab\demo-state.json ; Cleanup est rejouable à tout moment.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step Status
  powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step Full
  powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step WindowsEvidence
#>
param(
    [ValidateSet('Status', 'Preflight', 'Prepare', 'Baseline', 'Scenario', 'Containment', 'Investigation', 'Recovery',
        'Verify', 'Timeline', 'Cleanup', 'Full', 'WindowsEvidence')][string]$Step = 'Status',
    [string]$LabRoot = "$env:USERPROFILE\SentinelOps-lab",
    [ValidatePattern('^[A-Za-z0-9._-]+$')][string]$EvidenceSet = 'P5'   # dossier evidence\<EvidenceSet>\<INC> (les preuves existantes ne sont jamais modifiées)
)
$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path "$PSScriptRoot\..").Path
$vmrun = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
$VMX = @{ SOC = "$LabRoot\vms\SOC-WAZUH\SOC-WAZUH.vmx"; WEB = "$LabRoot\vms\WEB-LNX01\WEB-LNX01.vmx"; WIN = "$LabRoot\vms\WIN-SRV01\WIN-SRV01.vmx" }
$sec = "$LabRoot\secrets"; $StateFile = "$LabRoot\demo-state.json"
$lab = "$Repo\infra\host\Invoke-Lab.ps1"
$utf8 = New-Object Text.UTF8Encoding $false
$LABIP = '10.10.10.66'; $LABDOM = 'c2-test.sentinelops.invalid'
$script:Failures = 0

# ------------------------------------------------------------------ affichage
function Banner([string]$t) { Write-Host ''; Write-Host ('=' * 72) -ForegroundColor DarkCyan; Write-Host ("  SentinelOps | {0}   ({1:HH:mm:ss})" -f $t, (Get-Date)) -ForegroundColor Cyan; Write-Host ('=' * 72) -ForegroundColor DarkCyan; Log "== $t" }
function Ok([string]$m) { Write-Host "  [OK]     $m" -ForegroundColor Green; Log "[OK] $m" }
function Ko([string]$m) { Write-Host "  [ÉCHEC]  $m" -ForegroundColor Red; Log "[ECHEC] $m"; $script:Failures++ }
function Warn([string]$m) { Write-Host "  [ATTENTION] $m" -ForegroundColor Yellow; Log "[ATTENTION] $m" }
function Info([string]$m) { Write-Host "  [INFO]   $m" -ForegroundColor Gray; Log "[INFO] $m" }
function Act([string]$m) { Write-Host "  [>>]     $m" -ForegroundColor White; Log "[>>] $m" }
function Check([bool]$c, [string]$ok, [string]$ko) { if ($c) { Ok $ok } else { Ko $ko } }
function Log([string]$m) { if ($script:EvDir) { [IO.File]::AppendAllText("$script:EvDir\demo-console.log", ("{0:o} {1}`n" -f (Get-Date).ToUniversalTime(), $m), $utf8) } }
function Elapsed([datetime]$t0) { '{0:N0} s' -f ((Get-Date) - $t0).TotalSeconds }

# ------------------------------------------------------------------ état et accès
function Get-State { if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json } else { $null } }
function Save-State($s) { [IO.File]::WriteAllText($StateFile, ($s | ConvertTo-Json -Depth 6), $utf8) }
function Set-Timing([string]$name, [datetime]$t0) {
    $s = Get-State; if (-not $s) { return }
    $s.timings | Add-Member -NotePropertyName $name -NotePropertyValue ([math]::Round(((Get-Date) - $t0).TotalSeconds, 1)) -Force
    Save-State $s
}
function Need-State { $s = Get-State; if (-not $s) { throw "Aucun exercice préparé : lancer d'abord -Step Prepare (ou Full)." }; $script:EvDir = $s.evidence; $s }
function Soc([string]$c) { @(& $lab soc $c) }
function Web([string]$c) { @(& $lab web $c) }
function SocFile([string]$f) { @(& $lab soc -File $f) }
function WebFile([string]$f) { @(& $lab web -File $f) }
function KV($lines) { $h = @{}; foreach ($l in $lines) { if ("$l" -match '^\s*([A-Za-z0-9_\-]+)=(.*)$') { $h[$Matches[1]] = $Matches[2].Trim() } }; $h }
function Running { $r = & $vmrun list; @{ SOC = [bool]($r -match 'SOC-WAZUH'); WEB = [bool]($r -match 'WEB-LNX01'); WIN = [bool]($r -match 'WIN-SRV01') } }
function Save-Ev([string]$name, $lines) { [IO.File]::WriteAllLines("$script:EvDir\$name", [string[]]@($lines), $utf8) }
function HostRam { $o = Get-CimInstance Win32_OperatingSystem; [int]($o.FreePhysicalMemory / 1KB) }
function Activity([string]$acc) { @(Web "cat /tmp/$acc.out 2>/dev/null") }
function Mark($act, [string]$m) { foreach ($l in $act) { if ("$l" -match "^MARK (\d+) $([regex]::Escape($m))$") { return [int64]$Matches[1] } }; $null }
function Run-Soc-Py([string]$cmd) {   # long arguments through a temporary script file (keeps quoting simple)
    $tmp = Join-Path $env:TEMP 'so-demo-soc.sh'; [IO.File]::WriteAllText($tmp, "$cmd`n"); try { SocFile $tmp } finally { Remove-Item $tmp -Force }
}

$Labels = [ordered]@{
    'BASELINE-END' = "Début de l'exercice : alias de l'indicateur de labo $LABIP ajouté sur WEB-LNX01"
    'NEGCTRL-trigger' = "Contrôle négatif : requête depuis $LABIP avec le mode démo OFF (aucun blocage attendu)"
    'MODE-ON' = "Mode démonstration de l'endiguement activé (blocage limité à l'indicateur de labo)"
    'S1-bruteforce-success' = "S1 Accès initial [REJEU] : 5 échecs SSH puis succès pour 'sentinel' depuis $LABIP"
    'S2-account-created' = 'S2 Persistance [RÉEL] : compte local créé'
    'S2-account-used' = 'S2 Le nouveau compte ouvre une session'
    'S3-group-change' = 'S3 Élévation [RÉEL] : compte ajouté au groupe sudo'
    'S3-sudo' = 'S3 Commande sudo exécutée par le compte'
    'S4-sudo-after-failures' = 'S4 Trois échecs sudo puis succès [RÉEL]'
    'S5-lab-ip-request' = "S5 Requête HTTP depuis l'indicateur $LABIP (C2 simulé) [LABO]"
    'S5-blocked-check' = 'S5 Blocage vérifié sur WEB-LNX01'
    'S6-lab-domain' = "S6 Requête DNS vers $LABDOM [LABO]"
    'S7-payload-hash' = 'S7 Charge utile au hash de labo déposée [LABO]'
    'S7-mass-create' = 'S7 Création massive de fichiers (simulation de rançongiciel) [RÉEL]'
    'S7-mass-modify' = 'S7 Modification massive des fichiers [RÉEL]'
    'S8-release-observed' = 'Levée automatique du blocage observée'
    'S8b-forensics-done' = 'Collecte forensique terminée : éradication autorisée'
    'S9-recovery' = 'Récupération : compte, fichiers et alias supprimés'
}
function Follow([string]$acc, [string]$until, [int]$timeoutSec, [hashtable]$seen) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        $act = Activity $acc
        foreach ($l in $act) {
            if ("$l" -match '^MARK (\d+) (\S+)$' -and -not $seen.ContainsKey($Matches[2])) {
                $seen[$Matches[2]] = $true; $t = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$Matches[1]).UtcDateTime
                $lbl = if ($Labels.Contains($Matches[2])) { $Labels[$Matches[2]] } else { $Matches[2] }
                Act ("{0:HH:mm:ss}Z  {1}" -f $t, $lbl)
                if ($Matches[2] -eq 'S4-sudo-after-failures') { Info "Attente vérifiée de la levée du blocage précédent avant la requête C2 (environ 1 min 40)" }
            }
        }
        if (($act -join "`n") -match [regex]::Escape($until)) { return $act }
        Start-Sleep 5
    }
    $act
}

# ------------------------------------------------------------------ étapes
function Step-Status {
    Banner 'État du laboratoire'
    $r = Running
    Info ("VM en marche : SOC-WAZUH={0}  WEB-LNX01={1}  WIN-SRV01={2}" -f $r.SOC, $r.WEB, $r.WIN)
    if ($r.SOC -and $r.WEB -and $r.WIN) { Ko 'SOC, WEB et WIN tournent ensemble : arrêter une des deux machines cibles' }
    Info ("RAM disponible sur l'hôte : {0} Mo" -f (HostRam))
    if ($r.SOC) { $k = KV (SocFile "$Repo\infra\demo\soc-status.sh"); foreach ($n in ($k.Keys | Where-Object { $_ -like 'agent_*' } | Sort-Object)) { $p = ($n -replace '^agent_','') -split '_', 2; Info "Agent $($p[1]) ($($p[0])) : $($k[$n])" } }
    if ($r.WEB) { $w = KV (WebFile "$Repo\infra\demo\web-status.sh"); Info "Mode démo : $($w.demo_mode) | règles de blocage : $($w.block_rules) | exercice en cours : $($w.exercise_running)" }
    $s = Get-State; if ($s) { Info "Dernier exercice : $($s.inc) (compte $($s.acc)), preuves : $($s.evidence)" } else { Info 'Aucun exercice préparé' }
}

function Step-Preflight {
    Banner 'Vérifications préalables'
    $t0 = Get-Date; $start = $script:Failures
    $r = Running
    Check ($r.SOC -and $r.WEB) 'SOC-WAZUH et WEB-LNX01 sont allumées' 'SOC-WAZUH et WEB-LNX01 doivent être allumées (vmrun -T ws start <vmx> nogui)'
    Check (-not $r.WIN) 'WIN-SRV01 est arrêtée (jamais SOC + WEB + WIN ensemble)' 'WIN-SRV01 tourne : l''arrêter avant la démonstration Linux'
    if (-not ($r.SOC -and $r.WEB)) { return }
    $k = KV (SocFile "$Repo\infra\demo\soc-status.sh")
    Check (@('svc_wazuh-manager', 'svc_wazuh-indexer', 'svc_wazuh-dashboard', 'svc_filebeat' | Where-Object { $k[$_] -ne 'active' }).Count -eq 0) 'Services Wazuh actifs (manager, indexer, dashboard, filebeat)' 'Un service Wazuh est arrêté'
    Check ($k.cluster_status -in 'green', 'yellow') "Indexeur joignable (état $($k.cluster_status) ; yellow = répliques seulement)" "Indexeur : $($k.cluster_status)"
    Check ($k['agent_001_web-lnx01'] -eq 'Active') 'Agent web-lnx01 actif' "Agent web-lnx01 : $($k['agent_001_web-lnx01'])"
    Check ([int]$k.ioc_ip -gt 0 -and [int]$k.ioc_domain -gt 0 -and [int]$k.ioc_sha256 -gt 0) ("Listes CTI chargées : {0} IP, {1} domaines, {2} SHA256" -f $k.ioc_ip, $k.ioc_domain, $k.ioc_sha256) 'Listes CTI absentes'
    $code = & curl.exe -k -s -o NUL -m 10 -w '%{http_code}' https://10.10.10.10/app/login
    Check ($code -in '200', '302') "Tableau de bord joignable (HTTP $code)" "Tableau de bord : HTTP $code"
    $w = KV (WebFile "$Repo\infra\demo\web-status.sh")
    Check (@('svc_wazuh-agent', 'svc_nginx', 'svc_dnsmasq', 'svc_auditd' | Where-Object { $w[$_] -ne 'active' }).Count -eq 0) 'Services WEB-LNX01 actifs (agent, nginx, dnsmasq, auditd)' 'Un service WEB-LNX01 est arrêté'
    Check ($w.demo_mode -eq 'OFF' -and $w.block_rules -eq '0') 'Endiguement au repos : mode démo OFF, aucune règle de blocage' "Endiguement : mode $($w.demo_mode), règles $($w.block_rules) (lancer -Step Cleanup)"
    Check ($w.leftover_accounts -eq '0' -and $w.leftover_dirs -eq '0' -and $w.lab_alias -eq '0' -and $w.exercise_running -eq 'no') 'Aucun reste d''exercice (compte, dossier, alias, processus)' 'Restes d''un exercice précédent (lancer -Step Cleanup)'
    Check ($w.http_local -eq '200') 'Site web de la cible disponible (HTTP 200)' "Site web : HTTP $($w.http_local)"
    Check ($w.time_sync -eq 'yes') 'Horloge WEB-LNX01 synchronisée sur SOC-WAZUH' 'Horloge WEB-LNX01 non synchronisée'
    $ram = HostRam; if ($ram -ge 800) { Ok "RAM disponible sur l'hôte : $ram Mo" } else { Warn "RAM disponible faible : $ram Mo (fermer les applications inutiles)" }
    if ($script:Failures -eq $start) { Ok "Prêt pour la démonstration ($(Elapsed $t0))" } else { Ko "Vérifications préalables en échec ($(Elapsed $t0))" }
}

function Next-IncidentId {
    $n = 1
    foreach ($d in (Get-ChildItem "$Repo\evidence" -Recurse -Directory -Filter 'INC-2026-*' -ErrorAction SilentlyContinue)) { if ($d.Name -match '^INC-2026-(\d{4})$') { $n = [math]::Max($n, [int]$Matches[1]) } }
    $s = Get-State; if ($s -and $s.inc -match '^INC-2026-(\d{4})$') { $n = [math]::Max($n, [int]$Matches[1]) }
    'INC-2026-{0:D4}' -f ($n + 1)
}

function Step-Prepare {
    Banner 'Préparation'
    $t0 = Get-Date
    $w = KV (WebFile "$Repo\infra\demo\web-status.sh")
    if ($w.exercise_running -eq 'yes') { throw 'Un exercice est déjà en cours sur WEB-LNX01 : attendre sa fin ou lancer -Step Cleanup.' }
    $inc = Next-IncidentId; $acc = 'inc' + $inc.Substring(9)
    $ev = "$Repo\evidence\$EvidenceSet\$inc"; if (Test-Path $ev) { throw "Le dossier de preuves $ev existe déjà" }
    New-Item -ItemType Directory -Force $ev | Out-Null; $script:EvDir = $ev
    Save-State ([pscustomobject]@{ inc = $inc; acc = $acc; evidence = $ev; prepared = (Get-Date).ToUniversalTime().ToString('o'); timings = [pscustomobject]@{}; admin = '' ; ram_start_mb = (HostRam) })
    Ok "Incident attribué : $inc (compte d'exercice $acc)"
    Act 'Copie du dépôt (infra, wazuh, cti) sur SOC-WAZUH et WEB-LNX01'
    $tgz = "$env:TEMP\so-demo-repo.tgz"; tar -czf $tgz -C $Repo infra wazuh cti
    foreach ($h in @(@('wazuh-user@10.10.10.10', "$sec\lab_ecdsa", 'soc'), @('sentinel@10.10.10.20', "$sec\lab_ed25519", 'web'))) {
        & scp -q -i $h[1] -o IdentitiesOnly=yes -o BatchMode=yes -o "UserKnownHostsFile=$sec\known_hosts" $tgz "$($h[0]):/tmp/so-repo.tgz"
        if ($LASTEXITCODE) { Remove-Item $tgz; throw "copie vers $($h[2]) impossible" }
        & $lab $h[2] 'rm -rf ~/sentinelops; mkdir ~/sentinelops; tar -xzf /tmp/so-repo.tgz -C ~/sentinelops; rm -f /tmp/so-repo.tgz' | Out-Null
    }
    Remove-Item $tgz
    Ok 'Dépôt copié sur les deux machines'
    $c = KV (WebFile "$Repo\infra\demo\web-cleanup.sh")
    Check ($c.demo_mode -eq 'OFF' -and $c.block_rules -eq '0' -and $c.leftover_accounts -eq '0' -and $c.lab_alias -eq '0') 'Nettoyage préalable : état propre' 'Nettoyage préalable incomplet'
    Ok "Préparation terminée ($(Elapsed $t0)) ; preuves : evidence\$EvidenceSet\$inc"
    Set-Timing 'prepare_s' $t0
}

function Step-Baseline {
    $s = Need-State; Banner "Ligne de base ($($s.inc))"
    $t0 = Get-Date; $to = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $j = Soc "sudo python3 ~/sentinelops/infra/exercise/collect-counts.py 2026-12-22T00:00:00.000Z $to"
    Save-Ev 'baseline-counts.json' $j
    $b = ($j -join '') | ConvertFrom-Json
    Info ("Tableau de bord (depuis le 22/12) : télémétrie {0} | alertes {1} | élevées+critiques {2} | correspondances CTI {3} | corrélations {4}" -f $b.telemetry_events, $b.security_alerts, $b.high_critical_alerts, $b.cti_matches, $b.correlation_alerts)
    Info 'À montrer : https://10.10.10.10/app/dashboards#/view/sentinelops-executive-overview (cartes KPI)'
    Ok "Ligne de base enregistrée ($(Elapsed $t0))"
    $st = Get-State; $st | Add-Member -NotePropertyName baseline_to -NotePropertyValue $to -Force; Save-State $st
}

function Step-Scenario {
    $s = Need-State; Banner "Scénario d'incident ($($s.inc))"
    $t0 = Get-Date
    $act = Activity $s.acc
    if (-not ($act -match 'BASELINE-END')) {
        Web "rm -f /tmp/$($s.acc).out; INC=$($s.inc) ACC=$($s.acc) FORENSICS_WAIT=600 nohup bash ~/sentinelops/infra/exercise/incident-activity.sh > /tmp/$($s.acc).out 2>&1 < /dev/null & echo started" | Out-Null
        Ok 'Scénario lancé en arrière-plan sur WEB-LNX01 (aucun accès Internet, aucun outil offensif)'
    } else { Info 'Scénario déjà lancé : reprise du suivi' }
    $seen = @{}
    $act = Follow $s.acc 'S5-blocked-check' 420 $seen
    if ($act -match 'S5-blocked-check') {
        $t1 = Get-Date; $ok = (Web 'echo admin-ssh-ok') -contains 'admin-ssh-ok'; $ms = [int]((Get-Date) - $t1).TotalMilliseconds
        $st = Get-State; $st.admin = "INFO admin_ssh_fresh_connection_during_block=$(if ($ok) { 'yes' } else { 'no' }) connect_ms=$ms"; Save-State $st
        Check $ok "Accès administrateur préservé pendant le blocage (nouvelle connexion SSH en $ms ms)" 'Accès administrateur perdu pendant le blocage'
    }
    $act = Follow $s.acc 'S7-mass-modify' 120 $seen
    Check ([bool]($act -match 'S7-mass-modify')) "Scénario joué jusqu'à S7 ($(Elapsed $t0))" 'Le scénario ne progresse pas (voir -Step Status, puis -Step Cleanup)'
    Set-Timing 'scenario_s' $t0
}

function Step-Containment {
    $s = Need-State; Banner "Endiguement ($($s.inc))"
    $act = Activity $s.acc; $i = KV ($act | Where-Object { $_ -like 'INFO *' } | ForEach-Object { ($_ -replace '^INFO ', '') -split ' ' })
    if (-not ($act -match 'S5-blocked-check')) { Ko "Le blocage n'a pas encore eu lieu (lancer -Step Scenario)"; return }
    Info "Déclencheur : alerte CTI 100211 (requête depuis l'indicateur de labo $LABIP), mode démonstration actif"
    Check ($i.s5_precondition -in 'released', $null) "Précondition S5 vérifiée : blocage précédent levé (attente $($i.s5_wait_s) s, règles avant S5 : $($i.rules_before_s5))" 'Précondition S5 non atteinte : le blocage précédent n''était pas levé'
    Check ($i.rule_installed -eq '1') "Règle iptables installée en $($i.block_latency_s) s (sondage toutes les 2 s)" 'Aucune règle de blocage installée'
    Check ($i.http_during_block -in '000', '') "Requête depuis $LABIP pendant le blocage : HTTP $($i.http_during_block) (bloquée)" "Requête depuis $LABIP non bloquée (HTTP $($i.http_during_block))"
    Check ($i.rules_after_duplicate_attempt -eq '1') 'Protection contre les doublons : toujours une seule règle' "Doublon : $($i.rules_after_duplicate_attempt) règles"
    Check ($s.admin -match 'yes') "Administration préservée : $($s.admin -replace '^INFO ','')" 'Accès administrateur non vérifié'
    $rules = Web 'sudo iptables -S INPUT | grep SENTINELOPS || echo "(aucune règle : blocage déjà levé)"'
    Info "Règle actuelle : $($rules -join ' ')"
    Info 'À montrer : console d''investigation, panneau « Containment actions » (100230) et « CTI matches »'
}

function Step-Investigation {
    $s = Need-State; Banner "Investigation forensique rapide - PB01 §4 ($($s.inc))"
    $t0 = Get-Date
    $act = Activity $s.acc; $b = Mark $act 'BASELINE-END'
    if (-not $b) { Ko 'Scénario non lancé'; return }
    if ($act -match 'S9-recovery') { Warn 'Le compte a déjà été supprimé : la collecte hôte sera partielle' }
    $m7 = Mark $act 'S7-mass-modify'
    if ($m7) { $wait = 25 - ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $m7) / 1000; if ($wait -gt 0) { Info ("Attente de l'indexation des derniers événements ({0:N0} s)" -f $wait); Start-Sleep -Seconds ([int][math]::Ceiling($wait)) } }
    $since = [int64][math]::Floor($b / 1000) - 5
    Act "Collecte sur WEB-LNX01 : sessions, sshd, auditd (identité, sudoers, commandes), sudo, persistance, réseau, fichiers"
    $o = Web "bash ~/sentinelops/infra/forensics/collect-web.sh $($s.inc) $($s.acc) $LABIP $since"
    Info ($o | Select-Object -Last 1)
    $dst = "$($s.evidence)\forensics-web"; New-Item -ItemType Directory -Force $dst | Out-Null
    & scp -q -i "$sec\lab_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o "UserKnownHostsFile=$sec\known_hosts" "sentinel@10.10.10.20:/tmp/$($s.inc)-forensics/*" "$dst\"
    Check ($LASTEXITCODE -eq 0 -and (Test-Path "$dst\SHA256SUMS")) "Extraits hôte copiés ($((Get-ChildItem $dst -Filter *.txt).Count) fichiers + SHA256SUMS)" 'Copie des extraits hôte impossible'
    Act 'Chronologie depuis l''index (alertes liées au compte, à l''IP, au domaine ou au dossier de labo)'
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $tl = Run-Soc-Py "sudo python3 ~/sentinelops/infra/forensics/incident_timeline.py $($b - 1000) $now $($s.acc) $LABIP $LABDOM"
    Save-Ev 'timeline-during-incident.jsonl' $tl
    $ans = $tl | Where-Object { $_ -like '{"type": "answers"*' } | Select-Object -First 1 | ConvertFrom-Json
    if ($ans) {
        Info "Quoi ? $($ans.what.Count) corrélations : $(($ans.what | ForEach-Object { ($_ -split ':')[0] }) -join ', ')"
        Info "Quand ? du $($ans.first_event) au $($ans.last_event)"
        Info "Où ? $($ans.endpoints -join ', ') | Comptes : $($ans.accounts -join ', ') | Source : $($ans.source_addresses -join ', ')"
        Info "CTI : $(($ans.cti | ForEach-Object { "$($_.type)=$($_.value) (labo=$($_.lab))" } | Select-Object -Unique) -join ' ; ')"
        Info "Après l'authentification : $($ans.activity_after_authentication_count) événements (compte, sudo, fichiers, réseau, DNS)"
        Info "Endiguement : $(($ans.containment | Select-Object -First 2) -join ' ; ')"
        Ok 'Questions d''investigation renseignées à partir de preuves indexées'
    } else { Ko 'Chronologie indisponible' }
    Web "touch /tmp/$($s.acc).forensics-done" | Out-Null
    Ok "Collecte terminée, éradication autorisée ($(Elapsed $t0))"
    Set-Timing 'investigation_s' $t0
}

function Step-Recovery {
    $s = Need-State; Banner "Récupération ($($s.inc))"
    $t0 = Get-Date; $seen = @{}
    foreach ($m in $Labels.Keys) { if ($m -notin 'S8-release-observed', 'S8b-forensics-done', 'S9-recovery') { $seen[$m] = $true } }
    $act = Follow $s.acc 'incident exercise activity done' 720 $seen
    $i = KV ($act | Where-Object { $_ -like 'INFO *' } | ForEach-Object { ($_ -replace '^INFO ', '') -split ' ' })
    Check ($i.released -eq '1') "Blocage levé automatiquement (attente observée $($i.release_wait_s) s après S7)" 'Blocage non levé'
    Check ($i.http_after_release -eq '200') 'Service rétabli pour l''adresse de labo (HTTP 200)' "Service : HTTP $($i.http_after_release)"
    Check ($i.rules -eq '0' -and $i.account_present -eq 'no' -and $i.dir_present -eq 'no' -and $i.alias_present -eq '0') 'Éradication : compte, fichiers, alias et règles supprimés' 'Éradication incomplète'
    $ok = (Web 'echo admin-ssh-ok') -contains 'admin-ssh-ok'; Check $ok 'Accès administrateur SSH disponible' 'Accès administrateur indisponible'
    Set-Timing 'recovery_s' $t0
}

function Write-TimelineMd($s, $tl) {   # chronologie lisible (français) construite uniquement à partir de timeline.jsonl
    $ev = @($tl | Where-Object { $_ -like '{"type": "event"*' } | ForEach-Object { $_ | ConvertFrom-Json })
    $ans = $tl | Where-Object { $_ -like '{"type": "answers"*' } | Select-Object -First 1 | ConvertFrom-Json
    $md = New-Object Collections.Generic.List[string]
    $md.Add("# Chronologie $($s.inc) (générée depuis l'index, UTC)"); $md.Add('')
    $md.Add('Événements liés à l''incident par une observable (compte, indicateur de labo, dossier de labo) ou par une règle de corrélation, CTI ou d''endiguement. Source : `timeline.jsonl`.'); $md.Add('')
    $md.Add('| Heure | Règle | Niv. | Catégorie | Corr. | MITRE | Description | Détail |'); $md.Add('|---|---|---|---|---|---|---|---|')
    foreach ($e in $ev) { $md.Add(('| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} |' -f $e.t.Substring(11, 12), $e.rule, $e.level, $e.category, $e.correlation, $e.mitre, ($e.description -replace '\|', '/'), ($e.detail -replace '\|', '/'))) }
    if ($ans) {
        $md.Add(''); $md.Add('## Réponses de l''investigation (PB01 §4)'); $md.Add('')
        $md.Add("- Quoi : $($ans.what -join ' ; ')"); $md.Add("- Quand : $($ans.first_event) → $($ans.last_event)")
        $md.Add("- Poste : $($ans.endpoints -join ', ') ; comptes : $($ans.accounts -join ', ') ; adresse source : $($ans.source_addresses -join ', ')")
        $md.Add("- Authentification réussie (rejeu) : $($ans.authentication_success) ; événements ensuite : $($ans.activity_after_authentication_count)")
        $md.Add("- CTI : $(($ans.cti | ForEach-Object { "$($_.type)=$($_.value) [lab=$($_.lab), sources=$($_.sources -join '/')]" } | Select-Object -Unique) -join ' ; ')")
        $md.Add("- Endiguement et levée : $($ans.containment -join ' ; ')")
    }
    [IO.File]::WriteAllLines("$($s.evidence)\timeline.md", [string[]]$md, $utf8)
}

function Step-Verify {
    $s = Need-State; Banner "Vérification et clôture ($($s.inc))"
    $t0 = Get-Date
    $act = Activity $s.acc
    if (-not ($act -match 'incident exercise activity done')) { Ko 'Le scénario n''est pas terminé (lancer -Step Recovery)'; return }
    if ($s.admin) { $act += $s.admin }
    Save-Ev 'activity.txt' $act
    Info 'Attente de l''indexation des derniers événements (30 s)'; Start-Sleep 30
    $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes("$($s.evidence)\activity.txt"))
    $val = Run-Soc-Py "echo '$b64' | base64 -d | sudo python3 ~/sentinelops/infra/exercise/validate-exercise.py"
    Save-Ev 'validate.jsonl' $val
    $sum = ($val | Where-Object { $_ -like '*"summary"*' } | Select-Object -Last 1 | ConvertFrom-Json).summary
    foreach ($l in $val) { try { $j = $l | ConvertFrom-Json } catch { continue }; if ($j.result -eq 'FAIL') { Ko $j.check } }
    Check ($sum -and $sum.failed -eq 0) "Contrôles de l'exercice : $($sum.checks - $sum.failed)/$($sum.checks) réussis" "Contrôles de l'exercice : $($sum.failed) échec(s) sur $($sum.checks)"
    $b = Mark $act 'BASELINE-END'; $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $tl = Run-Soc-Py "sudo python3 ~/sentinelops/infra/forensics/incident_timeline.py $($b - 1000) $now $($s.acc) $LABIP $LABDOM"
    Save-Ev 'timeline.jsonl' $tl
    Write-TimelineMd $s $tl
    $to = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    Save-Ev 'after-counts.json' (Soc "sudo python3 ~/sentinelops/infra/exercise/collect-counts.py 2026-12-22T00:00:00.000Z $to")
    $w = KV (WebFile "$Repo\infra\demo\web-status.sh"); Save-Ev 'recovery-state.txt' ($w.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" })
    Check ($w.demo_mode -eq 'OFF' -and $w.block_rules -eq '0') 'Mode démo OFF et aucune règle de blocage résiduelle' "Mode $($w.demo_mode), règles $($w.block_rules)"
    # métriques mesurées
    $chk = @($val | ForEach-Object { try { $_ | ConvertFrom-Json } catch { } } | Where-Object { $null -ne $_.latency_ms -and $_.check -notlike 'S5 containment*' })
    $lat = @($chk | ForEach-Object { [double]$_.latency_ms } | Sort-Object)
    $blk = $val | ForEach-Object { try { $_ | ConvertFrom-Json } catch { } } | Where-Object { $_.check -like 'S5 containment*' } | Select-Object -First 1
    $rel = $val | ForEach-Object { try { $_ | ConvertFrom-Json } catch { } } | Where-Object { $_.check -like 'S8*' } | Select-Object -First 1
    $i = KV ($act | Where-Object { $_ -like 'INFO *' } | ForEach-Object { ($_ -replace '^INFO ', '') -split ' ' })
    $st = Get-State
    $m = [ordered]@{
        incident = $s.inc; window_start_ms = $b; window_end_ms = Mark $act 'S9-recovery'
        exercise_duration_s = [math]::Round(((Mark $act 'S9-recovery') - $b) / 1000, 1)
        detection_latency_ms = [ordered]@{ n = $lat.Count; min = $lat[0]; median = $(if ($lat.Count % 2) { $lat[($lat.Count - 1) / 2] } else { ($lat[$lat.Count / 2 - 1] + $lat[$lat.Count / 2]) / 2 }); max = $lat[-1] }
        containment_rule_installed_s = $i.block_latency_s; containment_alert_latency_ms = $blk.latency_ms
        block_to_release_s = $rel.block_to_release_s; forensics_hold = $i.forensics_hold
        timings_s = $st.timings; ram_start_mb = $st.ram_start_mb; ram_end_mb = (HostRam)
    }
    Save-Ev 'metrics.json' ($m | ConvertTo-Json -Depth 4)
    Info ("Latence de détection : n={0}, médiane {1} ms, max {2} ms | blocage : règle en {3} s, alerte 100230 à {4} ms | levée après {5} s" -f $lat.Count, $m.detection_latency_ms.median, $m.detection_latency_ms.max, $i.block_latency_s, $blk.latency_ms, $rel.block_to_release_s)
    Set-Timing 'verify_s' $t0
}

function Step-Timeline {   # régénère la chronologie depuis l'index pour l'exercice courant (fenêtre : début -> fin + 60 s)
    $s = Need-State; Banner "Chronologie ($($s.inc))"
    $act = Get-Content "$($s.evidence)\activity.txt" -ErrorAction SilentlyContinue; if (-not $act) { $act = Activity $s.acc }
    $b = Mark $act 'BASELINE-END'; $e = Mark $act 'S9-recovery'; if (-not $e) { $e = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - 60000 }
    $tl = Run-Soc-Py "sudo python3 ~/sentinelops/infra/forensics/incident_timeline.py $($b - 1000) $($e + 60000) $($s.acc) $LABIP $LABDOM"
    Save-Ev 'timeline.jsonl' $tl; Write-TimelineMd $s $tl
    Ok "Chronologie écrite : $(@($tl | Where-Object { $_ -like '{"type": "event"*' }).Count) événements (timeline.md)"
}

function Step-Cleanup {
    $s = Get-State; if ($s) { $script:EvDir = $s.evidence }
    Banner 'Nettoyage (rejouable)'
    $r = Running
    if ($r.WEB) {
        $c = WebFile "$Repo\infra\demo\web-cleanup.sh"; foreach ($l in $c) { if ($l -match '^(removed|stopped)') { Info $l } }
        $k = KV $c
        Check ($k.demo_mode -eq 'OFF' -and $k.block_rules -eq '0' -and $k.leftover_accounts -eq '0' -and $k.lab_alias -eq '0') 'WEB-LNX01 propre : mode démo OFF, aucune règle, aucun compte ni alias d''exercice' 'Nettoyage WEB-LNX01 incomplet'
    } else { Info 'WEB-LNX01 arrêtée : rien à nettoyer' }
    if ($s -and (Test-Path $s.evidence)) {
        $files = Get-ChildItem $s.evidence -Recurse -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' }
        $lines = $files | ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.FullName.Substring($s.evidence.Length + 1).Replace('\', '/') }
        Save-Ev 'SHA256SUMS.txt' $lines; Ok "Empreintes SHA256 des preuves : $($files.Count) fichiers ($($s.inc)\SHA256SUMS.txt)"
    }
}

function Step-Full {
    $t0 = Get-Date
    Step-Preflight; if ($script:Failures) { Ko 'Arrêt : corriger les vérifications préalables (ou lancer -Step Cleanup)'; return }
    Step-Prepare; Step-Baseline; Step-Scenario; Step-Containment; Step-Investigation; Step-Recovery; Step-Verify; Step-Cleanup
    Set-Timing 'full_s' $t0
    $s = Get-State
    Banner "Bilan $($s.inc)"
    if ($script:Failures -eq 0) { Ok "Démonstration complète réussie en $(Elapsed $t0)" } else { Ko "$($script:Failures) contrôle(s) en échec ; durée $(Elapsed $t0)" }
    Info "Preuves : $($s.evidence.Substring($Repo.Length + 1)) (validate.jsonl, timeline.jsonl, forensics-web\, metrics.json, SHA256SUMS.txt)"
}

function Step-WindowsEvidence {
    Banner 'Démonstration Windows : surveillance du registre (WIN-SRV01)'
    $t0 = Get-Date; $r = Running
    Check ($r.SOC -and $r.WIN -and -not $r.WEB) 'SOC-WAZUH et WIN-SRV01 allumées, WEB-LNX01 arrêtée' 'Configuration attendue : SOC + WIN allumées, WEB arrêtée'
    if (-not ($r.SOC -and $r.WIN) -or $r.WEB) { return }
    $ev = "$Repo\evidence\$EvidenceSet\windows-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"; New-Item -ItemType Directory -Force $ev | Out-Null; $script:EvDir = $ev
    $a = Soc 'sudo /var/ossec/bin/agent_control -i 002 | grep -E "Status|Operating system|Client version"'
    Save-Ev 'agent.txt' $a
    Check ([bool]($a -match 'Status:\s+Active')) "Agent win-srv01 actif ($((($a -match 'Client version') -replace '.*:\s+','') -join ''))" 'Agent win-srv01 non actif'
    $win = "$Repo\infra\win-srv01"
    $start = (Get-Date).ToUniversalTime()
    # une seule opération invité au début et une à la fin : la séquence tourne seule dans l'invité (peu de télémétrie de gestion)
    & "$win\Invoke-Win.ps1" -Command "Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\SentinelOps\registry-demo.ps1'; 'started'" -CopyFiles "$win\registry-demo.ps1" | Out-Null
    Ok 'Séquence de registre lancée dans WIN-SRV01 (clé jetable HKLM\SOFTWARE\SentinelOpsLab\P46Demo)'
    $steps = 'Création de la clé', 'Création de la valeur (benign-1)', 'Modification de la valeur (benign-2)', 'Suppression de la valeur', 'Suppression de la clé', 'Contrôle négatif HKCU (non surveillé)'
    for ($n = 0; $n -lt $steps.Count; $n++) {
        $due = $start.AddSeconds(10 + 40 * $n + 12); while ((Get-Date).ToUniversalTime() -lt $due) { Start-Sleep 1 }
        Act ("{0:HH:mm:ss}Z  {1}" -f $start.AddSeconds(10 + 40 * $n), $steps[$n])
        Soc 'sudo /var/ossec/bin/agent_control -r -u 002' | Out-Null
        Info 'Analyse FIM du registre demandée (le FIM registre fonctionne par analyses ; Sysmon est en temps réel)'
    }
    Start-Sleep 35
    $out = & "$win\Invoke-Win.ps1" -Command 'Get-Content C:\SentinelOps\registry-demo.out; Remove-Item C:\SentinelOps\registry-demo.out, C:\SentinelOps\registry-demo.ps1 -ErrorAction SilentlyContinue'
    Save-Ev 'guest-steps.jsonl' $out
    $last = $out | Where-Object { $_ -like '{*cleanup*' } | Select-Object -Last 1 | ConvertFrom-Json
    Check ($last -and -not $last.lab_key -and -not $last.negative_key) 'Nettoyage confirmé dans l''invité : clé de test et clé HKCU absentes' 'Nettoyage non confirmé'
    $end = (Get-Date).ToUniversalTime()
    $v = Run-Soc-Py ("sudo python3 ~/sentinelops/infra/validate/p46-validate.py {0:yyyy-MM-ddTHH:mm:ss} {1:yyyy-MM-ddTHH:mm:ss} win-srv01 P46Demo" -f $start.AddSeconds(-5), $end)
    Save-Ev 'p46-validate.jsonl' $v
    foreach ($l in $v) { try { $j = $l | ConvertFrom-Json } catch { continue }; if ($j.check) { if ($j.result -eq 'PASS') { Ok "$($j.check) ($($j.hits) résultat(s))" } else { Ko "$($j.check) ($($j.hits) résultat(s))" } } }
    Info 'À montrer : console d''investigation, filtre Agent = win-srv01, panneau « Windows registry events »'
    Ok "Séquence Windows terminée ($(Elapsed $t0)) ; preuves : $($ev.Substring($Repo.Length + 1))"
}

switch ($Step) {
    'Status' { Step-Status } 'Preflight' { Step-Preflight } 'Prepare' { Step-Prepare } 'Baseline' { Step-Baseline }
    'Scenario' { Step-Scenario } 'Containment' { Step-Containment } 'Investigation' { Step-Investigation }
    'Recovery' { Step-Recovery } 'Verify' { Step-Verify } 'Timeline' { Step-Timeline } 'Cleanup' { Step-Cleanup } 'Full' { Step-Full }
    'WindowsEvidence' { Step-WindowsEvidence }
}
if ($script:Failures) { exit 1 }
