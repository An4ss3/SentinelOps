# Guide de démonstration SentinelOps

Toutes les commandes ci-dessous ont été exécutées pendant la répétition finale du 25/12/2026 (`evidence/P5/`). Les durées « mesurées » viennent de ces exécutions ; les durées « de narration » sont des propositions.

## 1. Avant la séance (J-1 ou 30 min avant)

1. Fermer les applications lourdes de l'hôte (RAM : la répétition a tourné avec 1,5 à 2,2 Go disponibles).
2. Démarrer SOC-WAZUH, attendre 3 min, puis WEB-LNX01 (jamais WIN-SRV01 en même temps) :
   ```powershell
   & 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe' -T ws start "$env:USERPROFILE\SentinelOps-lab\vms\SOC-WAZUH\SOC-WAZUH.vmx" nogui
   & 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe' -T ws start "$env:USERPROFILE\SentinelOps-lab\vms\WEB-LNX01\WEB-LNX01.vmx" nogui
   ```
3. Ouvrir un navigateur sur `https://10.10.10.10` et se connecter (utilisateur `admin`, mot de passe dans le dossier secrets ; ne jamais l'afficher à l'écran). Préparer deux onglets :
   - A : `https://10.10.10.10/app/dashboards#/view/sentinelops-executive-overview`
   - B : `https://10.10.10.10/app/dashboards#/view/sentinelops-investigation-console`
   Plage de temps conseillée : « Last 15 minutes », rafraîchissement 10 s.
4. Console PowerShell à la racine du dépôt, police agrandie :
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step Status
   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step Preflight
   ```
   Attendu : 13 lignes `[OK]` puis `[OK] Prêt pour la démonstration` (mesuré : 2 s). Une ligne `[ÉCHEC]` : voir `docs/TROUBLESHOOTING.md`.

## 2. Démonstration Linux, pas à pas (format standard)

| # | Commande `scripts\demo.ps1 -Step …` | Mesuré (répétition finale) | Ce qui s'affiche | Écran à montrer | Ce que le présentateur explique |
|---|------|------|------|------|------|
| 1 | `Prepare` | 2 s | `Incident attribué : INC-2026-NNNN (compte d'exercice incNNNN)` | console | Chaque exercice a un identifiant unique et son dossier de preuves |
| 2 | `Baseline` | 1 s | compteurs du tableau de bord (télémétrie, alertes, CTI, corrélations) | onglet A | Télémétrie (niveau < 5) et alertes (≥ 5) sont comptées séparément |
| 3 | `Scenario` | 153 s (dont ~100 s d'attente avant S5) | une ligne par étape : S1 [REJEU] … S7 [RÉEL], puis `Accès administrateur préservé` | console, puis onglet B (timeline) | Classes de preuves : REJEU (pas d'attaque d'identifiants), LABO (indicateurs de labo), RÉEL. Pendant l'attente : montrer R1b, R2, R3, R4 dans « Correlation alerts R1-R5 » |
| 4 | `Containment` | < 1 s | règle installée en 2 s, HTTP 000 pendant le blocage, une seule règle, SSH admin OK | onglet B, « Containment actions », « CTI matches » | Endiguement limité à l'indicateur de labo, réversible (120 s), administration préservée |
| 5 | `Investigation` | 26 s (dont ~23 s d'attente d'indexation) | réponses Quoi / Quand / Où / Comptes / Source / CTI / Après authentification / Endiguement | console, onglet B « Enriched indicator details » | PB01 §4 : preuves hôte (auditd, sudo, sshd, persistance, réseau, fichiers) + index ; empreintes SHA256 |
| 6 | `Recovery` | 90 s (attente de la levée automatique) | blocage levé, HTTP 200, compte/fichiers/alias supprimés, SSH admin OK | console | Récupération vérifiée, pas seulement déclarée |
| 7 | `Verify` | 34 s (dont 30 s d'attente) | `Contrôles de l'exercice : 21/21 réussis`, latences | console, onglet A (KPI après) | Détection médiane < 1 s ; aucune règle résiduelle |
| 8 | `Cleanup` | 1 s | état propre + `SHA256SUMS.txt` | console | Rejouable à tout moment |

Total mesuré des étapes : 308 s en mode `Full` (répétition finale), 304 s pour la répétition 1. Avec la narration, compter 8 à 10 minutes (proposition).

Changements visibles attendus sur les tableaux de bord pendant le scénario :

- onglet A (écart mesuré entre `baseline-counts.json` et `after-counts.json` de INC-2026-0003) : « Security alerts » +98, « High + critical » +25, « CTI matches » +10, « Correlation alerts R1-R5 » +11 (6 règles, R2 a déclenché 6 fois), télémétrie +5 602 ; nouvelles barres dans « Alert volume » ;
- onglet B : lignes 100107, 100101, 100102, 100103, 100106, 100104 dans « Correlation alerts R1-R5 » ; 100230/100231 dans « Containment actions » ; 3 types (ip, domain, sha256) dans « Enriched indicator details » avec `lab=true`.

Filtres à montrer (testés en P4.6, 8/8) : contrôle « Agent » = `web-lnx01` ; requête DQL `data.srcip:"10.10.10.66"` ; clic sur une barre de « Outbound connections by binary (auditd) ».

## 3. Format court (environ 5 minutes)

1. `-Step Preflight` déjà affiché à l'écran (préparé avant).
2. `-Step Full` (mesuré : 308 s). Commenter pendant l'exécution : S1–S4 pendant l'attente, puis basculer sur l'onglet B pendant `Investigation` et `Recovery`.
3. Conclure sur la ligne `Démonstration complète réussie` et le dossier `evidence\P5\INC-2026-NNNN`.

La durée est imposée par le scénario (attente programmée avant S5 et blocage de 120 s) : le format court ne peut pas être plus rapide en direct ; pour moins de 5 minutes, utiliser la vidéo (voir `VIDEO_RECORDING_GUIDE.md`).

## 4. Séquence Windows (préenregistrée de préférence)

1. Arrêter WEB-LNX01, démarrer WIN-SRV01 (SOC reste allumé) :
   ```powershell
   & $vmrun -T ws stop "$env:USERPROFILE\SentinelOps-lab\vms\WEB-LNX01\WEB-LNX01.vmx" soft
   & $vmrun -T ws start "$env:USERPROFILE\SentinelOps-lab\vms\WIN-SRV01\WIN-SRV01.vmx" nogui
   ```
2. Attendre l'agent 002 actif (`-Step Status`), puis :
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step WindowsEvidence
   ```
   Mesuré : 266 s. Affichage : agent actif, 6 étapes (création de clé, valeur, modification, suppressions, contrôle négatif HKCU), nettoyage confirmé, 13 contrôles `[OK]` (Sysmon 12/13, FIM 598/752/750/751/597, champs normalisés, contrôle négatif, clé Run jamais écrite).
3. Onglet B : contrôle « Agent » = `win-srv01`, panneaux « Windows registry events », « Windows authentication », « Windows process creation » ; onglet A : « Security alerts by platform » et « Endpoint monitoring status ».
4. Remettre WIN-SRV01 à l'arrêt et redémarrer WEB-LNX01.

À expliquer : Sysmon est en temps réel, le FIM du registre fonctionne par analyses (une analyse demandée après chaque étape) ; seule la clé jetable `HKLM\SOFTWARE\SentinelOpsLab\P46Demo` est modifiée ; les opérations invité de l'outillage créent des connexions de niveau 3 (69 de chaque type pendant la séquence mesurée).

## 5. Reprise en cas de problème

| Situation | Action |
|-----------|--------|
| Une étape échoue ou la console se ferme | relancer la même étape ou la suivante ; le scénario continue seul sur WEB-LNX01 |
| État incertain | `-Step Status`, puis `-Step Cleanup`, puis recommencer `-Step Full` |
| Échec en direct | dire ce qui échoue, terminer par `-Step Cleanup`, montrer `evidence/P5/INC-2026-0003/` (répétition validée) ou la vidéo de secours |
| Tableau de bord vide | vérifier la plage de temps et cliquer « Refresh » |

## 6. Après la séance

`-Step Cleanup`, puis arrêter les VM (`vmrun -T ws stop <vmx> soft`, WEB ou WIN d'abord, SOC ensuite).
