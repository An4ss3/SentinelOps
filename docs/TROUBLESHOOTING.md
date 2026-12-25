# Dépannage de la démonstration

Chaque problème ci-dessous a été rencontré pendant le projet (P2 à P5) ou correspond à une vérification de `scripts\demo.ps1 -Step Preflight`. Commencer toujours par :

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step Status
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step Preflight
```

## Avant la démonstration

| Symptôme | Cause probable | Action |
|----------|----------------|--------|
| `[ÉCHEC] SOC-WAZUH et WEB-LNX01 doivent être allumées` | VM arrêtées | `vmrun -T ws start <vmx> nogui` pour SOC-WAZUH, attendre 3 min, puis WEB-LNX01 |
| `WIN-SRV01 tourne` | Séquence Windows précédente | `vmrun -T ws stop <WIN vmx> soft`. Ne jamais faire tourner SOC, WEB et WIN ensemble (RAM de l'hôte) |
| `Un service Wazuh est arrêté` ou indexeur `unreachable` | Démarrage du SOC pas terminé, ou tas de l'indexeur | Attendre 2 à 3 min et relancer Preflight. Si l'indexeur ne démarre pas : vérifier `-Xms2g -Xmx2g` dans `/etc/wazuh-indexer/jvm.options` (le script de démarrage de l'OVA l'a déjà remis à 3972m, voir TECHNICAL_AUDIT A1) |
| Indexeur `yellow` | 3 répliques non assignées (nœud unique) | Normal dans ce laboratoire, accepté par Preflight |
| `Agent web-lnx01 : Disconnected` | WEB-LNX01 vient de démarrer | Attendre 1 à 2 min ; sinon `sudo systemctl restart wazuh-agent` sur WEB-LNX01 |
| `Endiguement : mode ON` ou règles restantes | Exercice interrompu | `scripts\demo.ps1 -Step Cleanup` (rejouable, lève uniquement les règles SentinelOps) |
| `Restes d'un exercice précédent` | Compte `incNNNN`, dossier `/srv/lab/incNNNN` ou alias `10.10.10.66` encore présents | `scripts\demo.ps1 -Step Cleanup` |
| `RAM disponible faible` | Applications ouvertes sur l'hôte | Fermer navigateur, IDE, etc. La démonstration a été mesurée avec environ 1 à 1,6 Go disponibles |
| Délais SSH (`Connection timed out`) | Hôte saturé (RAM, disque), pas un problème de réseau | Fermer des applications, relancer l'étape. Les étapes sont reprenables |
| Tableau de bord inaccessible | Service dashboard ou certificat | Accepter le certificat auto-signé de `https://10.10.10.10` ; `sudo systemctl restart wazuh-dashboard` sur le SOC |
| CTI « depuis le cache » | `VMware NAT Service` arrêté après un redémarrage de l'hôte | Facultatif pour la démonstration (aucune dépendance à Internet). Pour la mise à jour des flux : démarrer le service en administrateur |

## Pendant la démonstration

| Symptôme | Action |
|----------|--------|
| L'étape Scenario semble bloquée après S4 | Normal : le scénario attend environ 1 min 40 l'expiration du contrôle négatif avant la requête C2 (S5) |
| Coupure de la console PowerShell | Le scénario tourne en arrière-plan sur WEB-LNX01. Relancer l'étape suivante (`-Step Containment`, `Investigation`, `Recovery`, `Verify`) : elles relisent l'état du scénario |
| Investigation lancée trop tard (`compte déjà supprimé`) | Le scénario attend la collecte au plus 600 s ; au-delà il éradique seul. Les alertes indexées restent disponibles, seule la collecte hôte est partielle |
| Une alerte n'apparaît pas sur le tableau de bord | Vérifier la plage de temps (en haut à droite) et cliquer sur « Refresh » ; l'indexation prend 1 à 3 s |
| Un contrôle `[ÉCHEC]` dans Verify | Le noter tel quel (ne pas le masquer), terminer par `-Step Cleanup`, montrer les preuves de la répétition validée |

## Séquence Windows

| Symptôme | Action |
|----------|--------|
| `Configuration attendue : SOC + WIN allumées, WEB arrêtée` | Arrêter WEB-LNX01 (`vmrun -T ws stop <vmx> soft`), démarrer WIN-SRV01, attendre que l'agent 002 soit `Active` |
| VMware Tools non démarré (`checkToolsState` différent de `running`) | Les opérations invité échouent ; `infra\win-srv01\winrm_ntlm.py` atteint l'écouteur WinRM de l'invité sans modifier l'hôte |
| Arrêts toutes les heures, filigrane d'évaluation | Évaluation expirée ou non activée : voir `docs/WINDOWS_MONITORING.md`, section activation |
| Aucune alerte FIM registre | Le FIM du registre fonctionne par analyses : la séquence demande une analyse après chaque étape ; attendre 40 s |

## Remise à zéro complète

1. `scripts\demo.ps1 -Step Cleanup`.
2. Si le SOC est incohérent : restaurer l'instantané `P3-baseline` (VM arrêtée), puis `infra\host\Deploy-Lab.ps1 -Step DeployDetection` et `-Step DeployContainment`, puis `infra\host\Import-Dashboards.ps1`.
3. WIN-SRV01 : instantané `P46-provisioned`.
