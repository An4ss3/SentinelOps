# PB02 — Suspicion de ransomware

**Version** 1.0 · **Périmètre** fichiers surveillés par FIM sur WEB-LNX01 (`/srv/lab`, `/var/www/lab`, `/etc/*`) · **Exercice de référence** INC-2026-0001, phase S7

## 1. Objet et périmètre

Détecter et contenir une activité de type chiffrement ou destruction massive de fichiers : rafale de créations/modifications dans des chemins surveillés, dépôt d'une charge dont le hash figure dans les listes d'IoC. Aucun rançongiciel réel n'est utilisé en laboratoire : l'exercice simule la rafale avec des fichiers texte sans danger. Hors périmètre : paiement de rançon (exclu par principe), restauration d'un SI de production.

## 2. Sévérité et critères d'activation

| Niveau | Critère | Délai |
|--------|---------|-------|
| **Critique** | R5 modification (100104) **et** création (100106) dans les 10 min, ou hash IoC (100203/100213) suivi de R5 | immédiat |
| **Haute** | R5 seule sur un chemin applicatif ou de configuration | 15 min |
| **Moyenne** | Rafale de suppressions (553) isolée sans autre indice | 1 h |

## 3. Règles SentinelOps et ATT&CK

| Règle | Détection | ATT&CK |
|-------|-----------|--------|
| 100104 (R5) | ≥ 10 modifications FIM (550) en 60 s sur un agent | T1486, T1565.001 |
| 100106 (R5b) | ≥ 10 créations FIM (554) en 60 s | T1486, T1105 |
| 100203 / 100213 | SHA256 d'un fichier écrit présent dans la liste d'IoC (flux / lab) | T1105 |
| 553, 554, 550 | Suppression / création / modification d'un fichier surveillé | T1070.004, T1485 |
| 100010 | Processus lancés par une session utilisateur (auditd `exec_user`) | T1059 |

## 4. Preuves à collecter

| Preuve | Source | Commande / requête |
|--------|--------|--------------------|
| Rafale et fichiers touchés | Dashboard B, panneau « File integrity monitoring » | `rule.groups:syscheck and syscheck.path:/srv/lab/*` |
| Hash de la charge | alertes FIM / CTI | `rule.id:(100203 or 100213)`, champ `syscheck.sha256_after` |
| Processus responsable | auditd | `sudo ausearch -k exec_user -ts recent -i`, `sudo ausearch -f <fichier> -i` |
| État système | WEB-LNX01 | `ps auxf`, `ss -tupan`, `sudo lsof +L1`, `find /srv/lab -mmin -30 -type f` |
| Notes de rançon, extensions | système de fichiers | `find /srv -newermt "-30 minutes" \( -name "*.enc" -o -iname "*readme*" \)` |
| Image disque | VMware | `vmrun -T ws snapshot <vmx> INC-<id>-pre` (sans mémoire) |

Calculer `sha256sum` des échantillons suspects avant toute action et les conserver en lecture seule. Ne jamais exécuter l'échantillon.

## 5. Phases

### 5.1 Préparation

- FIM temps réel actif sur les chemins sensibles (`wazuh/shared/web-lnx/agent.conf`), limite 20 000 entrées, chemins excluant les volumes bruyants.
- Sauvegardes : snapshots VMware `P2-baseline`, `P3-baseline` ; copie hors ligne des données de `/srv/lab` si elles deviennent de production.
- Isolation prête : règles d'isolation préparées (voir 5.3) et testées une fois (`infra/containment/test-containment.sh` pour le mécanisme de blocage).
- Responsabilités et escalade : voir [PB01 §5.1](PB01-compromission-compte-administrateur.md). Le N2 décide l'isolation et l'administrateur l'exécute. L'escalade vers le responsable SOC est immédiate si des données de production ou le SOC sont touchés.

### 5.2 Identification

1. Confirmer la rafale : Dashboard B, plage 30 min, panneau FIM ; nombre de fichiers, répertoire, extension commune.
2. Vérifier le contenu : fichiers lisibles ? entropie (`ent <fichier>` si installé) ou en-tête (`file`), extension ajoutée, note de rançon.
3. Identifier le processus et le compte : auditd `exec_user` à l'heure de la rafale, `data.dstuser`.
4. Chercher la charge : `data.cti.type:sha256` dans les enrichissements, sinon calculer le hash.

| Constat | Décision |
|---------|----------|
| Fichiers illisibles + processus inconnu | **Incident confirmé** → endiguement |
| Rafale pendant un déploiement / mise à jour planifiés | Faux positif probable : vérifier la fenêtre de changement, ajuster la portée FIM |
| Rotation de journaux, génération d'archives | Faux positif : exclure le chemin après validation |

### 5.3 Endiguement

1. **Préserver** : snapshot sans mémoire (`INC-<id>-pre`).
2. **Isoler le réseau en gardant la supervision** (réversible, laboratoire) :
   ```bash
   sudo iptables -N SO-ISOLATE
   sudo iptables -A SO-ISOLATE -s 10.10.10.10 -j ACCEPT   # SOC (agent Wazuh)
   sudo iptables -A SO-ISOLATE -s 10.10.10.1 -p tcp --dport 22 -j ACCEPT   # administrateur
   sudo iptables -A SO-ISOLATE -j DROP
   sudo iptables -I INPUT 1 -j SO-ISOLATE
   ```
   Levée : `sudo iptables -D INPUT -j SO-ISOLATE; sudo iptables -F SO-ISOLATE; sudo iptables -X SO-ISOLATE`.
3. **Arrêter le processus** : `sudo kill -STOP <pid>` (gel pour analyse), puis `kill -KILL` après capture.
4. **Verrouiller le compte** utilisé (`usermod -L`, voir PB01 §5.3).

Critère de sortie : plus de nouvelle alerte 100104/100106 pendant 15 min, SSH administrateur fonctionnel, agent toujours *Active*.

### 5.4 Éradication

- Supprimer charge et persistance : fichier déposé (hash connu), `cron`, `systemd`, `authorized_keys` ; vérifier les alertes FIM sur `/etc/cron.d`, `/etc/systemd/system`.
- Rechercher la propagation : même hash ou même source sur les autres agents (`syscheck.sha256_after:"<hash>"`).
- Corriger la cause (compte compromis → PB01, vulnérabilité web → mise à jour).

### 5.5 Récupération

1. Restaurer : snapshot sain (`P3-baseline`) ou sauvegarde ; **ne pas** restaurer par-dessus un système non nettoyé.
2. Valider l'intégrité : scan FIM complet (`/var/ossec/bin/agent_control -r -u <id>` puis alertes 550/553 absentes), hashs des fichiers restaurés, application fonctionnelle (`curl -s -o /dev/null -w "%{http_code}" http://10.10.10.20/` → 200).
3. Lever l'isolation (5.3), vérifier SSH, agent actif, absence de règle `SO-ISOLATE`.
4. Surveillance renforcée 7 jours (Dashboard A/B, filtre `rule.id:(100104 or 100106 or 100203 or 100213)`).

### 5.6 Retour d'expérience

Rapport selon [docs/IR_REPORT_TEMPLATE.md](../IR_REPORT_TEMPLATE.md) : délai de détection (latence mesurée 1-2 s en exercice), temps d'isolation, perte de données, faux positifs FIM. Améliorations : ajouter des canaris (fichiers leurres) dans `/srv/lab`, durcir les droits d'écriture, tester la restauration chaque trimestre.
