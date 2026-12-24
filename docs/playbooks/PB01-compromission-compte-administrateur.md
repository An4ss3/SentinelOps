# PB01 — Compromission d'un compte administrateur

**Version** 1.0 · **Périmètre** WEB-LNX01 et tout futur serveur Linux supervisé par SOC-WAZUH · **Exercice de référence** INC-2026-0001 ([docs/EXERCISE.md](../EXERCISE.md))

## 1. Objet et périmètre

Répondre à l'usage frauduleux d'un compte à privilèges (membre du groupe `sudo`, ou compte récemment créé puis élevé) : attaque par essais de mots de passe suivie d'une connexion réussie, création ou élévation de compte, exécution de commandes root. Hors périmètre : compromission du SOC lui-même (traiter comme incident majeur, escalade immédiate au responsable).

## 2. Sévérité et critères d'activation

| Niveau | Critère | Délai de prise en charge |
|--------|---------|--------------------------|
| **Critique** | R3 (100102) **ou** R4 (100103) sur un compte admin **et** R1/R1b (100100/100107/100108) pour la même source | immédiat |
| **Haute** | R1/R1b seule (connexion SSH réussie après essais répétés), ou R2 (100101) + R3 sans autre indice | 15 min |
| **Moyenne** | R4 seule (échecs sudo puis succès) sans connexion distante suspecte | 1 h |

Activer ce playbook dès qu'une des règles ci-dessous passe au niveau ≥ 10 sur un compte administrateur.

## 3. Règles SentinelOps et ATT&CK

| Règle | Détection | ATT&CK |
|-------|-----------|--------|
| 100100 / 100107 / 100108 (R1, R1b) | Connexion SSH réussie après ≥ 5 échecs de la même IP (100107 : IP sur liste lab, 100108 : flux externe) | T1110.001, T1078 |
| 100101 (R2) | Compte local créé puis utilisé dans les 10 min | T1136.001, T1078.003 |
| 100102 (R3) | Compte ajouté à un groupe privilégié puis `sudo` dans les 15 min | T1098, T1548.003 |
| 100103 (R4) | ≥ 3 échecs `sudo` puis succès | T1110.001, T1548.003 |
| 100210 / 100200 / 100230 | IP source sur liste d'IoC (lab / flux), blocage lab | T1078 |
| 100014 | Modification `/etc/passwd`, `/etc/group`, `/etc/sudoers` (auditd `identity`, `sudoers`) | T1098 |

## 4. Preuves à collecter

| Preuve | Source | Commande / requête |
|--------|--------|--------------------|
| Alertes corrélées | Dashboard B, tableau « Investigation timeline » | `data.dstuser:"<compte>" or data.srcuser:"<compte>"` |
| Sessions et IP | WEB-LNX01 | `last -aiF <compte>`, `sudo journalctl -t sshd --since "-2h" \| grep <compte>` |
| Modifications d'identité | auditd | `sudo ausearch -k identity -ts today -i`, `sudo ausearch -k sudoers -ts today -i` |
| Commandes root | auditd / sudo | `sudo ausearch -k exec_user -ua <uid> -ts today -i`, `sudo journalctl _COMM=sudo --since "-2h"` |
| Persistance | système de fichiers | `sudo ls -la /home/<compte>/.ssh`, `sudo crontab -l -u <compte>`, `systemctl list-unit-files --state=enabled` |
| Hash et contexte CTI | alerte d'enrichissement 100220 | `rule.id:100220 and data.cti.value:"<ip>"` |

Sauvegarder les exports (CSV du tableau, `journalctl --output json`) dans le dossier d'incident `evidence/<INC>/` avec leur empreinte `sha256sum`.

## 5. Phases

### 5.1 Préparation (avant l'incident)

- Agents Wazuh actifs et groupe `web-lnx` à jour ; règles 100100-100108, 100210/100211 testées (`wazuh/tests/run_logtest.py`, 27/27).
- Mode de démonstration du containment **désactivé** (`sentinelops-contain-mode status`) ; adresses protégées : 10.10.10.1 (poste admin), 10.10.10.10 (SOC), 10.10.10.20, 192.168.80.0/24.
- Accès d'urgence : clé SSH `lab_ed25519` hors dépôt, snapshots `P2-baseline` / `P3-baseline` disponibles.
- Annuaire des rôles ci-dessous renseigné.

| Rôle | Responsabilité | Escalade |
|------|----------------|----------|
| Analyste SOC (N1) | Qualifier l'alerte, ouvrir le dossier, collecter les preuves de base | N2 si critère Haute/Critique |
| Responsable d'incident (N2) | Décider endiguement/éradication, coordonner | Responsable SOC si compte root/SOC concerné |
| Administrateur système | Exécuter verrouillage, suppression, restauration | — |
| Responsable SOC / RSSI | Décision de communication, clôture, REX | Direction (impact données) |

(Projet individuel : les rôles sont tenus par la même personne, mais chaque décision est tracée dans le rapport.)

### 5.2 Identification

1. Ouvrir **SentinelOps | SOC Investigation Console**, plage = 2 h autour de l'alerte, filtrer `data.srcip` et l'utilisateur.
2. Reconstituer la chaîne : essais (5760/5710 ou 100210) → succès (R1/R1b) → création/élévation (R2, R3) → commandes root (`exec_user`).
3. Lire l'enrichissement 100220 : sources (`data.cti.sources`), `data.cti.lab`, contexte, expiration.
4. Qualifier :

| Constat | Décision |
|---------|----------|
| IP inconnue + R1/R1b + R3 ou R4 | **Incident confirmé** → endiguement immédiat |
| IP du poste d'administration (10.10.10.1) | Faux positif probable : vérifier avec l'administrateur, clôturer |
| Création de compte planifiée (ticket) | Faux positif R2/R3 : documenter la référence du changement |
| Échecs sudo isolés d'un admin connu | R4 seule : sensibiliser, surveiller |

Faux positifs connus : maintenance planifiée, mauvaise saisie répétée, scripts d'automatisation utilisant `sudo`.

### 5.3 Endiguement

Ordre d'exécution (du moins au plus intrusif) :

1. **Bloquer la source** : IP lab désignée → containment automatique (mode démo) ; toute autre IP → manuel et temporaire :
   `sudo iptables -I INPUT 1 -s <ip> -m comment --comment "INC-<id>" -j DROP` (ne jamais viser 10.10.10.1/.10/.20 ; vérifier l'accès admin avant/après).
2. **Verrouiller le compte** : `sudo usermod -L <compte>` et `sudo chage -E 0 <compte>`.
3. **Fermer les sessions** : `sudo pkill -KILL -u <compte>`.
4. **Retirer les privilèges** : `sudo gpasswd -d <compte> sudo`.
5. **Préserver** : snapshot VMware sans mémoire avant toute suppression (`vmrun -T ws snapshot <vmx> INC-<id>-pre`).

Critère de sortie : plus de session active du compte, plus de nouvelle alerte R1-R4 pendant 15 min, SSH administrateur fonctionnel.

### 5.4 Éradication

- Supprimer les accès persistants : `~/.ssh/authorized_keys`, tâches `cron`, unités `systemd` créées (alertes FIM 550/554 sur `/etc/systemd/system`, `/etc/cron.d`).
- Supprimer le compte créé : `sudo userdel -r <compte>` ; faire tourner les mots de passe et clés des comptes ayant partagé la même IP ou le même secret.
- Rechercher d'autres comptes touchés : `rule.id:(100100 or 100107 or 100108 or 100101)` sur 24 h.
- Vérifier l'intégrité : `sudo debsums -s` si disponible, ou comparaison avec l'alerte FIM.

### 5.5 Récupération

1. Rétablir les accès légitimes (nouvelle clé, mot de passe fort) et lever les blocages temporaires (`sudo iptables -D …` ou attendre le timeout ; secours : `sentinelops-contain --release-all`).
2. Valider : `sudo sentinelops-contain-mode status`, `sudo iptables -S INPUT | grep -c SENTINELOPS` = 0, `sudo /var/ossec/bin/agent_control -l` (agent *Active*), connexion SSH administrateur OK, aucune alerte R1-R5 nouvelle sur 30 min.
3. Surveillance renforcée 72 h : dashboard B filtré sur l'IP et le compte.

### 5.6 Retour d'expérience

Dans les 5 jours : remplir [docs/IR_REPORT_TEMPLATE.md](../IR_REPORT_TEMPLATE.md) (chronologie, indicateurs MTTD/MTTC/MTTR, efficacité des règles, faux positifs, écarts du playbook). Actions typiques : durcir `sshd` (clé uniquement, `MaxAuthTries`), restreindre `sudo`, ajouter un cas de test `wazuh/tests/correlation-cases.json`. Exemple réel : INC-2026-0001 a révélé que les règles CTI masquaient la corrélation R1 → création de R1b (100107/100108).
