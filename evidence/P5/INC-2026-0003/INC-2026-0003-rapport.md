# Rapport d'incident INC-2026-0003 (exercice, répétition finale P5)

| Champ | Valeur |
|-------|--------|
| Type | Exercice contrôlé en laboratoire (aucun attaquant réel) |
| Date | 2026-12-25, 00:07:13 → 00:11:40 UTC (activité), démonstration complète 00:07:06 → 00:12:14 |
| Lancement | `scripts\demo.ps1 -Step Full` (répétition 2 ; la répétition 1 INC-2026-0002 est conservée dans `evidence/P5/INC-2026-0002/`) |
| Poste | WEB-LNX01 (10.10.10.20), agent 001 ; SOC-WAZUH 10.10.10.10 (manager, indexeur, tableaux de bord) |
| Comptes | `sentinel` (administrateur, connexion SSH rejouée) ; `inc0003` (compte d'exercice créé puis supprimé) |
| Indicateurs | IP 10.10.10.66, domaine `c2-test.sentinelops.invalid`, SHA256 `96055213…0be4` : tous **indicateurs de laboratoire** (`lab=true`, source `lab`) ; aucun indicateur externe impliqué |
| Playbooks | PB01 (compte administrateur compromis), PB02 (suspicion de rançongiciel), PB03 (DNS suspect) |
| Résultat | 21/21 contrôles réussis (`validate.jsonl`) ; état final propre |

## 1. Résumé

Une connexion SSH de `sentinel` depuis l'indicateur de labo 10.10.10.66 suit cinq échecs (lignes de journal **rejouées** avec `logger` : aucune attaque d'identifiants n'est exécutée). Le compte `sentinel` crée ensuite un compte `inc0003`, l'ajoute au groupe sudo, et `inc0003` exécute des commandes sudo dont trois échouent (actions **réelles**). Une requête HTTP depuis 10.10.10.66, une requête DNS vers le domaine de labo et le dépôt d'un fichier au hash de labo déclenchent les correspondances CTI ; 12 fichiers sont créés puis réécrits (simulation de rançongiciel, **réelle** dans `/srv/lab/inc0003`). L'adresse de labo est bloquée temporairement deux fois, l'accès administrateur reste disponible, la collecte forensique est faite avant l'éradication, puis le compte, les fichiers et l'alias sont supprimés.

## 2. Chronologie (UTC, marques du scénario et alertes indexées)

Chronologie complète : `timeline.md` (344 événements liés à l'incident, sur 5 729 alertes de la fenêtre).

| Heure | Étape | Preuve |
|-------|-------|--------|
| 00:07:13.97 | Début ; alias 10.10.10.66 sur `lo` | marque BASELINE-END |
| 00:07:14 | Contrôle négatif, mode démonstration OFF | 100211 (00:07:15.01) puis 100232 `skipped` (00:07:15.71) ; aucune règle |
| 00:07:28 | Mode démonstration ON ; 5 échecs SSH rejoués | 5 × 100210 (00:07:28.08) ; enrichissement 100220 ×5 |
| 00:07:29.68 | **Blocage n° 1** de 10.10.10.66, déclenché par 100210 (SSH) | 100230 `block` ; 100233 `duplicate` ×4 |
| 00:07:33 | Connexion SSH réussie rejouée | R1b 100107 (00:07:34.07, niveau 13, T1110.001 / T1078) |
| 00:07:37 – 00:07:39 | `useradd inc0003`, `su - inc0003`, `usermod -aG sudo` | R2 100101 (00:07:40.08), R3 100102 (00:07:42.10) |
| 00:07:41 – 00:07:50 | sudo par `inc0003`, 3 échecs puis succès | R4 100103 (00:07:50.08, niveau 12) |
| 00:09:29.69 | Levée automatique du blocage n° 1 (120 s) | 100231 `release` |
| 00:09:30.11 | Requête HTTP depuis 10.10.10.66 | 100211 (00:09:31.84) ; **blocage n° 2** 100230 (00:09:32.16) |
| 00:09:37 | DNS `c2-test.sentinelops.invalid` ; charge utile au hash de labo ; 12 créations | 100212 (00:09:38.12), 100213 (00:09:37.22), R5 100106 (00:09:37.29) |
| 00:09:43 | 12 modifications de fichiers | R5 100104 (00:09:43.38) |
| 00:09:44 – 00:10:10 | Collecte forensique PB01 §4 (26 s) | `forensics-web/` (12 extraits + SHA256SUMS) |
| 00:11:32.33 | Levée automatique du blocage n° 2 | 100231 `release` (121,0 s après le blocage) |
| 00:11:39.95 | Éradication et récupération | marque S9-recovery ; état vérifié |

## 3. Investigation (PB01 §4)

| Question | Réponse | Preuve |
|----------|---------|--------|
| Que s'est-il passé ? | Accès SSH depuis une source listée, création d'un compte, élévation sudo, échecs sudo, communication C2 simulée (HTTP + DNS), dépôt d'un fichier connu, écriture massive de fichiers | corrélations R1b, R2, R3, R4, R5 ; `timeline.md` |
| Quand ? | 00:07:13 → 00:09:44 pour l'activité, endiguement jusqu'à 00:11:32 | `timeline.jsonl` |
| Quel poste ? | WEB-LNX01 ; les enrichissements CTI sont produits par le manager (soc-wazuh) | `agent.name` |
| Quel compte ? | `sentinel` (connexion rejouée) puis `inc0003` (uid 1001, groupe sudo) | `01-account.txt`, `07-sudo-journal.txt` |
| Quelle adresse source ? | 10.10.10.66 (SSH rejoué et HTTP). La requête DNS vient de 127.0.0.1 (requête locale vers dnsmasq) | `03-sshd-journal.txt`, `12-web-access.txt` |
| Quelles alertes corrélées soutiennent le soupçon ? | 100107, 100101, 100102, 100103, 100106, 100104 | `validate.jsonl` |
| Quelle CTI ? | ip, domain, sha256 : 3 indicateurs de labo, enrichis (100220, 10 événements) ; 0 correspondance externe pendant l'exercice | `timeline.md` §Réponses, `validate.jsonl` |
| Qu'a fait le compte après l'authentification ? | `su`, sudo (`/usr/bin/id`), échecs `pam_unix(sudo:auth)`, puis activité fichiers sous `/srv/lab/inc0003` ; 188 événements indexés après la connexion | `06-audit-exec-account.txt`, `07-sudo-journal.txt`, `10-files.txt` |
| Persistance ? | Pas de clé SSH, pas de crontab pour `inc0003`, aucun fichier d'unité systemd modifié depuis le début | `08-persistence.txt` |
| Qu'est-ce qui justifie l'endiguement ? | Correspondances CTI 100210/100211 sur un indicateur de labo, mode démonstration actif | `11-containment-log.txt` |
| Comment la récupération a-t-elle été vérifiée ? | Requête HTTP depuis 10.10.10.66 → 200 après levée ; aucune règle, compte, dossier ni alias restant ; mode démonstration OFF | `activity.txt`, `recovery-state.txt` |

Intégrité : `SHA256SUMS.txt` (tous les fichiers du dossier) et `forensics-web/SHA256SUMS` (calculé sur WEB-LNX01 au moment de la collecte).

## 4. Endiguement et récupération

| Mesure | Valeur | Source |
|--------|--------|--------|
| Règle iptables présente après la requête C2 (sondage 2 s) | 2 s | `activity.txt` |
| Alerte de blocage 100230 indexée après la requête | 2 055 ms | `validate.jsonl` |
| Requête depuis 10.10.10.66 pendant le blocage | HTTP 000 (bloquée) | `activity.txt` |
| Nouvelle connexion SSH administrateur pendant le blocage | réussie en 208 ms | `activity.txt` |
| Durée du blocage n° 2 | 121,0 s (délai configuré 120 s) | `validate.jsonl` |
| Service après la levée | HTTP 200 | `activity.txt` |

## 5. Mesures

| Mesure | Valeur |
|--------|--------|
| Latence de détection (10 contrôles de détection) | médiane 907 ms, min −9 ms, max 1 736 ms |
| Latence d'enrichissement (match → 100220) | 0,4 à 0,8 s pour l'IP de labo (00:09:31.84 → 00:09:32.27), 0,13 s pour le hash, 0,56 s pour le domaine (lecture de `timeline.md`) |
| Préparation (`Prepare`) | 2,1 s |
| Scénario jusqu'à S7 | 152,9 s (dont environ 100 s d'attente programmée avant S5) |
| Investigation (collecte + chronologie) | 26,2 s (dont 23 s d'attente d'indexation) |
| Récupération (attente de la levée + éradication) | 89,5 s |
| Démonstration complète | 308 s (5 min 8 s) |
| RAM disponible sur l'hôte | 1 551 à 2 209 Mo pendant la répétition (`evidence/P5/resources-rehearsal.txt`) |

## 6. Limites

- La force brute SSH est un **rejeu** de lignes de journal ; les sessions `last` (wtmp) sont donc vides (`02-sessions-last.txt`).
- Le premier blocage est déclenché par les lignes SSH rejouées (100210), pas par la requête C2 ; il expire juste avant S5 (00:09:29.69 contre 00:09:30.11). L'attente de 135 s du scénario est calibrée pour cela.
- Tous les indicateurs sont des indicateurs de laboratoire ; la correspondance avec un flux externe réel est démontrée séparément (P4.5, `amiprotected.it`).
- Les latences sont mesurées sur un seul run ; les statistiques sur plusieurs runs sont dans `docs/EVALUATION.md`.
- La chronologie finale a été régénérée depuis l'index après la répétition (`-Step Timeline`) : la première version ne lisait qu'une page de 3 000 alertes et manquait la levée finale. `timeline-during-incident.jsonl` est la vue prise pendant l'incident.

## 7. Clôture

Incident d'exercice clos le 2026-12-25 à 00:12 UTC. Aucun reste : mode démonstration OFF, 0 règle de blocage, 0 compte `incNNNN`, alias absent. Retour d'expérience : la collecte forensique doit attendre l'indexation (attente ajoutée) et lire les journaux auditd tournés (`-if` explicite, corrigé après la répétition 1).
