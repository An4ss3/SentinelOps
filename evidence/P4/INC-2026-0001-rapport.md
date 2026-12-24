# Rapport d'incident INC-2026-0001 (exercice)

> Rapport établi à partir des seules observations de l'exercice du 23/12/2026 (run final 7). Fichiers sources :
>
> - `exercise-activity.txt` : actions et horodatages ;
> - `exercise-validate.jsonl` : contrôles et chronologie des alertes indexées ;
> - `exercise-*-counts.json`, `exercise-containment-log.jsonl`, `exercise-recovery-state.txt`.
>
> Classes de preuve : **REPLAY**, **LAB**, **GENUINE**, **LIVE-CTI**. Voir [docs/EXERCISE.md](../../docs/EXERCISE.md).

## 1. Identification

| Champ | Valeur |
|-------|--------|
| Identifiant | INC-2026-0001 |
| Titre | Compromission du compte administrateur `sentinel` depuis une adresse IoC, compte dérobé, C2 et chiffrement simulé |
| Playbooks appliqués | PB01 (principal), PB02, PB03 |
| Sévérité finale | **Critique**. R1b, puis R3 et R4 sur le même compte, puis R5 avec un hash IoC |
| Statut | Clos |
| Fenêtre d'observation (UTC) | 2026-12-23 22:28:28 → 22:33:27 |
| Système | WEB-LNX01 (agent 001), supervisé par SOC-WAZUH |

## 2. Résumé

Depuis l'adresse IoC de laboratoire 10.10.10.66, le compte `sentinel` a subi 5 échecs SSH suivis d'une connexion réussie. Ces lignes SSH sont rejouées. L'attaquant a ensuite créé le compte `inc0001`, l'a ajouté au groupe `sudo` et a exécuté des commandes root. Il a ensuite :

- contacté le serveur web depuis l'adresse C2 ;
- résolu le domaine C2 ;
- déposé une charge dont le hash est connu ;
- créé puis modifié 12 fichiers en rafale.

Chaque étape a été détectée et enrichie. L'adresse a été bloquée automatiquement pendant 120 s, puis débloquée. La remédiation a supprimé le compte, les fichiers et l'alias. Aucun indicateur externe (LIVE-CTI) n'a été concerné.

## 3. Chronologie (UTC, alertes indexées sur SOC-WAZUH)

| Heure | Événement | Règle | Classe |
|-------|-----------|-------|--------|
| 22:28:04 | Comptage de référence | — | — |
| 22:28:28.55 | Contrôle négatif : requête HTTP depuis 10.10.10.66, mode démonstration désactivé | 100211 (CTI) puis 100232 « skipped », 0 règle iptables | LAB |
| 22:28:42.59 | Mode démonstration activé (l'opérateur prépare l'endiguement automatique) | — | — |
| 22:28:43.85 | 5 échecs SSH pour `sentinel` depuis 10.10.10.66, chacun comparé aux listes CTI | 5 × 100210 et 5 enrichissements 100220 | REPLAY + LAB |
| 22:28:45.80 | Premier blocage automatique de 10.10.10.66, déclenché par l'activité SSH IoC | 100230 | LAB |
| 22:28:49.91 | Connexion SSH réussie de `sentinel` après les échecs | **100107 R1b** (niveau 13) | REPLAY + LAB |
| 22:28:52.50 → 54.56 | Création du compte `inc0001`, puis session `su` | 5902, puis **100101 R2** | GENUINE |
| 22:28:57.83 | `usermod -aG sudo inc0001`, puis `sudo id` | 2947, puis **100102 R3** | GENUINE |
| 22:29:05.82 | 3 mots de passe sudo erronés, puis succès | 3 × 5401, puis **100103 R4** | GENUINE |
| 22:30:45.79 | Requête HTTP « C2 » depuis 10.10.10.66, juste après l'expiration du premier blocage | 100211 et 100220 | GENUINE + LAB |
| 22:30:47.88 | Nouveau blocage. Pendant ce blocage, une requête depuis l'IP de labo renvoie 000 et une **nouvelle** connexion SSH depuis l'hôte admin réussit (256 ms). Une seconde action est ignorée et une seule règle reste en place | 100230, 100233 | LAB |
| 22:30:51.47 | Dépôt de `payload.txt` (hash IoC de labo) | **100213** et 100220 (sha256) | LAB |
| 22:30:52.22 | Requête DNS `c2-test.sentinelops.invalid` | **100212** et 100220 (domain) | GENUINE + LAB |
| 22:30:52.56 | 12 fichiers créés en moins d'une seconde | **100106 R5** | GENUINE |
| 22:30:57.68 | Les 12 fichiers modifiés (« chiffrement » simulé) | **100104 R5** | GENUINE |
| 22:32:47.81 | Levée automatique après expiration du délai (122 s mesurées entre blocage et levée) | 100231 | LAB |
| 22:32:49.26 | Mode démonstration désactivé, puis requête de vérification : HTTP 200, l'action est seulement journalisée (100232) | 100211, 100232 | LAB |
| 22:32:54.45 | Remédiation : compte `inc0001` supprimé, `/srv/lab/inc0001` supprimé, alias supprimé | 5903 | GENUINE |
| 22:33:27 | Comptage post-incident et état de l'agent | — | — |

## 4. Indicateurs

| Indicateur | Valeur mesurée | Méthode |
|------------|----------------|---------|
| Délai de détection (action → alerte) | 0,01 à 2,3 s selon l'étape : hash 17 ms, R4 0,84 s, R3 1,14 s, R2 1,30 s, R1b 2,30 s | horodatage de l'alerte − marque de l'action |
| Délai d'endiguement | 3,6 s entre la requête C2 et l'alerte de blocage. Règle iptables constatée en ≤ 2 s | `exercise-validate.jsonl`, `block_latency_s` |
| Durée du blocage | 122 s (délai configuré : 120 s) | journal de l'endiguement |
| Rétablissement | 5 s après la levée : 0 règle, compte, fichiers et alias absents | `exercise-recovery-state.txt` |
| Volumes sur la fenêtre de l'incident | +106 alertes de sécurité (1 212 → 1 318), +28 alertes hautes ou critiques, +10 correspondances CTI, +10 enrichissements (sans double comptage), +11 alertes de corrélation, +5 blocages | `exercise-baseline-counts.json` comparé à `exercise-after-counts.json` |

## 5. Détection et CTI

| Attendu | Observé | Commentaire |
|---------|---------|-------------|
| R1/R1b sur les essais SSH | 100107 R1b | R1 (100100) ne peut pas se déclencher quand la source figure sur une liste d'IoC : c'est ce qui a motivé R1b (voir §8) |
| R2, R3, R4 | oui | R2 se déclenche 6 fois (une par session de `inc0001`), bruit acceptable |
| R5, créations et modifications | oui | |
| Correspondances IP, domaine, sha256 | 100210, 100211, 100212, 100213 | 10 correspondances, toutes enrichies (`data.cti.sources=lab`, `lab=true`) |
| Indicateurs externes | 0 | les 20 489 IP des flux sont restées chargées, sans aucune correspondance pendant l'exercice |

## 6. Actions par phase

| Phase | Actions réalisées | Décision |
|-------|-------------------|----------|
| Identification | Investigation Console, plage de l'incident, filtre `data.srcip:"10.10.10.66" or data.dstuser:inc0001`. Chaîne reconstituée : R1b → R2 → R3 → R4 → CTI → R5 | Incident confirmé : source IoC, compte dérobé élevé, rafale FIM. Critères « Critique » de PB01 et PB02 remplis |
| Endiguement | Blocage automatique de 10.10.10.66 (PB01 §5.3 étape 1), réversible. Accès admin vérifié par une nouvelle connexion SSH | Blocage temporaire suffisant en laboratoire. Pas d'isolation complète PB02 : la rafale était limitée à `/srv/lab` |
| Éradication | Suppression du compte `inc0001` (`userdel -r`), des fichiers `/srv/lab/inc0001` et de la charge | Pas de persistance cron ou systemd observée (aucune alerte FIM sur ces chemins) |
| Récupération | Mode démonstration désactivé, levée automatique constatée, HTTP 200, agent `web-lnx01` actif, contrôles PB01 §5.5 | Rétablissement validé |

## 7. Vérification de la récupération

| Contrôle | Attendu | Observé |
|----------|---------|---------|
| Règles SENTINELOPS-CONTAIN | 0 | 0 |
| Mode démonstration | désactivé | désactivé (`demo_mode: false`) |
| Accès administrateur | opérationnel | nouvelle connexion SSH OK pendant le blocage et après |
| Agent Wazuh 001 | Active | Active |
| Compte, fichiers et alias de test | absents | absents |
| Requête depuis l'IP de labo après la levée | 200 | 200 |

## 8. Retour d'expérience

- **Ce qui a fonctionné.** Toutes les étapes ont été détectées en 2,3 s ou moins et chaque correspondance CTI a été enrichie. Le blocage a respecté les adresses protégées et la règle « une action par indicateur », puis a été levé automatiquement. Le contrôle négatif (mode désactivé, aucun blocage) a été vérifié.
- **Manques constatés pendant les répétitions** (runs 1 à 6, preuves `run*-exercise-*`) :
  1. R1 masquée par les règles CTI quand la source est sur une liste. Correction : règle R1b (100107/100108), définie en dernier pour primer sur R2 (run 1).
  2. analysisd traite les événements en parallèle. Deux événements à 10 ms ou moins d'écart peuvent être corrélés dans le désordre (run 3 : succès SSH évalué avant le 5e échec ; run 4 : R3 manquée avec 11 ms d'écart). Limite documentée et espacement de 2 à 5 s dans le rejeu.
  3. Une requête de vérification faite juste avant l'activation du mode a déclenché un blocage après activation (run 5). Cette requête a été supprimée.
  4. La session SSH de pilotage s'est figée puis interrompue pendant l'exercice (run 6, cause non déterminée côté hôte). Le scénario tourne désormais détaché sur la VM.
- **Actions correctives proposées :**
  - règle de seuil pour l'exfiltration DNS (PB03) ;
  - fichiers leurres dans `/srv/lab` (PB02) ;
  - réduction du bruit R2 (une alerte par compte et par fenêtre) ;
  - restriction du blocage automatique à 100211 uniquement, si l'on veut que la phase SSH reste observable sans blocage.

## 9. Clôture

Critères de clôture PB01 §5.5, PB02 §5.5 et PB03 §5.5 satisfaits. Exercice clos le 2026-12-23 à 22:33 UTC. Responsable : Anasse Harki (rôles N1, N2 et administrateur tenus par la même personne, projet individuel).
