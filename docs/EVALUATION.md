# Évaluation (P4.5)

Tous les chiffres de ce document sont recalculés à partir des fichiers bruts d'`evidence/` par `analysis/evaluate.py` (Python 3, numpy, matplotlib : `pip install -r analysis/requirements.txt`, puis `python analysis/evaluate.py`). Le script écrit :

- les métriques assainies dans `evidence/metrics/` (JSON et CSV) ;
- les figures dans `docs/figures/` (PNG et SVG).

## Règles de calcul

- Pour chaque population, on donne n, min, max, moyenne et médiane.
- L'écart-type (échantillon) n'est donné que si n ≥ 2, et le P95 (interpolation linéaire numpy) que si n ≥ 20.
- **Aucune exactitude, précision, rappel ou F1 n'est calculé.** Il n'existe pas de population d'événements étiquetée (vrais et faux positifs sur trafic réel). Un taux de réussite de tests mesure la conformité au comportement attendu, pas la performance de détection en conditions réelles.
- Les suites P3 et P4.5 se recouvrent : la suite P4.5 contient les 23 cas P3. Elles ne sont jamais additionnées.

| Type de preuve | Signification | Fichiers |
|----------------|---------------|----------|
| Test unitaire | code CTI exécuté hors ligne sur des fixtures assainies | `cti/tests/` |
| Rejeu synthétique | lignes de journal assainies injectées dans `wazuh-logtest` (une session par cas) | `evidence/P3/logtest-*.jsonl`, `evidence/P4.5/logtest-p45.jsonl` |
| Événement de laboratoire réel | action locale réelle sur WEB-LNX01, alerte lue dans l'index | `evidence/P3/e2e-*`, `evidence/P4/*exercise-*`, `evidence/P4.5/targeted-*` |
| Rejeu via journald | ligne syslog synthétique (`logger`) transportée par la vraie chaîne agent → manager → index (brute force SSH, IP de flux) | idem, classe REPLAY |
| Flux CTI externe réel | indicateurs publics téléchargés (IPsum, Feodo, Phishing Army, malicious-hash) | `evidence/P4.5/cti-*` |
| Indicateur de laboratoire | valeurs fixes de `cti/lab/lab-indicators.json`, étiquetées `[LAB indicator]` | — |

## 1. Couverture des tests de corrélation (rejeu synthétique)

| Suite | Cas | Positifs | Négatifs | Limites (seuil / regroupement / précédence) | Réussis |
|-------|-----|----------|----------|---------------------------------------------|---------|
| P3 finale | 23 | 9 | 7 | 7 | 23 |
| P4.5 régression (sur-ensemble de P3, + R1b + domaine externe) | 30 | 12 | 8 | 10 | 30 |

- Les limites **temporelles** ne peuvent pas être testées en rejeu : logtest horodate les événements à l'instant du rejeu. Elles sont testées de bout en bout. En P3, R5 a été vérifiée sur 10 fichiers écrits en 63 s pour une fenêtre de 60 s : aucune alerte.
- R5 (FIM) n'est pas rejouable dans logtest. Elle est validée uniquement de bout en bout, 7/7 fois : P3 et runs P4 1–5 et 7.

*Figure 2 : `docs/figures/fig2_correlation_tests.png`. Nombre de cas rejoués par règle et par type (positif, négatif, limite) dans la suite de régression P4.5 ; aucun échec.*

## 2. Délai de détection côté manager (événements de laboratoire)

Définition : délai observé entre la marque temporelle de l'action (`MARK`, écrite sur WEB-LNX01 juste après la fin de la commande) et l'émission de l'alerte par le Wazuh Manager (champ `timestamp` fixé par analysisd sur SOC-WAZUH). L'alerte est retrouvée dans l'index après coup : la transmission Filebeat, la disponibilité dans l'index et l'affichage dans le tableau de bord ne font **pas** partie du délai mesuré.

- WEB-LNX01 est synchronisé sur le SOC (systemd-timesyncd, serveur chrony). Le décalage pendant les exercices n'a pas été mesuré ; un relevé postérieur (25/12, 11:26 UTC) indique −0,34 ms et une gigue de 1,25 ms (`evidence/P6-check/clock-sync-web-lnx01-20261225.txt`). Les écarts de quelques millisecondes ne sont pas interprétés.
- Une valeur négative signifie que l'alerte est antérieure à la fin d'une action en rafale : R5 se déclenche au 10e fichier, la marque est imprimée après le 12e. Les 9 valeurs négatives P4 sont toutes des étapes R5. `analysis/latency_sensitivity.py` borne le délai mesuré depuis la 10e écriture : la médiane regroupée reste 631 ms sur tout l'intervalle et la moyenne augmente au plus de 28 ms (`evidence/metrics/latency_sensitivity.json`).

| Population | n | min | médiane | moyenne | écart-type | max | P95 |
|------------|---|-----|---------|---------|------------|-----|-----|
| P3, run e2e final, contrôles positifs | 10 | 3 ms | 838 ms | 944 ms | 785 ms | 2 120 ms | — |
| P4, run final 7, contrôles de détection | 10 | −11 ms | 1 065 ms | 1 009 ms | 682 ms | 2 303 ms | — |
| P4, runs 1–5 et 7 regroupés (mesures répétées, scripts légèrement différents d'un run à l'autre) | 57 | −24 ms | 631 ms | 762 ms | 715 ms | 2 303 ms | 1 963 ms |

Par scénario (runs P4 regroupés, contrôles réussis uniquement) :

| Scénario | n | médiane | min – max |
|----------|---|---------|-----------|
| S7 CTI hash (lab, FIM) | 6 | 11 ms | 10 – 18 ms |
| S7 R5 modifications | 6 | −10 ms | −14 – 256 ms |
| S7 R5 créations | 6 | −11 ms | −24 – 986 ms |
| S5 CTI IP (lab, nginx) | 6 | 297 ms | 39 – 1 528 ms |
| S2 R2 | 6 | 852 ms | 33 – 2 218 ms |
| S3 R3 | 5 | 1 018 ms | 400 – 2 178 ms |
| S1 R1b (rejeu SSH) | 4 | 1 049 ms | 128 – 2 303 ms |
| S6 CTI domaine (lab, dnsmasq) | 6 | 1 255 ms | 631 – 1 450 ms |
| NC CTI IP (contrôle négatif) | 6 | 1 410 ms | 234 – 1 909 ms |
| S4 R4 | 6 | 1 566 ms | 840 – 1 677 ms |

Échecs exclus des distributions et expliqués en §5 :

- run 1, S1 : R2 a pris l'événement à la place de R1b ;
- run 3, S1 : ordre d'évaluation inversé ;
- run 4, S3 : écart de 11 ms entre les deux événements.

Les sources passant par journald (sshd, sudo, dnsmasq) ont une latence plus élevée et plus dispersée (0,6–2,3 s) que FIM en temps réel (≈ 10 ms). Cela correspond à la lecture par lots du journal par l'agent. Ce constat vaut pour cet environnement, pas en général.

*Figure 1 : `docs/figures/fig1_detection_latency.png`. Délai entre la marque de l'action et l'émission de l'alerte par le manager, par scénario de l'exercice INC-2026-0001 ; points : répétitions P4, trait : médiane, losange : run final.*

## 3. Endiguement et rétablissement (runs P4 1–5 et 7, n = 6)

| Mesure | n | résultat |
|--------|---|----------|
| Règle iptables présente après la requête C2 (sondage toutes les 2 s) | 6 | ≤ 2 s dans les 6 runs |
| Décision de blocage dans le journal moins la requête (résolution 1 s) | 6 | médiane −0,15 s, de −0,5 à 1,4 s, donc à moins d'une seconde |
| Alerte de blocage 100230 indexée après la requête | 6 | médiane 2,24 s, de 0,26 à 3,62 s |
| Requête depuis l'IP de labo pendant le blocage | 6 | HTTP 000 dans 6/6 runs |
| Durée du blocage (délai configuré : 120 s) | 6 | 120 – 122 s, moyenne 121,0 s, écart-type 0,63 s |
| Service rétabli après la levée (HTTP 200) | 6 | 6/6 |
| Nouvelle connexion SSH admin pendant le blocage | 1 (run 7) | 256 ms |

## 4. Ingestion CTI (flux réels, 15 exécutions enregistrées)

| Mode d'exécution | n | médiane | min – max |
|------------------|---|---------|-----------|
| Listes inchangées, pas de redémarrage | 6 | 1,86 s | 1,51 – 8,81 s |
| Amorçage sans application (`install.sh`) | 4 | 1,69 s | 1,40 – 9,19 s |
| Listes modifiées puis redémarrage du manager | 3 | 17,95 s | 16,41 – 22,90 s (redémarrage seul : 13,3 – 19,2 s) |
| Repli sur le cache (sortie Internet coupée, test réel du 24/12) | 1 | 30,92 s | 3 tentatives × 2 sources |
| Première exécution sans sortie Internet ni cache | 1 | 30,10 s | listes vides, rc = 0 |

Les exécutions à 4 sources (8,8–9,2 s) sont plus longues qu'à 2 sources (1,4–1,9 s) : le volume passe d'environ 20 000 à 223 539 indicateurs.

Dernière exécution par source (24/12/2026 16:32 UTC) :

| Source | type | récupérés | filtrés (seuil ou rang) | rejetés | doublons | acceptés |
|--------|------|-----------|-------------------------|---------|----------|----------|
| IPsum (score ≥ 3) | IP | 154 426 | 133 630 | 0 | 0 | 20 796 |
| Feodo Tracker | IP | 5 | 0 | 0 | 0 | 5 |
| Phishing Army | domaine | 148 298 | 0 | 0 | 0 | 148 298 |
| malicious-hash (rang ≤ 50 000) | SHA256 | 131 072 | 81 072 | 0 | 0 | 50 000 |
| AlienVault OTX | IP, domaine, hash | — | — | — | — | ignoré : pas de clé API |

L'état total compte 25 241 IP, et pas 20 801 : les IP vues la veille restent valides jusqu'à expiration de leur TTL de 48 h. Le recouvrement entre sources est de 0.

*Figure 3 : `docs/figures/fig3_cti_ingestion.png`. Gauche : indicateurs récupérés, filtrés, rejetés et acceptés par source lors de la dernière ingestion (échelle logarithmique). Droite : durée de chaque exécution selon son mode.*

## 5. Enrichissement, précédence et interférences (constats propres à cet environnement)

- **Enrichissement :**
  - run final 7 : 10 correspondances CTI sur 10 enrichies (IP, domaine, sha256) ;
  - P4.5 : 4/4, dont la **correspondance de flux externe réelle** `amiprotected.it` → source `phishingarmy` (domaine de test inoffensif publié dans le flux ; WEB-LNX01 n'a pas de sortie Internet) ;
  - aucun double comptage : les événements 100220 n'appartiennent jamais au groupe `cti_match`.
- **R1 et R1b :**
  - si la source figure sur une liste d'IoC, la règle CTI (enfant de chaque règle sshd) prend chaque échec et R1 ne compte jamais ;
  - R1b (100107/100108) compte les correspondances CTI SSH puis le succès ;
  - définie avant R2, elle perdait l'événement de succès (run 1) ; définie en dernier, elle l'emporte (test `R1b-precedence-over-R2`).
- **R3 et R4 :** quand les deux règles correspondent, le niveau le plus élevé l'emporte, et un R3 encore dans sa fenêtre `ignore` masquait R4. R4 est donc au niveau 12 et R3 au niveau 11 (test `R4-precedence-after-R3-context`).
- **R5 :**
  - la FIM temps réel produit une alerte par fichier ;
  - la rafale est détectée au 10e événement, avant la fin de l'action, d'où les latences négatives ;
  - un défaut du script (glob non développé dans un répertoire réservé à root) avait fait échouer un test P3. Ce défaut venait du banc de test, pas de la règle.
- **Événements très rapprochés :** analysisd traite les événements en parallèle. Les corrélations `if_matched_sid` ont été manquées pour des événements espacés d'environ 10 ms ou moins :
  - run 3 : succès SSH évalué avant le 5e échec ;
  - run 4 : `sudo` 11 ms après `usermod`.
  Ces cas sont conservés comme échecs dans les preuves et ne sont pas corrigés par la règle. C'est une limite de l'environnement (Wazuh 4.14.12, 4 vCPU).

## 6. Cohérence du tableau de bord

Les 6 indicateurs du tableau de bord exécutif, affichés dans un navigateur sans interface, sont identiques aux comptages directs dans l'index sur la même fenêtre absolue (22/12 00:00 → 23/12 21:04 UTC) :

| Indicateur | affiché | requête directe |
|------------|---------|-----------------|
| Télémétrie | 12 672 | 12 672 |
| Alertes de sécurité | 809 | 809 |
| Alertes hautes et critiques | 124 | 124 |
| Correspondances CTI | 33 | 33 |
| Alertes de corrélation | 52 | 52 |
| Endpoints actifs | 1 | 1 |

La mesure est reproductible avec `evidence/metrics/dashboard_consistency.json`. Tests d'interaction automatisés (`evidence/P4.5/ui/ui-interaction-results.json`) :

- 5 tests sur 6 réussis : totaux des tableaux, filtre « Agent », requête DQL et infobulle, chacun comparé au comptage direct ;
- l'ajout d'un filtre par clic sur une barre n'est pas confirmé et reste à vérifier manuellement.

## 7. Ressources

Mémoire mesurée dans les invités avec `free -m` :

| Point de mesure | SOC-WAZUH utilisée / totale | WEB-LNX01 utilisée / totale |
|-----------------|-----------------------------|-----------------------------|
| P2 (22/12) | 5 340 / 7 944 Mo | — |
| P4 (23/12) | 5 629 / 7 944 Mo | 421 / 1 463 Mo |
| P4.5, avant correctif heap | 5 489 / 7 944 Mo | 404 / 1 463 Mo |
| P4.5, après heap 2 Go | **3 484** / 7 944 Mo | — |

Mesures complémentaires :

- Mémoire disponible sur l'hôte : 496 Mo (P4) et 226 Mo (P4.5), avec des applications de bureau ouvertes.
- Disque du SOC : 6,4 / 50 Go.
- État CTI : 70 Mo ; listes : 52 Mo.

*Figure 5 : `docs/figures/fig5_resources.png`. Mémoire utilisée par chaque VM aux points de mesure (vue invité) ; la dernière barre SOC montre l'effet du retour à un heap de 2 Go.*

## 8. Gravité des alertes et chronologie

- **Population :** 1 318 alertes de sécurité (niveau ≥ 5, enrichissements exclus) indexées du 22/12 00:00 au 23/12 22:33 UTC. Elles sont dominées par l'activité de test et ne représentent pas un trafic de production.
- **Répartition :** moyenne 1 048 (79,5 %), haute 244 (18,5 %), critique 26 (2,0 %).
- **Autres volumes sur la même période :** 23 447 événements de télémétrie et 90 correspondances CTI.

*Figure 6 : `docs/figures/fig6_severity.png`. Répartition des alertes de sécurité par niveau de sévérité sur la période de laboratoire.*

*Figure 4 : `docs/figures/fig4_incident_timeline.png`. Chronologie du run final de l'exercice INC-2026-0001 : actions, corrélations, correspondances CTI, enrichissements et décisions d'endiguement ; zones orangées : blocage actif.*
