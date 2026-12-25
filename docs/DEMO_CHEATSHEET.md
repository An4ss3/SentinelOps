# Aide-mémoire démonstration (1 page)

**Avant :** SOC-WAZUH puis WEB-LNX01 allumées, WIN-SRV01 éteinte. Navigateur connecté à `https://10.10.10.10` (A = executive-overview, B = investigation-console, « Last 15 minutes »). Mot de passe jamais affiché.

`$d = 'powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step'` (taper la commande complète à chaque fois)

| Ordre | Étape | Mesuré | Montrer | Phrase clé |
|-------|-------|--------|---------|------------|
| 0 | `Status`, `Preflight` | 2 s | console | « 13 vérifications, environnement prêt » |
| 1 | `Prepare` | 2 s | console | « identifiant d'incident unique, preuves séparées » |
| 2 | `Baseline` | 1 s | A | « télémétrie ≠ alerte, pas de double comptage » |
| 3 | `Scenario` | 153 s | console → B | « REJEU / LABO / RÉEL : aucun outil offensif » |
| 4 | `Containment` | < 1 s | B : Containment actions | « blocage de l'indicateur de labo seulement, admin préservé » |
| 5 | `Investigation` | 26 s | console, B : Enriched indicator details | « PB01 §4 : qui, quoi, quand, d'où, preuves hachées » |
| 6 | `Recovery` | 90 s | console | « levée automatique à 120 s, service vérifié » |
| 7 | `Verify` | 34 s | console, A | « 21 contrôles, latence médiane < 1 s » |
| 8 | `Cleanup` | 1 s | console | « rejouable, état propre » |

**Raccourci :** `-Step Full` = étapes 0 à 8 enchaînées (mesuré : 5 min 8 s).

**Windows (vidéo de préférence) :** arrêter WEB, démarrer WIN, `-Step WindowsEvidence` (4 min 26 s) ; B : Agent = win-srv01, « Windows registry events ».

**Chiffres à citer (répétition finale INC-2026-0003) :** 21/21 contrôles ; détection médiane 907 ms (max 1 736 ms, n = 10) ; règle de blocage en 2 s ; alerte 100230 à 2,1 s ; blocage 121 s ; collecte forensique 26 s ; Windows 13/13.

**Si ça casse :** `-Step Status` → `-Step Cleanup` → relancer ; sinon montrer `evidence\P5\INC-2026-0003\` ou la vidéo de secours. Détails : `docs/TROUBLESHOOTING.md`.

**Après :** `-Step Cleanup`, arrêter WEB/WIN puis SOC.
