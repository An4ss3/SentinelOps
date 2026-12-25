# Guide d'enregistrement vidéo

**État au 25/12/2026 : aucune vidéo n'a encore été enregistrée.** Ce guide décrit le flux préparé et testé sans capture.

## Outils disponibles sur l'hôte (vérifiés, rien n'a été installé)

| Outil | Présent | Usage |
|-------|---------|-------|
| Outil Capture d'écran (Snipping Tool 11.2610), mode « Enregistrer » | oui | enregistrer **une région** (fenêtre du navigateur ou de la console) |
| Xbox Game Bar (Win + G) | oui | enregistre **une seule fenêtre d'application** (pas le bureau) |
| OBS, ffmpeg | non | non installés (règle : pas d'installation sur l'hôte sans accord) |

Écran de l'hôte : 2560 × 1600. Résolution conseillée : fenêtre du navigateur en **1920 × 1080** (zoom navigateur 100 %), console PowerShell séparée en 1920 × 1080, police 18 à 20 pt. Les captures de `docs/screenshots/` ont été prises à cette résolution.

## Précautions (authentification et vie privée)

- Se connecter au tableau de bord **avant** de lancer l'enregistrement ; ne jamais filmer l'écran de connexion ni le dossier `SentinelOps-lab\secrets`.
- Enregistrer une **région** ou **une fenêtre**, jamais le bureau entier : pas de notifications, pas de messagerie, pas d'onglets personnels (utiliser un profil de navigateur vide).
- Activer « Ne pas déranger » de Windows ; fermer les applications personnelles.
- La sortie de `scripts\demo.ps1` n'affiche aucun mot de passe ; ne pas ouvrir de fichier de `secrets\` ni `wazuh-passwords.txt`.
- Relire la vidéo avant publication : aucune adresse personnelle, aucun nom de fichier personnel, aucune barre d'onglets.

## Séquence d'enregistrement

| Segment | Durée mesurée de l'action | Durée vidéo proposée | Contenu |
|---------|---------------------------|----------------------|---------|
| 1. Contexte | — | 0:30 | Schéma d'architecture (README), Linux et Windows en alternance |
| 2. Prêt | 2 s | 0:20 | `-Step Status` puis `-Step Preflight` |
| 3. Ligne de base | 3 s | 0:20 | `-Step Prepare`, `-Step Baseline`, onglet A |
| 4. Scénario | 153 s | 1:30 (couper l'attente de ~100 s avant S5) | `-Step Scenario`, puis onglet B « Correlation alerts R1-R5 » |
| 5. Endiguement | < 1 s | 0:40 | `-Step Containment`, panneau « Containment actions » |
| 6. Investigation | 26 s | 1:00 | `-Step Investigation`, extrait `timeline.md`, « Enriched indicator details » |
| 7. Récupération et vérification | 90 s + 34 s | 1:00 (couper les attentes) | `-Step Recovery`, `-Step Verify` (21/21), onglet A |
| 8. Windows | 266 s | 1:30 (couper les intervalles de 40 s) | `-Step WindowsEvidence`, onglet B filtré sur `win-srv01`, « Windows registry events » |
| 9. Conclusion | — | 0:30 | `-Step Cleanup`, dossier de preuves |

Total proposé : environ 7 minutes de vidéo montée (format standard) ; une version courte d'environ 5 minutes garde les segments 2, 4, 5, 6, 7 et 8 raccourcis. Les attentes coupées doivent être signalées à l'écran (« attente de 100 s coupée »).

Panneaux importants : onglet A « Security alerts », « High + critical alerts », « Correlation alerts R1-R5 », « Security alerts by platform », « Endpoint monitoring status » ; onglet B « Correlation alerts R1-R5 », « Containment actions », « Enriched indicator details », « Investigation timeline », « Windows registry events ».

## Stratégie de secours

1. Enregistrer la vidéo complète la veille ; la garder hors ligne (clé USB) et sur le portable de présentation.
2. Garder les preuves de la répétition finale ouvertes : `evidence/P5/INC-2026-0003/INC-2026-0003-rapport.md`, `timeline.md`, captures `docs/screenshots/`.
3. En direct, si une étape échoue : `-Step Cleanup`, puis basculer sur la vidéo à l'étape correspondante.
4. Ne pas lancer la séquence Windows en direct si la RAM disponible est inférieure à 1 Go : utiliser le segment enregistré.
