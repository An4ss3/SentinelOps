# Rapport d'incident — modèle

> Copier ce fichier vers `evidence/<ID>/rapport.md`. Ne renseigner que des faits observés (alertes, journaux, sorties de commandes). Distinguer systématiquement : **REPLAY** (traces rejouées), **LAB** (indicateurs de laboratoire), **GENUINE** (actions locales réelles), **LIVE-CTI** (renseignement externe en production).

## 1. Identification

| Champ | Valeur |
|-------|--------|
| Identifiant | INC-AAAA-NNNN |
| Titre | |
| Playbook(s) appliqué(s) | PB01 / PB02 / PB03 |
| Sévérité finale | Critique / Haute / Moyenne / Basse |
| Statut | Ouvert / Contenu / Éradiqué / Clos |
| Responsable d'incident | |
| Fenêtre d'observation (UTC) | début → fin |

## 2. Résumé (5 lignes maximum)

Ce qui s'est passé, systèmes touchés, impact, état final.

## 3. Chronologie (UTC)

| Heure | Événement | Règle / source | Classe | Preuve |
|-------|-----------|----------------|--------|--------|
| | | | | |

## 4. Indicateurs

| Indicateur | Valeur | Méthode de calcul |
|------------|--------|-------------------|
| Délai de détection (événement → alerte) | | horodatage de l'action − horodatage de l'alerte |
| Délai d'endiguement (alerte → blocage) | | |
| Délai de rétablissement | | |
| Alertes corrélées / correspondances CTI / enrichissements | | Dashboard B |

## 5. Détection et CTI

| Règle | Déclenchée | Attendue | Commentaire |
|-------|------------|----------|-------------|
| | | | |

Enrichissement CTI : type, valeur, source, étiquette lab, contexte. Faux positifs et lacunes constatés.

## 6. Actions par phase du playbook

| Phase | Actions réalisées | Décision et justification | Écart par rapport au playbook |
|-------|-------------------|---------------------------|-------------------------------|
| Identification | | | |
| Endiguement | | | |
| Éradication | | | |
| Récupération | | | |

## 7. Vérification de la récupération

| Contrôle | Résultat attendu | Résultat observé |
|----------|------------------|------------------|
| Règles de blocage supprimées | 0 | |
| Accès administrateur | opérationnel | |
| Agent Wazuh | Active | |
| Compte / fichiers / alias de test | supprimés | |

## 8. Retour d'expérience

Ce qui a bien fonctionné · Ce qui a échoué ou manqué · Actions correctives (propriétaire, échéance) · Cas de test à ajouter.

## 9. Clôture

Critères de clôture satisfaits : oui / non. Date, signataire.
