# PB03 — Communication DNS avec un domaine suspect

**Version** 1.0 · **Périmètre** résolutions DNS de WEB-LNX01 (dnsmasq local, journald) · **Exercice de référence** INC-2026-0001, phase S6

## 1. Objet et périmètre

Traiter une requête DNS vers un domaine présent dans les listes d'IoC (commande et contrôle, hébergement de charge) ou un usage DNS anormal (sous-domaines très longs ou très nombreux, signe d'exfiltration). Limite connue : dnsmasq journalise la requête avec l'adresse `127.0.0.1` (résolveur local) ; le processus d'origine doit être retrouvé avec auditd.

## 2. Sévérité et critères d'activation

| Niveau | Critère | Délai |
|--------|---------|-------|
| **Haute** | Correspondance CTI domaine (100202 flux, 100212 lab) **et** connexion réseau sortante correspondante (100013) ou autre alerte sur le même hôte | 15 min |
| **Moyenne** | Correspondance CTI domaine seule | 1 h |
| **Basse** | Domaine nouveau sans réputation (revue manuelle) | 24 h |

## 3. Règles SentinelOps et ATT&CK

| Règle | Détection | ATT&CK |
|-------|-----------|--------|
| 100202 / 100212 | Requête DNS (`data.dns.query`) présente dans `ioc-domain` / `lab-domain` | T1071.004 |
| 100020 | Requête DNS collectée (télémétrie, niveau 3) | T1071.004 |
| 100013 | Connexion sortante d'une session utilisateur (auditd `net_connect`) | — |
| 100220 | Enrichissement : source, contexte, expiration, étiquette lab | — |

Exfiltration DNS (T1048.003) : aucune règle dédiée en P3-P4 ; utiliser la requête de seuil du §4 et traiter comme limite documentée.

## 4. Preuves à collecter

| Preuve | Source | Requête / commande |
|--------|--------|--------------------|
| Correspondances CTI | Dashboard B « CTI matches » et « Enriched indicator details » | `rule.id:(100202 or 100212)` |
| Historique du domaine | OpenSearch | `data.dns.query:"<domaine>"` sur 7 jours |
| Volume anormal (exfiltration) | Dashboard B, panneau DNS | `rule.id:100020 and data.dns.query:*.<domaine-parent>` ; longueur > 50 car. : `sudo journalctl -t dnsmasq --since "-1h" \| awk '{ if (length($NF) > 50) print }'` |
| Processus émetteur | auditd | `sudo ausearch -k net_connect -ts recent -i`, `sudo ss -tupan`, `sudo lsof -i -n` |
| Réponses obtenues | dnsmasq | `sudo journalctl -t dnsmasq --since "-1h" \| grep <domaine>` |

Ne jamais résoudre ni contacter le domaine depuis un poste de travail : analyser les journaux, pas la cible. En laboratoire le domaine `.invalid` ne se résout pas.

## 5. Phases

### 5.1 Préparation

- Journalisation DNS active (dnsmasq `log-queries`, stub systemd-resolved → 127.0.0.1) et décodeur `sentinelops-dnsmasq` ; listes `ioc-domain` alimentées par `cti/` (clé OTX requise pour les flux externes ; sinon `lab-domain`).
- Mode « sinkhole » préparé : fichier `/etc/dnsmasq.d/sentinelops-sinkhole.conf` créé uniquement pendant un incident.
- Rôles et escalade : voir [PB01 §5.1](PB01-compromission-compte-administrateur.md).

### 5.2 Identification

1. Ouvrir l'alerte 100202/100212 puis l'enrichissement 100220 : type `domain`, source (`data.cti.sources`), contexte, étiquette `lab`.
2. Déterminer **qui** a émis la requête : ausearch/ss sur l'heure exacte ; relever compte, binaire (`data.audit.exe`), ligne de commande.
3. Chercher d'autres requêtes vers le même domaine ou sa zone parente, et d'autres hôtes.

| Constat | Décision |
|---------|----------|
| Processus inconnu + domaine C2 connu | **Incident confirmé** → endiguement |
| Outil d'administration ou navigateur ouvert par un humain (test, recherche) | Faux positif à documenter ; ne pas bloquer |
| Domaine expiré dans le flux (`expires` dépassé) | Faux positif lié à la fraîcheur du flux : vérifier la date de collecte |
| Listes en retard / indicateur retiré | Revalider l'indicateur à la source avant d'agir |

### 5.3 Endiguement

1. **Sinkhole DNS local** (réversible) :
   ```bash
   echo 'address=/<domaine>/0.0.0.0' | sudo tee /etc/dnsmasq.d/sentinelops-sinkhole.conf
   sudo systemctl restart dnsmasq && dig +short @127.0.0.1 <domaine>      # attendu : 0.0.0.0
   ```
2. **Bloquer l'IP de destination** si connue : `sudo iptables -I OUTPUT 1 -d <ip> -m comment --comment "INC-<id>" -j DROP` (vérifier qu'elle n'appartient pas à 192.168.80.0/24 ni au SOC).
3. **Geler le processus** émetteur (`kill -STOP`), conserver sa mémoire et ses fichiers (`/proc/<pid>/exe`, `sha256sum`).
4. Si le processus est lié à un compte compromis : exécuter [PB01 §5.3](PB01-compromission-compte-administrateur.md).

Critère de sortie : plus de requête vers le domaine (sinkhole = 0.0.0.0), aucune connexion sortante associée.

### 5.4 Éradication

- Supprimer le binaire/script, ses persistances (cron, systemd, `.bashrc`, `authorized_keys`), et le compte ou la clé utilisés.
- Rechercher le même hash et le même domaine sur les autres agents ; ajouter l'indicateur validé à `cti/lab/lab-indicators.json` (lab) ou signaler à la source (flux).
- Nettoyer le sinkhole seulement après vérification de l'absence de nouvelle requête sur 24 h.

### 5.5 Récupération

1. Retirer le sinkhole : `sudo rm /etc/dnsmasq.d/sentinelops-sinkhole.conf && sudo systemctl restart dnsmasq`.
2. Valider : DNS normal (`dig +short @127.0.0.1 example.org` répond), absence de 100202/100212 pendant 24 h, agent *Active*, services web (`curl` 200).
3. Conserver 7 jours un tableau de bord filtré sur le domaine et la zone parente.

### 5.6 Retour d'expérience

Rapport [docs/IR_REPORT_TEMPLATE.md](../IR_REPORT_TEMPLATE.md) : source de l'indicateur (flux ou lab), délai entre première requête et alerte (1 s en exercice), qualité de l'enrichissement, détection d'exfiltration manquante. Améliorations : règle de seuil sur la longueur/volume des sous-domaines, enrichissement de la source de requête (journaliser le client réel), ajout d'un second résolveur de référence.
