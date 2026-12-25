# SentinelOps

A reproducible mini Security Operations Center built on Wazuh. It collects and normalizes endpoint telemetry, correlates it with custom MITRE ATT&CK detections, matches it against live threat intelligence feeds, and supports incident response with dashboards, playbooks and a reversible containment action. Everything runs on one Windows workstation with VMware.

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.12-005571)
![OpenSearch](https://img.shields.io/badge/OpenSearch-2.19.8-005EB8)
![Ubuntu](https://img.shields.io/badge/Ubuntu_Server-24.04_LTS-E95420?logo=ubuntu&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B_stdlib-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-mapped-C41E3A)
![VMware](https://img.shields.io/badge/VMware_Workstation-17.6-607078?logo=vmware&logoColor=white)
![Windows Server](https://img.shields.io/badge/Windows_Server-2022_Eval_Core-0078D4)
![Status](https://img.shields.io/badge/status-P5_rehearsed-2E7D32)

![Executive Security Overview](docs/screenshots/executive-overview-16x9.png)

## Overview

SentinelOps is an academic engineering project in incident management (engineering cycle, SOC track). It implements four parts in an isolated lab:

1. **Log management:**
   - Linux endpoint: authentication, sudo, auditd process and network activity, nginx, DNS and file integrity, collected with a low-noise policy;
   - Windows endpoint (Server 2022 Core, run alternately with the Linux one): Security channel, Sysmon (process, network, registry) and registry FIM;
   - parsed into structured JSON before indexing.
2. **SIEM correlation:** temporal rules mapped to MITRE ATT&CK.
3. **Threat intelligence:**
   - four live public feeds providing IP addresses, domains and SHA256 hashes;
   - ingested into Wazuh CDB lists;
   - matched automatically, then enriched.
4. **Incident response:**
   - two native dashboards and three French playbooks;
   - a reversible active-response containment;
   - a scripted incident exercise with rapid forensics and a completed report, driven by one demonstration entry point (`scripts/demo.ps1`).

Every step is scripted and kept in this repository: host network, VM import, provisioning, rules, CTI code, dashboards, tests and evaluation.

## Architecture

```mermaid
flowchart LR
    subgraph HOST["Windows host - VMware Workstation"]
        ANALYST["Analyst browser / SSH<br/>10.10.10.1"]
    end
    subgraph LAB["VMnet2 host-only 10.10.10.0/24, static IPs, no DHCP"]
        WEB["WEB-LNX01 - Ubuntu 24.04 - 10.10.10.20<br/>sshd, sudo, auditd, nginx, dnsmasq, FIM<br/>Wazuh agent + containment script"]
        WIN["WIN-SRV01 - Windows Server 2022 Core - 10.10.10.30<br/>Security log, Sysmon, registry FIM<br/>Wazuh agent (powered on instead of WEB-LNX01)"]
        subgraph SOC["SOC-WAZUH - Wazuh 4.14.12 OVA - 10.10.10.10"]
            MGR["Wazuh manager<br/>decoders, rules, CDB lists, active response"]
            IDX["Wazuh indexer"]
            DASH["Wazuh dashboard<br/>2 SentinelOps dashboards"]
            CTI["CTI pipeline<br/>systemd timer, 12 h"]
            ENR["Enrichment integration"]
        end
    end
    FEEDS["Public feeds<br/>IPsum, Feodo Tracker,<br/>Phishing Army, malicious-hash"]

    WEB -- "events 1514/TCP" --> MGR
    WIN -. "events 1514/TCP (alternate endpoint)" .-> MGR
    MGR -- "alerts" --> IDX --> DASH
    ANALYST -- "HTTPS" --> DASH
    FEEDS -- "HTTPS via NAT (SOC egress only)" --> CTI
    CTI -- "validated IoC lists" --> MGR
    MGR -- "CTI match" --> ENR -- "enrichment event" --> MGR
    MGR -. "lab indicator only, 120 s" .-> WEB
```

```
source -> agent -> manager decoders -> rules (stock + correlation + CDB lookup) -> alert JSON -> indexer -> dashboards
CTI match -> integratord -> local metadata lookup -> enrichment alert | lab-IoC match (demo mode) -> active response -> auto-revert
```

| Component | Role |
|-----------|------|
| Wazuh agent + auditd (WEB-LNX01) | journald (sshd, sudo, PAM, dnsmasq), auditd `execve`/`connect`, nginx, realtime FIM on lab and config paths |
| Wazuh agent + Sysmon (WIN-SRV01) | Security/System eventchannels, Sysmon 1/3/12/13/14 (low-noise policy), registry FIM on a lab key and the Run keys ([docs/WINDOWS_MONITORING.md](docs/WINDOWS_MONITORING.md)) |
| `scripts/demo.ps1` | demonstration entry point: status, preflight, scenario, containment, investigation, recovery, verify, cleanup, Windows sequence |
| Wazuh manager / indexer / dashboard | decoding, correlation, CDB matching, active response; 30-day retention; dashboards |
| `cti/` | feed ingestion, validation, deduplication, expiry, cache, atomic apply with rollback, enrichment |
| `infra/` | host network, VM import, bootstrap, provisioning, containment, exercise, validation |

## Detection engineering

Rules are in `wazuh/rules/9125-sentinelops-correlation_rules.xml`. Details and false positives are in [docs/DETECTIONS.md](docs/DETECTIONS.md).

| ID | Detection | Key | Threshold / window | MITRE ATT&CK |
|----|-----------|-----|--------------------|--------------|
| 100100 (R1) | SSH password failures then successful login | source IP | 5 failures, 300 s | T1110.001, T1078 |
| 100107 / 100108 (R1b) | Same, when the source is on the lab or external IoC list | source IP | 5 events, 300 s | T1110.001, T1078 |
| 100101 (R2) | New local account authenticates | account | 600 s | T1136.001, T1078.003 |
| 100102 (R3) | Account added to a privileged group, then sudo | account | 900 s | T1098, T1548.003 |
| 100103 (R4) | Repeated sudo password failures, then success | account | 3 failures, 300 s | T1110.001, T1548.003 |
| 100104 / 100106 (R5) | Burst of file modifications / creations in monitored paths | agent | 10 events, 60 s | T1486, T1565.001 |

Windows rules (`9140-sentinelops-windows_rules.xml`): 100040 process creation and 100041 network connection (visibility, level 3), 100042-100044 Sysmon registry events on the lab key (level 5), 100045 value written under a Run/RunOnce key (level 10, T1547.001). Registry FIM uses the stock rules 594-598 and 750-752.

CTI match rules (100200-100213) and containment records (100230-100234) carry no technique. An indicator hit is context, and only behavioural rules assign techniques ([audit finding A2](docs/TECHNICAL_AUDIT.md)).

## Threat intelligence

`cti/sentinelops_cti.py` uses only the Python standard library and runs every 12 h. It validates, deduplicates and attributes every indicator, applies a TTL from the collection time, and falls back to a last-known-good cache when a feed fails. Lists are applied atomically: the manager restarts only when they change, after `wazuh-analysisd -t` passes, and the previous lists are restored if a check fails. See [docs/CTI.md](docs/CTI.md).

| Source | Type | Accepted (24/12/2026) |
|--------|------|-----------------------|
| IPsum (score ≥ 3) | IP | 20 796 |
| abuse.ch Feodo Tracker | IP | 5 |
| Phishing Army | domain | 148 298 |
| romainmarcoux/malicious-hash (top 50 000 by number of reporting sources) | SHA256 | 50 000 |
| AlienVault OTX | IP, domain, hash | connector ready, needs a free API key |

Laboratory indicators are kept in separate `lab-*` lists and labeled `[LAB indicator]` in alerts, so they are never reported as external intelligence.

## Dashboards, incident response and containment

| SOC Investigation Console | Correlation alerts |
|---------------------------|--------------------|
| ![Investigation](docs/screenshots/investigation-console-full.png) | ![Correlation](docs/screenshots/panel-correlation-table.png) ![Enrichment](docs/screenshots/panel-cti-enrichment.png) |

- **Dashboards.** *Executive Security Overview* and *SOC Investigation Console*, native visualizations generated from code ([docs/DASHBOARDS.md](docs/DASHBOARDS.md)). Telemetry, alerts, CTI matches and enrichment events are counted separately. Incidents are declared in reports and never counted automatically.
- **Playbooks (French).** Each covers six phases with lab-specific queries:
  - [PB01 admin account compromise](docs/playbooks/PB01-compromission-compte-administrateur.md)
  - [PB02 ransomware](docs/playbooks/PB02-suspicion-ransomware.md)
  - [PB03 suspicious DNS](docs/playbooks/PB03-communication-dns-domaine-suspect.md)
- **Reversible containment.** A custom Wazuh active response drops inbound traffic from the designated lab IoC address only. Safeguards:
  - disabled outside demonstration mode;
  - feed rules never authorized;
  - admin, SOC and NAT addresses protected;
  - duplicate actions refused;
  - automatic reversal after 120 s, and every decision logged.
  
  See [docs/CONTAINMENT.md](docs/CONTAINMENT.md).
- **Exercise.** Brute force from an IoC address (replayed log lines), backdoor account, privilege escalation, C2 web and DNS, payload, ransomware-like file burst, then containment, PB01 rapid forensics, recovery and closure. One incident ID per run. Final rehearsal: [INC-2026-0003 report](evidence/P5/INC-2026-0003/INC-2026-0003-rapport.md) (first exercise: [INC-2026-0001](evidence/P4/INC-2026-0001-rapport.md)). Operating guides (French): [DEMO_GUIDE](docs/DEMO_GUIDE.md), [DEMO_CHEATSHEET](docs/DEMO_CHEATSHEET.md), [VIDEO_RECORDING_GUIDE](docs/VIDEO_RECORDING_GUIDE.md), [TROUBLESHOOTING](docs/TROUBLESHOOTING.md).

## Verified results

All metrics are recomputed from raw evidence by `analysis/evaluate.py` ([docs/EVALUATION.md](docs/EVALUATION.md), French). Pass rates show conformance to expected behaviour in the lab. They are **not** detection accuracy, because there is no labeled real-world event population.

| Evidence type | Scope | Result |
|---------------|-------|--------|
| Unit tests | CTI pipeline (validation, dedup, cache, expiry, rollback, plain feeds, enrichment) | 14/14 |
| Synthetic replay (`wazuh-logtest`) | R1-R4, R1b, CTI IP and domain: positive, negative and boundary cases | 30/30 |
| End-to-end, final rehearsal INC-2026-0003 (P5, `demo.ps1 -Step Full`, 308 s) | R1b, R2-R5, CTI IP/domain/hash + enrichment, block and auto-reversal, admin access, PB01 forensics, recovery | 21/21 |
| End-to-end, P4.5 targeted | **live external-feed domain match** (`amiprotected.it`, the publisher's harmless test domain), per-type enrichment, R5 fix | 7/7 |
| Containment safety | mode off, protected addresses, non-designated IP, feed rule refused, duplicates, reversal | 15/15 |
| Dashboard vs index | 6 executive KPIs compared with direct counts, same window | 6/6 identical |
| Dashboard interaction (CDP, P4.6) | table totals, Agent control (Linux and Windows), DQL query, tooltip, bar click-to-filter, platform split | 8/8 |
| Windows registry, live (P4.6 acceptance) | create/modify/delete key and value in a disposable lab key: Sysmon + FIM, normalized searches, negative control, failed logon 4625 | 14/14 |
| Windows registry, live (P5 demonstration sequence) | same checks on another disposable key, without the failed-logon check | 13/13 |
| Windows rules, replay of real events | 100040-100045, 60122 (Run key and rename by labelled replay only) | 10/10 |
| End-to-end, post-review checks (P6, `evidence/P6-check/`) | state-based synchronisation before S5; INC-2026-0004 revealed an empty-file hash race (payload hashed while written), fixed by atomic staging, then INC-2026-0005 | 19/21 (failed), then 21/21 |

- **Detection delay** (action mark on the target to alert emission by the Wazuh manager; Filebeat shipping, index availability and dashboard display are not measured; 6 exercise runs pooled, n = 57): median 0.63 s, P95 1.96 s, max 2.30 s. Negative values are R5 bursts (mark printed after the 12th write, rule fired on the 10th); `analysis/latency_sensitivity.py` shows that the pooled median does not depend on them.
- **Final rehearsal (INC-2026-0003):** detection median 0.91 s (n = 10, max 1.74 s); block rule within 2 s; block 121 s; forensic collection 26 s; full demonstration 5 min 8 s.
- **Containment:** firewall rule present within 2 s in 6/6 runs; block duration 120–122 s (timeout 120 s).
- **Live CTI ingestion:** 1.5–9 s when the lists are unchanged, 16–23 s when they change (includes the manager restart).

![Detection latency](docs/figures/fig1_detection_latency.png)

## Engineering challenges

| Problem | Solution |
|---------|----------|
| The OVA's emulated IDE disk was very slow under VMware on Hyper-V (1–3 MB/s), and the indexer timed out at start | Disk moved to PVSCSI (about 100 MB/s), plus a longer start timeout |
| The OVA first-boot starter reset the indexer heap to 4 GB | Heap reapplied after the starter. SOC memory went from 5.5 to 3.5 GB |
| `if_matched_group` and `same_field` had no effect in Wazuh 4.14 for these chains | `if_matched_sid` chains, plus a usermod sibling decoder that sets `srcuser` |
| CTI rules took precedence over R1 when the attacker IP is on an IoC list | R1b rules, defined last so they take precedence |
| analysisd uses parallel threads, so events about 10 ms apart can be correlated out of order | Documented limit. The replay spaces correlated steps |
| A single enrichment file would not scale to 220 k indicators | Per-type metadata files, excluded from the reload digest |

## Reproduce

Requirements:

- Windows 10/11 with 16 GB RAM, about 50 GB of free disk (plus 12 GB for the optional Windows endpoint) and VMware Workstation 17;
- administrator rights once, for the networks;
- Internet access for the OVAs and the feeds.

```powershell
powershell -ExecutionPolicy Bypass -File infra\host\Enable-LabNetwork.ps1        # elevated, once
powershell -ExecutionPolicy Bypass -File infra\host\New-LabVMs.ps1               # official OVAs, checksums verified beforehand
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1               # bootstrap, configure, provision, validate
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1 -Step DeployDetection
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1 -Step DeployContainment
powershell -ExecutionPolicy Bypass -File infra\host\Import-Dashboards.ps1
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Step Full              # one complete exercise (about 5 min)
python analysis\evaluate.py
```

Windows endpoint (optional, run instead of WEB-LNX01): `infra\win-srv01\New-WinVM.ps1 -Create`, then the steps of [docs/INSTALL.md](docs/INSTALL.md) §6, and `scripts\demo.ps1 -Step WindowsEvidence`.

The step-by-step guide is in [docs/INSTALL.md](docs/INSTALL.md). Generated credentials and keys stay in `%USERPROFILE%\SentinelOps-lab\secrets` on the host and in `/etc/sentinelops` (mode 0700) on the SOC. They are never committed.

## Limitations and remaining work

- **Windows endpoint:** run alternately with WEB-LNX01 (host RAM). Windows Server 2022 **evaluation**, activated, valid until 2027-06-23. The Run-key detection (100045) is validated by labelled replay only: the lab never writes to autostart keys. Guest management operations create level-3 logon events.
- **CTI matching:**
  - an external hash match is shown only by unit and replay tests, because no harmless file is in the feed;
  - an external IP match is shown only with a replayed log line;
  - domains are matched exactly, without sub-domains.
- **Correlation:** `gpasswd` group changes and invalid-user SSH failures are not correlated. Events closer than about 10 ms can be missed.
- **Lab only:** single-node indexer (yellow status), one target at a time, SSH brute force replayed rather than executed, laboratory indicators in the exercise.
- **Remaining work:** the defense itself (live run or recorded video; no video has been recorded yet). The academic report is kept outside this repository.

Audit results and residual risks: [docs/TECHNICAL_AUDIT.md](docs/TECHNICAL_AUDIT.md). Requirements traceability: [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md).

## Repository structure

```
analysis/       evaluation script (metrics + figures)       dashboards/   exported saved objects (NDJSON)
cti/            CTI pipeline, config template, lab IoCs,     docs/         architecture, detections, CTI, dashboards,
                integration, systemd units, unit tests                     containment, exercise, playbooks, audit, evaluation
infra/          host, soc-wazuh, web-lnx01, win-srv01,       evidence/     sanitized raw outputs per phase + metrics/
                containment, exercise, forensics, demo,      wazuh/        decoders, rules, agent config, deploy, tests
                dashboards, validate                         scripts/      demo.ps1 (demonstration entry point)
```

## Author

Anasse Harki, ENSA Fès. Academic engineering project, 2026.
