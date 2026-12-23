# SentinelOps

A reproducible mini Security Operations Center built on Wazuh. SentinelOps covers four areas:

- collecting and normalizing Linux endpoint telemetry,
- correlating it with custom MITRE ATT&CK detections,
- matching it automatically against threat intelligence feeds,
- preparing incident response.

Everything runs on a single Windows workstation with VMware.

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.12-005571)
![OpenSearch](https://img.shields.io/badge/OpenSearch-2.19.8-005EB8)
![Ubuntu](https://img.shields.io/badge/Ubuntu_Server-24.04_LTS-E95420?logo=ubuntu&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B_stdlib_only-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-mapped-C41E3A)
![VMware](https://img.shields.io/badge/VMware_Workstation-17.6-607078?logo=vmware&logoColor=white)
![Status](https://img.shields.io/badge/status-P3_validated-2E7D32)

## Overview

Prevention alone does not stop modern intrusions. Defenders also need visibility, detection and a practiced response. SentinelOps is an academic incident management project (engineering cycle, SOC track). It implements that chain end to end in an isolated lab:

1. **Log management.** Authentication, privileged activity, process execution, network connections, web, DNS, file integrity and configuration changes are collected with a low-noise policy. They are parsed into structured JSON before indexing.
2. **SIEM correlation.** Custom Wazuh rules correlate events over time and map them to MITRE ATT&CK.
3. **Threat intelligence.** A scheduled Python pipeline ingests public IoC feeds into Wazuh CDB lists. Matching alerts are enriched with feed context.
4. **Incident response.** Playbooks and an optional reversible containment are planned in P4. They are not implemented yet.

The project favours reproducibility over scale. VM configuration, provisioning, rules, CTI code and tests are all scripted and kept in this repository.

## Architecture

```mermaid
flowchart LR
    subgraph HOST["Windows host - VMware Workstation"]
        ANALYST["Analyst browser / SSH<br/>10.10.10.1"]
    end
    subgraph LAB["VMnet2 host-only 10.10.10.0/24, static IPs, no DHCP"]
        WEB["WEB-LNX01 - Ubuntu 24.04<br/>sshd, sudo, auditd, nginx, dnsmasq, FIM<br/>Wazuh agent"]
        subgraph SOC["SOC-WAZUH - Wazuh 4.14.12 OVA - 10.10.10.10"]
            MGR["Wazuh manager<br/>decoders, rules, CDB lists"]
            IDX["Wazuh indexer"]
            DASH["Wazuh dashboard"]
            CTI["CTI pipeline<br/>systemd timer"]
            ENR["Enrichment integration"]
        end
    end
    FEEDS["Public feeds<br/>IPsum, Feodo Tracker, OTX"]

    WEB -- "events 1514/TCP" --> MGR
    MGR -- "alerts" --> IDX --> DASH
    ANALYST -- "HTTPS" --> DASH
    FEEDS -- "HTTPS via NAT (egress only)" --> CTI
    CTI -- "validated IoC lists" --> MGR
    MGR -- "CTI match alert" --> ENR -- "enrichment event" --> MGR
```

### Event pipeline

```
endpoint source -> Wazuh agent -> manager decoders (fields) -> rules (stock + SentinelOps correlation + CDB lookup)
               -> alert JSON -> Filebeat -> wazuh-alerts-* index -> dashboard / queries
CTI match alert -> integratord -> local metadata lookup -> enrichment alert (type, value, sources, context)
```

| Component | Responsibility |
|-----------|----------------|
| Wazuh agent + auditd (WEB-LNX01) | Collection: journald (sshd, sudo, PAM, dnsmasq), auditd, nginx, FIM realtime on lab and config paths |
| Wazuh manager | Decoding, normalization, correlation, CDB matching, integrations |
| Wazuh indexer / dashboard | Storage (30-day ISM retention) and search / visualization |
| `cti/` | Feed ingestion, validation, expiry, CDB generation, enrichment |
| `infra/` | Host network, VM import, bootstrap, provisioning, validation scripts |

## Detection engineering

The correlation rules live in `wazuh/rules/9110-sentinelops-correlation_rules.xml`. They are kept separate from the CTI rules in `9120-sentinelops-cti_rules.xml`. Details, false-positive analysis and Wazuh 4.14 behaviour notes are in [docs/DETECTIONS.md](docs/DETECTIONS.md).

| ID | Detection | Key | Threshold / window | MITRE ATT&CK |
|----|-----------|-----|--------------------|--------------|
| 100100 | SSH password failures followed by a successful login | source IP | 5 failures, 300 s | T1110.001, T1078 |
| 100101 | Newly created local account authenticates | account | 600 s | T1136.001, T1078.003 |
| 100102 | Account added to a privileged group then runs sudo | account | 900 s | T1098, T1548.003 |
| 100103 | Repeated sudo password failures then success | account | 3 failures, 300 s | T1110.001, T1548.003 |
| 100104 / 100106 | Burst of file modifications / creations in monitored paths | agent | 10 events, 60 s | T1486, T1565.001, T1105 |

## Threat intelligence

`cti/sentinelops_cti.py` is a single standard-library Python script run by a systemd timer every 12 h. The full design is in [docs/CTI.md](docs/CTI.md).

- **Sources:**
  - IPsum (score ≥ 3).
  - abuse.ch Feodo Tracker.
  - AlienVault OTX, for IPs, domains and SHA256. The connector is implemented but needs a free API key.
- **Validation and rejection:** records are checked for format and must be globally routable. Rejections are counted per reason.
- **Deduplication and attribution:** duplicates are removed within and across sources, and each indicator keeps its source attribution.
- **Freshness:**
  - Every source has a TTL computed from the collection time.
  - The last-known-good cache is reused when a feed fails.
  - An `--offline` mode supports demos without Internet.
- **Apply step:**
  - Lists are written atomically.
  - The manager is reloaded only when the lists change, after `wazuh-analysisd -t` passes.
  - Health and agent reconnection are checked afterwards.
  - The previous lists are restored automatically if anything fails.
- **Lab indicators:** a lab IP, a domain under `.invalid` and the hash of a benign file are kept in separate `lab-*` lists. Alerts label them `[LAB indicator]` so the demo is reproducible without touching real malicious infrastructure.
- **Enrichment:** an integratord script adds sources and context (score, malware family, pulse, expiry) to every CTI match. It never contacts the indicator.

## Incident response (planned, P4)

These items are not implemented yet:

- three playbooks covering admin account compromise, malicious payload execution and DNS exfiltration, each with preparation, identification, containment, eradication, recovery and lessons-learned phases;
- executive and operational dashboards;
- optional reversible containment with Wazuh `firewall-drop` and a timeout.

## Repository structure

```
cti/            CTI pipeline, config template, lab indicators, enrichment integration, systemd units, unit tests
wazuh/          decoders, rules, agent group config, deploy script, logtest cases and runner
infra/host/     Windows/VMware automation (network, VM import, deployment steps, SSH helper)
infra/soc-wazuh/  SOC bootstrap and configuration (credential rotation, retention, chrony)
infra/web-lnx01/  endpoint cloud-init seed, provisioning, auditd/nginx/dnsmasq configs
infra/validate/ P2/P3 activity generators and validation scripts
docs/           architecture, requirements traceability, install, logging policy, detections, CTI, roadmap
evidence/       sanitized validation outputs per phase
```

## Prerequisites

- Windows 10/11 x64, 16 GB RAM (about 10 GB free for the lab), 40 GB free disk, VMware Workstation 17.
- Administrator rights once, to create the host-only and NAT networks.
- Internet access for the Wazuh OVA, the Ubuntu cloud image and the feeds.

| VM | vCPU | RAM | Disk (thin) |
|----|------|-----|-------------|
| SOC-WAZUH | 4 | 8 GB | 50 GB (about 18 GB used) |
| WEB-LNX01 | 2 | 1.5 GB | 25 GB (about 2.6 GB used) |

## Deployment

The full guide is in [docs/INSTALL.md](docs/INSTALL.md).

```powershell
# 1. elevated, once: VMnet2 10.10.10.0/24 host-only + VMnet8 NAT, no DHCP
powershell -ExecutionPolicy Bypass -File infra\host\Enable-LabNetwork.ps1
# 2. import the official OVAs (checksums verified beforehand)
powershell -ExecutionPolicy Bypass -File infra\host\New-LabVMs.ps1
# 3. bootstrap, configure, provision, deploy detection + CTI, validate
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1
powershell -ExecutionPolicy Bypass -File infra\host\Deploy-Lab.ps1 -Step ValidateP3
```

Generated credentials and SSH keys are written to `%USERPROFILE%\SentinelOps-lab\secrets` on the host and to `/etc/sentinelops` on the SOC. They are never stored in the repository.

## Validation and verified results

Three kinds of tests are used, and the results below keep them apart:

- **Unit:** offline CTI tests on sanitized fixtures.
- **Synthetic replay:** sanitized event sequences fed to `wazuh-logtest`, one session per case.
- **End-to-end:** activity on WEB-LNX01, checked against the alerts indexed in OpenSearch.

No credential attack is run. The SSH brute-force scenario and the external-feed IP are replayed through journald with `logger`. All other end-to-end steps are genuine, harmless admin actions: a temporary account, a group change, sudo with a known or wrong password, file writes, HTTP and DNS requests.

| Phase | Check | Type | Result |
|-------|-------|------|--------|
| P2 | Wazuh services, dashboard reachable from the host, agent active, default credentials rejected | end-to-end | verified |
| P2 | Each log source indexed (SSH success/failure, sudo, auditd exec/connect, identity/config changes, FIM, nginx, DNS), normalized fields searchable | end-to-end | verified |
| P3 | CTI pipeline: validation, dedup, attribution, expiry, cache fallback, offline mode, idempotency, rollback, enrichment | unit | 13/13 pass |
| P3 | Correlation rules R1–R4: positive, negative and boundary cases, plus CTI matching | synthetic replay (logtest) | 23/23 pass |
| P3 | R1–R5, CTI lab IP/domain/hash, external feed IP, unknown IoCs, enrichment | end-to-end (indexed alerts) | 15/15 pass |

Measured in the final P3 run:

- Event-to-alert latency was 3 ms to 2.1 s.
- Live CTI ingestion took 18–23 s and retrieved 156 132 IPsum records. 20 484 passed the score ≥ 3 threshold, plus 5 Feodo records.
- In total, 20 489 IP indicators were loaded, with 0 rejected and 0 duplicates. OTX was skipped because the key is missing.
- A repeated run with unchanged lists did not restart the manager.

Details are in [evidence/P3/README.md](evidence/P3/README.md).

Raw outputs are in [evidence/](evidence/). They contain lab addresses only and no credentials.

## Security considerations

- The lab network is host-only. Only the SOC has NAT egress, for packages and feeds. The endpoint's NAT interface is disconnected after provisioning.
- All Wazuh default credentials are rotated by script and verified to be rejected: OVA OS user, indexer users and API users. Agent enrollment requires a password. The SOC accepts SSH keys only, with the vendor key removed.
- Secrets are kept outside Git: `/etc/sentinelops` with mode 0600 on the SOC, and a user-only folder on the host. `.gitignore` excludes `.env` files, keys, Wazuh install archives, VM files and course material.
- Feed URLs are restricted to HTTPS, with response size limits and same-host pagination. Indicators are never contacted. The replayed feed IP appears only in a synthetic log line.
- Lab-only test activity runs exclusively against the lab VMs.

## Limitations and roadmap

- No Windows endpoint yet, so registry monitoring (Sysmon) is outstanding.
- Domain and hash feeds need an OTX API key. Without it, only IP feeds are active and domain/hash matching is shown with lab indicators.
- Wazuh 4.14 loads CDB lists at manager start, so a list update restarts the manager. It happens at most every 12 h and only when the lists change.
- Correlations rely on `if_matched_sid` with a single parent rule. Some variants are not covered: invalid-user SSH failures in R1 and `gpasswd` group changes in R3. See [docs/DETECTIONS.md](docs/DETECTIONS.md).
- Roadmap:
  - **P4:** dashboards, three IR playbooks, optional containment.
  - **P5:** end-to-end demo scenario and final validation.

Requirement traceability is in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md). Phase acceptance criteria are in [docs/ROADMAP.md](docs/ROADMAP.md).

## Author

Anasse Harki, ENSA Fès.
