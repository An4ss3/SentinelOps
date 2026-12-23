# Requirements traceability

Source: `Projet_final_IM_SOC (1).pdf` (authoritative). Items prefixed "ex:" in the PDF are suggestions, not requirements.

Status legend: `Planned` → `Implemented` (code/config exists) → `Executed` (run in the lab) → `Verified` (evidence stored in `evidence/`).

## Mandatory requirements

| ID | Requirement (PDF section) | Design coverage | Phase | Status |
|----|---------------------------|-----------------|-------|--------|
| R01 | Virtualized environment with target and defense infrastructure (§3) | VMware Workstation, SOC-WAZUH + WEB-LNX01 on isolated VMnet2 (WIN-SRV01 deferred) | P2 | Verified (evidence/P2) |
| R02 | Collect and normalize heterogeneous logs (§2a) | auth.log, auditd, nginx access/error, dnsmasq DNS, FIM (Windows Security/Sysmon deferred) | P2 | Verified (evidence/P2) |
| R03 | Collection agents on target machines (Axe 1) | Wazuh agent 4.14.12 + auditd (Linux); Sysmon on Windows deferred | P2 | Verified (evidence/P2) |
| R04 | Logging policy: low noise, captures authentication, process creation, network connections, registry modifications (Axe 1) | `docs/LOGGING_POLICY.md`, auditd rules, group `agent.conf`; registry part pending Windows | P2 | Verified for Linux; registry pending Windows |
| R05 | Parsing and normalization (ECS, CEF or JSON) before indexing (Axe 1) | Wazuh decoders → structured JSON alerts indexed in `wazuh-alerts-*`; custom decoders for app/DNS logs | P2/P3 | Verified (evidence/P2) |
| R06 | Open-source SIEM (Axe 2) | Wazuh 4.14.12 official OVA | P2 | Verified (evidence/P2) |
| R07 | ≥ 5 custom correlation rules mapped to MITRE ATT&CK (Axe 2) | `wazuh/rules/9110-*`: 100100-100104/100106, docs/DETECTIONS.md | P3 | Verified (evidence/P3) |
| R08 | Executive and operational real-time dashboard (Axe 2) | Wazuh dashboard saved objects exported to `dashboards/*.ndjson` | P4 | Planned |
| R09 | Connect SIEM to CTI sources (Axe 3) | IPsum + Feodo Tracker active; OTX connector ready (API key pending) | P3 | Verified (evidence/P3) |
| R10 | Automated IoC ingestion: IP, domains, file hashes (Axe 3) | `cti/` Python puller → Wazuh CDB lists, systemd timer | P3 | Verified: external IPs; domains/hashes via lab lists (OTX key pending) |
| R11 | Automatic alert when an internal event matches a known IoC (Axe 3) | CDB `list` lookup rules (IP, domain, SHA256 from FIM) | P3 | Verified (evidence/P3) |
| R12 | 3 IR playbooks with Preparation, Identification, Containment, Eradication, Recovery, Lessons learned (Axe 4) | `playbooks/PB-01..03` | P4 | Planned |
| R13 | Orchestrate and execute an IR procedure on a realistic scenario (§2d) | Scripted scenario + PB-01 executed during demo | P5 | Planned |

## Final demonstration (live or proof-of-concept video)

| ID | Requirement | Design coverage | Phase | Status |
|----|-------------|-----------------|-------|--------|
| D1 | Launch a simulated attack | `simulation/` scripts run from the host or a lab VM (attacker VM deferred) | P5 | Planned |
| D2 | Logs arrive and alert fires in the SIEM | Custom rules 100100+ visible in dashboard | P5 | Planned |
| D3 | Alert enriched by Threat Intelligence | CDB match + integratord enrichment alert (feed name, reputation) | P5 | Planned |
| D4 | Apply playbook: investigation, quick forensics, remediation | PB-01 run with evidence capture | P5 | Planned |

## Optional

| ID | Item | Design coverage | Phase | Status |
|----|------|-----------------|-------|--------|
| O1 | Automated containment via SOAR or script | Wazuh active response `firewall-drop` with timeout (reversible) | P4 | Planned |

## Suggested technologies (not mandatory)

Proxmox/VMware/VirtualBox; Active Directory, vulnerable web server, client workstations; Sysmon, Winlogbeat, Filebeat, Auditd; Wazuh, Elastic Security, Splunk Free, Graylog; MISP, OpenCTI, AbuseIPDB, AlienVault OTX, VirusTotal; Shuffle, TheHive/Cortex; Atomic Red Team, Caldera, Kali Linux. Playbook topics (Ransomware, Phishing, Admin compromise) and rule examples (brute force then success, PsExec, privilege escalation, DNS exfiltration) are examples.

## Known gap risks

- R04 "registry modifications" is outstanding until WIN-SRV01 is deployed after Linux validation.
- Active Directory is an example only; it is not deployed.
- Group size (≤ 4) is satisfied by an individual project.
