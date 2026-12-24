# Requirements traceability (definitive matrix, P4.5)

The source is the course assignment PDF (not redistributed), re-read on 2026-12-24.

**Class column:**

- **M**: mandatory.
- **E**: example (an "ex:" in the PDF, a suggestion only).
- **O**: optional or bonus.
- **D**: final-demonstration criterion.

**Status column:**

- VERIFIED: an evidence file shows it working.
- PARTIALLY VERIFIED: part of the requirement is shown, or it was only rehearsed.
- IMPLEMENTED BUT UNVERIFIED: built, but no evidence yet.
- NOT IMPLEMENTED.
- OPTIONAL.

## Mandatory requirements

| ID | Original requirement (PDF) | Class | Implemented solution | Files | Evidence | Status | Remaining gap |
|----|----------------------------|-------|----------------------|-------|----------|--------|---------------|
| R01 | Virtualised environment with a target infrastructure and a defence infrastructure (§3) | M | VMware Workstation, SOC-WAZUH (defence) + WEB-LNX01 web server (target), isolated host-only network | `infra/host/`, `docs/ARCHITECTURE.md` | `evidence/P2/deployment-record.md` | VERIFIED | Single target. AD and client workstations are examples (E) and not deployed |
| R02 | Collect and normalise heterogeneous logs (§2a) | M | 6 source types: journald (sshd, sudo, PAM, dnsmasq), auditd, nginx access/error, Wazuh FIM | `wazuh/shared/web-lnx/agent.conf`, `docs/LOGGING_POLICY.md` | `evidence/P2/validate-*.txt` | VERIFIED | All sources are on Linux. No Windows source (see R04) |
| R03 | Collection agents on target machines (Axe 1; Sysmon/Winlogbeat/Filebeat/Auditd are E) | M | Wazuh agent 4.14.12 + auditd on WEB-LNX01 | `infra/web-lnx01/provision.sh` | `evidence/P2/validate-*.txt` (agent Active) | VERIFIED | — |
| R04a | Logging policy: authentication, process creation, network connections (Axe 1) | M | auditd `execve`/`connect` keys, sshd/PAM/sudo, noise exclusions, bounded retention | `infra/web-lnx01/files/audit/50-sentinelops.rules`, `docs/LOGGING_POLICY.md` | `evidence/P2/validate-*.txt` (counts per category) | VERIFIED | — |
| R04b | Logging policy: **registry modifications** (Axe 1) | M | Not implemented. Recommended design in `docs/WINDOWS_MONITORING.md` | — | — | NOT IMPLEMENTED | Needs a Windows endpoint (WIN-SRV01) |
| R05 | Parsing and normalisation (ECS, CEF or JSON) before indexing (Axe 1) | M | Manager-side decoding (stock + `sentinelops-dnsmasq`, usermod sibling) into structured JSON alerts | `wazuh/decoders/`, `docs/LOGGING_POLICY.md` (field mapping) | `evidence/P2/validate-*.txt` (normalised field searches) | VERIFIED | Wazuh JSON schema, not ECS (JSON is accepted by the PDF) |
| R06 | Open-source SIEM (Axe 2; Wazuh/Elastic/Splunk/Graylog are E) | M | Wazuh 4.14.12 (manager, indexer, dashboard) | `docs/ARCHITECTURE.md` | `evidence/P2/`, `evidence/P4.5/indexer-heap-fix.txt` | VERIFIED | — |
| R07 | ≥ 5 custom correlation rules based on MITRE ATT&CK (Axe 2; the listed scenarios are E) | M | R1 100100, R2 100101, R3 100102, R4 100103, R5 100104/100106, R1b 100107/100108. Each is a temporal correlation (frequency / `if_matched_sid` + grouping key) | `wazuh/rules/9125-sentinelops-correlation_rules.xml`, `docs/DETECTIONS.md` | `evidence/P4.5/logtest-p45.jsonl` (30/30), `evidence/P3/e2e-validate-20261223T200221Z.jsonl`, `evidence/P4/exercise-validate.jsonl` | VERIFIED | R5 (FIM) can only be validated end to end, not in logtest |
| R08 | Executive and operational dashboard, real-time state (Axe 2) | M | 2 native dashboards (60 s / 30 s auto-refresh), generated from code | `infra/dashboards/build_dashboards.py`, `dashboards/*.ndjson`, `docs/DASHBOARDS.md` | `evidence/P4/README.md` (6/6 KPIs = direct counts), `evidence/P4.5/ui/ui-interaction-results.json` (5/6 interaction tests) | VERIFIED | Auto-refresh is configured, but the refresh itself was not observed live. Click-to-filter needs a manual check |
| R09 | Connect the SIEM to CTI sources (Axe 3; MISP/OpenCTI/OTX/AbuseIPDB/VT are E) | M | Python pipeline on SOC with 4 live public feeds (IPsum, Feodo Tracker, Phishing Army, malicious-hash) + OTX connector | `cti/`, `docs/CTI.md` | `evidence/P4.5/cti-live-ingestion-4-sources.txt` | VERIFIED | OTX connector inactive (no API key) |
| R10 | Automate IoC ingestion: IP addresses, domains, file hashes (Axe 3) | M | systemd timer every 12 h. Validation, dedup, attribution, expiry, cache, atomic apply with rollback. Live counts: 25 241 IPs, 148 298 domains, 50 000 SHA256 | `cti/sentinelops_cti.py`, `cti/systemd/` | `evidence/P4.5/cti-live-ingestion-4-sources.txt`, `evidence/P4.5/cti-log-runs.jsonl`, unit tests 14/14 | VERIFIED | — |
| R11 | Automatic alert when an internal event matches a known IoC (Axe 3) | M | CDB rules 100200-100203 (external) / 100210-100213 (lab), enrichment 100220 | `wazuh/rules/9120-sentinelops-cti_rules.xml`, `cti/integration/` | Live external domain match (`evidence/P4.5/targeted-validate.jsonl`). Lab IP, domain and hash (`evidence/P4/exercise-validate.jsonl`). External IP via synthetic replay (`evidence/P3`) | VERIFIED | External **hash** match only in unit/replay form: the feed has no harmless file. External IP match only via replayed log line (the IP is never contacted) |
| R12 | 3 IR playbooks with 6 phases: Preparation, Identification, Containment, Eradication, Recovery, Lessons learned (Axe 4; topics are E) | M | PB01 admin account, PB02 ransomware, PB03 suspicious DNS (French). Each has scope, severity, rules, MITRE, evidence, queries, decisions, false positives, escalation | `docs/playbooks/` | `evidence/P4/README.md` (6/6 phases each) | VERIFIED | — |
| R13 | Orchestrate and execute an IR procedure against a realistic attack scenario (§2d) | M | Exercise INC-2026-0001 (7 runs). Final run 21/21 checks, completed incident report | `infra/exercise/`, `docs/EXERCISE.md` | `evidence/P4/exercise-validate.jsonl`, `evidence/P4/INC-2026-0001-rapport.md` | PARTIALLY VERIFIED | The SSH brute force is replayed (no credential attack). The PB "quick forensics" commands (ausearch, last, ss) were not run in the exercise |

## Final demonstration criteria (presentation or video)

| ID | Criterion | Class | Current state | Evidence | Status | Remaining gap |
|----|-----------|-------|---------------|----------|--------|---------------|
| D1 | Launch a simulated attack (Atomic Red Team / Caldera / Kali are E) | D | Scripted scenario: replayed SSH brute force plus genuine local attacker actions | `infra/exercise/incident-activity.sh` | PARTIALLY VERIFIED | Rehearsal only. The live demo or video is P5 |
| D2 | Logs collected and alert raised in the SIEM | D | All steps detected in 0.0–2.3 s | `evidence/metrics/latency.json` | PARTIALLY VERIFIED | Rehearsal only (P5) |
| D3 | Alert enriched by threat intelligence | D | 10/10 CTI matches enriched in the final run, plus a live external-feed enrichment | `evidence/P4/exercise-validate.jsonl`, `evidence/P4.5/targeted-validate.jsonl` | PARTIALLY VERIFIED | Rehearsal only (P5) |
| D4 | Playbook applied: investigation, quick forensics, remediation | D | Investigation and remediation done and reported. Forensics only described | `evidence/P4/INC-2026-0001-rapport.md` | PARTIALLY VERIFIED | Run and record the PB01 §4 forensic commands during the P5 demo |

## Optional

| ID | Item | Class | Implementation | Evidence | Status |
|----|------|-------|----------------|----------|--------|
| O1 | Automated containment action via SOAR or script (Axe 4, bonus) | O | Wazuh active response `sentinelops-contain`. Only the designated lab indicator is affected, demonstration-mode gated, protected addresses, 120 s automatic reversal, logged (100230-100234) | `evidence/P4/exercise-containment-safety-tests.txt` (15/15), `evidence/metrics/containment.json` | OPTIONAL (VERIFIED) |

## Summary

| Status | Count | IDs |
|--------|-------|-----|
| VERIFIED | 12 | R01, R02, R03, R04a, R05, R06, R07, R08, R09, R10, R11, R12 |
| PARTIALLY VERIFIED | 5 | R13, D1, D2, D3, D4 |
| NOT IMPLEMENTED | 1 | R04b (registry) |
| OPTIONAL (VERIFIED) | 1 | O1 |

The group-size condition (at most 4 students) is met by an individual project.
