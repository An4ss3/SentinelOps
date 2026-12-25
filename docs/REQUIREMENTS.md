# Requirements traceability (definitive matrix, P4.5, updated P4.6 and P5)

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
| R01 | Virtualised environment with a target infrastructure and a defence infrastructure (§3) | M | VMware Workstation, SOC-WAZUH (defence) + WEB-LNX01 web server and WIN-SRV01 Windows Server 2022 (targets, run alternately), isolated host-only network | `infra/host/`, `infra/win-srv01/`, `docs/ARCHITECTURE.md` | `evidence/P2/deployment-record.md`, `evidence/P4.6/win-srv01-health.txt` | VERIFIED | AD and client workstations are examples (E) and not deployed |
| R02 | Collect and normalise heterogeneous logs (§2a) | M | Linux: journald (sshd, sudo, PAM, dnsmasq), auditd, nginx access/error, Wazuh FIM. Windows: Security/System/Application eventchannels, Sysmon, registry and file FIM | `wazuh/shared/web-lnx/agent.conf`, `wazuh/shared/win-srv/agent.conf`, `docs/LOGGING_POLICY.md` | `evidence/P2/validate-*.txt`, `evidence/P4.6/p46-validate.jsonl` | VERIFIED | — |
| R03 | Collection agents on target machines (Axe 1; Sysmon/Winlogbeat/Filebeat/Auditd are E) | M | Wazuh agent 4.14.12 + auditd on WEB-LNX01; Wazuh agent 4.14.12 + Sysmon 15.31 on WIN-SRV01 | `infra/web-lnx01/provision.sh`, `infra/win-srv01/provision-win.ps1` | `evidence/P2/validate-*.txt`, `evidence/P4.6/win-srv01-health.txt` (agents Active) | VERIFIED | — |
| R04a | Logging policy: authentication, process creation, network connections (Axe 1) | M | auditd `execve`/`connect` keys, sshd/PAM/sudo, noise exclusions, bounded retention | `infra/web-lnx01/files/audit/50-sentinelops.rules`, `docs/LOGGING_POLICY.md` | `evidence/P2/validate-*.txt` (counts per category) | VERIFIED | — |
| R04b | Logging policy: **registry modifications** (Axe 1) | M | WIN-SRV01: Sysmon EID 12/13/14 on the lab key and Run/RunOnce (rules 100042-100045) + Wazuh registry FIM (594-598, 750-752). Harmless test in a disposable lab key with a negative control | `infra/win-srv01/`, `wazuh/rules/9140-sentinelops-windows_rules.xml`, `docs/WINDOWS_MONITORING.md` | `evidence/P4.6/p46-validate.jsonl` (14/14), `evidence/P4.6/guest-events.jsonl`, `evidence/P4.6/windows-replay-cases.jsonl` (10/10), `evidence/P5/windows-20261225T001734Z/` (13/13) | VERIFIED | Run-key detection (100045) validated by labelled replay only: the lab never writes to autostart keys. Windows evaluation activated on 2026-12-25, valid until 2027-06-23 |
| R05 | Parsing and normalisation (ECS, CEF or JSON) before indexing (Axe 1) | M | Manager-side decoding (stock + `sentinelops-dnsmasq`, usermod sibling) into structured JSON alerts | `wazuh/decoders/`, `docs/LOGGING_POLICY.md` (field mapping) | `evidence/P2/validate-*.txt` (normalised field searches) | VERIFIED | Wazuh JSON schema, not ECS (JSON is accepted by the PDF) |
| R06 | Open-source SIEM (Axe 2; Wazuh/Elastic/Splunk/Graylog are E) | M | Wazuh 4.14.12 (manager, indexer, dashboard) | `docs/ARCHITECTURE.md` | `evidence/P2/`, `evidence/P4.5/indexer-heap-fix.txt` | VERIFIED | — |
| R07 | ≥ 5 custom correlation rules based on MITRE ATT&CK (Axe 2; the listed scenarios are E) | M | R1 100100, R2 100101, R3 100102, R4 100103, R5 100104/100106, R1b 100107/100108. Each is a temporal correlation (frequency / `if_matched_sid` + grouping key) | `wazuh/rules/9125-sentinelops-correlation_rules.xml`, `docs/DETECTIONS.md` | `evidence/P4.5/logtest-p45.jsonl` (30/30), `evidence/P3/e2e-validate-20261223T200221Z.jsonl`, `evidence/P4/exercise-validate.jsonl` | VERIFIED | R5 (FIM) can only be validated end to end, not in logtest |
| R08 | Executive and operational dashboard, real-time state (Axe 2) | M | 2 native dashboards (60 s / 30 s auto-refresh), generated from code | `infra/dashboards/build_dashboards.py`, `dashboards/*.ndjson`, `docs/DASHBOARDS.md` | `evidence/P4/README.md` (6/6 KPIs = direct counts), `evidence/P4.6/ui/ui-interaction-results.json` (8/8 interaction tests, incl. bar click and Linux/Windows filtering) | VERIFIED | Auto-refresh is configured, but the refresh itself was not observed live |
| R09 | Connect the SIEM to CTI sources (Axe 3; MISP/OpenCTI/OTX/AbuseIPDB/VT are E) | M | Python pipeline on SOC with 4 live public feeds (IPsum, Feodo Tracker, Phishing Army, malicious-hash) + OTX connector | `cti/`, `docs/CTI.md` | `evidence/P4.5/cti-live-ingestion-4-sources.txt` | VERIFIED | OTX connector inactive (no API key) |
| R10 | Automate IoC ingestion: IP addresses, domains, file hashes (Axe 3) | M | systemd timer every 12 h. Validation, dedup, attribution, expiry, cache, atomic apply with rollback. Live counts: 25 241 IPs, 148 298 domains, 50 000 SHA256 | `cti/sentinelops_cti.py`, `cti/systemd/` | `evidence/P4.5/cti-live-ingestion-4-sources.txt`, `evidence/P4.5/cti-log-runs.jsonl`, unit tests 14/14 | VERIFIED | — |
| R11 | Automatic alert when an internal event matches a known IoC (Axe 3) | M | CDB rules 100200-100203 (external) / 100210-100213 (lab), enrichment 100220 | `wazuh/rules/9120-sentinelops-cti_rules.xml`, `cti/integration/` | Live external domain match (`evidence/P4.5/targeted-validate.jsonl`). Lab IP, domain and hash (`evidence/P4/exercise-validate.jsonl`). External IP via synthetic replay (`evidence/P3`) | VERIFIED | External **hash** match only in unit/replay form: the feed has no harmless file. External IP match only via replayed log line (the IP is never contacted) |
| R12 | 3 IR playbooks with 6 phases: Preparation, Identification, Containment, Eradication, Recovery, Lessons learned (Axe 4; topics are E) | M | PB01 admin account, PB02 ransomware, PB03 suspicious DNS (French). Each has scope, severity, rules, MITRE, evidence, queries, decisions, false positives, escalation | `docs/playbooks/` | `evidence/P4/README.md` (6/6 phases each) | VERIFIED | — |
| R13 | Orchestrate and execute an IR procedure against a realistic attack scenario (§2d) | M | Orchestrated exercise `scripts/demo.ps1` (one incident ID per run). Final rehearsal INC-2026-0003: detection, CTI, containment, PB01 §4 forensic collection before eradication, recovery, closure report | `scripts/demo.ps1`, `infra/exercise/`, `infra/forensics/`, `docs/DEMO_GUIDE.md` | `evidence/P5/INC-2026-0003/` (21/21, forensic extracts + SHA256, report), `evidence/P4/INC-2026-0001-rapport.md` | VERIFIED | The SSH brute force is replayed (no credential attack, by design); indicators are laboratory indicators |

## Final demonstration criteria (presentation or video)

| ID | Criterion | Class | Current state | Evidence | Status | Remaining gap |
|----|-----------|-------|---------------|----------|--------|---------------|
| D1 | Launch a simulated attack (Atomic Red Team / Caldera / Kali are E) | D | One-command scenario (`demo.ps1 -Step Scenario`): replayed SSH brute force plus genuine local attacker actions | `evidence/P5/INC-2026-0003/activity.txt`, `demo-console.log` | PARTIALLY VERIFIED | Rehearsed twice end to end (P5). Presentation-day run or video still to record |
| D2 | Logs collected and alert raised in the SIEM | D | 10/10 detection checks; median 907 ms, max 1 736 ms in the final rehearsal | `evidence/P5/INC-2026-0003/validate.jsonl`, `evidence/metrics/latency.json` | PARTIALLY VERIFIED | Rehearsed; presentation-day item |
| D3 | Alert enriched by threat intelligence | D | Final rehearsal: 10 lab-indicator matches, 10 enrichment events (ip, domain, sha256, `lab=true`); live external-feed match and enrichment shown separately (P4.5, re-run 7/7 in P4.6) | `evidence/P5/INC-2026-0003/timeline.md`, `evidence/P4.6/linux-targeted-regression.jsonl` | PARTIALLY VERIFIED | Rehearsed; presentation-day item. The exercise itself uses laboratory indicators only |
| D4 | Playbook applied: investigation, quick forensics, remediation | D | PB01 §4 executed: 12 host extracts (auditd identity/commands, sudo, sshd, persistence, network, files, containment log) + index timeline, SHA256, analyst conclusions, eradication after collection | `evidence/P5/INC-2026-0003/forensics-web/`, `INC-2026-0003-rapport.md` | PARTIALLY VERIFIED | Executed and recorded in rehearsal; presentation-day item |

## Optional

| ID | Item | Class | Implementation | Evidence | Status |
|----|------|-------|----------------|----------|--------|
| O1 | Automated containment action via SOAR or script (Axe 4, bonus) | O | Wazuh active response `sentinelops-contain`. Only the designated lab indicator is affected, demonstration-mode gated, protected addresses, 120 s automatic reversal, logged (100230-100234) | `evidence/P4/exercise-containment-safety-tests.txt` (15/15), `evidence/metrics/containment.json` | OPTIONAL (VERIFIED) |

## Summary

| Status | Count | IDs |
|--------|-------|-----|
| VERIFIED | 14 | R01, R02, R03, R04a, R04b, R05, R06, R07, R08, R09, R10, R11, R12, R13 |
| PARTIALLY VERIFIED | 4 | D1, D2, D3, D4 (rehearsed; pending the presentation or the recorded video) |
| NOT IMPLEMENTED | 0 | — |
| OPTIONAL (VERIFIED) | 1 | O1 |

The group-size condition (at most 4 students) is met by an individual project.

## P5 audit of the remaining items (evidence classes)

| Item | Actual execution | Synthetic replay | Unit validation | Live lab observation | Recorded demonstration | Pending (presentation day) |
|------|------------------|------------------|-----------------|----------------------|------------------------|----------------------------|
| R13 | account, sudo, files, HTTP, DNS, containment, forensics, recovery (INC-2026-0003) | SSH brute force (`logger`) | containment safety tests 15/15 (P4) | 21/21 checks | console log `demo-console.log` (text, not video) | — |
| D1 | scenario launched by `demo.ps1` (2 rehearsals) | S1 | — | yes | no video yet | launch during the defense or video |
| D2 | alerts indexed for every step | S1 alerts come from replayed lines | logtest 30/30, Windows replay 10/10 | median 907 ms | no video yet | show on the dashboards |
| D3 | lab indicators matched and enriched | — | CTI unit tests 14/14 | 10 matches / 10 enrichments; external feed match (P4.5, P4.6) | no video yet | show "Enriched indicator details" |
| D4 | PB01 §4 extracts, timeline, SHA256, report | — | — | 26 s collection | no video yet | present the report and the extracts |

Simulated (laboratory) indicators and external intelligence stay separate: the exercise uses only `cti/lab/lab-indicators.json` values (`lab=true`); the external-feed match is the harmless Phishing Army test domain `amiprotected.it` (P4.5 T1, re-run in P4.6).
