# Incident exercise INC-2026-0001 (demonstration procedure)

One coherent scenario on WEB-LNX01: an admin account is brute-forced from a lab IoC address, a backdoor account is created and elevated, a C2 address and a C2 domain are contacted, a payload is dropped and a ransomware-like burst of file writes follows. Everything is harmless and reversible.

Run it with `powershell -ExecutionPolicy Bypass -File infra\exercise\Invoke-Exercise.ps1`. It takes about 6 min, and the activity runs detached on WEB-LNX01. Final result: 21/21 checks pass ([evidence/P4/README.md](../evidence/P4/README.md)). Prerequisites: `Deploy-Lab.ps1 -Step DeployDetection` and `-Step DeployContainment`.

## Evidence classes

| Class | Meaning | Used for |
|-------|---------|----------|
| **REPLAY** | synthetic journald lines written with `logger` (no credential attack is run) | S1 SSH failures and success |
| **LAB** | laboratory indicators from `cti/lab/lab-indicators.json`: IP 10.10.10.66 (temporary alias on WEB-LNX01 `lo`), domain `c2-test.sentinelops.invalid` (never resolves), SHA256 of a benign text file | S1, S5, S6, S7 |
| **GENUINE** | real local actions: account creation, `su`, `usermod`, `sudo` with the right or a wrong password, file writes, HTTP, DNS | S2-S7, recovery |
| **LIVE-CTI** | external feeds (20 489 IPsum/Feodo IPs) | stay loaded during the exercise. The check expects **0** external matches, so no feed entry is ever contacted or blocked |

## Steps and expected detections

| Step | Action | Expected alert(s) | Playbook |
|------|--------|-------------------|----------|
| 0 | Baseline counts and agent status. Containment safety tests (15 cases) | none | — |
| NC | Negative control: request from 10.10.10.66 with demonstration mode **off** | 100211 CTI match, 100232 containment skipped, no iptables rule | — |
| S1 | 5 SSH failures, then success for `sentinel` from 10.10.10.66 (REPLAY) | 5 × 100210 CTI, 100107 R1b | PB01 |
| S2 | Backdoor account `inc0001` created, then `su` | 5902, 100101 R2 | PB01 |
| S3 | `usermod -aG sudo inc0001`, then `sudo id` | 2947, 100102 R3 | PB01 |
| S4 | 3 wrong sudo passwords, then success | 5401 × 3, 100103 R4 | PB01 |
| S5 | HTTP request from 10.10.10.66 after the first block expired | 100211 CTI, 100230 block (request from the lab IP returns 000; a new admin SSH connection succeeds), 100233 duplicate ignored, 100220 enrichment | PB01 / CONTAINMENT |
| S6 | DNS query for the lab domain at dnsmasq | 100212 CTI, 100220 enrichment | PB03 |
| S7 | Payload with the lab hash, 12 new files, 12 modifications | 100213 CTI, 100106 and 100104 R5 | PB02 |
| S8 | Wait for the timeout (120 s) | 100231 automatic reversal, HTTP 200 again | — |
| S9 | Recovery: demonstration mode off, account, files and alias removed | state check: 0 rules, account and files absent | all |
| 10 | Post-incident counts, agent status, incident report | — | [IR report](../evidence/P4/INC-2026-0001-rapport.md) |

## Presenting it

1. Open both dashboards with the time range of the exercise (`evidence/P4/exercise-windows.json`).
2. **Dashboard A:** show that the KPIs changed between the baseline and the post-incident counts.
3. **Dashboard B:** filter on source IP `10.10.10.66` and follow "Investigation timeline". Open "Enriched indicator details" and "Containment actions".
4. Walk through PB01, PB02 and PB03, phase by phase, using `evidence/P4/INC-2026-0001-rapport.md`.

## P5: one entry point and rapid forensics

Since P5 the exercise is driven by `scripts/demo.ps1` (steps Preflight → Cleanup, or `-Step Full`). Each run gets a new identifier (`INC-2026-NNNN`, account `incNNNN`) and its own folder `evidence/P5/<INC>/`. Before eradication the scenario waits (at most 600 s) for the PB01 §4 collection (`infra/forensics/collect-web.sh`, `incident_timeline.py`). Final rehearsal: `evidence/P5/INC-2026-0003/` (21/21). Operating guide: [DEMO_GUIDE.md](DEMO_GUIDE.md).
