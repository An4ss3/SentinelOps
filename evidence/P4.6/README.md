# P4.6 evidence: Windows endpoint WIN-SRV01 and registry monitoring (2026-12-24)

Raw outputs, UTC timestamps. No password, key or enrollment secret is included (checked by a scan of the files against the secrets folder).

| File | Content | Result |
|------|---------|--------|
| `win-srv01-health.txt` | OS, evaluation status, memory/disk, IP/NIC/gateway, services (Sysmon, SysmonDrv, Wazuh, Tools), Sysmon policy hash, agent version, NTP, leftover-secret check, manager view of agent 002, network reachability | Agent 002 Active in group `win-srv`; no gateway; NAT NIC disconnected; NTP from 10.10.10.10 |
| `registry-steps.jsonl` | Each harmless step (guest state after the step) and the FIM scan request time | 7 steps |
| `guest-events.jsonl` | Guest-side Sysmon 12/13 and Security 4625 events for the window, negative-control count, cleanup state | 5 registry events, 1 × 4625, 0 negative events, cleanup OK |
| `p46-validate.jsonl` | Indexer searches (wazuh-alerts-*) through normalized fields for each step, negative control, failed logon, Run key not written | 14/14 PASS |
| `windows-replay-cases.jsonl` | Rule cases from real exported events, replayed through analysisd (labelled, EventRecordID 9946000+n) | 10/10 PASS |
| `windows-alert-volume.json`, `noise-checks.txt` | Alert volume by category in the first 31 min; W32Time FIM noise removed; no logon noise when idle | — |
| `ui/ui-interaction-results.json`, `ui/*.png` | Dashboard interaction tests (incl. bar click and Windows filter) and screenshots | 8/8 PASS |
| `evaluation-activation.txt` | Three evaluation activation attempts over temporary NAT, with rollback | FAILED (0x80072EE7, 0xC004E028); grace period until 2027-01-03 |
| `resources-host.txt` | Host RAM/disk with SOC + WIN and after switching back; VM sizes | ≈1 GB RAM available with SOC + WIN |
| `linux-switch-back.txt`, `linux-logtest.jsonl`, `linux-targeted-regression.jsonl` | WIN-SRV01 stopped, WEB-LNX01 started; agent 001 Active; Linux logtest suite; P4.5 targeted live regression (CTI + containment gate) | 30/30 and 7/7 PASS |

Replayed alerts visible in the dashboards: two `100045` (Run key `SentinelOpsP46Replay`, details `replay-no-write`) and the other cases of `windows-cases.json`, all with `[SentinelOps replay]` in the message and EventRecordID ≥ 9946000. The lab never wrote to an autostart key.
