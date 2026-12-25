# P5 evidence: final rehearsal, forensic investigation, Windows activation and demonstration (2026-12-24/25)

Raw outputs, UTC. No secret is included (scan before publication). Every exercise has its own identifier and folder.

| Folder / file | Content | Result |
|---------------|---------|--------|
| `INC-2026-0002/` | Rehearsal 1 with `scripts\demo.ps1 -Step Full` | 21/21 checks, 304 s. **Findings fixed afterwards:** the investigation ran before the last events were indexed, the CTI answers missed the manager-side enrichment events, `ausearch` missed records in the rotated audit log (date format and `-if`), the sudo extract included the demo tooling. Kept unchanged as recorded |
| `INC-2026-0003/` | **Final rehearsal** (rehearsal 2) after the fixes | 21/21 checks, 308 s, forensic collection 26 s, state clean. Report: `INC-2026-0003/INC-2026-0003-rapport.md` |
| `INC-2026-0003/forensics-web/` | PB01 §4 extracts collected on WEB-LNX01 while the account still existed (account, sshd, auditd identity/sudoers/commands, sudo, persistence, network, files, containment log, nginx) | 12 files + `SHA256SUMS` computed on the VM |
| `INC-2026-0003/timeline.md`, `timeline.jsonl` | Chronology from the index (344 incident events among 5 729 alerts), regenerated after the rehearsal with paging (`-Step Timeline`) | complete through the final release |
| `INC-2026-0003/timeline-during-incident.jsonl` | Snapshot taken during the incident (first 3 000 alerts only) | kept as recorded |
| `INC-2026-0003/SHA256SUMS.txt` | SHA256 of every file of the folder | — |
| `resources-rehearsal.txt` | Host RAM/CPU every 30 s during the final rehearsal | 1 551–2 209 MB available |
| `windows-activation-diagnostics.txt` | Licence state, clock, SPP events, proxy, DNS, route, TCP to Microsoft activation endpoints, `slmgr /ato`, rollback | **Activated** (`Licensed`, ends 2027-06-23). First online run stopped on a script error before the NAT part; second run succeeded |
| `windows-20261225T001734Z/` | Windows demonstration sequence (`-Step WindowsEvidence`): agent, guest steps, indexer checks, alert volume | 13/13 PASS, 266 s, cleanup confirmed |

Evidence classes in the Linux scenario: **REPLAY** (SSH lines through `logger`, real agent → manager → index chain), **LAB** (laboratory indicators 10.10.10.66, `c2-test.sentinelops.invalid`, lab SHA256), **GENUINE** (real account, group, sudo, file, HTTP and DNS actions on WEB-LNX01). No external indicator is involved in the exercise.
