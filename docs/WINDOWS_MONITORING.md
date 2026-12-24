# Windows registry monitoring: options and recommendation (P4.5)

The PDF (Axe 1) asks for a logging policy that captures registry modifications. Registry events exist only on Windows, so with Linux endpoints only this requirement stays **NOT IMPLEMENTED**. This document evaluates options and does not change anything: no VM was created and no media was downloaded during the audit.

## Measured constraints (2026-12-24)

| Item | Value |
|------|-------|
| Host RAM | 16 GB. 0.2–1.3 GB available with SOC-WAZUH + WEB-LNX01 running and desktop apps open |
| SOC-WAZUH guest | 3.5 GB used of 8 GB after the heap fix (5.5 GB before) |
| Host disk | C: 60 GB free |
| Existing images | No Windows VM or Windows image on the host. The only third-party image is a Kali OVA, which is not Windows. VirtualBox is disabled (VBoxSDS) |

## Options

| Option | Satisfies "agents on target machines + registry modifications"? | RAM | Disk | Effort | Verdict |
|--------|------------------------------------------------------------------|-----|------|--------|---------|
| 1. Reuse an existing authorized lab Windows VM | Yes | 2–4 GB | depends | low | **Not available**: no such VM exists |
| 2. Dedicated lightweight Windows VM, run alternately with WEB-LNX01 | **Yes**: live agent, live registry events, same pipeline | 2 GB guest (SOC 8 + WIN 2 GB ≈ WEB scenario + 0.5 GB) | ISO ~5 GB (temporary) + VM 12–15 GB used | 2–3 h | **Recommended** |
| 3. Import authorized exported EVTX logs | **Partially**: shows parsing and rules, but no agent on a target and no live collection. Also needs an EVTX→JSON converter (extra dependency) | none | < 1 GB | 1–2 h | Fallback only, labeled "replayed" |

## Recommended approach: WIN-SRV01, Windows Server 2022 Evaluation (Server Core)

- **Media:** the official Windows Server 2022 Evaluation ISO from the Microsoft Evaluation Center (180-day evaluation, free), about 5 GB. Verify its SHA256 against the value Microsoft publishes. Delete the ISO after installation. Server Core is chosen over Windows 10/11 because it has no desktop shell and the smallest RAM and disk footprint.
- **VM:** 2 vCPU, 2 GB RAM, 40 GB thin disk (about 12 GB used), NIC on VMnet2 with static IP 10.10.10.30 (already reserved in ARCHITECTURE.md). Temporary NAT access is needed only for Windows activation-free updates (optional). Run it **instead of** WEB-LNX01: SOC + WIN uses about 10 GB of guest RAM, the same as the Linux scenario.
- **Software:**
  - Wazuh agent 4.14.12 MSI, same version as the manager, enrolled with the existing password in a new group `win-srv`.
  - Sysmon (Sysinternals) with a minimal config that keeps only event IDs 12, 13 and 14 under the persistence keys (`...\CurrentVersion\Run`, `RunOnce`, `Services`, `Winlogon`), plus 1 (process creation) and 3 (network).
  - The Wazuh agent's native `<windows_registry>` FIM on the same keys as a second, Sysmon-independent source (periodic scan).
- **Wazuh content:**
  - `wazuh/shared/win-srv/agent.conf` collecting `Microsoft-Windows-Sysmon/Operational` and `Security` through `eventchannel`.
  - One custom rule `100109`, "registry Run-key persistence" (Sysmon EID 13 on a Run key, MITRE T1547.001), with logtest cases built from a real event sample.
- **Harmless validation:** `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SentinelOpsTest /t REG_SZ /d C:\Windows\System32\notepad.exe /f`, then `reg delete ... /v SentinelOpsTest /f`. Expected: Sysmon 13, rule 100109, FIM registry alert 750/751. A negative test writes under a non-monitored key and must produce no alert. Nothing is executed.
- **Compatibility:** uses the same manager, enrollment, dashboards (filter on `agent.name`) and evidence scripts. No change to Linux content.
- **Risks:**
  - Host RAM if both endpoints run together. Mitigation: never run WEB and WIN at the same time.
  - Disk peak of about 20 GB during installation.
  - Evaluation expiry after 180 days.
  - Sysmon config noise. Mitigation: keep only the listed event IDs.
- **Rollback:** take the `P3-baseline` snapshot of SOC before enrolling. To remove: delete agent 002 (`manage_agents -r 002`) and group `win-srv`, then delete the VM folder. Linux snapshots and content stay untouched.
- **Estimated time:** 2–3 h, made of the ISO download, Server Core installation (20 min), agent and Sysmon (20 min), and rule plus tests (1 h).

Prerequisite decision for the user: authorize the download of the Evaluation ISO and the creation of WIN-SRV01. This is outside P4.5 scope by instruction.
