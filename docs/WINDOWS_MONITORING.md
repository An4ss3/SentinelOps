# Windows endpoint and registry monitoring (P4.6)

WIN-SRV01 closes requirement R04b (registry modifications). It is a dedicated lab VM, enrolled in the existing Wazuh manager, and run **alternately** with WEB-LNX01 (never both with SOC-WAZUH on the 16 GB host). Nothing was installed on the host and the host registry was not touched.

## Endpoint

| Item | Value |
|------|-------|
| OS | Windows Server 2022 Standard **Evaluation**, Server Core, build 20348 (installed 2026-12-24) |
| VM | 2 vCPU, 2048 MB, 40 GB thin LSI SAS disk (7.3 GB used in the guest, 6.6 GB on the host), BIOS firmware |
| Network | NIC "LAB" e1000e on VMnet2, static 10.10.10.30/24, **no gateway**, Private profile, ICMP allowed from 10.10.10.0/24 only. NIC 2 on NAT, present but disconnected (used only for the evaluation activation attempts) |
| Time | `w32tm` peer 10.10.10.10 (SOC-WAZUH), verified stratum 4 |
| Agents | Wazuh agent 4.14.12 (MSI, same version as the manager), ID 002, group `win-srv`. Sysmon 15.31 (Sysinternals). VMware Tools (guest operations only) |
| Media | ISO from the official Microsoft fwlink (go.microsoft.com, LinkID 2195280), SHA256 `3E4FA6D8…5325`. Microsoft publishes no hash for the Evaluation ISO, so the hash is recorded but cannot be compared with an official value. The agent MSI and `sysmon64.exe` have valid Authenticode signatures (Wazuh Inc., Microsoft) |
| Licences | Microsoft licence terms accepted by the operator in the VMware console (the answer file has no `AcceptEula`). Sysinternals licence accepted by the operator (`provision-win.ps1 -AcceptSysinternalsEula`) |

**Evaluation status (P5): activated.** On 2026-12-25 00:17 UTC, `slmgr /ato` succeeded at the first attempt through a temporary NAT connection (official Microsoft activation endpoint, no rearm, no third-party service). Status `Licensed`, time-based evaluation ending **2027-06-23**. Diagnostics and result: `evidence/P5/windows-activation-diagnostics.txt`. In P4.6 three attempts had failed: 0x80072EE7 (no DHCP on VMnet8, the host VMware DHCP service is disabled and was left unchanged) then twice 0xC004E028 ("activation in progress") with a temporary static NAT address. Before the P5 attempt the guest had been restarted twice; the boot-time automatic attempts were logged offline (SPP events 8198 hr=0x8007139F and 8208 hr=0x80072EE7). The exact cause of 0xC004E028 was not isolated. The temporary NAT address was removed and the NIC disconnected after the attempt (no default route left).

## Build and provisioning (`infra/win-srv01/`)

| Step | Script | Notes |
|------|--------|-------|
| Create the VM and the unattended install | `New-WinVM.ps1 -Create` | Answer file and `firstlogon.ps1` on a FAT12 floppy built by `make_floppy.py`. Generated Administrator password in `%USERPROFILE%\SentinelOps-lab\secrets\win-srv01-admin.pass` (never in Git). PCIe root ports are declared, otherwise VMware refuses the LSI SAS controller ("No PCIe slot available") |
| First logon | `firstlogon.ps1` | Lab IP, firewall ICMP rule, NTP, VMware Tools. Tools 12.5+ ships only `setup.exe` (no `setup64.exe`); the first install missed it and the script now accepts both |
| Recovery channel | `winrm_ntlm.py` | Standard-library WinRM client (NTLMv2 + message encryption) for the guest's default WinRM listener. Used once to install VMware Tools without changing the host WinRM configuration |
| Console fallback | `Send-WinKeys.ps1` | `vmcli MKS sendKeyEvent` with the `(HID usage << 16) \| 7` encoding. Ctrl+Alt+Del works; typing the password did not (rejected), so it is kept for single keys only |
| Remove install media | `New-WinVM.ps1 -Finalize` | Deletes the seed floppy and disconnects both CDs. `C:\Windows\Panther\unattend.xml` was checked (passwords masked by Setup) and deleted |
| Sysmon + agent | `provision-win.ps1 -AcceptSysinternalsEula` (through `Invoke-Win.ps1`) | Enrollment password copied as a temporary `enroll.pass` and deleted by the script (verified absent) |
| Guest commands | `Invoke-Win.ps1` | vmrun guest operations as Administrator; output returned to the host |

Snapshot: `P46-installed` (powered off, after Tools, before Sysmon/agent).

## Monitoring policy (low noise)

| Category | Source | Configuration | Rules |
|----------|--------|---------------|-------|
| Authentication | Security channel (agent default) | stock query of the Windows agent | stock: 60122 (4625 failure), 67022/67028/67023 (4624/4672/4634) |
| Process creation | Sysmon EID 1 | everything except the agent, Sysmon, WmiPrvSE and conhost | 100040 (L3) + stock 92xxx detections |
| Network connections | Sysmon EID 3 | script hosts and LOLBins (powershell, cmd, certutil, bitsadmin, mshta, rundll32, regsvr32, wscript, cscript, curl) and ports 3389/5985/445 | 100041 (L3) + stock 921xx |
| Registry | Sysmon EID 12/13/14 | only `\SOFTWARE\SentinelOpsLab` and `\CurrentVersion\Run*` | 100042-100044 (L5, lab key), 100045 (L10, Run/RunOnce, T1547.001) |
| Registry FIM | Wazuh `windows_registry` | `HKLM\SOFTWARE\SentinelOpsLab` (64-bit, report_changes), HKLM Run and RunOnce (both views) + agent defaults; `W32Time\Config` ignored (rewritten on every scan) | stock 594/597/598 (keys), 750/751/752 (values) |
| File FIM | Wazuh syscheck | `C:\SentinelOpsLab` in real time + agent defaults (12 h) | stock 550/553/554 |
| Administrative activity | Security/System channels (agent default) | stock queries | stock Windows rules |

Sysmon policy: `infra/win-srv01/sysmon-sentinelops.xml` (all other event types off: 138 Sysmon events in the 25 minutes between installation and the end of the tests). Wazuh group configuration: `wazuh/shared/win-srv/agent.conf`.

**Rule engineering notes (verified on the real events):**

- Eventchannel string fields are stored with doubled backslashes (`HKLM\\SOFTWARE\\...`), so path regexes use `\\+` separators.
- Several stock level-0 rules claim events before a plain child of 61603/61605/61615 is evaluated (92028 PowerShell script, 92101 PowerShell TCP, 92300 Run key). 100040, 100041 and 100045 are therefore also children of those rules; stock children with a real detection are evaluated first and keep their level.
- `wazuh-logtest` cannot decode eventchannel events. The Windows cases (`wazuh/tests/windows-cases.json`, built from real exported events by `make_windows_cases.py`) are replayed through the live analysisd queue by `wazuh/tests/replay_eventchannel.py`. Replayed alerts are labelled (`[SentinelOps replay]`, EventRecordID 9946000+n).
- PowerShell renames a registry key by copy + delete (Sysmon logs EID 12, not 14), so 100044 is validated only by a derived replay.

## Validation (2026-12-24)

| Test | Result | Evidence |
|------|--------|----------|
| VM start, network (ping, no gateway, NAT disconnected), time sync | PASS | `evidence/P4.6/win-srv01-health.txt` |
| Enrollment: agent 002 Active, group `win-srv`, version 4.14.12 | PASS | same |
| Sysmon health: service and driver running, policy hash recorded | PASS | same |
| Registry steps in `HKLM\SOFTWARE\SentinelOpsLab\P46Test`: create key, create value, modify, delete value, delete key. Each step generated (guest event log), collected and decoded (alerts.json), indexed and searchable through normalized fields (`data.win.eventdata.*`, `syscheck.*`) | 14/14 PASS (Sysmon 12/13 → 100042/100043, FIM 598/752/750/751/597) | `evidence/P4.6/p46-validate.jsonl`, `guest-events.jsonl`, `registry-steps.jsonl` |
| Negative control `HKCU\Software\SentinelOpsNegative` (created and deleted) | no Sysmon event, no alert | same |
| Failed authentication (`net use` with an unknown user) | 4625 → 60122 | same |
| Run keys never written | 0 × 100045 live | same |
| Rule cases (real samples + labelled replays) | 10/10 PASS | `evidence/P4.6/windows-replay-cases.jsonl` |
| Cleanup: lab subkey and negative key absent, root lab key kept, Run key unchanged (only VMware Tools' `VMware User Process`, written before Sysmon was installed) | PASS | `guest-events.jsonl` |

Volume in the first 31 minutes (`evidence/P4.6/windows-alert-volume.json`): 3 788 alerts, 320 of them level ≥ 5. Operator noise to know: every vmrun guest operation is a batch logon by `vmtoolsd.exe` (67022/67028/67023, level 3, 3 276 events during provisioning and tests, none when the operator is idle). The SCA CIS benchmark scan at agent start produced 360 compliance results (19007 failed checks are level 7 and count as security alerts). Registry and FIM: 32; Sysmon-based: 81; labelled replays: 16.

## Rollback

Stop WIN-SRV01. To remove it: `manage_agents -r 002` and `agent_groups -r -g win-srv` on SOC-WAZUH, remove `wazuh/shared/win-srv` and `9140-sentinelops-windows_rules.xml` from the deployment, then delete `vms\WIN-SRV01`. The Linux snapshots and content are untouched.
