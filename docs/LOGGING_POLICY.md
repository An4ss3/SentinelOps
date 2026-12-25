# Logging policy and normalization (WEB-LNX01, WIN-SRV01)

Principle: collect what an analyst needs for authentication, privilege, process, network, web, DNS and configuration questions; drop daemon noise at the source. Only Wazuh alerts are indexed (archives disabled), so every collected source has a stock or SentinelOps rule at level ≥ 3.

## Sources

| Category | Source | Collection | Noise control |
|----------|--------|------------|---------------|
| Authentication (success/failure) | journald (sshd, PAM) | Wazuh agent default `journald` input | Stock sshd/PAM rules only |
| Privileged activity | sudo via journald; auditd `priv_esc`, `identity`, `sudoers` | journald + `audit` | setuid exec only for login sessions (auid ≥ 1000) |
| Process execution | auditd `execve` keys `exec_user`, `exec_web` | `audit` log format | System daemons (auid unset) excluded; CWD/PROCTITLE records dropped |
| Network | auditd `connect` keys `net_connect`, `net_web` | `audit` | Successful IPv4/IPv6 connects of user sessions and `www-data` only |
| Web | nginx `access.log` (combined), `error.log` | `apache`, `syslog` | Error log at `warn` |
| DNS | dnsmasq query log (journald; local copy `/var/log/dnsmasq.log`) | journald + custom decoder | Replies decoded but not alerted (level 0) |
| File integrity | syscheck realtime: `/srv/lab`, `/var/www/lab`, `/etc/nginx`, cron, sshd, sudoers, systemd units | `agent.conf` group `web-lnx` | Swap files ignored, 20 000 entry cap, full scan every 12 h |
| System configuration | auditd watches: sshd, cron, systemd units, hosts/netplan, audit config, localtime, kernel modules | `audit` | Write/attribute changes only |

Disk bounds: auditd 5 × 8 MB (Ubuntu default rotation); duplicate nginx/audit inputs auto-added by the agent installer are removed (`provision.sh`), journald 200 MB, dnsmasq log 3 × 20 MB, indexer ISM deletes `wazuh-alerts-*` after 30 days, vulnerability detection disabled.

## Raw event → normalized field mapping

Wazuh decodes on the manager before indexing; Filebeat ships the JSON alert to `wazuh-alerts-4.x-*`.

| Raw event | Decoder | Key normalized fields | Rule |
|-----------|---------|-----------------------|------|
| `sshd: Accepted publickey for sentinel from 10.10.10.1 port 50000` | sshd (stock) | `data.srcip`, `data.srcuser`/`data.dstuser`, `data.srcport` | 5715 |
| `sshd: Invalid user X from IP` / `Failed password` | sshd (stock) | `data.srcip`, `data.srcuser` | 5710 / 5760 |
| `sudo: sentinel : ... COMMAND=/usr/bin/true` | sudo (stock) | `data.srcuser`, `data.dstuser`, `data.command` | 5402 |
| auditd SYSCALL+EXECVE (key `exec_user`) | auditd (stock) | `data.audit.key`, `data.audit.exe`, `data.audit.command`, `data.audit.auid`, `data.audit.euid`, `data.audit.execve.a0..` | 100010–100012 |
| auditd SYSCALL (key `identity`, `cron`, …) | auditd (stock) | `data.audit.key`, `data.audit.exe`, `data.audit.file.name` | 100014, 100015 |
| nginx `10.10.10.1 - - [..] "GET / HTTP/1.1" 200 36 "-" "curl"` | web-accesslog (stock) | `data.srcip`, `data.protocol`, `data.url`, `data.id` (status) | 100030, stock 311xx |
| `dnsmasq[812]: query[A] example.com from 127.0.0.1` | sentinelops-dnsmasq | `data.dns.query_type`, `data.dns.query`, `data.srcip` | 100020 |
| FIM file add/modify/delete | syscheck | `syscheck.path`, `syscheck.event`, `syscheck.sha256_after`, `syscheck.uname_after` | 554 / 550 / 553 |

All alerts also carry `agent.name`, `agent.ip`, `rule.id`, `rule.level`, `rule.groups`, `rule.mitre.*`, `timestamp`.

## Windows endpoint WIN-SRV01 (P4.6)

Same principle: a small Sysmon policy plus the agent's default Windows channels. Design and validation: [WINDOWS_MONITORING.md](WINDOWS_MONITORING.md).

| Category | Source | Collection | Noise control |
|----------|--------|------------|---------------|
| Authentication | Security 4624/4625/4634/4672 | agent default `eventchannel` (Security) | stock query of the agent |
| Process creation | Sysmon EID 1 | `eventchannel` Microsoft-Windows-Sysmon/Operational (group `win-srv`) | agent, Sysmon, WmiPrvSE and conhost excluded |
| Network connections | Sysmon EID 3 | same | script hosts/LOLBins and ports 3389/5985/445 only |
| Registry changes | Sysmon EID 12/13/14 | same | only `\SOFTWARE\SentinelOpsLab` and `\CurrentVersion\Run*` |
| Registry FIM | Wazuh `windows_registry` scan | `agent.conf` group `win-srv` | lab key and HKLM Run/RunOnce added to the defaults; `W32Time\Config` ignored |
| File integrity | syscheck realtime `C:\SentinelOpsLab` + agent defaults | `agent.conf` | defaults scanned every 12 h |
| Administrative activity | Security/System channels | agent default | stock rules |

Disk bounds: Sysmon log default size (64 MB), agent defaults otherwise. Eventchannel string fields keep Windows backslashes doubled (`C:\\Windows\\...`); search them with wildcards (`data.win.eventdata.targetObject:*SentinelOpsLab*`).

| Raw event | Decoder | Key normalized fields | Rule |
|-----------|---------|-----------------------|------|
| Sysmon 12 CreateKey/DeleteKey/DeleteValue on `HKLM\SOFTWARE\SentinelOpsLab\...` | windows_eventchannel | `data.win.eventdata.eventType`, `data.win.eventdata.targetObject`, `data.win.eventdata.image`, `data.win.eventdata.user` | 100042 |
| Sysmon 13 SetValue (lab key) | windows_eventchannel | same + `data.win.eventdata.details` (new data) | 100043 |
| Sysmon 14 RenameKey (lab key) | windows_eventchannel | same + `data.win.eventdata.newName` | 100044 |
| Sysmon 13 SetValue on `...\CurrentVersion\Run(Once)` | windows_eventchannel | as 100043 | 100045 (T1547.001) |
| Sysmon 1 process creation | windows_eventchannel | `data.win.eventdata.image`, `commandLine`, `parentImage`, `user`, `hashes` | 100040 / stock 92xxx |
| Sysmon 3 network connection | windows_eventchannel | `data.win.eventdata.image`, `destinationIp`, `destinationPort`, `initiated` | 100041 / stock 921xx |
| Security 4625 logon failure | windows_eventchannel | `data.win.eventdata.targetUserName`, `logonType`, `ipAddress`, `status` | 60122 |
| Registry FIM key/value added, modified, deleted | syscheck | `syscheck.path`, `syscheck.value_name`, `syscheck.event`, `syscheck.arch`, `syscheck.sha256_after`, `syscheck.diff` (lab key) | 598/594/597, 752/750/751 |
