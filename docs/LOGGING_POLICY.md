# Logging policy and normalization (WEB-LNX01)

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
