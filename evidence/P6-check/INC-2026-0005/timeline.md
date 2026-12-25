# Chronologie INC-2026-0005 (générée depuis l'index, UTC)

Événements liés à l'incident par une observable (compte, indicateur de labo, dossier de labo) ou par une règle de corrélation, CTI ou d'endiguement. Source : `timeline.jsonl`.

| Heure | Règle | Niv. | Catégorie | Corr. | MITRE | Description | Détail |
|---|---|---|---|---|---|---|---|
| 10:20:44.776 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:20:45.333 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:20:45.409 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:20:45.416 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:20:45.422 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:20:45.428 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:20:45.434 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:20:45.475 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 10:20:45.477 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:20:46.582 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:20:46.777 | 100232 | 3 | containment |  |  | SentinelOps containment: action skipped for 10.10.10.66: demonstration mode is off | skipped 10.10.10.66 |
| 10:20:59.310 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:20:59.312 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:20:59.314 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:20:59.316 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:20:59.318 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:20:59.652 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:20:59.718 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:20:59.783 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:20:59.851 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:20:59.920 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:21:00.778 | 100230 | 8 | containment |  |  | SentinelOps containment: inbound traffic from lab indicator 10.10.10.66 blocked (rule 100210) | block 10.10.10.66 |
| 10:21:00.826 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:21:00.826 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:21:00.826 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:21:00.827 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:21:05.300 | 100107 | 13 | correlation | R1b | T1110.001,T1078 | SentinelOps R1b: SSH login of sentinel from IoC-listed source 10.10.10.66 [LAB indicator] after repeated SSH attempts (5 | 10.10.10.66 / sentinel |
| 10:21:09.301 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:21:09.346 | 5901 | 8 | privilege |  |  | New group added to the system. |  |
| 10:21:09.346 | 5902 | 8 | privilege |  | T1136 | New user added to the system. | inc0005 |
| 10:21:09.346 | 5555 | 3 | other |  |  | PAM: User changed password. | inc0005 |
| 10:21:11.302 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:21:11.306 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0005 authenticated within 10 min of creation | inc0005 |
| 10:21:11.308 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0005 |
| 10:21:11.312 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:21:11.316 | 2947 | 5 | other |  | T1136 | User added to group sudo. | inc0005 |
| 10:21:11.318 | 2947 | 5 | other |  | T1136 | User added to group sudo. | inc0005 |
| 10:21:13.302 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0005 |
| 10:21:13.305 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0005 authenticated within 10 min of creation | inc0005 |
| 10:21:13.307 | 100102 | 11 | correlation | R3 | T1098,T1548.003 | SentinelOps R3: inc0005 was added to a privileged group and executed '/usr/bin/id' as root within 15 min | root |
| 10:21:13.313 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0005 |
| 10:21:13.315 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0005 |
| 10:21:13.317 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0005 authenticated within 10 min of creation | inc0005 |
| 10:21:13.319 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0005 |
| 10:21:15.305 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 10:21:15.307 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0005 |
| 10:21:15.309 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0005 |
| 10:21:15.311 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0005 authenticated within 10 min of creation | inc0005 |
| 10:21:15.313 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0005 |
| 10:21:17.305 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 10:21:17.308 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0005 |
| 10:21:17.310 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0005 |
| 10:21:17.312 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0005 authenticated within 10 min of creation | inc0005 |
| 10:21:17.314 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0005 |
| 10:21:19.306 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 10:21:19.308 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0005 |
| 10:21:21.304 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0005 |
| 10:21:21.305 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0005 authenticated within 10 min of creation | inc0005 |
| 10:21:21.307 | 100103 | 12 | correlation | R4 | T1110.001,T1548.003 | SentinelOps R4: sudo by inc0005 succeeded after repeated failed password attempts (3 in 5 min) | root |
| 10:21:21.313 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0005 |
| 10:21:30.004 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:30.025 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:21:30.257 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:30.406 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=1000) | /usr/bin/rm |
| 10:21:30.423 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:30.444 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:21:30.445 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:30.463 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 10:21:30.472 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:30.493 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:30.493 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:21:30.512 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:21:30.521 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:30.541 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:21:30.631 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:21:30.777 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:30.912 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:31.063 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:31.296 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:31.450 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:31.450 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.469 | 100010 | 3 | process |  | T1059 | Audit: user command executed: useradd (auid=1000, euid=0) | /usr/sbin/useradd |
| 10:21:31.548 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.567 | 100010 | 3 | process |  | T1059 | Audit: user command executed: su (auid=1000, euid=0) | /usr/bin/su |
| 10:21:31.577 | 100010 | 3 | process |  | T1059 | Audit: user command executed: bash (auid=1000, euid=1001) | /usr/bin/bash |
| 10:21:31.577 | 100010 | 3 | process |  | T1059 | Audit: user command executed: locale-check (auid=1000, euid=1001) | /usr/bin/locale-check |
| 10:21:31.588 | 100010 | 3 | process |  | T1059 | Audit: user command executed: locale (auid=1000, euid=1001) | /usr/bin/locale |
| 10:21:31.594 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.614 | 100010 | 3 | process |  | T1059 | Audit: user command executed: usermod (auid=1000, euid=0) | /usr/sbin/usermod |
| 10:21:31.807 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:31.818 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.836 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.836 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.837 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.837 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.868 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.879 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.887 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.887 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.887 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.898 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.916 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.917 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.927 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.927 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.935 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.954 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.954 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:31.954 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:31.965 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:32.108 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:32.116 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:32.135 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:21:32.135 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:32.145 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:32.145 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:21:32.316 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:32.497 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:32.914 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:38.894 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:42.932 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:48.944 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:53.473 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:21:58.932 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:04.932 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:09.487 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:14.929 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:20.798 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:24.943 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:30.939 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:35.527 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:40.958 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:46.941 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:51.450 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:22:56.963 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:00.803 | 100231 | 5 | containment |  |  | SentinelOps containment: block on 10.10.10.66 released (timeout reached, automatic reversal) | release 10.10.10.66 |
| 10:23:01.351 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:01.460 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:23:01.607 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 10:23:02.808 | 100230 | 8 | containment |  |  | SentinelOps containment: inbound traffic from lab indicator 10.10.10.66 blocked (rule 100211) | block 10.10.10.66 |
| 10:23:02.809 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:03.080 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:23:03.418 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:23:06.977 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:08.002 | 100213 | 12 | cti_match |  |  | SentinelOps CTI [LAB indicator]: file with lab IoC SHA256 written: /srv/lab/inc0005/payload.txt | /srv/lab/inc0005/payload.txt |
| 10:23:08.013 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-1.txt |
| 10:23:08.019 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-2.txt |
| 10:23:08.025 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-3.txt |
| 10:23:08.036 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-4.txt |
| 10:23:08.042 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-5.txt |
| 10:23:08.047 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-6.txt |
| 10:23:08.053 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-7.txt |
| 10:23:08.058 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-8.txt |
| 10:23:08.064 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-9.txt |
| 10:23:08.221 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: sha256 96055213607231abb76cbc2bd334392c86b4512e1a71c8317a2bd9e05bdf0be4 [lab] lab: note=SHA2 | sha256=96055213607231abb76cbc2bd334392c86b4512e1a71c8317a2bd9e05bdf0be4 |
| 10:23:08.801 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:23:08.844 | 100010 | 3 | process |  | T1059 | Audit: user command executed: iptables (auid=1000, euid=0) | /usr/sbin/xtables-nft-multi |
| 10:23:08.876 | 100010 | 3 | process |  | T1059 | Audit: user command executed: dig (auid=1000, euid=1000) | /usr/bin/dig |
| 10:23:08.882 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:08.902 | 100010 | 3 | process |  | T1059 | Audit: user command executed: install (auid=1000, euid=0) | /usr/bin/install |
| 10:23:08.910 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:08.929 | 100010 | 3 | process |  | T1059 | Audit: user command executed: install (auid=1000, euid=0) | /usr/bin/install |
| 10:23:08.929 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:08.948 | 100010 | 3 | process |  | T1059 | Audit: user command executed: mv (auid=1000, euid=0) | /usr/bin/mv |
| 10:23:08.956 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:08.975 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:08.984 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.003 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.003 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.022 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.030 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.049 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.049 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.068 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.077 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.096 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.096 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.115 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.124 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.143 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.143 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.162 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.170 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.190 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.190 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.210 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.219 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:09.238 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:09.247 | 100106 | 10 | correlation | R5 | T1486 | SentinelOps R5: burst of new files in monitored paths (10 in 60 s), last: /srv/lab/inc0005/doc-12.txt | /srv/lab/inc0005/doc-12.txt |
| 10:23:09.247 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-11.txt |
| 10:23:09.247 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0005/doc-10.txt |
| 10:23:09.345 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.356 | 100212 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: DNS query for lab IoC domain c2-test.sentinelops.invalid | 127.0.0.1 / c2-test.sentinelops.invalid |
| 10:23:09.360 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.366 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.373 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.379 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.385 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.392 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.398 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.405 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.411 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.417 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.424 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.430 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.436 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.443 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:09.449 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:10.473 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: domain c2-test.sentinelops.invalid [lab] lab: note=Lab IoC domain under the reserved .invali | domain=c2-test.sentinelops.invalid |
| 10:23:12.940 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:13.231 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:14.098 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-1.txt |
| 10:23:14.106 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-2.txt |
| 10:23:14.115 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-3.txt |
| 10:23:14.124 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-4.txt |
| 10:23:14.130 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-5.txt |
| 10:23:14.137 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-6.txt |
| 10:23:14.144 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-7.txt |
| 10:23:14.151 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-8.txt |
| 10:23:14.159 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-9.txt |
| 10:23:14.166 | 100104 | 10 | correlation | R5 | T1486,T1565.001 | SentinelOps R5: burst of monitored file modifications (10 in 60 s), last: /srv/lab/inc0005/doc-10.txt | /srv/lab/inc0005/doc-10.txt |
| 10:23:14.174 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-11.txt |
| 10:23:14.181 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0005/doc-12.txt |
| 10:23:14.802 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.819 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.825 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.843 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.849 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.866 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.872 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.889 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.895 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.912 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.919 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.936 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.942 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.959 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.965 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:14.982 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:14.988 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:15.006 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:15.011 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:15.028 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:15.035 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:15.052 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:15.058 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:15.075 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:23:15.347 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.351 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.358 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.364 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.370 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.377 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.383 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.390 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.396 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.402 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.409 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:15.415 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:18.808 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:18.948 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:19.296 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:40.940 | 100010 | 3 | process |  | T1059 | Audit: user command executed: bash (auid=1000, euid=1000) | /usr/bin/bash |
| 10:23:40.986 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 10:23:40.995 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 10:23:40.997 | 100010 | 3 | process |  | T1059 | Audit: user command executed: getent (auid=1000, euid=1000) | /usr/bin/getent |
| 10:23:41.022 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 10:23:41.211 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 10:23:41.224 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:41.241 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ls (auid=1000, euid=0) | /usr/bin/ls |
| 10:23:41.247 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:41.264 | 100010 | 3 | process |  | T1059 | Audit: user command executed: crontab (auid=1000, euid=0) | /usr/bin/crontab |
| 10:23:41.408 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:41.414 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:41.436 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:41.442 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:41.455 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:41.568 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:41.585 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ls (auid=1000, euid=0) | /usr/bin/ls |
| 10:23:41.592 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:23:41.611 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sha256sum (auid=1000, euid=0) | /usr/bin/sha256sum |
| 10:23:42.714 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:23:43.059 | 100010 | 3 | process |  | T1059 | Audit: user command executed: touch (auid=1000, euid=1000) | /usr/bin/touch |
| 10:23:43.194 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:48.944 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:53.526 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:23:58.953 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:04.996 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:09.508 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:14.950 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:19.531 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:25.026 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:30.976 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:35.576 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:40.996 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:46.986 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:51.506 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:24:56.955 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:25:01.580 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:25:02.843 | 100231 | 5 | containment |  |  | SentinelOps containment: block on 10.10.10.66 released (timeout reached, automatic reversal) | release 10.10.10.66 |
| 10:25:06.819 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 10:25:06.829 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:25:06.905 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:25:06.912 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=1000) | /usr/bin/rm |
| 10:25:07.096 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:25:07.414 | 100232 | 3 | containment |  |  | SentinelOps containment: action skipped for 10.10.10.66: demonstration mode is off | skipped 10.10.10.66 |
| 10:25:07.611 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:25:10.757 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-5.txt |
| 10:25:10.765 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-1.txt |
| 10:25:10.765 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-12.txt |
| 10:25:10.765 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-10.txt |
| 10:25:10.765 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-11.txt |
| 10:25:10.773 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-3.txt |
| 10:25:10.773 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-4.txt |
| 10:25:10.773 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-2.txt |
| 10:25:10.776 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-6.txt |
| 10:25:10.783 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/payload.txt |
| 10:25:10.783 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-7.txt |
| 10:25:10.803 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-8.txt |
| 10:25:10.804 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0005/doc-9.txt |
| 10:25:10.876 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:10.887 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:25:10.895 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:10.916 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 10:25:10.967 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:10.986 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:25:10.986 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:11.005 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:25:11.041 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 10:25:11.041 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 10:25:11.084 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:25:11.387 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.394 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.398 | 5903 | 3 | privilege |  | T1531 | Group (or user) deleted from the system. | inc0005 |
| 10:25:11.411 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.417 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.436 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.443 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.449 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.455 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:25:11.479 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:11.496 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:25:11.502 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:11.519 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 10:25:11.527 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:11.545 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:25:11.551 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:25:11.568 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:25:11.574 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:25:12.959 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:25:13.240 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |

## Réponses de l'investigation (PB01 §4)

- Quoi : R1b 100107: SentinelOps R1b: SSH login of sentinel from IoC-listed source 10.10.10 ; R2 100101: SentinelOps R2: newly created local account inc0005 authenticated with ; R3 100102: SentinelOps R3: inc0005 was added to a privileged group and executed ' ; R4 100103: SentinelOps R4: sudo by inc0005 succeeded after repeated failed passwo ; R5 100104: SentinelOps R5: burst of monitored file modifications (10 in 60 s), la ; R5 100106: SentinelOps R5: burst of new files in monitored paths (10 in 60 s), la
- Quand : 2026-12-25T10:20:44.776+0000 → 2026-12-25T10:25:13.240+0000
- Poste : soc-wazuh, web-lnx01 ; comptes : inc0005, sentinel ; adresse source : 10.10.10.66, 127.0.0.1
- Authentification réussie (rejeu) : 2026-12-25T10:21:05.300+0000 ; événements ensuite : 296
- CTI : ip=10.10.10.66 [lab=true, sources=lab] ; sha256=96055213607231abb76cbc2bd334392c86b4512e1a71c8317a2bd9e05bdf0be4 [lab=true, sources=lab] ; domain=c2-test.sentinelops.invalid [lab=true, sources=lab]
- Endiguement et levée : 10:20:46 100232 skipped 10.10.10.66 (demonstration mode is off) ; 10:21:00 100230 block 10.10.10.66 (lab indicator matched; temporary DROP of inbound traffic) ; 10:21:00 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:21:00 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:21:00 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:21:00 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:23:00 100231 release 10.10.10.66 (timeout reached, automatic reversal) ; 10:23:02 100230 block 10.10.10.66 (lab indicator matched; temporary DROP of inbound traffic) ; 10:23:08 100233 duplicate 10.10.10.66 (iptables rule already present) ; 10:25:02 100231 release 10.10.10.66 (timeout reached, automatic reversal) ; 10:25:07 100232 skipped 10.10.10.66 (demonstration mode is off)
