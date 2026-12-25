# Chronologie INC-2026-0004 (générée depuis l'index, UTC)

Événements liés à l'incident par une observable (compte, indicateur de labo, dossier de labo) ou par une règle de corrélation, CTI ou d'endiguement. Source : `timeline.jsonl`.

| Heure | Règle | Niv. | Catégorie | Corr. | MITRE | Description | Détail |
|---|---|---|---|---|---|---|---|
| 10:13:39.239 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:13:39.320 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:13:39.336 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:13:39.476 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:13:40.841 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:13:40.980 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=1000) | /usr/bin/rm |
| 10:13:41.000 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:13:41.016 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 10:13:41.024 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:13:41.041 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:13:41.048 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:13:41.064 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 10:13:41.067 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:13:41.077 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:13:41.086 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:13:41.096 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:13:41.180 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:13:41.331 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:13:41.370 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:13:41.389 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:13:41.389 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:13:41.389 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:13:41.477 | 100232 | 3 | containment |  |  | SentinelOps containment: action skipped for 10.10.10.66: demonstration mode is off | skipped 10.10.10.66 |
| 10:13:41.527 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:13:46.862 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:13:50.845 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:13:55.174 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:13:55.176 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:13:55.179 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:13:55.182 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:13:55.184 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 10:13:55.615 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:13:55.684 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:13:55.756 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:13:55.827 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:13:55.897 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:13:56.810 | 100230 | 8 | containment |  |  | SentinelOps containment: inbound traffic from lab indicator 10.10.10.66 blocked (rule 100210) | block 10.10.10.66 |
| 10:13:56.810 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:13:56.821 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:13:56.821 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:13:56.821 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:13:56.862 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:13:59.164 | 100107 | 13 | correlation | R1b | T1110.001,T1078 | SentinelOps R1b: SSH login of sentinel from IoC-listed source 10.10.10.66 [LAB indicator] after repeated SSH attempts (5 | 10.10.10.66 / sentinel |
| 10:14:01.318 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:03.166 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:14:03.168 | 5901 | 8 | privilege |  |  | New group added to the system. |  |
| 10:14:03.170 | 5902 | 8 | privilege |  | T1136 | New user added to the system. | inc0004 |
| 10:14:03.179 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:03.197 | 100010 | 3 | process |  | T1059 | Audit: user command executed: useradd (auid=1000, euid=0) | /usr/sbin/useradd |
| 10:14:05.167 | 5555 | 3 | other |  |  | PAM: User changed password. | inc0004 |
| 10:14:06.713 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:06.728 | 100010 | 3 | process |  | T1059 | Audit: user command executed: su (auid=1000, euid=0) | /usr/bin/su |
| 10:14:06.738 | 100010 | 3 | process |  | T1059 | Audit: user command executed: bash (auid=1000, euid=1001) | /usr/bin/bash |
| 10:14:06.740 | 100010 | 3 | process |  | T1059 | Audit: user command executed: locale-check (auid=1000, euid=1001) | /usr/bin/locale-check |
| 10:14:06.743 | 100010 | 3 | process |  | T1059 | Audit: user command executed: locale (auid=1000, euid=1001) | /usr/bin/locale |
| 10:14:06.755 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:06.772 | 100010 | 3 | process |  | T1059 | Audit: user command executed: usermod (auid=1000, euid=0) | /usr/sbin/usermod |
| 10:14:06.945 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:07.167 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:14:07.171 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0004 authenticated within 10 min of creation | inc0004 |
| 10:14:07.173 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0004 |
| 10:14:07.177 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:14:07.182 | 2947 | 5 | other |  | T1136 | User added to group sudo. | inc0004 |
| 10:14:07.184 | 2947 | 5 | other |  | T1136 | User added to group sudo. | inc0004 |
| 10:14:08.714 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:08.735 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:08.735 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:08.735 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:08.735 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:08.767 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:08.777 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:08.786 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:08.786 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:08.786 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:09.177 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0004 |
| 10:14:09.177 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0004 authenticated within 10 min of creation | inc0004 |
| 10:14:09.179 | 100102 | 11 | correlation | R3 | T1098,T1548.003 | SentinelOps R3: inc0004 was added to a privileged group and executed '/usr/bin/id' as root within 15 min | root |
| 10:14:09.185 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0004 |
| 10:14:09.188 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0004 |
| 10:14:09.190 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0004 authenticated within 10 min of creation | inc0004 |
| 10:14:09.192 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0004 |
| 10:14:10.720 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:10.737 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:10.739 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:10.741 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:10.743 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:11.180 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 10:14:11.182 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0004 |
| 10:14:11.184 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0004 |
| 10:14:11.186 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0004 authenticated within 10 min of creation | inc0004 |
| 10:14:11.188 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0004 |
| 10:14:12.847 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:12.862 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:12.879 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:12.881 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:12.883 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:12.885 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:13.201 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 10:14:13.203 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0004 |
| 10:14:13.206 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0004 |
| 10:14:13.208 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0004 authenticated within 10 min of creation | inc0004 |
| 10:14:13.210 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0004 |
| 10:14:15.182 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 10:14:15.184 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0004 |
| 10:14:16.714 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:16.729 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:14:16.732 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:16.734 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:16.736 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 10:14:17.180 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0004 authenticated within 10 min of creation | inc0004 |
| 10:14:17.180 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0004 |
| 10:14:17.182 | 100103 | 12 | correlation | R4 | T1110.001,T1548.003 | SentinelOps R4: sudo by inc0004 succeeded after repeated failed password attempts (3 in 5 min) | root |
| 10:14:17.188 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0004 |
| 10:14:17.340 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:22.860 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:28.870 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:32.856 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:38.852 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:43.350 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:48.857 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:54.858 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:14:59.230 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:04.865 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:10.729 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:14.884 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:20.865 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:25.353 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:30.887 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:36.877 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:40.880 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:46.898 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:51.416 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:56.735 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 10:15:56.746 | 100231 | 5 | containment |  |  | SentinelOps containment: block on 10.10.10.66 released (timeout reached, automatic reversal) | release 10.10.10.66 |
| 10:15:56.913 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:15:57.006 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:15:57.048 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:15:57.243 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:15:57.258 | 100230 | 8 | containment |  |  | SentinelOps containment: inbound traffic from lab indicator 10.10.10.66 blocked (rule 100211) | block 10.10.10.66 |
| 10:15:58.786 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:16:02.873 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:03.830 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/payload.txt |
| 10:16:03.846 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-1.txt |
| 10:16:03.852 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-2.txt |
| 10:16:03.859 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-3.txt |
| 10:16:03.867 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-4.txt |
| 10:16:03.881 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-5.txt |
| 10:16:03.889 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-6.txt |
| 10:16:03.901 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-7.txt |
| 10:16:03.910 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-8.txt |
| 10:16:03.920 | 100106 | 10 | correlation | R5 | T1486 | SentinelOps R5: burst of new files in monitored paths (10 in 60 s), last: /srv/lab/inc0004/doc-9.txt | /srv/lab/inc0004/doc-9.txt |
| 10:16:03.929 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-10.txt |
| 10:16:03.937 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-11.txt |
| 10:16:03.946 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0004/doc-12.txt |
| 10:16:04.770 | 100010 | 3 | process |  | T1059 | Audit: user command executed: iptables (auid=1000, euid=0) | /usr/sbin/xtables-nft-multi |
| 10:16:04.802 | 100010 | 3 | process |  | T1059 | Audit: user command executed: dig (auid=1000, euid=1000) | /usr/bin/dig |
| 10:16:04.808 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.825 | 100010 | 3 | process |  | T1059 | Audit: user command executed: install (auid=1000, euid=0) | /usr/bin/install |
| 10:16:04.831 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.848 | 100010 | 3 | process |  | T1059 | Audit: user command executed: install (auid=1000, euid=0) | /usr/bin/install |
| 10:16:04.859 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.875 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:04.882 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.898 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:04.905 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.922 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:04.928 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.945 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:04.951 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.968 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:04.974 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:04.991 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:04.998 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:05.014 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:05.021 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:05.038 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:05.044 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:05.061 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:05.067 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:05.084 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:05.090 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:05.107 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:05.113 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:05.131 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:05.141 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 10:16:05.213 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.223 | 100212 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: DNS query for lab IoC domain c2-test.sentinelops.invalid | 127.0.0.1 / c2-test.sentinelops.invalid |
| 10:16:05.227 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.234 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.240 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.247 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.253 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.259 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.266 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.272 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.278 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.285 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.291 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.299 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.305 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:05.311 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:06.338 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: domain c2-test.sentinelops.invalid [lab] lab: note=Lab IoC domain under the reserved .invali | domain=c2-test.sentinelops.invalid |
| 10:16:07.403 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:08.866 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:09.972 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-1.txt |
| 10:16:09.979 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-2.txt |
| 10:16:09.987 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-3.txt |
| 10:16:09.996 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-4.txt |
| 10:16:10.003 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-5.txt |
| 10:16:10.012 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-6.txt |
| 10:16:10.018 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-7.txt |
| 10:16:10.026 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-8.txt |
| 10:16:10.033 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-9.txt |
| 10:16:10.040 | 100104 | 10 | correlation | R5 | T1486,T1565.001 | SentinelOps R5: burst of monitored file modifications (10 in 60 s), last: /srv/lab/inc0004/doc-10.txt | /srv/lab/inc0004/doc-10.txt |
| 10:16:10.052 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-11.txt |
| 10:16:10.059 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0004/doc-12.txt |
| 10:16:10.738 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.755 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.761 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.778 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.785 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.802 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.809 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.825 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.831 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.848 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.854 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.871 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.877 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.894 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.900 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.917 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.923 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.940 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.946 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.963 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.970 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:10.987 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:10.993 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:11.010 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 10:16:11.217 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.221 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.228 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.235 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.241 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.248 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.254 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.260 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.267 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.273 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.280 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:11.286 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:12.869 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:13.322 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:13.664 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:36.900 | 100010 | 3 | process |  | T1059 | Audit: user command executed: bash (auid=1000, euid=1000) | /usr/bin/bash |
| 10:16:36.940 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 10:16:36.949 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 10:16:36.950 | 100010 | 3 | process |  | T1059 | Audit: user command executed: getent (auid=1000, euid=1000) | /usr/bin/getent |
| 10:16:36.975 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 10:16:37.164 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 10:16:37.179 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:37.196 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ls (auid=1000, euid=0) | /usr/bin/ls |
| 10:16:37.202 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:37.219 | 100010 | 3 | process |  | T1059 | Audit: user command executed: crontab (auid=1000, euid=0) | /usr/bin/crontab |
| 10:16:37.299 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:37.316 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ls (auid=1000, euid=0) | /usr/bin/ls |
| 10:16:37.322 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:16:37.341 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sha256sum (auid=1000, euid=0) | /usr/bin/sha256sum |
| 10:16:37.610 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:37.616 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:37.637 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:37.644 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:37.656 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:38.649 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:16:38.876 | 100010 | 3 | process |  | T1059 | Audit: user command executed: touch (auid=1000, euid=1000) | /usr/bin/touch |
| 10:16:39.020 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:43.431 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:48.879 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:54.880 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:16:59.326 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:04.892 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:10.752 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:14.915 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:20.919 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:25.447 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:30.887 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:36.885 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:41.279 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:46.886 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:51.408 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:56.966 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:17:58.771 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 10:17:58.794 | 100231 | 5 | containment |  |  | SentinelOps containment: block on 10.10.10.66 released (timeout reached, automatic reversal) | release 10.10.10.66 |
| 10:17:58.794 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:17:58.851 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 10:17:58.857 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=1000) | /usr/bin/rm |
| 10:17:59.262 | 100232 | 3 | containment |  |  | SentinelOps containment: action skipped for 10.10.10.66: demonstration mode is off | skipped 10.10.10.66 |
| 10:17:59.470 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 10:18:02.896 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:18:03.571 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-12.txt |
| 10:18:03.571 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-11.txt |
| 10:18:03.574 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-5.txt |
| 10:18:03.576 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-7.txt |
| 10:18:03.579 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-8.txt |
| 10:18:03.581 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-9.txt |
| 10:18:03.617 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-1.txt |
| 10:18:03.617 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-10.txt |
| 10:18:03.619 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-2.txt |
| 10:18:03.621 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-3.txt |
| 10:18:03.623 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-4.txt |
| 10:18:03.625 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/doc-6.txt |
| 10:18:03.627 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0004/payload.txt |
| 10:18:04.761 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:18:04.762 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 10:18:04.814 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:18:04.831 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 10:18:04.882 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:18:04.899 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:18:04.905 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:18:04.923 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:18:04.956 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 10:18:04.965 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 10:18:05.014 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:18:05.030 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 10:18:05.039 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:18:05.056 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 10:18:05.062 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 10:18:05.079 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 10:18:05.258 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:18:05.262 | 5903 | 3 | privilege |  | T1531 | Group (or user) deleted from the system. | inc0004 |
| 10:18:05.275 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:18:05.281 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:18:05.300 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:18:05.307 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:18:05.313 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 10:18:07.445 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 10:18:08.856 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |

## Réponses de l'investigation (PB01 §4)

- Quoi : R1b 100107: SentinelOps R1b: SSH login of sentinel from IoC-listed source 10.10.10 ; R2 100101: SentinelOps R2: newly created local account inc0004 authenticated with ; R3 100102: SentinelOps R3: inc0004 was added to a privileged group and executed ' ; R4 100103: SentinelOps R4: sudo by inc0004 succeeded after repeated failed passwo ; R5 100104: SentinelOps R5: burst of monitored file modifications (10 in 60 s), la ; R5 100106: SentinelOps R5: burst of new files in monitored paths (10 in 60 s), la
- Quand : 2026-12-25T10:13:39.239+0000 → 2026-12-25T10:18:08.856+0000
- Poste : soc-wazuh, web-lnx01 ; comptes : inc0004, sentinel ; adresse source : 10.10.10.66, 127.0.0.1
- Authentification réussie (rejeu) : 2026-12-25T10:13:59.164+0000 ; événements ensuite : 269
- CTI : ip=10.10.10.66 [lab=true, sources=lab] ; domain=c2-test.sentinelops.invalid [lab=true, sources=lab]
- Endiguement et levée : 10:13:41 100232 skipped 10.10.10.66 (demonstration mode is off) ; 10:13:56 100230 block 10.10.10.66 (lab indicator matched; temporary DROP of inbound traffic) ; 10:13:56 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:13:56 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:13:56 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:13:56 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 10:15:56 100231 release 10.10.10.66 (timeout reached, automatic reversal) ; 10:15:57 100230 block 10.10.10.66 (lab indicator matched; temporary DROP of inbound traffic) ; 10:16:05 100233 duplicate 10.10.10.66 (iptables rule already present) ; 10:17:58 100231 release 10.10.10.66 (timeout reached, automatic reversal) ; 10:17:59 100232 skipped 10.10.10.66 (demonstration mode is off)
