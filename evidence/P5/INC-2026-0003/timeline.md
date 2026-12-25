# Chronologie INC-2026-0003 (générée depuis l'index, UTC)

Événements liés à l'incident par une observable (compte, indicateur de labo, dossier de labo) ou par une règle de corrélation, CTI ou d'endiguement. Source : `timeline.jsonl`.

| Heure | Règle | Niv. | Catégorie | Corr. | MITRE | Description | Détail |
|---|---|---|---|---|---|---|---|
| 00:07:13.676 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 00:07:14.204 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:14.221 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 00:07:14.488 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:14.564 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:14.571 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:14.577 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:14.583 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:14.643 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:14.781 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=1000) | /usr/bin/rm |
| 00:07:14.801 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:14.818 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 00:07:14.827 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:14.843 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 00:07:14.850 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:14.867 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 00:07:14.875 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:14.892 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 00:07:14.974 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 00:07:15.010 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 00:07:15.012 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 00:07:15.708 | 100232 | 3 | containment |  |  | SentinelOps containment: action skipped for 10.10.10.66: demonstration mode is off | skipped 10.10.10.66 |
| 00:07:15.829 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:07:15.830 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:19.813 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:25.861 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:28.079 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 00:07:28.082 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 00:07:28.084 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 00:07:28.086 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 00:07:28.088 | 100210 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: SSH activity from lab IoC IP 10.10.10.66 | 10.10.10.66 / sentinel |
| 00:07:28.898 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:07:28.960 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:07:29.019 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:07:29.086 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:07:29.152 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:07:29.676 | 100230 | 8 | containment |  |  | SentinelOps containment: inbound traffic from lab indicator 10.10.10.66 blocked (rule 100210) | block 10.10.10.66 |
| 00:07:29.678 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 00:07:29.680 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 00:07:29.682 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 00:07:29.684 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 00:07:30.233 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:34.072 | 100107 | 13 | correlation | R1b | T1110.001,T1078 | SentinelOps R1b: SSH login of sentinel from IoC-listed source 10.10.10.66 [LAB indicator] after repeated SSH attempts (5 | 10.10.10.66 / sentinel |
| 00:07:35.808 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:37.677 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:37.692 | 100010 | 3 | process |  | T1059 | Audit: user command executed: useradd (auid=1000, euid=0) | /usr/sbin/useradd |
| 00:07:38.072 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:38.074 | 5901 | 8 | privilege |  |  | New group added to the system. |  |
| 00:07:38.076 | 5902 | 8 | privilege |  | T1136 | New user added to the system. | inc0003 |
| 00:07:38.085 | 5555 | 3 | other |  |  | PAM: User changed password. | inc0003 |
| 00:07:39.678 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:39.696 | 100010 | 3 | process |  | T1059 | Audit: user command executed: su (auid=1000, euid=0) | /usr/bin/su |
| 00:07:39.707 | 100010 | 3 | process |  | T1059 | Audit: user command executed: bash (auid=1000, euid=1001) | /usr/bin/bash |
| 00:07:39.707 | 100010 | 3 | process |  | T1059 | Audit: user command executed: locale-check (auid=1000, euid=1001) | /usr/bin/locale-check |
| 00:07:39.717 | 100010 | 3 | process |  | T1059 | Audit: user command executed: locale (auid=1000, euid=1001) | /usr/bin/locale |
| 00:07:39.723 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:39.743 | 100010 | 3 | process |  | T1059 | Audit: user command executed: usermod (auid=1000, euid=0) | /usr/sbin/usermod |
| 00:07:40.073 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:40.077 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0003 authenticated within 10 min of creation | inc0003 |
| 00:07:40.079 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0003 |
| 00:07:40.083 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:07:40.087 | 2947 | 5 | other |  | T1136 | User added to group sudo. | inc0003 |
| 00:07:40.089 | 2947 | 5 | other |  | T1136 | User added to group sudo. | inc0003 |
| 00:07:41.809 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:41.824 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:41.841 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:41.843 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:41.845 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:41.848 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:41.873 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:41.890 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:41.892 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:41.894 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:41.896 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:42.094 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0003 |
| 00:07:42.096 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0003 authenticated within 10 min of creation | inc0003 |
| 00:07:42.098 | 100102 | 11 | correlation | R3 | T1098,T1548.003 | SentinelOps R3: inc0003 was added to a privileged group and executed '/usr/bin/id' as root within 15 min | root |
| 00:07:42.104 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0003 |
| 00:07:42.107 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0003 |
| 00:07:42.109 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0003 authenticated within 10 min of creation | inc0003 |
| 00:07:42.111 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0003 |
| 00:07:43.685 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:43.702 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:43.704 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:43.706 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:43.708 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:44.075 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 00:07:44.078 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0003 |
| 00:07:44.080 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0003 |
| 00:07:44.082 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0003 authenticated within 10 min of creation | inc0003 |
| 00:07:44.084 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0003 |
| 00:07:45.811 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:46.097 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 00:07:46.099 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0003 |
| 00:07:46.101 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0003 |
| 00:07:46.103 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0003 authenticated within 10 min of creation | inc0003 |
| 00:07:46.106 | 5503 | 5 | authentication |  | T1110.001 | PAM: User login failed. | inc0003 |
| 00:07:46.116 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:46.133 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:46.135 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:46.137 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:46.139 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:48.077 | 5401 | 5 | privilege |  | T1548.003 | Failed attempt to run sudo. | root |
| 00:07:48.079 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0003 |
| 00:07:50.075 | 5407 | 3 | privilege |  | T1548.003 | Successful sudo executed. | inc0003 |
| 00:07:50.075 | 100101 | 10 | correlation | R2 | T1136.001,T1078.003 | SentinelOps R2: newly created local account inc0003 authenticated within 10 min of creation | inc0003 |
| 00:07:50.077 | 100103 | 12 | correlation | R4 | T1110.001,T1548.003 | SentinelOps R4: sudo by inc0003 succeeded after repeated failed password attempts (3 in 5 min) | root |
| 00:07:50.084 | 5502 | 3 | other |  |  | PAM: Login session closed. | inc0003 |
| 00:07:50.086 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:50.103 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:07:50.105 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:50.107 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:50.109 | 100013 | 3 | network |  |  | Audit: outbound network connection by /usr/bin/sudo (key=net_connect) | /usr/bin/sudo |
| 00:07:51.815 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:07:56.234 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:01.818 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:07.814 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:12.199 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:17.817 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:23.816 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:27.819 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:33.819 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:38.239 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:43.820 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:49.818 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:53.871 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:08:59.826 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:04.246 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:09.828 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:15.843 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:20.257 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:25.871 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:29.694 | 100231 | 5 | containment |  |  | SentinelOps containment: block on 10.10.10.66 released (timeout reached, automatic reversal) | release 10.10.10.66 |
| 00:09:30.100 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 00:09:31.835 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:31.842 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 00:09:32.161 | 100230 | 8 | containment |  |  | SentinelOps containment: inbound traffic from lab indicator 10.10.10.66 blocked (rule 100211) | block 10.10.10.66 |
| 00:09:32.269 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:09:33.757 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 00:09:35.871 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:37.222 | 100213 | 12 | cti_match |  |  | SentinelOps CTI [LAB indicator]: file with lab IoC SHA256 written: /srv/lab/inc0003/payload.txt | /srv/lab/inc0003/payload.txt |
| 00:09:37.230 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-1.txt |
| 00:09:37.241 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-2.txt |
| 00:09:37.247 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-3.txt |
| 00:09:37.252 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-4.txt |
| 00:09:37.257 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-5.txt |
| 00:09:37.263 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-6.txt |
| 00:09:37.268 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-7.txt |
| 00:09:37.274 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-8.txt |
| 00:09:37.280 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-9.txt |
| 00:09:37.287 | 100106 | 10 | correlation | R5 | T1486 | SentinelOps R5: burst of new files in monitored paths (10 in 60 s), last: /srv/lab/inc0003/doc-10.txt | /srv/lab/inc0003/doc-10.txt |
| 00:09:37.293 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-11.txt |
| 00:09:37.300 | 554 | 5 | fim |  |  | File added to the system. | /srv/lab/inc0003/doc-12.txt |
| 00:09:37.349 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: sha256 96055213607231abb76cbc2bd334392c86b4512e1a71c8317a2bd9e05bdf0be4 [lab] lab: note=SHA2 | sha256=96055213607231abb76cbc2bd334392c86b4512e1a71c8317a2bd9e05bdf0be4 |
| 00:09:37.733 | 100010 | 3 | process |  | T1059 | Audit: user command executed: iptables (auid=1000, euid=0) | /usr/sbin/xtables-nft-multi |
| 00:09:37.765 | 100010 | 3 | process |  | T1059 | Audit: user command executed: dig (auid=1000, euid=1000) | /usr/bin/dig |
| 00:09:37.771 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.789 | 100010 | 3 | process |  | T1059 | Audit: user command executed: install (auid=1000, euid=0) | /usr/bin/install |
| 00:09:37.795 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.812 | 100010 | 3 | process |  | T1059 | Audit: user command executed: install (auid=1000, euid=0) | /usr/bin/install |
| 00:09:37.829 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.840 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:37.846 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.863 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:37.869 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.886 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:37.892 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.909 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:37.916 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.933 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:37.939 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.956 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:37.962 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:37.979 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:37.986 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:38.002 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:38.009 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:38.026 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:38.032 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:38.049 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:38.055 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:38.072 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:38.078 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:38.095 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:38.106 | 100233 | 4 | containment |  |  | SentinelOps containment: duplicate action ignored for 10.10.10.66 | duplicate 10.10.10.66 |
| 00:09:38.108 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.121 | 100212 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: DNS query for lab IoC domain c2-test.sentinelops.invalid | 127.0.0.1 / c2-test.sentinelops.invalid |
| 00:09:38.125 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.131 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.137 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.144 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.150 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.157 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.163 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.169 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.176 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.182 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.188 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.195 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.201 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.207 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:38.684 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: domain c2-test.sentinelops.invalid [lab] lab: note=Lab IoC domain under the reserved .invali | domain=c2-test.sentinelops.invalid |
| 00:09:41.844 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:42.120 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:43.314 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-1.txt |
| 00:09:43.322 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-2.txt |
| 00:09:43.329 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-3.txt |
| 00:09:43.337 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-4.txt |
| 00:09:43.344 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-5.txt |
| 00:09:43.352 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-6.txt |
| 00:09:43.359 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-7.txt |
| 00:09:43.366 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-8.txt |
| 00:09:43.373 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-9.txt |
| 00:09:43.381 | 100104 | 10 | correlation | R5 | T1486,T1565.001 | SentinelOps R5: burst of monitored file modifications (10 in 60 s), last: /srv/lab/inc0003/doc-10.txt | /srv/lab/inc0003/doc-10.txt |
| 00:09:43.388 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-11.txt |
| 00:09:43.396 | 550 | 7 | fim |  | T1565.001 | Integrity checksum changed. | /srv/lab/inc0003/doc-12.txt |
| 00:09:43.703 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.720 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.726 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.743 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.750 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.767 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.773 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.790 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.796 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.814 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.820 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.838 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.844 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.862 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.868 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.886 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.892 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.910 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.916 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.933 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.939 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.956 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:43.963 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:09:43.980 | 100010 | 3 | process |  | T1059 | Audit: user command executed: tee (auid=1000, euid=0) | /usr/bin/tee |
| 00:09:44.104 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.108 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.115 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.121 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.127 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.134 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.140 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.147 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.153 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.159 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.166 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:44.172 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:09:47.840 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:48.017 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:09:48.327 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:11.878 | 100010 | 3 | process |  | T1059 | Audit: user command executed: bash (auid=1000, euid=1000) | /usr/bin/bash |
| 00:10:11.919 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 00:10:11.928 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 00:10:11.930 | 100010 | 3 | process |  | T1059 | Audit: user command executed: getent (auid=1000, euid=1000) | /usr/bin/getent |
| 00:10:11.955 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 00:10:12.145 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 00:10:12.157 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:10:12.174 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ls (auid=1000, euid=0) | /usr/bin/ls |
| 00:10:12.181 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:10:12.197 | 100010 | 3 | process |  | T1059 | Audit: user command executed: crontab (auid=1000, euid=0) | /usr/bin/crontab |
| 00:10:12.274 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:10:12.280 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:10:12.302 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:10:12.308 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:10:12.321 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:10:12.418 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:10:12.435 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ls (auid=1000, euid=0) | /usr/bin/ls |
| 00:10:12.441 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:10:12.461 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sha256sum (auid=1000, euid=0) | /usr/bin/sha256sum |
| 00:10:13.859 | 100010 | 3 | process |  | T1059 | Audit: user command executed: touch (auid=1000, euid=1000) | /usr/bin/touch |
| 00:10:13.998 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:14.529 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:10:19.869 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:24.274 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:29.883 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:35.848 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:39.853 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:45.850 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:50.350 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:10:55.853 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:07.806 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:08.008 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:11.882 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:16.280 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:21.875 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:27.853 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:32.323 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:32.331 | 100231 | 5 | containment |  |  | SentinelOps containment: block on 10.10.10.66 released (timeout reached, automatic reversal) | release 10.10.10.66 |
| 00:11:35.734 | 100211 | 10 | cti_match |  |  | SentinelOps CTI [LAB indicator]: web request from lab IoC IP 10.10.10.66 to / | 10.10.10.66 / / |
| 00:11:35.755 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 00:11:35.812 | 100010 | 3 | process |  | T1059 | Audit: user command executed: curl (auid=1000, euid=1000) | /usr/bin/curl |
| 00:11:35.819 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=1000) | /usr/bin/rm |
| 00:11:35.821 | 100220 | 10 | cti_enrichment |  |  | SentinelOps CTI enrichment: ip 10.10.10.66 [lab] lab: note=Lab IoC IP: temporary /32 alias on WEB-LNX01 lo used as sourc | ip=10.10.10.66 |
| 00:11:36.144 | 100232 | 3 | containment |  |  | SentinelOps containment: action skipped for 10.10.10.66: demonstration mode is off | skipped 10.10.10.66 |
| 00:11:37.862 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:39.946 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-5.txt |
| 00:11:39.952 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-11.txt |
| 00:11:39.952 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-10.txt |
| 00:11:39.952 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-1.txt |
| 00:11:39.953 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-12.txt |
| 00:11:39.961 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-3.txt |
| 00:11:39.961 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-2.txt |
| 00:11:39.961 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-4.txt |
| 00:11:39.961 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-6.txt |
| 00:11:40.140 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:11:40.144 | 5903 | 3 | privilege |  | T1531 | Group (or user) deleted from the system. | inc0003 |
| 00:11:40.157 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:11:40.164 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:11:40.183 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:11:40.190 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:11:40.196 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:11:40.259 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:11:40.276 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 00:11:40.326 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:11:40.343 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 00:11:40.350 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:11:40.367 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 00:11:40.401 | 100010 | 3 | process |  | T1059 | Audit: user command executed: id (auid=1000, euid=1000) | /usr/bin/id |
| 00:11:40.409 | 100010 | 3 | process |  | T1059 | Audit: user command executed: grep (auid=1000, euid=1000) | /usr/bin/grep |
| 00:11:40.458 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:11:40.475 | 100010 | 3 | process |  | T1059 | Audit: user command executed: userdel (auid=1000, euid=0) | /usr/sbin/userdel |
| 00:11:40.483 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:11:40.500 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 00:11:40.507 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:11:40.524 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=0) | /usr/bin/rm |
| 00:11:40.530 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 00:11:40.532 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |
| 00:11:40.950 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-7.txt |
| 00:11:40.950 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-8.txt |
| 00:11:40.952 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/doc-9.txt |
| 00:11:40.954 | 553 | 7 | fim |  | T1070.004,T1485 | File deleted. | /srv/lab/inc0003/payload.txt |
| 00:11:43.857 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:11:44.133 | 100010 | 3 | process |  | T1059 | Audit: user command executed: cat (auid=1000, euid=1000) | /usr/bin/cat |
| 00:12:14.541 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:12:16.267 | 5402 | 3 | privilege |  | T1548.003 | Successful sudo to ROOT executed. | root |
| 00:12:16.525 | 100010 | 3 | process |  | T1059 | Audit: user command executed: sudo (auid=1000, euid=0) | /usr/bin/sudo |
| 00:12:16.542 | 100010 | 3 | process |  | T1059 | Audit: user command executed: ip (auid=1000, euid=0) | /usr/bin/ip |
| 00:12:16.548 | 100010 | 3 | process |  | T1059 | Audit: user command executed: rm (auid=1000, euid=1000) | /usr/bin/rm |
| 00:12:16.672 | 100231 | 5 | containment |  |  | SentinelOps containment: block on  released (manual release of all SentinelOps rules (no SentinelOps rule present)) | release  |

## Réponses de l'investigation (PB01 §4)

- Quoi : R1b 100107: SentinelOps R1b: SSH login of sentinel from IoC-listed source 10.10.10 ; R2 100101: SentinelOps R2: newly created local account inc0003 authenticated with ; R3 100102: SentinelOps R3: inc0003 was added to a privileged group and executed ' ; R4 100103: SentinelOps R4: sudo by inc0003 succeeded after repeated failed passwo ; R5 100104: SentinelOps R5: burst of monitored file modifications (10 in 60 s), la ; R5 100106: SentinelOps R5: burst of new files in monitored paths (10 in 60 s), la
- Quand : 2026-12-25T00:07:13.676+0000 → 2026-12-25T00:12:16.672+0000
- Poste : soc-wazuh, web-lnx01 ; comptes : inc0003, sentinel ; adresse source : 10.10.10.66, 127.0.0.1
- Authentification réussie (rejeu) : 2026-12-25T00:07:34.072+0000 ; événements ensuite : 272
- CTI : ip=10.10.10.66 [lab=true, sources=lab] ; sha256=96055213607231abb76cbc2bd334392c86b4512e1a71c8317a2bd9e05bdf0be4 [lab=true, sources=lab] ; domain=c2-test.sentinelops.invalid [lab=true, sources=lab]
- Endiguement et levée : 00:07:15 100232 skipped 10.10.10.66 (demonstration mode is off) ; 00:07:29 100230 block 10.10.10.66 (lab indicator matched; temporary DROP of inbound traffic) ; 00:07:29 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 00:07:29 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 00:07:29 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 00:07:29 100233 duplicate 10.10.10.66 (execd reports an active response for this key) ; 00:09:29 100231 release 10.10.10.66 (timeout reached, automatic reversal) ; 00:09:32 100230 block 10.10.10.66 (lab indicator matched; temporary DROP of inbound traffic) ; 00:09:38 100233 duplicate 10.10.10.66 (iptables rule already present) ; 00:11:32 100231 release 10.10.10.66 (timeout reached, automatic reversal) ; 00:11:36 100232 skipped 10.10.10.66 (demonstration mode is off)
