#!/usr/bin/env bash
# SOC-WAZUH health for the demonstration (run as wazuh-user with sudo). Prints key=value lines, never a secret.
set -uo pipefail
for s in wazuh-manager wazuh-indexer wazuh-dashboard filebeat; do echo "svc_$s=$(systemctl is-active "$s")"; done
sudo python3 - <<'EOF'
import base64, json, ssl, urllib.request
pw = next(l.split("=", 1)[1].strip() for l in open("/etc/sentinelops/wazuh-passwords.txt") if l.startswith("admin="))
req = urllib.request.Request("https://127.0.0.1:9200/_cluster/health",
                             headers={"Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()})
try:
    h = json.load(urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=15))
    print(f"cluster_status={h['status']}\nunassigned_shards={h['unassigned_shards']}")
except Exception as e:  # noqa: BLE001
    print(f"cluster_status=unreachable ({type(e).__name__})")
EOF
sudo /var/ossec/bin/agent_control -l | awk -F', ' '/ID: 00[12]/{split($1,a,": "); split($2,b,": "); print "agent_" a[2] "_" b[2] "=" $4}'
for k in ip domain sha256; do echo "ioc_$k=$(sudo bash -c "cat /var/ossec/etc/lists/sentinelops/ioc-$k 2>/dev/null | wc -l")"; done
echo "chrony_clients=$(sudo chronyc -n clients 2>/dev/null | grep -c '^10\.10\.10\.')"
echo "disk_root_used=$(df -h / | awk 'NR==2{print $5}')"
echo "mem_available_mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)"
