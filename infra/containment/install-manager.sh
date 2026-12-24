#!/usr/bin/env bash
# Register the SentinelOps containment command and active response on the manager (SOC-WAZUH), with admin white-list.
# Validates with wazuh-analysisd -t, restarts the manager once, rolls ossec.conf back on failure. Idempotent.
set -euo pipefail
OSSEC=/var/ossec; CONF=$OSSEC/etc/ossec.conf
TIMEOUT="${CONTAIN_TIMEOUT:-120}"
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
cp -p "$CONF" "$CONF.sentinelops-contain-bak"
python3 - "$CONF" "$TIMEOUT" <<'EOF'
import re, sys
p, timeout = sys.argv[1], sys.argv[2]
t = open(p).read(); orig = t
for ip in ("10.10.10.1", "10.10.10.10", "10.10.10.20"):          # admin host, SOC, endpoint: never targeted
    if f"<white_list>{ip}</white_list>" not in t:
        t = t.replace("<white_list>127.0.0.1</white_list>", f"<white_list>127.0.0.1</white_list>\n    <white_list>{ip}</white_list>", 1)
block = f"""
  <!-- SentinelOps reversible containment: lab indicators only (rules 100210/100211, never the external feed rules) -->
  <command>
    <name>sentinelops-contain</name>
    <executable>sentinelops-contain</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>
  <active-response>
    <command>sentinelops-contain</command>
    <location>local</location>
    <rules_id>100210,100211</rules_id>
    <timeout>{timeout}</timeout>
  </active-response>
"""
if "<name>sentinelops-contain</name>" not in t:
    i = t.rindex("</ossec_config>")
    t = t[:i] + block + t[i:]
else:  # refresh timeout only
    t = re.sub(r"(<command>sentinelops-contain</command>.*?<timeout>)\d+(</timeout>)", rf"\g<1>{timeout}\g<2>", t, flags=re.S)
if t != orig:
    open(p, "w").write(t); print("ossec.conf updated")
EOF
if ! out="$($OSSEC/bin/wazuh-analysisd -t 2>&1)" || grep -qE 'ERROR|WARNING: \(76' <<<"$out"; then
  grep -E 'ERROR|WARNING' <<<"$out" | head >&2; cp -p "$CONF.sentinelops-contain-bak" "$CONF"; echo "rolled back" >&2; exit 2
fi
if ! cmp -s "$CONF" "$CONF.sentinelops-contain-bak"; then systemctl restart wazuh-manager; fi
for i in $(seq 1 36); do systemctl is-active --quiet wazuh-manager && break; sleep 5; done
systemctl is-active --quiet wazuh-manager || { cp -p "$CONF.sentinelops-contain-bak" "$CONF"; systemctl restart wazuh-manager; echo "unhealthy, rolled back" >&2; exit 3; }
echo "containment manager install: OK (timeout ${TIMEOUT}s)"
