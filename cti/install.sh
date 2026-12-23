#!/usr/bin/env bash
# Install / update the SentinelOps CTI pipeline on SOC-WAZUH. Idempotent. Run as root from the copied repo.
# Registers CDB lists and the enrichment integration in ossec.conf with validation and rollback.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OSSEC=/var/ossec
CONF=$OSSEC/etc/ossec.conf
DST=/opt/sentinelops/cti
LISTS=$OSSEC/etc/lists/sentinelops
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

install -d -m 0755 "$DST" "$DST/config" "$DST/lab"
install -m 0755 "$REPO/cti/sentinelops_cti.py" "$DST/"
install -m 0644 "$REPO/cti/config/cti.json" "$DST/config/"
install -m 0644 "$REPO/cti/lab/lab-indicators.json" "$DST/lab/"
install -d -m 0700 /var/lib/sentinelops/cti /etc/sentinelops
install -d -m 0750 /var/log/sentinelops
install -d -m 0770 -o root -g wazuh "$LISTS"
[[ -f /etc/sentinelops/cti.env ]] || install -m 0600 "$REPO/cti/config/cti.env.example" /etc/sentinelops/cti.env

cat > /etc/logrotate.d/sentinelops-cti <<'EOF'
/var/log/sentinelops/cti.log {
    weekly
    rotate 4
    maxsize 10M
    compress
    missingok
    notifempty
}
EOF

# Enrichment integration (wrapper copied from the stock one, runs the .py with the Wazuh embedded Python)
install -m 0750 -o root -g wazuh "$OSSEC/integrations/virustotal" "$OSSEC/integrations/custom-sentinelops-cti"
install -m 0750 -o root -g wazuh "$REPO/cti/integration/custom-sentinelops-cti.py" "$OSSEC/integrations/"

# First list generation without manager reload, so registered lists exist before the restart
python3 - "$DST/config/cti.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1])); cfg["apply"] = {"mode": "none"}
json.dump(cfg, open("/var/lib/sentinelops/cti/bootstrap.json", "w"))
EOF
BEFORE="$(cat /var/lib/sentinelops/cti/applied.json 2>/dev/null || true)"
python3 "$DST/sentinelops_cti.py" --config /var/lib/sentinelops/cti/bootstrap.json >/dev/null
rm -f /var/lib/sentinelops/cti/bootstrap.json
[[ "$BEFORE" == "$(cat /var/lib/sentinelops/cti/applied.json)" ]] || FORCE_RESTART=1
chown root:wazuh "$LISTS"/*; chmod 0660 "$LISTS"/*

# ossec.conf: register lists + integration (text edit with backup, validated)
cp -p "$CONF" "$CONF.sentinelops-bak"
python3 - "$CONF" <<'EOF'
import sys
p = sys.argv[1]; t = open(p).read(); orig = t
lists = [f"etc/lists/sentinelops/{k}-{t_}" for k in ("ioc", "lab") for t_ in ("ip", "domain", "sha256")]
add = "".join(f"    <list>{l}</list>\n" for l in lists if f"<list>{l}</list>" not in t)
if add:
    i = t.index("</ruleset>")
    t = t[:i] + "    <!-- SentinelOps CTI lists -->\n" + add + "  " + t[i:]
if "custom-sentinelops-cti" not in t:
    t += """
<ossec_config>
  <integration>
    <name>custom-sentinelops-cti</name>
    <group>cti_match</group>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
"""
if t != orig:
    open(p, "w").write(t)
    print("ossec.conf updated")
EOF

if ! $OSSEC/bin/wazuh-analysisd -t >/tmp/so-analysisd-t.log 2>&1; then
  cp -p "$CONF.sentinelops-bak" "$CONF"; tail -5 /tmp/so-analysisd-t.log; echo "rolled back ossec.conf" >&2; exit 2
fi
if ! cmp -s "$CONF" "$CONF.sentinelops-bak" || [[ ${FORCE_RESTART:-0} == 1 ]]; then
  systemctl restart wazuh-manager
fi
for i in $(seq 1 36); do systemctl is-active --quiet wazuh-manager && break; sleep 5; done
systemctl is-active --quiet wazuh-manager || { cp -p "$CONF.sentinelops-bak" "$CONF"; systemctl restart wazuh-manager; echo "manager unhealthy, rolled back" >&2; exit 3; }

install -m 0644 "$REPO/cti/systemd/sentinelops-cti.service" "$REPO/cti/systemd/sentinelops-cti.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now sentinelops-cti.timer >/dev/null
echo "cti install: OK"
