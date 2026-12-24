#!/usr/bin/env bash
# Install the SentinelOps containment active-response script on the agent (WEB-LNX01). Idempotent.
# Demonstration mode stays OFF: no flag file is created here.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
AR=/var/ossec/active-response/bin
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
install -m 0750 -o root -g wazuh "$HERE/sentinelops-contain" "$AR/sentinelops-contain"
install -m 0640 -o root -g wazuh "$HERE/sentinelops-containment.json" /var/ossec/etc/sentinelops-containment.json
install -m 0750 "$HERE/contain-mode.sh" /usr/local/sbin/sentinelops-contain-mode
touch /var/ossec/logs/sentinelops-containment.log; chown root:wazuh /var/ossec/logs/sentinelops-containment.log; chmod 0640 /var/ossec/logs/sentinelops-containment.log
cat > /etc/logrotate.d/sentinelops-containment <<'EOF'
/var/ossec/logs/sentinelops-containment.log {
    weekly
    rotate 4
    maxsize 5M
    compress
    missingok
    notifempty
    copytruncate
}
EOF
python3 -m py_compile "$AR/sentinelops-contain" 2>/dev/null || python3 -c "import ast,sys; ast.parse(open('$AR/sentinelops-contain').read())"
rm -rf "$AR/__pycache__"
rm -f /var/ossec/etc/sentinelops-containment.enabled
echo "containment agent install: OK (demonstration mode OFF)"
