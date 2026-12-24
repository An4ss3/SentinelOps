#!/usr/bin/env bash
# Configure SOC-WAZUH after bootstrap. Idempotent. Run as root over SSH from the copied repository folder.
# Secrets are written to /etc/sentinelops (root only) and never printed.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OSSEC=/var/ossec
SEC=/etc/sentinelops
CONF=$OSSEC/etc/ossec.conf
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
install -d -m 0700 "$SEC"

# Prevent accidental upgrades (official recommendation)
[[ -f /etc/yum.repos.d/wazuh.repo ]] && sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/wazuh.repo

# Time: chrony client of public pool, server for the lab network, local fallback when NAT is down
if ! grep -q 'SentinelOps' /etc/chrony.conf; then
  cat >> /etc/chrony.conf <<'EOF'
# SentinelOps: serve time to the lab network
allow 10.10.10.0/24
local stratum 10
EOF
fi
systemctl enable chronyd
# AL2023 ExecStartPre symlinks /run/chrony.d/ntp-pool.sources and fails if it already exists
rm -f /run/chrony.d/ntp-pool.sources
systemctl restart chronyd

# Indexer heap 2 GB (P4.5 audit: the OVA first-boot starter regenerates jvm.options at ~50 % of RAM after
# bootstrap-soc.sh ran, so the 2 GB setting must be re-applied once the starter has finished)
if ! grep -qx -- '-Xmx2g' /etc/wazuh-indexer/jvm.options; then
  sed -i -E 's/^-Xms[0-9]+[mg]$/-Xms2g/; s/^-Xmx[0-9]+[mg]$/-Xmx2g/' /etc/wazuh-indexer/jvm.options
  systemctl restart wazuh-indexer
  for i in $(seq 1 60); do curl -sk -o /dev/null https://127.0.0.1:9200/ && break; sleep 5; done
fi

# Manager: no vulnerability feed download (not required, saves RAM/disk); password-protected enrollment
sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' "$CONF"
sed -i '/<auth>/,/<\/auth>/ s|<use_password>no</use_password>|<use_password>yes</use_password>|' "$CONF"
# The OVA downloads the vulnerability feed (~11 GB) on first boot; remove it once the module is disabled
if [[ -d $OSSEC/queue/vd/feed ]]; then
  systemctl stop wazuh-manager; rm -rf $OSSEC/queue/vd/feed; systemctl start wazuh-manager
fi
if [[ ! -s $OSSEC/etc/authd.pass ]]; then
  openssl rand -hex 16 > "$OSSEC/etc/authd.pass"
fi
chown root:wazuh "$OSSEC/etc/authd.pass"; chmod 0640 "$OSSEC/etc/authd.pass"
cp "$OSSEC/etc/authd.pass" "$SEC/authd.pass"; chmod 0600 "$SEC/authd.pass"

# Replace default credentials (indexer, dashboard and API users) once
if [[ ! -s $SEC/wazuh-passwords.txt ]]; then
  TOOL=/usr/share/wazuh-indexer/plugins/opensearch-security/tools/wazuh-passwords-tool.sh
  if [[ ! -x $TOOL ]]; then
    TOOL=/root/wazuh-passwords-tool.sh
    curl -fsSo "$TOOL" https://packages.wazuh.com/4.14/wazuh-passwords-tool.sh; chmod 0700 "$TOOL"
  fi
  umask 077
  bash "$TOOL" -a -A -au wazuh -ap wazuh > "$SEC/wazuh-passwords.raw" 2>&1 || { echo "password rotation failed, see $SEC/wazuh-passwords.raw" >&2; exit 1; }
  grep -Eo "The password for (Wazuh API )?(user )?[^ ]+ is [^ ]+" "$SEC/wazuh-passwords.raw" \
    | sed -E 's/The password for (Wazuh API )?(user )?([^ ]+) is (.+)/\3=\4/' > "$SEC/wazuh-passwords.txt"
  shred -u "$SEC/wazuh-passwords.raw"
  [[ -s $SEC/wazuh-passwords.txt ]] || { echo "no passwords captured" >&2; exit 1; }
  systemctl restart wazuh-manager wazuh-dashboard filebeat   # the tool tries to restart a misspelled "wazuh-manage" unit
fi
ADMIN_PW="$(sed -n 's/^admin=//p' "$SEC/wazuh-passwords.txt")"
# curl wrapper: credentials on stdin (-K -), never on the command line (visible in ps)
es() { printf 'user = "admin:%s"\n' "$ADMIN_PW" | curl -K - "$@"; }

# API users: wazuh-wui is kept in the dashboard config by the password tool; reset "wazuh" through the API if
# its new value was not captured (the tool's API output format differs from the indexer one).
API=https://127.0.0.1:55000
WUI_PW="$(sed -nE 's/^\s*password:\s*"?([^"]*)"?\s*$/\1/p' /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml | head -1)"
grep -q '^wazuh-wui=' "$SEC/wazuh-passwords.txt" || echo "wazuh-wui=$WUI_PW" >> "$SEC/wazuh-passwords.txt"
API_PW="$(sed -n 's/^wazuh=//p' "$SEC/wazuh-passwords.txt")"
if [[ -z $API_PW ]] || [[ "$(printf 'user = "wazuh:%s"\n' "$API_PW" | curl -sk -K - -o /dev/null -w '%{http_code}' -X POST $API/security/user/authenticate)" != 200 ]]; then
  TOKEN="$(printf 'user = "wazuh-wui:%s"\n' "$WUI_PW" | curl -sk -K - -X POST "$API/security/user/authenticate?raw=true")"
  API_PW="$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)Aa1."
  UID_W="$(curl -sk -H "Authorization: Bearer $TOKEN" "$API/security/users?search=wazuh" \
    | python3 -c 'import json,sys; print(next(u["id"] for u in json.load(sys.stdin)["data"]["affected_items"] if u["username"]=="wazuh"))')"
  curl -skf -o /dev/null -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -X PUT \
    "$API/security/users/$UID_W" -d "{\"password\": \"$API_PW\"}"
  sed -i '/^wazuh=/d' "$SEC/wazuh-passwords.txt"; echo "wazuh=$API_PW" >> "$SEC/wazuh-passwords.txt"
  unset TOKEN
fi
chmod 0600 "$SEC/wazuh-passwords.txt"
unset WUI_PW API_PW

# Indexer retention: delete alert/archive indices older than 30 days
es -fsk -o /dev/null https://127.0.0.1:9200/_plugins/_ism/policies/sentinelops-retention \
|| es -fsk -o /dev/null -X PUT -H 'Content-Type: application/json' \
   https://127.0.0.1:9200/_plugins/_ism/policies/sentinelops-retention -d '{
  "policy": {
    "description": "SentinelOps: delete Wazuh alert and archive indices after 30 days",
    "default_state": "hot",
    "states": [
      {"name": "hot", "actions": [], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "30d"}}]},
      {"name": "delete", "actions": [{"delete": {}}], "transitions": []}
    ],
    "ism_template": [{"index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"], "priority": 100}]
  }
}'
unset ADMIN_PW

# Repository content (decoders, rules, agent groups) + validation; restarts the manager
bash "$REPO/wazuh/deploy.sh"
echo "configure-soc: OK"
