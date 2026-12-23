#!/usr/bin/env bash
# Provision WEB-LNX01: telemetry sources + Wazuh agent. Idempotent. Run as root from the copied folder.
# The agent enrollment password is read from stdin (first line) only when the agent is not enrolled yet.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
F="$HERE/files"
WAZUH_VERSION="4.14.12-1"
MANAGER="10.10.10.10"
AGENT_GROUP="web-lnx"

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

# Time: sync from SOC-WAZUH (chrony server), fallback Ubuntu pool while NAT is connected
install -D -m 0644 "$F/timesyncd-sentinelops.conf" /etc/systemd/timesyncd.conf.d/sentinelops.conf
timedatectl set-timezone UTC
timedatectl set-ntp true
systemctl restart systemd-timesyncd

# Bounded local logs
install -D -m 0644 /dev/stdin /etc/systemd/journald.conf.d/sentinelops.conf <<'EOF'
[Journal]
SystemMaxUse=200M
EOF
systemctl restart systemd-journald

# Bootstrap DNS through the NAT gateway until dnsmasq is running
if ! systemctl is-active --quiet dnsmasq; then
  install -D -m 0644 /dev/stdin /etc/systemd/resolved.conf.d/sentinelops.conf <<'EOF'
[Resolve]
DNS=192.168.80.2
EOF
  systemctl restart systemd-resolved
fi

# Packages (write configs first so services start with the lab settings)
install -D -m 0644 "$F/dns/dnsmasq-sentinelops.conf" /etc/dnsmasq.d/sentinelops.conf
apt-get update -q
apt-get install -y -q auditd nginx dnsmasq curl gnupg

# auditd policy
install -m 0640 "$F/audit/50-sentinelops.rules" /etc/audit/rules.d/50-sentinelops.rules
augenrules --load
systemctl enable --now auditd

# nginx lab site
install -d -m 0755 /var/www/lab
[[ -f /var/www/lab/index.html ]] || echo '<h1>SentinelOps lab web server</h1>' > /var/www/lab/index.html
install -m 0644 "$F/nginx/sentinelops-lab.conf" /etc/nginx/sites-available/sentinelops-lab.conf
ln -sf /etc/nginx/sites-available/sentinelops-lab.conf /etc/nginx/sites-enabled/sentinelops-lab.conf
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable --now nginx
systemctl reload nginx

# DNS query logging: systemd-resolved -> dnsmasq (127.0.0.1) -> NAT DNS
install -m 0644 "$F/dns/rsyslog-30-dnsmasq.conf" /etc/rsyslog.d/30-dnsmasq.conf
install -m 0644 "$F/dns/logrotate-dnsmasq" /etc/logrotate.d/dnsmasq-sentinelops
install -D -m 0644 "$F/dns/resolved-sentinelops.conf" /etc/systemd/resolved.conf.d/sentinelops.conf
systemctl restart rsyslog
systemctl enable --now dnsmasq
systemctl restart dnsmasq systemd-resolved

# Dedicated FIM laboratory path
install -d -m 0750 /srv/lab

# Wazuh agent
if [[ ! -f /etc/apt/sources.list.d/wazuh.list ]]; then
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get update -q
fi
ENROLL_PASS=""
IFS= read -r ENROLL_PASS || true
ENROLL_PASS="${ENROLL_PASS%$'\r'}"          # input piped from Windows ends with CRLF
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  [[ -n $ENROLL_PASS ]] || { echo "enrollment password expected on stdin" >&2; exit 1; }
  WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="web-lnx01" WAZUH_AGENT_GROUP="$AGENT_GROUP" \
  WAZUH_REGISTRATION_PASSWORD="$ENROLL_PASS" apt-get install -y -q "wazuh-agent=$WAZUH_VERSION"
  apt-mark hold wazuh-agent
fi
if [[ ! -s /var/ossec/etc/client.keys && -n $ENROLL_PASS ]]; then
  printf '%s\n' "$ENROLL_PASS" > /var/ossec/etc/authd.pass
  chown root:wazuh /var/ossec/etc/authd.pass; chmod 0640 /var/ossec/etc/authd.pass
fi
unset ENROLL_PASS

# Sources defined centrally in wazuh/shared/web-lnx/agent.conf: drop the copies auto-detected at install time
python3 - <<'EOF'
import pathlib, re
p = pathlib.Path("/var/ossec/etc/ossec.conf")
t = p.read_text()
n = re.sub(r"\s*<localfile>\s*<log_format>[^<]+</log_format>\s*<location>(/var/log/nginx/[^<]+|/var/log/audit/audit\.log)</location>\s*</localfile>", "", t)
if n != t:
    p.write_text(n)
EOF
systemctl daemon-reload
systemctl restart wazuh-agent
systemctl enable --now wazuh-agent

echo "provision: OK"
