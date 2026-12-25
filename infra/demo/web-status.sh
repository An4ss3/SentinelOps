#!/usr/bin/env bash
# WEB-LNX01 state for the demonstration (run as sentinel with sudo). Prints key=value lines, never a secret.
set -uo pipefail
for s in wazuh-agent nginx dnsmasq auditd; do echo "svc_$s=$(systemctl is-active "$s")"; done
echo "demo_mode=$(sudo test -e /var/ossec/etc/sentinelops-containment.enabled && echo ON || echo OFF)"
echo "block_rules=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"
echo "lab_alias=$(ip -4 addr show lo | grep -c '10\.10\.10\.66/')"
echo "leftover_accounts=$(getent passwd | grep -c -E '^inc[0-9]{4}:')"
echo "leftover_dirs=$(sudo find /srv/lab -maxdepth 1 -regextype egrep -regex '/srv/lab/(inc[0-9]{4}|p45)' | wc -l)"
echo "exercise_running=$(pgrep -f 'infra/exercise/incident-activity.sh' >/dev/null && echo yes || echo no)"
echo "http_local=$(curl -s -o /dev/null -m 5 -w '%{http_code}' http://10.10.10.20/)"
echo "time_sync=$(timedatectl show -p NTPSynchronized --value)"
echo "mem_available_mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)"
