#!/usr/bin/env bash
# Idempotent demonstration cleanup on WEB-LNX01 (run as sentinel with sudo). Safe to re-run at any time:
# stops an interrupted exercise, switches containment demonstration mode OFF (releases SentinelOps rules only),
# removes exercise accounts incNNNN, lab directories, the lab alias and temporary files. Prints the final state.
set -uo pipefail
if pgrep -f 'infra/exercise/incident-activity.sh' >/dev/null; then
  pkill -f 'infra/exercise/incident-activity.sh'; sleep 2; echo "stopped=interrupted-exercise"
fi
sudo sentinelops-contain-mode disable >/dev/null 2>&1 || true
for u in $(getent passwd | awk -F: '$1 ~ /^inc[0-9][0-9][0-9][0-9]$/ {print $1}'); do
  sudo userdel -r "$u" >/dev/null 2>&1 && echo "removed_account=$u"
done
for d in $(sudo find /srv/lab -maxdepth 1 -regextype egrep -regex '/srv/lab/(inc[0-9]{4}|p45)'); do sudo rm -rf "$d" && echo "removed_dir=$d"; done
sudo ip addr del 10.10.10.66/32 dev lo 2>/dev/null && echo "removed_alias=10.10.10.66"
rm -f /tmp/inc[0-9][0-9][0-9][0-9].out /tmp/inc[0-9][0-9][0-9][0-9].forensics-done
sudo rm -rf /tmp/INC-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]-forensics
echo "demo_mode=$(sudo test -e /var/ossec/etc/sentinelops-containment.enabled && echo ON || echo OFF)"
echo "block_rules=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"
echo "leftover_accounts=$(getent passwd | grep -c -E '^inc[0-9]{4}:')"
echo "lab_alias=$(ip -4 addr show lo | grep -c '10\.10\.10\.66/')"
