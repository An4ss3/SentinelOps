#!/usr/bin/env bash
# Demonstration mode switch for SentinelOps containment (run as root on WEB-LNX01).
#   contain-mode.sh enable   -> creates the flag file (valid flag_max_age_min minutes, default 60)
#   contain-mode.sh disable  -> removes the flag and releases every SentinelOps iptables rule
#   contain-mode.sh status
# Without the flag the active-response script only logs "skipped".
set -euo pipefail
FLAG=/var/ossec/etc/sentinelops-containment.enabled
BIN=/var/ossec/active-response/bin/sentinelops-contain
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
case "${1:-status}" in
  enable)  touch "$FLAG"; chmod 0640 "$FLAG"; echo "containment demonstration mode: ENABLED (expires automatically)";;
  disable) rm -f "$FLAG"; "$BIN" --release-all 2>/dev/null || true; echo "containment demonstration mode: DISABLED, rules released";;
  status)  "$BIN" --status;;
  *) echo "usage: $0 enable|disable|status" >&2; exit 2;;
esac
