#!/usr/bin/env bash
# Deploy repository Wazuh content (decoders, rules, group configs) to the local manager, validate, restart.
# Idempotent. Run as root on SOC-WAZUH from the copied wazuh/ folder.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OSSEC=/var/ossec
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

# Backup of the currently deployed SentinelOps content for rollback
BK="$OSSEC/etc/.sentinelops-backup"; rm -rf "$BK"; install -d -m 0750 -o root -g wazuh "$BK/decoders" "$BK/rules"
cp -p "$OSSEC"/etc/decoders/*sentinelops* "$BK/decoders/" 2>/dev/null || true
cp -p "$OSSEC"/etc/rules/*sentinelops* "$BK/rules/" 2>/dev/null || true
rollback() {
  echo "ROLLBACK: restoring previous SentinelOps decoders/rules" >&2
  rm -f "$OSSEC"/etc/decoders/*sentinelops* "$OSSEC"/etc/rules/*sentinelops*
  cp -p "$BK"/decoders/* "$OSSEC/etc/decoders/" 2>/dev/null || true
  cp -p "$BK"/rules/* "$OSSEC/etc/rules/" 2>/dev/null || true
  systemctl restart wazuh-manager
}

# Files load in global filename order: 9xxx names keep SentinelOps content after the stock ruleset
rm -f "$OSSEC"/etc/decoders/*sentinelops* "$OSSEC"/etc/rules/*sentinelops*
install -m 0660 -o wazuh -g wazuh "$HERE"/decoders/*.xml "$OSSEC/etc/decoders/"
install -m 0660 -o wazuh -g wazuh "$HERE"/rules/*.xml "$OSSEC/etc/rules/"

for dir in "$HERE"/shared/*/; do
  group="$(basename "$dir")"
  "$OSSEC/bin/agent_groups" -a -g "$group" -q >/dev/null 2>&1 || true   # error 1711 = already exists
  install -m 0660 -o wazuh -g wazuh "$dir/agent.conf" "$OSSEC/etc/shared/$group/agent.conf"
  "$OSSEC/bin/verify-agent-conf" -f "$OSSEC/etc/shared/$group/agent.conf"
done

# Validate before restart; warnings (e.g. ignored rules) are treated as errors
if ! out="$("$OSSEC/bin/wazuh-analysisd" -t 2>&1)" || grep -qE 'WARNING: \(76|ERROR' <<<"$out"; then
  grep -E 'WARNING|ERROR' <<<"$out" | head -10 >&2; rollback; exit 2
fi
systemctl restart wazuh-manager
for i in $(seq 1 24); do systemctl is-active --quiet wazuh-manager && break; sleep 5; done
systemctl is-active --quiet wazuh-manager || { rollback; exit 3; }
sleep 15

fail=0
while IFS='|' read -r expected log; do
  [[ -z "$expected" || "$expected" == \#* ]] && continue
  got="$(printf '%s\n' "$log" | "$OSSEC/bin/wazuh-logtest" 2>&1 | sed -n "/Phase 3/,$ s/^\s*id: '\([0-9]*\)'.*/\1/p" | head -1)"
  if [[ "$got" == "$expected" ]]; then echo "PASS $expected"; else echo "FAIL expected=$expected got=${got:-none}"; fail=1; fi
done < "$HERE/tests/p2-samples.txt"
exit "$fail"
