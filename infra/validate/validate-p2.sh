#!/usr/bin/env bash
# P2 acceptance checks on SOC-WAZUH. Read-only. Prints counts and statuses, never secrets.
# Usage: sudo bash validate-p2.sh [minutes_back]   (default 60)
set -uo pipefail

MIN="${1:-60}"
PW="$(sed -n 's/^admin=//p' /etc/sentinelops/wazuh-passwords.txt)"
ES="https://127.0.0.1:9200"
# credentials passed on stdin (-K -), never visible in the process list
q() { printf 'user = "admin:%s"\n' "$PW" | curl -sk -K - -H 'Content-Type: application/json' "$ES/$1" ${2:+-d "$2"}; }
count() { # $1 label, $2 query_string
  local body n
  body="{\"query\":{\"bool\":{\"filter\":[{\"range\":{\"timestamp\":{\"gte\":\"now-${MIN}m\"}}},{\"query_string\":{\"query\":\"$2\"}}]}}}"
  n="$(q 'wazuh-alerts-*/_count' "$body" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count","ERR"))')"
  printf '%-34s %-6s %s\n' "$1" "$n" "$2"
}

echo "== $(date -u +%FT%TZ) $(hostname) =="
echo "-- services"
for s in wazuh-manager wazuh-indexer wazuh-dashboard filebeat chronyd; do printf '%-16s %s\n' "$s" "$(systemctl is-active "$s")"; done
echo "-- indexer cluster health"
q '_cluster/health' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["status"], "nodes=%s" % d["number_of_nodes"], "unassigned=%s" % d["unassigned_shards"])'
echo "-- dashboard"
curl -sk -o /dev/null -w 'https://127.0.0.1/app/login -> HTTP %{http_code}\n' https://127.0.0.1/app/login
echo "-- filebeat output"
filebeat test output 2>&1 | grep -E 'talk to server|version' | head -3
echo "-- agents"
/var/ossec/bin/agent_control -l | grep -E 'ID:' 
echo "-- time"
chronyc tracking | grep -E 'Reference ID|System time'
echo "-- alerts in last ${MIN} min (agent web-lnx01)"
A='agent.name:web-lnx01 AND '
count "auth success (ssh)"          "${A}rule.groups:authentication_success"
count "auth failure (ssh)"          "${A}rule.groups:(authentication_failed OR invalid_login)"
count "sudo / privileged activity"  "${A}rule.groups:sudo"
count "process execution (auditd)"  "${A}rule.id:(100010 OR 100011 OR 100012)"
count "network connect (auditd)"    "${A}rule.id:100013"
count "identity/config change"      "${A}rule.id:(100014 OR 100015 OR 5902)"
count "FIM (syscheck)"              "${A}rule.groups:syscheck"
count "nginx access"                "${A}rule.groups:web AND data.url:*"
count "DNS query (dnsmasq)"         "${A}rule.id:100020"
echo "-- normalized field searches"
count "data.srcip=10.10.10.1"       "${A}data.srcip:10.10.10.1"
count "data.audit.key=exec_user"    "${A}data.audit.key:exec_user"
count "syscheck.path fim-test.txt"   "${A}syscheck.path:*fim-test.txt"
count "data.dns.query exists"       "${A}_exists_:data.dns.query"
echo "-- resources"
free -m | awk 'NR<=2'
df -h / | awk 'NR==2{print "disk / used="$3" free="$4" ("$5")"}'
q '_cat/indices/wazuh-*?h=index,store.size&s=index' | tail -5
unset PW
