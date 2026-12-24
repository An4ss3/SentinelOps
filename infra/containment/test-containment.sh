#!/usr/bin/env bash
# Unit-style safety tests of sentinelops-contain on the agent (run as root on WEB-LNX01). Synthetic active-response
# messages are piped to the script exactly as execd does. Only the lab indicator 10.10.10.66 is ever blocked, and the
# demonstration mode is restored to OFF at the end. Output: one PASS/FAIL line per case.
set -uo pipefail
BIN=/var/ossec/active-response/bin/sentinelops-contain; FLAG=/var/ossec/etc/sentinelops-containment.enabled
LOG=/var/ossec/logs/sentinelops-containment.log; LAB=10.10.10.66
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
fail=0
rules() { iptables -S INPUT | grep -c SENTINELOPS-CONTAIN || true; }
msg() { printf '{"version":1,"command":"%s","parameters":{"alert":{"id":"test","rule":{"id":"%s"},"data":{"srcip":"%s"}}}}\n' "$1" "$2" "$3"; }
CONT='{"command":"continue"}'
run() { { msg "$1" "$2" "$3"; echo "${4:-$CONT}"; } | "$BIN" >/dev/null 2>&1; }
last() { tail -1 "$LOG" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read())["sentinelops_ar"]; print(d["action"]+"|"+d["reason"])'; }
t() { # name expected_rules expected_action_prefix
  local got_rules got_last; got_rules=$(rules); got_last=$(last)
  if [[ "$got_rules" == "$2" && "$got_last" == "$3"* ]]; then echo "PASS $1 (rules=$got_rules, log=$got_last)"; else echo "FAIL $1 (rules=$got_rules want $2, log=$got_last want $3*)"; fail=1; fi; }

rm -f "$FLAG"; "$BIN" --release-all >/dev/null 2>&1
run add 100211 $LAB;                          t "demo mode off: nothing happens" 0 "skipped|demonstration mode is off"
touch "$FLAG"
run add 100211 10.10.10.1;                    t "protected admin host is never blocked" 0 "skipped|protected address"
run add 100211 10.10.10.10;                   t "protected SOC is never blocked" 0 "skipped|protected address"
run add 100211 192.168.80.2;                  t "protected NAT gateway is never blocked" 0 "skipped|protected address"
run add 100211 203.0.113.5;                   t "non-designated address is never blocked" 0 "skipped|not a designated"
run add 100200 $LAB;                          t "external-feed rule is not authorized" 0 "skipped|rule not authorized"
run add 100211 not-an-ip;                     t "invalid address rejected" 0 "skipped|no valid IPv4"
run add 100211 $LAB;                          t "designated lab indicator is blocked" 1 "block|"
run add 100211 $LAB;                          t "duplicate add does not create a second rule" 1 "duplicate|"
run add 100211 $LAB '{"command":"abort"}';    t "execd abort answer is honoured" 1 "duplicate|"
run delete 100211 $LAB;                       t "delete removes the rule (automatic reversal)" 0 "release|timeout reached"
run delete 100211 $LAB;                       t "second delete is idempotent" 0 "release|timeout reached, automatic reversal (nothing"
run add 100211 $LAB; "$BIN" --release "$LAB" >/dev/null 2>&1; t "manual release works" 0 "release|manual release"
touch -d '2 hours ago' "$FLAG"
run add 100211 $LAB;                          t "expired demonstration flag disables containment" 0 "skipped|demonstration mode is off"
run add 100211 $LAB; touch "$FLAG"; run add 100211 $LAB; "$BIN" --release-all >/dev/null 2>&1; t "release-all clears everything" 0 "release|manual release of all"
rm -f "$FLAG"; "$BIN" --release-all >/dev/null 2>&1
echo "final state: demo_mode_flag=$([ -e $FLAG ] && echo present || echo absent) rules=$(rules)"
exit $fail
