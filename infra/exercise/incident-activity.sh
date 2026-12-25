#!/usr/bin/env bash
# SentinelOps incident exercise (INC-2026-0001 in P4, one new identifier per run since P5: INC and ACC from the
# environment, set by scripts/demo.ps1) - activity executed on WEB-LNX01 as user "sentinel" (sudo).
# Harmless and reversible. Evidence classes (see docs/EXERCISE.md):
#   REPLAY  = synthetic journald lines (logger) because credential attacks are not run
#   LAB     = laboratory indicators (10.10.10.66 alias on lo, c2-test.sentinelops.invalid, hash of a benign file)
#   GENUINE = real local actions (account, group, sudo, files, HTTP, DNS)
# Prints "MARK <epoch_ms> <step>" and "INFO key=value" lines consumed by infra/exercise/validate-exercise.py.
set -uo pipefail
INC="${INC:-INC-2026-0001}"; ACC="${ACC:-inc0001}"; LABIP=10.10.10.66; LABDOM=c2-test.sentinelops.invalid
[[ "$ACC" =~ ^inc[0-9]{4}$ ]] || { echo "invalid ACC" >&2; exit 2; }
# FORENSICS_WAIT > 0: before eradication, wait (at most that many seconds) for /tmp/$ACC.forensics-done, written by
# the demo after evidence collection (PB01 section 4 runs while the account and files still exist)
FORENSICS_WAIT="${FORENSICS_WAIT:-0}"; FLAG_DONE="/tmp/$ACC.forensics-done"
DIR=/srv/lab/$ACC; SAMPLE="$HOME/sentinelops/cti/lab/lab-ioc-sample.txt"; BIN=/var/ossec/active-response/bin/sentinelops-contain
RELEASE_WAIT="${RELEASE_WAIT:-200}"
mark() { echo "MARK $(date +%s%3N) $1"; }
info() { echo "INFO $*"; }
PW="$(openssl rand -hex 12)"
cleanup() { sudo rm -f "/var/tmp/$ACC-payload.txt"; sudo userdel -r "$ACC" >/dev/null 2>&1 || true; sudo ip addr del "$LABIP/32" dev lo 2>/dev/null || true; sudo rm -rf "$DIR"; }
trap 'sudo sentinelops-contain-mode disable >/dev/null 2>&1 || true; cleanup' EXIT
cleanup
http_from_lab() { curl -s -o /dev/null -m 5 --interface "$LABIP" -w '%{http_code}' http://10.10.10.20/ 2>/dev/null; }

T_START=$(date +%s)
info "incident=$INC"
mark BASELINE-END
sudo ip addr add "$LABIP/32" dev lo

# ---- Negative control: demonstration mode OFF -> the trigger alert fires but containment must only log "skipped"
sudo sentinelops-contain-mode disable >/dev/null
info "demo_mode=off rules_before=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"
info "negctrl_http=$(http_from_lab)"; mark NEGCTRL-trigger; T_NEG=$(date +%s)
sleep 14
info "negctrl_rules_after=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"
# no lab-IP request here: its alert would reach the agent after demonstration mode is switched on (run 5 race)

sudo sentinelops-contain-mode enable >/dev/null; mark MODE-ON

# ---- S1 credential access (REPLAY): 5 failures + successful login on the admin account "sentinel" from the lab IoC address
for i in 1 2 3 4 5; do logger -t sshd --id=$$ -p auth.info "Failed password for sentinel from $LABIP port 40001 ssh2"; done
# >= 5 s gap: analysisd decodes in parallel threads, so lines shipped in the same batch can be processed out of order
# (observed in INC-2026-0001 run 3: the success was correlated before the 5th failure)
sleep 5
logger -t sshd --id=$$ -p auth.info "Accepted password for sentinel from $LABIP port 40002 ssh2"; mark S1-bruteforce-success
sleep 4
# ---- S2 persistence (GENUINE): backdoor account created by the "attacker" (admin session), then used
sudo useradd -m -s /bin/bash "$ACC"; printf '%s:%s\n' "$ACC" "$PW" | sudo chpasswd; mark S2-account-created
sleep 2
sudo su - "$ACC" -c true; mark S2-account-used
# ---- S3 privilege escalation (GENUINE): add to sudo, run a command with sudo
sudo usermod -aG sudo "$ACC"; mark S3-group-change
sleep 2   # correlation needs the parent event committed first (run 4: sudo 11 ms after usermod was not correlated)
printf '%s\n' "$PW" | sudo -u "$ACC" sudo -S -k -p '' /usr/bin/id >/dev/null; mark S3-sudo
# ---- S4 sudo password failures then success (GENUINE)
for i in 1 2 3; do printf 'wrong-%s\n' "$i" | sudo -u "$ACC" sudo -S -k -p '' /usr/bin/true 2>/dev/null || true; done
sleep 2
printf '%s\n' "$PW" | sudo -u "$ACC" sudo -S -k -p '' /usr/bin/id >/dev/null; mark S4-sudo-after-failures

# ---- S5 C2 web request from the lab IoC address (GENUINE HTTP, LAB indicator) -> CTI match + containment
# Precondition, verified from state (P5 review: with the former fixed 135 s wait, the S1 block - triggered by the
# replayed SSH lines (100210) - was released only 412 ms before S5): no SentinelOps rule in INPUT AND the last
# block/release decision for the lab IP in the containment log is a release (or there was no block). The former
# lower bound (negative control + 120 s timeout + margin) is kept as a safeguard. Bounded wait, failure is reported.
CLOG=/var/ossec/logs/sentinelops-containment.log
released_state() {
  [ "$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)" -eq 0 ] || return 1
  local last; last="$(sudo grep -F "\"ip\": \"$LABIP\"" "$CLOG" | grep -E '"action": "(block|release)"' | tail -1)"
  [ -z "$last" ] || [ "$(date -d "$(sed -E 's/.*"ts": "([^"]+)".*/\1/' <<<"$last")" +%s)" -lt "$T_START" ] || grep -q '"action": "release"' <<<"$last"
}
t5=$(date +%s); S5_WAIT_MAX="${S5_WAIT_MAX:-240}"
while :; do
  if [ $(( $(date +%s) - T_NEG )) -ge 122 ] && released_state; then s5_pre=released; break; fi
  if [ $(( $(date +%s) - t5 )) -ge "$S5_WAIT_MAX" ]; then s5_pre=timeout; break; fi
  sleep 1
done
info "s5_precondition=$s5_pre s5_wait_s=$(( $(date +%s) - t5 )) rules_before_s5=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"
info "s5_http_before=$(http_from_lab)"; mark S5-lab-ip-request
t0=$(date +%s)
for i in $(seq 1 30); do sleep 2; sudo iptables -S INPUT | grep -q SENTINELOPS-CONTAIN && break; done
info "block_latency_s=$(( $(date +%s) - t0 ))"
info "rule_installed=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN) http_during_block=$(http_from_lab)"; mark S5-blocked-check
# administrator access during the block is verified by the host with a fresh SSH connection (Invoke-Exercise.ps1)
# duplicate protection exercised on the script itself while the block is active
sudo bash -c "printf '%s\n%s\n' '{\"version\":1,\"command\":\"add\",\"parameters\":{\"alert\":{\"rule\":{\"id\":\"100211\"},\"data\":{\"srcip\":\"$LABIP\"}}}}' '{\"command\":\"continue\"}' | $BIN" >/dev/null 2>&1
info "rules_after_duplicate_attempt=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"

# ---- S6 DNS to the lab C2 domain (GENUINE query, LAB indicator, queried at dnsmasq; .invalid never resolves)
dig +time=2 +tries=1 @127.0.0.1 "$LABDOM" >/dev/null || true; mark S6-lab-domain

# ---- S7 payload (LAB hash) and ransomware-like mass file activity (GENUINE file writes in a lab path)
sudo install -d -m 0750 "$DIR"
# atomic placement (post-P5 review, INC-2026-0004): realtime FIM hashed payload.txt while "install" was still writing it
# (size 0, empty-file SHA256), so the lab hash never matched. Stage outside the monitored tree, then rename in place.
sudo install -m 0640 "$SAMPLE" "/var/tmp/$ACC-payload.txt"; sudo mv "/var/tmp/$ACC-payload.txt" "$DIR/payload.txt"; mark S7-payload-hash
for i in $(seq 1 12); do echo "document $i" | sudo tee "$DIR/doc-$i.txt" >/dev/null; done; mark S7-mass-create
sleep 6
for i in $(seq 1 12); do echo "ENCRYPTED-SIMULATION $i" | sudo tee "$DIR/doc-$i.txt" >/dev/null; done; mark S7-mass-modify

# ---- Wait for automatic reversal of the block
t1=$(date +%s); released=0
while [ $(( $(date +%s) - t1 )) -lt "$RELEASE_WAIT" ]; do
  if ! sudo iptables -S INPUT | grep -q SENTINELOPS-CONTAIN; then released=1; break; fi; sleep 3
done
mark S8-release-observed
# demonstration mode off BEFORE the connectivity probe, otherwise the probe (a lab-IoC request) is blocked again
sudo sentinelops-contain-mode disable >/dev/null
info "released=$released release_wait_s=$(( $(date +%s) - t1 )) http_after_release=$(http_from_lab)"

# ---- Evidence collection hold (P5): eradication only after the forensic collection, or after FORENSICS_WAIT seconds
if [ "$FORENSICS_WAIT" -gt 0 ]; then
  t2=$(date +%s)
  while [ ! -e "$FLAG_DONE" ] && [ $(( $(date +%s) - t2 )) -lt "$FORENSICS_WAIT" ]; do sleep 2; done
  info "forensics_hold=$([ -e "$FLAG_DONE" ] && echo done || echo timeout) forensics_wait_s=$(( $(date +%s) - t2 ))"
  rm -f "$FLAG_DONE"; mark S8b-forensics-done
fi

# ---- Recovery: remove the abused account, files and demonstration mode; verify
sleep 5
sudo sentinelops-contain-mode disable >/dev/null; cleanup; mark S9-recovery
info "recovery rules=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN) account_present=$(id -u $ACC >/dev/null 2>&1 && echo yes || echo no) dir_present=$([ -d $DIR ] && echo yes || echo no) alias_present=$(ip -4 addr show lo | grep -c $LABIP)"
echo "incident exercise activity done"
