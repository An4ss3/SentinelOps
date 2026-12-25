#!/usr/bin/env bash
# SentinelOps rapid forensic collection on WEB-LNX01 (PB01 section 4), run as "sentinel" with sudo while the
# incident account and files still exist. Read-only on the system: it only reads logs and state.
# Usage: collect-web.sh <INC> <account> <lab_ip> <since_epoch_s>
# Output: /tmp/<INC>-forensics/*.txt + SHA256SUMS (sanitized: 24-hex tokens redacted, no secret is expected).
set -euo pipefail
INC="$1"; ACC="$2"; LABIP="$3"; SINCE="$4"
[[ "$INC" =~ ^INC-[0-9]{4}-[0-9]{4}$ && "$ACC" =~ ^inc[0-9]{4}$ && "$LABIP" =~ ^10\.10\.10\.[0-9]+$ && "$SINCE" =~ ^[0-9]+$ ]] \
  || { echo "invalid arguments" >&2; exit 2; }
OUT="/tmp/$INC-forensics"; rm -rf "$OUT"; mkdir -m 0700 "$OUT"
# ausearch parses -ts with the locale %x format: mm/dd/yy under LC_ALL=C
TS_AU="$(LC_ALL=C date -d "@$SINCE" '+%m/%d/%y %H:%M:%S')"; TS_J="$(date -d "@$SINCE" '+%Y-%m-%d %H:%M:%S')"
TS_ISO="$(date -u -d "@$SINCE" '+%Y-%m-%dT%H:%M:%SZ')"
# ausearch without -if missed records in the rotated file (observed P5, the log rotates every 8 MB): read the two newest
AUDF="$(sudo ls -1tr /var/log/audit/ | grep -E '^audit\.log(\.[0-9]+)?$' | tail -2 | sed 's|^|/var/log/audit/|' | tr '\n' ' ')"
run() { # run <file> <description> <command...>: header + command + output, never fails the collection
  local f="$OUT/$1"; shift; local d="$1"; shift
  { echo "# $d"; echo "# collected $(date -u +%FT%TZ) on $(hostname)"; echo "\$ $*"; LC_ALL=C "$@" 2>&1 || echo "(exit $?)"; } > "$f"
}
UID_ACC="$(id -u "$ACC" 2>/dev/null || echo none)"
run 01-account.txt "account identity and groups" bash -c "id $ACC; getent passwd $ACC; getent group sudo"
run 02-sessions-last.txt "login records (wtmp); replayed SSH lines create no wtmp session" bash -c "last -aiF | grep -E '^($ACC|sentinel) ' | head -20"
run 03-sshd-journal.txt "sshd journal since the incident start" bash -c "journalctl -t sshd --since '$TS_J' -o short-iso --no-pager | grep -E '$LABIP|$ACC' | head -40"
run 04-audit-identity.txt "auditd identity changes (time, auid, command, file)" bash -c "for f in $AUDF; do sudo ausearch -if \$f -k identity -ts $TS_AU -i 2>/dev/null; done | grep -E '^type=(SYSCALL|PATH)' | sed -E -e 's/^type=SYSCALL msg=audit\(([^)]*)\).* auid=([^ ]+) .* comm=([^ ]+) exe=([^ ]+).*/\1 auid=\2 comm=\3 exe=\4/' -e 's/^type=PATH msg=audit\(([^)]*)\).* name=([^ ]+) .*/\1   file=\2/' | head -60"
run 05-audit-sudoers.txt "auditd sudoers changes" bash -c "for f in $AUDF; do sudo ausearch -if \$f -k sudoers -ts $TS_AU -i 2>/dev/null; done | head -40; echo '(end)'"
run 06-audit-exec-account.txt "commands executed by the account (auditd exec_user, auid=$UID_ACC)" bash -c "for f in $AUDF; do sudo ausearch -if \$f -k exec_user -ua $UID_ACC -ts $TS_AU -i 2>/dev/null; done | grep -E 'type=EXECVE|type=SYSCALL' | sed -E 's/ (a[4-9]|a[1-9][0-9])=[^ ]*//g' | head -60"
run 07-sudo-journal.txt "sudo journal since the incident start (lines naming the account)" bash -c "journalctl _COMM=sudo --since '$TS_J' -o short-iso --no-pager | grep -E '$ACC' | grep -v -E 'pam_unix\\(sudo:session\\)' | head -60"
run 08-persistence.txt "persistence checks: SSH keys, crontab, enabled units added today" bash -c "sudo ls -la /home/$ACC/.ssh 2>&1; sudo crontab -l -u $ACC 2>&1; systemctl list-unit-files --state=enabled --no-legend | wc -l; sudo find /etc/systemd/system -newermt '$TS_J' -type f 2>/dev/null | head"
run 09-network.txt "network: lab alias, established TCP, containment rule" bash -c "ip -4 addr show lo; ss -tn state established | head -20; sudo iptables -S INPUT | grep -E 'SENTINELOPS|^-P'"
run 10-files.txt "files under the lab path (FIM scope) with hashes" bash -c "sudo ls -la --time-style=full-iso /srv/lab/$ACC 2>&1; sudo sha256sum /srv/lab/$ACC/* 2>&1 | head -20"
run 11-containment-log.txt "active response decisions since the incident start" bash -c "sudo awk -v s='$TS_ISO' -F'\"ts\": \"' '{split(\$2, a, \"\\\"\"); if (a[1] >= s) print}' /var/ossec/logs/sentinelops-containment.log"
run 12-web-access.txt "nginx requests from the lab indicator address" bash -c "sudo grep -E '^$LABIP ' /var/log/nginx/access.log | tail -10"
# sanitization: no secret is expected (the account password only travels through stdin); redact 24-hex tokens anyway
sed -i -E 's/\b[0-9a-f]{24}\b/[REDACTED-HEX24]/g' "$OUT"/*.txt
(cd "$OUT" && sha256sum ./*.txt > SHA256SUMS)
echo "collected $(ls "$OUT"/*.txt | wc -l) files in $OUT"
