#!/usr/bin/env bash
# Harmless local activity on WEB-LNX01 to exercise each P2 log source. Run as user "sentinel" over SSH.
set -euo pipefail
stamp="$(date -u +%Y%m%dT%H%M%SZ)"

id >/dev/null; uname -a >/dev/null                                  # process execution (exec_user)
sudo -n true                                                         # privileged activity (sudo)
sudo useradd -M -s /usr/sbin/nologin p2test && sudo userdel p2test   # account change (identity), reverted
echo "p2 fim test $stamp" | sudo tee /srv/lab/fim-test.txt >/dev/null  # FIM add
sleep 2; echo "modified $stamp" | sudo tee -a /srv/lab/fim-test.txt >/dev/null  # FIM modify
curl -s -o /dev/null -w 'http %{http_code}\n' http://10.10.10.20/    # nginx access
getent ahosts example.com >/dev/null || true                         # DNS query via dnsmasq
echo "benign activity done $stamp"
