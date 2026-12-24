#!/usr/bin/env bash
# P4.5 targeted regression on WEB-LNX01 (run as "sentinel"). Harmless, reversible. Containment demonstration mode
# stays OFF (lab-IP request must only produce a "skipped" containment record).
#  T1 live EXTERNAL domain match: DNS query for amiprotected.it, the harmless filtering-test domain that the Phishing
#     Army publisher intentionally includes in the live feed. Asked to the local dnsmasq; WEB-LNX01 has no egress, so
#     the query is logged and never leaves the lab.
#  T2-T4 per-type enrichment metadata (lab IP, lab domain, lab SHA256)
#  T5 R5b burst with corrected description/MITRE; cleanup afterwards
set -uo pipefail
mark() { echo "MARK $(date +%s%3N) $1"; }
LAB=/srv/lab/p45
cleanup() { sudo ip addr del 10.10.10.66/32 dev lo 2>/dev/null || true; sudo rm -rf "$LAB"; }
trap cleanup EXIT
cleanup
echo "INFO demo_flag=$(sudo test -e /var/ossec/etc/sentinelops-containment.enabled && echo present || echo absent)"
dig +time=2 +tries=1 @127.0.0.1 amiprotected.it >/dev/null 2>&1 || true; mark T1-external-domain
sleep 3
sudo ip addr add 10.10.10.66/32 dev lo
curl -s -o /dev/null -m 5 --interface 10.10.10.66 http://10.10.10.20/; mark T2-lab-ip
sudo ip addr del 10.10.10.66/32 dev lo
sleep 3
dig +time=2 +tries=1 @127.0.0.1 c2-test.sentinelops.invalid >/dev/null 2>&1 || true; mark T3-lab-domain
sleep 3
sudo install -d -m 0750 "$LAB"
sudo install -m 0640 "$HOME/sentinelops/cti/lab/lab-ioc-sample.txt" "$LAB/payload.txt"; mark T4-lab-hash
sleep 5
for i in $(seq 1 12); do echo "p45 $i" | sudo tee "$LAB/f-$i.txt" >/dev/null; done; mark T5-r5b-burst
sleep 20
echo "INFO rules_after=$(sudo iptables -S INPUT | grep -c SENTINELOPS-CONTAIN)"
echo "p45 targeted activity done"
