#!/usr/bin/env bash
# P3 end-to-end activity on WEB-LNX01 (run as "sentinel" over SSH). Harmless and reversible:
#  - genuine local admin actions (temporary account, group change, sudo with a known/incorrect password, file writes)
#  - synthetic replay through the real pipeline for events that would otherwise need an attack (SSH brute force,
#    traffic from a feed IP): messages injected with logger(1), tagged by the reserved replay IP 10.10.10.77.
# Usage: p3-e2e-activity.sh <feed_ip_for_replay>
# Prints one "MARK <epoch_ms> <step>" line per action for latency computation.
set -euo pipefail
FEED_IP="${1:?feed ip required}"
LAB=/srv/lab
U=p3e2e
mark() { echo "MARK $(date +%s%3N) $1"; }
PW="$(openssl rand -hex 12)"

cleanup() { sudo userdel -r "$U" >/dev/null 2>&1 || true; sudo ip addr del 10.10.10.66/32 dev lo 2>/dev/null || true; }
trap cleanup EXIT
cleanup

# R2: account creation followed by authentication (su session)
sudo useradd -m -s /bin/bash "$U"; mark R2-useradd
printf '%s:%s\n' "$U" "$PW" | sudo chpasswd
sudo su - "$U" -c true; mark R2-auth

# R3: privileged group change followed by sudo by that account
sudo usermod -aG sudo "$U"; mark R3-usermod
printf '%s\n' "$PW" | sudo -u "$U" sudo -S -k -p '' /usr/bin/id >/dev/null; mark R3-sudo

# R4: 3 failed sudo passwords then success (same account, own temporary password)
for i in 1 2 3; do printf 'wrong-%s\n' "$i" | sudo -u "$U" sudo -S -k -p '' /usr/bin/true 2>/dev/null || true; done
mark R4-failures
sleep 2
printf '%s\n' "$PW" | sudo -u "$U" sudo -S -k -p '' /usr/bin/id >/dev/null; mark R4-success

# R1 replay (synthetic, via journald): 5 password failures then success from replay IP 10.10.10.77
# account "sentinel" (not the new account, otherwise R2 legitimately takes precedence on the success event)
for i in 1 2 3 4 5; do logger -t sshd --id=$$ -p auth.info "Failed password for sentinel from 10.10.10.77 port 40001 ssh2"; done
# >= 5 s gap: analysisd decodes in parallel threads, so lines shipped in the same batch can be processed out of order
# (observed in INC-2026-0001 run 3: the success was correlated before the 5th failure)
sleep 5
logger -t sshd --id=$$ -p auth.info "Accepted password for sentinel from 10.10.10.77 port 40002 ssh2"; mark R1-replay-success

# R5 negative: 5 new files quickly (below threshold)
sudo install -d -m 0750 "$LAB/p3"
for i in $(seq 1 5); do echo "n $i" | sudo tee "$LAB/p3/neg-$i.txt" >/dev/null; done; mark R5-neg
sleep 65
# R5 temporal boundary: 10 new files spaced 7 s (window 60 s never holds 10)
for i in $(seq 1 10); do echo "b $i" | sudo tee "$LAB/p3/bnd-$i.txt" >/dev/null; sleep 7; done; mark R5-boundary
sleep 65
# R5 positive: 12 quick modifications of existing files, then 12 quick new files
# explicit names: /srv/lab is root-only, so a shell glob run as "sentinel" would not expand
for f in $(seq -f "bnd-%g.txt" 1 10) neg-1.txt neg-2.txt; do echo "mod" | sudo tee -a "$LAB/p3/$f" >/dev/null; done; mark R5-modify-burst
for i in $(seq 1 12); do echo "p $i" | sudo tee "$LAB/p3/pos-$i.txt" >/dev/null; done; mark R5-create-burst
sleep 65

# CTI: lab IP (temporary /32 alias, benign HTTP GET to the local nginx)
sudo ip addr add 10.10.10.66/32 dev lo
curl -s -o /dev/null --interface 10.10.10.66 http://10.10.10.20/; mark CTI-lab-ip
sudo ip addr del 10.10.10.66/32 dev lo
# CTI: unknown IP (own address) - must not match
curl -s -o /dev/null http://10.10.10.20/; mark CTI-unknown-ip
# CTI: lab domain under reserved .invalid TLD (never resolvable)
# queried directly at dnsmasq: systemd-resolved answers .invalid locally (RFC 6761) without forwarding
dig +time=2 +tries=1 @127.0.0.1 c2-test.sentinelops.invalid >/dev/null || true; mark CTI-lab-domain
dig +time=2 +tries=1 @127.0.0.1 example.org >/dev/null || true; mark CTI-unknown-domain
# CTI: benign lab sample file whose SHA256 is a lab indicator
sudo install -m 0640 "$HOME/sentinelops/cti/lab/lab-ioc-sample.txt" "$LAB/lab-ioc-sample.txt"; mark CTI-lab-hash
# CTI: feed IP replay (synthetic sshd message; the IP is never contacted)
logger -t sshd --id=$$ -p auth.info "Failed password for invalid user admin from $FEED_IP port 40003 ssh2"; mark CTI-feed-ip-replay

sleep 20
sudo rm -rf "$LAB/p3" "$LAB/lab-ioc-sample.txt"; mark cleanup-files
echo "p3 e2e activity done"
