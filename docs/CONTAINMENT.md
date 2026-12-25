# Reversible containment (academic bonus)

Native Wazuh active response, laboratory only. It temporarily drops inbound traffic from **one designated lab test indicator** and removes the block automatically. Playbook use: PB01 (§5.3), PB02 (isolation is manual and documented there), PB03 (sinkhole is manual).

```
nginx request from 10.10.10.66 -> rule 100211 (CTI, lab list) -> manager active response (rules_id 100210,100211, timeout 120 s)
   -> agent execd -> active-response/bin/sentinelops-contain add -> iptables -I INPUT -s 10.10.10.66 -j DROP
   -> JSON decision log -> Wazuh rules 100230-100234 -> dashboard "Containment actions"
   -> timeout -> execd sends delete -> rule removed -> 100231 "automatic reversal"
```

## Safety controls

| Control | Where | Behaviour |
|---------|-------|-----------|
| Disabled by default | agent flag file `/var/ossec/etc/sentinelops-containment.enabled` | Without the flag every add is logged as `skipped: demonstration mode is off`. The flag expires after `flag_max_age_min` (60). Reversal (`delete`) never depends on the flag. |
| Designated indicators only | `rules` (100210, 100211 = lab list) and `targets` (10.10.10.66) in `sentinelops-containment.json` | External feed rules (100200-100203, 100108) are never authorized, so feed entries can never be blocked automatically. |
| Protected addresses | `protected`: 10.10.10.1 (admin host), 10.10.10.10 (SOC), 10.10.10.20 (endpoint), 192.168.80.0/24 (NAT), 127.0.0.0/8; plus manager `<white_list>` for the three lab IPs | Skipped and logged. |
| Timeout and reversal | manager `<timeout>` (default 120 s, `CONTAIN_TIMEOUT` in `install-manager.sh`) | Wazuh execd calls `delete` after the timeout. |
| Duplicates | execd `check_keys` + `iptables -C` | Second add is logged `duplicate`; `delete` is idempotent. |
| Traceability | `/var/ossec/logs/sentinelops-containment.log` (JSON), rotated weekly | Collected by the agent, indexed as rules 100230 block, 100231 release, 100232 skipped, 100233 duplicate, 100234 error. |
| Scope of the rule | one `-s <ip>` DROP in INPUT with comment `SENTINELOPS-CONTAIN` | Admin traffic (source 10.10.10.1) is untouched. |

## Operation

```bash
# on WEB-LNX01
sudo sentinelops-contain-mode enable      # start a demonstration (auto-expires)
sudo sentinelops-contain-mode status      # flag, targets, installed rules
sudo sentinelops-contain-mode disable     # stop and release everything
```

Manual recovery, in this order:

1. `sudo /var/ossec/active-response/bin/sentinelops-contain --release 10.10.10.66`
2. `sudo /var/ossec/active-response/bin/sentinelops-contain --release-all`
3. Last resort: `sudo iptables -L INPUT -n --line-numbers`, then `sudo iptables -D INPUT <n>` for any rule whose comment is `SENTINELOPS-CONTAIN`.
4. If SSH is lost: VMware console on WEB-LNX01, or restore snapshot `P3-baseline`.

Install: `Deploy-Lab.ps1 -Step DeployContainment` (agent script + manager command/active response, validated with `wazuh-analysisd -t`, automatic rollback). Safety tests: `infra/containment/test-containment.sh` (15 cases). End-to-end run: [EXERCISE.md](EXERCISE.md).

## Limitations

- Lab simulation: the "attacker" is an alias address on the endpoint's loopback (`10.10.10.66/32`), because no second attacking host exists. The DROP rule therefore blocks a local source. The mechanism is the same for a remote source.
- A block triggered earlier in the scenario (the replayed SSH lines also match the lab IP) must be released before the C2 request. Since the post-P5 review the scenario waits for a verified released state (no SentinelOps rule and a logged release, bounded to 240 s) instead of a fixed delay; the former lower bound after the negative control is kept as a safeguard (`evidence/P6-check/README.md`).
- IPv4 only; no OUTPUT blocking; no persistence across reboot (rules are lost at reboot by design, which also limits the impact of a mistake).
