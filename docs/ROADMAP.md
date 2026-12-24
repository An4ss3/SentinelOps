# Roadmap and acceptance criteria

Each criterion needs stored evidence (command output, screenshot or export) in `evidence/<phase>/`.

## P2 — Infrastructure deployment and log collection

- VMnet2 10.10.10.0/24 and VMnet8 NAT exist without DHCP; SOC-WAZUH (.10) and WEB-LNX01 (.20) reachable from host 10.10.10.1.
- `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`, `filebeat` active; indexer health green/yellow; dashboard HTTP 200 from the host.
- No default credential remains (OVA OS user, indexer, API).
- `agent_control -l` lists web-lnx01 as Active.
- `validate-p2.sh` shows = 1 alert per source: SSH success/failure, sudo, auditd exec, identity/config change, FIM, nginx, DNS; normalized fields searchable.
- Snapshot `P2-baseline` on both VMs; host keeps = 40 GB free for Windows.
- Deferred: WIN-SRV01 with Sysmon (registry monitoring), after Linux validation.

## P3 — Detection engineering and Threat Intelligence

- ≥ 5 custom rules (target 8) in `wazuh/rules/`, each with MITRE ID; `wazuh-logtest` passes on a stored sample log for each rule.
- Each rule fires at least once from a real lab action, with alert JSON saved.
- CTI puller runs from a systemd timer, ingests IPs, domains and SHA256 from ≥ 2 external sources plus the lab list, and logs counts per source.
- An IP, a domain and a hash IoC each trigger a CTI alert; an enrichment alert follows with feed metadata.
- Repository config deploys to a clean manager with one script and `wazuh-analysisd -t` reports no errors.

## P4 — Dashboards and Incident Response

- Executive dashboard: alert volume over time, severity split, MITRE tactics, top affected hosts, IoC hit count.
- Operational dashboard: live alert table, custom-rule alerts, source IPs, CTI matches, active response events.
- Both exported to `dashboards/*.ndjson` and re-import cleanly.
- PB-01, PB-02, PB-03 written with all six phases, linked rule IDs, commands and decision points.
- Optional: reversible containment (custom active response `sentinelops-contain`) blocks the designated lab IoC IP and lifts the block after the timeout, both logged.

## P5 — End-to-end validation and final delivery

- `simulation/` scenario runs from snapshot `P2-baseline` to alerts with no manual edits, twice in a row.
- Demo checklist D1-D4 executed and recorded (video or screenshots with timestamps).
- PB-01 applied: investigation timeline, quick forensics (processes, users, cron, network, hashes), remediation, recovery check.
- `docs/REQUIREMENTS.md` shows every mandatory row as Verified with an evidence link.
- README has setup steps; repository contains no secrets (`git grep` for key patterns is empty).
