# P4 evidence (2026-12-23)

The final exercise run is the set of `exercise-*` files (run 7). The `run1-` to `run6-` files are rehearsals, kept for traceability. Their findings are summarised in `INC-2026-0001-rapport.md` §8.

## Results

| Area | Type | Result | Files |
|------|------|--------|-------|
| Dashboard objects | API | 29/29 saved objects imported (overwrite), 0 errors | `dashboards/sentinelops-dashboards.ndjson` |
| Dashboard rendering | headless Edge, 1920 px | Both dashboards render all panels with no error state. Panels that show "No results found" in the filtered incident view are expected: DNS, FIM and network events carry no `srcip` | `screens/*.png`, `screens/*.json` |
| KPI = direct index queries | API vs rendered | Same absolute window 2026-12-22 00:00 → 2026-12-23 21:04 UTC. Telemetry 12 672, alerts 809, high+critical 124, CTI matches 33, correlation 52, active endpoints 1. All identical (`dashboard-direct-counts-recheck.json`). The first direct count (`dashboard-direct-counts.json`, telemetry 12 481) was taken while the last seconds were still being indexed | `dashboard-*` |
| Filters | rendered | Incident view filtered by DQL (srcip / IoC value / user) shows only INC-2026-0001 alerts: 6 correlation rules, 3 CTI rules, 11 enrichment events, 25 containment records | `screens/dashboard-b-INC-2026-0001.*` |
| Playbooks | document check | PB01, PB02, PB03: 6/6 phases each, plus scope, severity, rules, MITRE, evidence, queries, decisions, false positives, escalation | `docs/playbooks/` |
| Containment safety | agent unit tests | 15/15 pass: mode off, protected admin/SOC/NAT, non-designated IP, external-feed rule refused, invalid IP, block, duplicate, execd abort, reversal, idempotent delete, manual release, expired flag, release-all | `exercise-containment-safety-tests.txt` |
| Exercise INC-2026-0001 | end-to-end | 21/21 checks pass | `exercise-validate.jsonl`, `exercise-activity.txt` |
| P3 regression | logtest / unit / live | Correlation logtest 28/28 (23 P3 cases + 5 R1b). CTI unit tests 13/13. CTI run `lists_unchanged` (no restart). Agent active | `regression-soc.txt`, `regression-web.txt` |

Measured during the final exercise:

- Detection latency was 0.017 to 2.3 s.
- Containment latency was 3.6 s from the C2 request to the block alert. The iptables rule was in place within 2 s.
- The block lasted 122 s against a 120 s timeout.
- With the block active, an HTTP request from the lab IP returned 000 and a fresh admin SSH connection succeeded in 256 ms.
- After the block was lifted, HTTP returned 200.

## Resources

| Where | Measured |
|-------|----------|
| Host | RAM available 0.5–1.3 GB of 16 GB with desktop applications open. C: free 43.3 GB. VM folder 31.0 GB, which includes the memoryless `P2-baseline` and `P3-baseline` snapshots. The `.vmem` files are the running VMs' memory, not snapshot memory |
| SOC-WAZUH | RAM 5.6 / 7.9 GB used, disk 6.3 / 50 GB, indexer yellow (29 primaries active, 3 unassigned replicas only) |
| WEB-LNX01 | RAM 0.42 / 1.4 GB, disk 2.0 / 24 GB, wazuh-agent, auditd, nginx and dnsmasq active, 0 containment rules, demonstration flag absent |

## Not validated visually

The screenshots come from a headless browser. Interactive behaviour was not checked: tooltips, click-to-filter, input-control dropdowns. See docs/DASHBOARDS.md for the manual checks.
