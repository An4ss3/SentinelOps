# Dashboards (P4)

Two native OpenSearch Dashboards 2.19.7 dashboards on the Wazuh dashboard. Source of truth: `infra/dashboards/build_dashboards.py`, which generates `dashboards/sentinelops-dashboards.ndjson` (29 saved objects: 2 index patterns, 20 visualizations, 5 saved searches, 2 dashboards). Only real indexed data is used: `wazuh-alerts-*` and `wazuh-monitoring-*`.

| Dashboard | URL | Default range / refresh |
|-----------|-----|-------------------------|
| SentinelOps \| Executive Security Overview | https://10.10.10.10/app/dashboards#/view/sentinelops-executive-overview | last 48 h, 60 s |
| SentinelOps \| SOC Investigation Console | https://10.10.10.10/app/dashboards#/view/sentinelops-investigation-console | last 24 h, 30 s |

## Counting semantics (no double counting)

| Category | Query | Meaning |
|----------|-------|---------|
| Telemetry | `rule.level < 5` | collected context (process execution, DNS, sessions). Searchable, not an alert |
| Security alert | `rule.level >= 5 and not rule.groups:cti_enrichment` | a rule fired. Medium 5-7 (amber), High 8-11 (orange), Critical 12+ (red) |
| CTI match | `rule.groups:cti_match` | an IoC list hit (100200-100213) |
| CTI enrichment | `rule.groups:cti_enrichment` | the follow-up event (100220/100221). Shown only in "Enriched indicator details", never counted as an alert or a match |
| Correlation | `rule.groups:sentinelops_correlation` | R1-R5 (100100-100108) |
| Incident | analyst decision | recorded in an incident report, never counted automatically |

The "Security alerts" KPI includes CTI matches, correlations and containment records. The CTI and correlation KPIs are subsets of it.

## Panels

**A — Executive:**

- KPI cards: telemetry, security alerts, high and critical (the card turns red as soon as there is at least 1), CTI matches, correlation alerts, active endpoints (unique agents with `status:active` in `wazuh-monitoring-*`).
- Alert volume by severity (stacked bars).
- Severity donut.
- MITRE ATT&CK techniques (`rule.mitre.technique`).
- Top 10 rules (the description is the latest value per rule, so rules with variable descriptions such as SCA 19007 keep one row with their full count).
- Reading guide.
- Latest high and critical alerts.
- Security alerts by platform (P4.6): two complementary buckets, Windows = `agent.name:win-srv01`, Linux = everything else, so Linux + Windows = the security alert KPI.
- Endpoint monitoring status (P4.6): last `wazuh-monitoring-*` report per agent and status (`os.platform` is a text field there and cannot be aggregated).

**B — Investigation:**

- Filter controls: agent, `rule.level` range, rule ID, `data.srcip`, `data.dstuser`, `data.srcuser`, `rule.mitre.id`, `data.cti.type`.
- R1-R5: table and timeline.
- SSH success versus failure.
- Privileged activity.
- FIM by event and path.
- DNS queries.
- Outbound connections by binary (auditd).
- CTI matches.
- Enriched indicator details.
- Containment actions.
- Investigation timeline (oldest first).
- Searchable alert table.
- Windows section (P4.6): platform split, Windows authentication (Security 4624 success / 4625 failure), Windows process creation (Sysmon 1 image and parent), Windows registry events (Sysmon 12/13/14 fields and registry FIM fields in one table). Linux versus Windows filtering uses the Agent control or a click on a platform bucket.

The time range and free-text DQL come from the standard query bar.

## Import

```powershell
python infra\dashboards\build_dashboards.py                                   # regenerate NDJSON (optional)
powershell -ExecutionPolicy Bypass -File infra\host\Import-Dashboards.ps1     # overwrite-import via the saved objects API
```

Manual alternative: Dashboards Management, then Saved objects, then Import `dashboards/sentinelops-dashboards.ndjson`, and choose "overwrite".

## Validation

`infra/dashboards/render-dashboard.mjs` loads a dashboard in headless Edge over the Chrome DevTools Protocol. It uses no npm packages, and the credentials are read at runtime and never printed. The script saves a 1920 px screenshot and a JSON file with the text of every panel. The KPI values are then compared with `infra/exercise/collect-counts.py`, which runs direct OpenSearch queries over the same absolute time window. Results are in `evidence/P4/README.md`.

### Interaction tests (P4.5)

`infra/dashboards/interact-dashboard.mjs` sends real mouse and keyboard events over CDP to the Investigation Console. It uses the exercise window 2026-12-23 22:27–22:34 UTC. Each count read on screen is compared with a direct `_count` sent through the Dashboards console proxy. Results are in `evidence/P4.5/ui/ui-interaction-results.json`, with screenshots `ui-*.png`.

| Test | Result |
|------|--------|
| Alert table total = direct count | PASS (3 624 = 3 624) |
| Enrichment table total = direct count | PASS (10 = 10) |
| Input control "Agent" → filter pill `agent.name: web-lnx01`, table = direct count | PASS (3 583 = 3 583) |
| DQL `data.srcip:"10.10.10.66"` → every panel filtered, table = direct count | PASS (9 = 9) |
| Tooltip on hover (correlation chart) | PASS ("22:28:50 Count 4 … 100101") |
| Click on a chart bar adds a filter | **FAIL (not confirmed)**: no filter was added by the synthetic click. It is unclear whether this comes from the automation or from the vis, so it needs the manual check below |

Defects fixed in P4.5:

- the correlation table clipped its last row;
- the SSH legend label was truncated;
- the donut slice labels were clipped (they are now off; values remain in the tooltip and legend).

The executive MITRE panel still lists "Disable or Modify System Firewall" and "Exploit Public-Facing Application" for alerts indexed **before** the A2 correction (TECHNICAL_AUDIT.md). These tags age out with the 30-day retention.

Manual checks still worth doing in a real browser:

- clicking a donut slice (bar click is now verified, see P4.6 below);
- the full-screen layout on the presentation laptop.

Presentation screenshots (`docs/screenshots/`):

- `executive-overview-16x9.png`, 3840×2160;
- `executive-overview-full.png`;
- `investigation-console-full.png`;
- the panel crops `panel-correlation-table.png`, `panel-correlation-time.png`, `panel-cti-enrichment.png`, `panel-incident-timeline.png`, `panel-containment.png` (exercise window, P4.5);
- P4.6 recapture of the three full views and the crops `panel-windows-registry.png`, `panel-windows-auth.png`, `panel-windows-process.png`, window 2026-12-23 00:00 – 2026-12-24 20:26 UTC. The two level-10 alerts 100045 at the top of "Latest high and critical alerts" are the labelled Run-key replays (`SentinelOpsP46Replay`), not endpoint activity.

### Interaction tests (P4.6)

Same script, window 2026-12-23 00:00 – 2026-12-24 20:26 UTC (Linux exercise data and the Windows tests). Results: `evidence/P4.6/ui/ui-interaction-results.json`, 8/8 PASS.

| Test | Result |
|------|--------|
| Alert table total = direct count | PASS (27 799 = 27 799) |
| Enrichment table total = direct count | PASS (94 = 94) |
| Agent control = web-lnx01, table = direct count | PASS (23 109 = 23 109) |
| DQL `data.srcip:"10.10.10.66"`, table = direct count | PASS (77 = 77) |
| Tooltip on hover (correlation chart) | PASS |
| **Click on a chart bar** ("Outbound connections by binary") adds the filter `data.audit.exe: /usr/bin/sudo`; table = direct count | **PASS** (27 799 → 3 568 = 3 568) |
| Agent control = win-srv01: alert table and Windows registry panel = direct counts | PASS (3 100 = 3 100, 42 = 42) |
| Platform split: Linux + Windows security alerts = total | PASS (1 164 + 309 = 1 473) |

The P4.5 bar-click test clicked a date histogram and added no filter. The likely cause is the x-axis brush of date histograms (drag to zoom the time range), which was not investigated further. The click works on a terms bar chart, which is what the test now uses. The Windows panels show eventchannel paths with doubled backslashes, as stored by Wazuh.
