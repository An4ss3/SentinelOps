# Technical audit (P4.5, 2026-12-24)

Scope: every component deployed in P2–P4, reviewed against the running lab, the source files and the raw evidence. Severity scale:

- **Critical**: unsafe, or invalidates results.
- **Major**: a requirement or metric is wrong, or the documentation contradicts the system.
- **Minor**: a localised defect.
- **Improvement**: a quality gain with no defect behind it.

The evidence is under `evidence/P4.5/` unless stated otherwise.

**Verdict:** no critical issue. Four major issues were found and corrected. The architecture, the secrets handling and the containment safety controls hold up under review.

## Findings and corrections

| # | Severity | Area | Finding (verified) | Correction | Verification |
|---|----------|------|--------------------|------------|--------------|
| A1 | Major | Wazuh indexer | The running heap was **3972 MB**, not the documented 2 GB. The OVA first-boot starter regenerates `jvm.options` (about 50 % of RAM) *after* `bootstrap-soc.sh` sets 2 GB, so P2–P4 ran with the larger heap | `configure-soc.sh` re-applies `-Xms2g/-Xmx2g` after the starter finished, idempotently, and restarts the indexer once. Applied live | `indexer-heap-fix.txt`: `Xmx2g`, cluster yellow (replica only), dashboard 200, agent Active. SOC RAM used went from 5489 to 3484 MB |
| A2 | Major | MITRE mapping | The containment record (100230) carried **T1562.004** (an adversary technique), so SentinelOps' own defensive action showed up in "Observed MITRE ATT&CK techniques". The CTI match rules carried techniques inferred only from the indicator type (T1078, T1190, T1071.004, T1105). R5b carried T1105, which mass file creation does not support | MITRE removed from the CTI (100200-100213) and containment (100230-100234) rules. R5b mapped to T1486 only. Techniques now come only from behavioural rules | logtest: 100230 and 100202 have no `mitre` field. Live: R5b `["T1486"]` (`targeted-validate.jsonl`). Alerts indexed earlier keep their original tags, because the index is immutable |
| A3 | Major | CTI coverage | Domains and hashes came **only from lab fixtures**. The external connector (OTX) needs a key that is not available, so the PDF requirement "IP, domain, hash" from external sources was only partly met | Generic `plain` connector plus 2 keyless sources: Phishing Army (domains) and romainmarcoux/malicious-hash (SHA256, MIT, the top 50 000 ranked by number of reporting sources). Punycode TLDs accepted. Unit tests 13 → 14 | Live: 148 298 domains and 50 000 hashes, 0 rejected (`cti-live-ingestion-4-sources.txt`). **Live external-feed domain match**: the publisher's harmless test domain `amiprotected.it` raised 100202 in 0.45 s, enriched with `sources=phishingarmy, lab=false` |
| A4 | Major | Evidence accuracy | `evidence/P3/README.md` stated "12 positive end-to-end checks". The raw file `e2e-validate-20261223T200221Z.jsonl` contains **10** positive checks with a latency | Text corrected. All metrics are now recomputed from raw files by `analysis/evaluate.py` | `evidence/metrics/latency.json` (n = 10) |
| A5 | Minor | Detection content | R5 descriptions rendered "… on , last: …" because `$(agent.name)` is not a decoded field (visible in dashboards and the incident timeline) | Placeholder removed | Live 100106 description (`targeted-validate.jsonl`) |
| A6 | Minor | Secrets | Indexer and API credentials were passed as `curl -u user:password` on the command line, which is readable by any local user in the process list, in `configure-soc.sh`, `validate-p2.sh` and `Import-Dashboards.ps1` | Credentials sent on stdin (`curl -K -`) | `Import-Dashboards.ps1` 29/29 imported. `validate-p2.sh` ran and returned counts (`regression-misc.txt`). `configure-soc.sh`: syntax checked, and only the ISM and API helpers changed |
| A7 | Minor | Enrichment scalability | With 220 k indicators, the single `ioc-meta.json` file would have been loaded at every CTI alert | Split into one file per type, with empty context omitted. Domain 18.6 MB, IP 3.5 MB, SHA256 8.2 MB. Metadata files are excluded from the reload digest | Live enrichment for ip, domain and sha256 (`targeted-validate.jsonl`, 7/7) |
| A8 | Minor | Dashboards | Investigation console: the last row of the correlation table was clipped (6+ rules in a 12-row panel) and the SSH legend label was truncated. Executive: the donut labels were clipped | Panel height 16, 10 rows per page, short legend label, donut labels off (values in tooltip and legend) | Re-render (`docs/screenshots/`) |
| A9 | Minor | Evidence encoding | P2/P3 raw outputs saved by Windows PowerShell 5.1 as UTF-16 were committed in `ded6adc` and were not readable as text on GitHub | Files normalised to UTF-8. All writers now use explicit UTF-8 without BOM | `git diff` shows text, `evaluate.py` parses them |
| A10 | Minor | CTI scheduling | `Persistent=true` has no effect with `OnUnitActiveSec` (it only applies to `OnCalendar`) | Removed. `OnBootSec=15min` provides the catch-up after boot | Timer active, next run listed |
| A11 | Improvement | CTI | When a type limit was hit, indicators were truncated alphabetically | Indicators reported by more sources are kept first. The CDB file stays sorted, so the digest is stable | Unit tests |
| A12 | Improvement | Validation tooling | No logtest coverage for external domains; no automated UI interaction test | `{FEED_DOMAIN}` placeholder plus 2 cases (match, sub-domain not matched). `infra/dashboards/interact-dashboard.mjs` | logtest 30/30 (`logtest-p45.jsonl`). UI: 5/6 automated interaction tests pass, click-to-filter not confirmed (`evidence/P4.5/ui/ui-interaction-results.json`) |

## Reviewed without defect

- **Network:** VMnet2 is host-only with static IPs and no DHCP. Only the SOC has NAT egress. The endpoint's NAT NIC is disconnected, so lab DNS queries never leave the lab (dnsmasq logs the query and forwarding fails).
- **Wazuh configuration:**
  - password-protected enrollment;
  - vulnerability detection and its 11 GB feed removed;
  - 30-day ISM retention;
  - all default credentials rotated and verified rejected (P2).
- **Decoders:** the dnsmasq PCRE2 decoder, and the usermod sibling decoder that sets `srcuser` only for privileged groups. Both are covered by logtest.
- **Correlation windows and keys:**
  - R1 and R1b: 5 failures in 300 s, keyed on `srcip`;
  - R2: 600 s, keyed on `same_user`;
  - R3: 900 s, keyed on `srcuser`;
  - R4: 3 failures in 300 s, keyed on `srcuser`;
  - R5: 10 events in 60 s, keyed on location;
  - the `ignore` values limit alert floods.
  - The precedence findings (R1b defined last, R4 above R3 in level) are covered by tests.
- **Containment safety controls**, re-tested 15/15 in P4:
  - off by default with an expiring flag;
  - acts only on designated lab indicators;
  - feed rules never authorized;
  - admin, SOC, endpoint, NAT and loopback addresses protected;
  - duplicates refused;
  - reversal does not depend on the flag.
- **Secret storage:**
  - host folder `SentinelOps-lab\secrets`, restricted to the user and SYSTEM;
  - guest `/etc/sentinelops`, mode 0700;
  - the repository scan finds 0 secret values (43 values checked, including fragments of the private keys).
- **Reproducibility:**
  - every step is scripted in `Deploy-Lab.ps1 -Step …`;
  - CRLF guard on copy;
  - `deploy.sh` and `cti/install.sh` validate with `wazuh-analysisd -t` (warnings count as errors) and roll back.

## Residual limitations (accepted, documented)

| Area | Limitation |
|------|------------|
| Coverage | No Windows endpoint, so registry monitoring is NOT IMPLEMENTED (`docs/WINDOWS_MONITORING.md`) |
| Correlation | Out-of-order evaluation for events about 10 ms apart, because analysisd runs in parallel threads (INC-2026-0001 runs 3–4). `gpasswd` group changes are not correlated (R3). Invalid-user failures are not counted by R1 |
| Noise | R2 fires once per authentication of a new account inside 10 min (6 alerts per exercise). A global `ignore` would hide other accounts, so the noise is kept |
| CTI | Domains are matched exactly (sub-domains are not, as the boundary test shows). IP matches only on `srcip` of sshd and nginx, not on outbound auditd connections (no decoded destination field). Feodo is stale (5 entries, last updated 2026-06-30). OTX is inactive without a key. Any list change restarts the manager (13–19 s measured), at most every 12 h; Phishing Army changes every 4 h |
| Indexer | Single node, so the cluster is yellow (3 system-index replicas unassigned, all 29 primaries active) |
| History | Alerts indexed before A2 keep their old MITRE tags, and the executive MITRE panel counts them until they leave the 30-day retention |
| Operations | `VMware NAT Service` is set to Manual: start it (admin) after a host reboot, otherwise feeds are served from the cache (verified live: `cti-live-offline-fallback.txt`) |
