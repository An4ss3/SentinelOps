# Threat intelligence pipeline (P3)

```
feeds (HTTPS) ─► sentinelops_cti.py ─► cache (last-known-good) ─► validate/dedupe/merge ─► state (expiry)
                                                                                        │
          lab-indicators.json (separate) ──────────────────────────────────────────────►│
                                                                                        ▼
        /var/ossec/etc/lists/sentinelops/{ioc,lab}-{ip,domain,sha256} + ioc-meta.json (atomic write)
                                                                                        │ digest changed?
                                          wazuh-analysisd -t (warnings = failure) ──► restart manager ──► health
                                                                    │ fail                     │ fail
                                                                    └──────── rollback ◄───────┘
alert (rules 1002xx, group cti_match) ─► integratord ─► custom-sentinelops-cti ─► enrichment alert 100220/100221
```

Files: `cti/sentinelops_cti.py`, `cti/config/cti.json`, `cti/lab/`, `cti/integration/`, `cti/systemd/`, `cti/install.sh`, `cti/tests/`.

## Sources (checked 2026-12-23)

| Source | Data | Format | Freshness | License / terms | Status |
|--------|------|--------|-----------|-----------------|--------|
| IPsum (`stamparm/ipsum`, `ipsum.txt`) | IPv4 + number of blacklists | TSV | daily | Unlicense | active, score ≥ 3 kept |
| abuse.ch Feodo Tracker (`ipblocklist.json`) | botnet C2 IPv4, malware, status, first seen | JSON | file last modified 2026-06-30, 5 entries | CC0 + abuse.ch ToU | active, stale/small |
| AlienVault OTX (`/api/v1/pulses/subscribed`) | IPv4, domains, SHA256 | JSON (paged) | per pulse | free account ToS | connector ready, **API key missing** |
| abuse.ch URLhaus / MalwareBazaar / ThreatFox exports | domains, hashes | — | — | now require Auth-Key (HTTP 410 without) | not used |

Without OTX, the external domain and hash lists stay empty. Domain and hash matching is still shown end to end with the lab indicators.

## Behaviour

- Timeouts, retries and backoff come from the config (`timeout_s`, `retries`, `backoff_s`). Only `https` and `file` URLs are accepted, responses are capped at 64 MB, and OTX pagination can't leave the configured host.
- Each successful download is format-checked before it replaces `cache/<source>.body`. On any failure, the cache is used if it is younger than `max_cache_age_h` (168 h). Running with `--offline` uses the cache only, for demos without Internet.
- Validation:
  - IPv4 only. External IPs must be globally routable, so private, loopback, reserved and documentation ranges are rejected.
  - Domains follow RFC 1035 syntax and can't be IP addresses.
  - SHA256 must be 64 hex characters.
  - Rejected records are counted per reason.
- Deduplication happens inside a source (counted as `duplicates`) and across sources, where sources are merged as `feodo+ipsum`.
- Every source has a TTL (`ttl_h`). The expiry is computed from the time the data was collected, so serving from cache does not extend it. Indicators that are no longer published expire automatically.
- Lab indicators come from `cti/lab/lab-indicators.json` and go only into `lab-*` lists, labeled `[LAB indicator]` in alerts. Lab IPs must be inside `10.10.10.0/24`.
- Apply step:
  - The lists are reloaded only when their digest changes.
  - Wazuh 4.14 loads CDB lists only when analysisd starts, so a reload means a manager restart. That is why the timer runs every 12 h.
  - Before the restart, `wazuh-analysisd -t` runs, and list or permission warnings count as errors.
  - After the restart, the job waits until all agents that were Active before are Active again.
  - If any of these checks fails, the previous lists are restored.
- Logging: one JSON line per event goes to journald and to `/var/log/sentinelops/cti.log`, which logrotate keeps at 4 weekly files, 10 MB maximum.
- Enrichment: the integration does a local lookup in `ioc-meta.json` and never contacts the indicator. It sends back type, value, sources, context (score, malware, pulse), collection time, expiry and the original alert ID.

## Operations

```bash
sudo systemctl start sentinelops-cti.service                    # run now
sudo journalctl -u sentinelops-cti -o cat | tail                # structured log
sudo python3 /opt/sentinelops/cti/sentinelops_cti.py --config /opt/sentinelops/cti/config/cti.json --offline
python -m unittest -v test_cti                                  # unit tests (cti/tests, host or SOC)
```

## Enabling OTX (manual, secret never in Git or terminal output)

1. Create a free account at https://otx.alienvault.com, subscribe to a few pulses, and copy the API key from Settings.
2. From the Windows host, open an SSH session and type the key at a hidden prompt (not echoed, not in history):
   ```powershell
   ssh -i $env:USERPROFILE\SentinelOps-lab\secrets\lab_ecdsa wazuh-user@10.10.10.10
   ```
   ```bash
   sudo bash -c 'umask 077; read -rs -p "OTX API key: " k; echo; printf "OTX_API_KEY=%s\n" "$k" > /etc/sentinelops/cti.env'
   ```3. Run `sudo systemctl start sentinelops-cti.service`. The `otx` status in the log becomes `fresh`, and the `ioc-domain` and `ioc-sha256` lists get entries.
