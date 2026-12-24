# P3 evidence (2026-12-23)

Final run: `*-20261223T200221Z.*`. The earlier runs (`194547Z`, `195624Z`) are kept as debugging history. Their failures were caused by test-harness defects that were then fixed:

- the R1 replay used the account that had just been created, so R2 took precedence;
- `systemd-resolved` answers `.invalid` itself, so dnsmasq never saw the lab domain;
- a shell glob did not expand in the root-only `/srv/lab`;
- a real rule-precedence issue between R3 and R4, fixed with rule levels (see docs/DETECTIONS.md).

## Results (final run)

| Type | Scope | Result |
|------|-------|--------|
| Unit (offline fixtures) | 13 CTI tests: validation, dedup, attribution, lab separation, OTX parser, idempotency, source unavailable with/without cache, offline mode, stale cache, invalid feed format, expiry, rollback on failed validation, enrichment | 13/13 pass (host Python 3.13 and SOC Python 3.9) |
| Synthetic replay (`wazuh-logtest`) | 17 correlation cases (R1-R4: positive, negative, threshold/grouping boundary, precedence) + 6 CTI cases | 23/23 pass (`logtest-*.jsonl`) |
| End-to-end (indexed alerts) | R1 (replay), R2, R3, R4, R5 modify/create bursts, R5 negative and temporal boundary, CTI lab IP/domain/hash, unknown IP/domain, external feed IP (replay), enrichment | 15/15 pass (`e2e-validate-*.jsonl`) |

R5 is tested end-to-end only, because FIM events can't be injected into logtest. Its temporal boundary test writes 10 files over 63 s against a 60 s window and expects no alert.

## Measurements

- Event-to-alert latency, measured as the alert timestamp minus the action time on WEB-LNX01: 3 to 2120 ms across the 10 positive checks (with a latency value) of the final run. The FIM hash match took 3 ms, and R2 and R3 took about 2 s. Both hosts are NTP-synchronized to the SOC.
- CTI ingestion on SOC, from live feeds via systemd:
  - Total duration 18 to 23 s, of which 13 to 19 s is the manager restart.
  - IPsum: 156 132 records retrieved, 135 648 below score 3, 20 484 accepted, 0 rejected, 0 duplicates.
  - Feodo: 5 retrieved, 5 accepted.
  - OTX: skipped, no API key.
  - Result: 20 489 IP indicators and 3 lab indicators. Cross-source overlap 0.
- Repeated ingestion:
  - Finding: the first live repeat restarted the manager although the lists were identical, because `ioc-meta.json` (collection timestamps) was included in the reload digest.
  - Fix: the metadata is excluded from the digest, and the unit test now simulates a later run.
  - Re-verified live: `lists_applied` followed by `lists_unchanged`, with no restart. See `cti-run-log.jsonl`.
- After every reload, the agent was Active again. The `agents_active` field is in the log.
- Resources with both VMs running: SOC RAM 5.4 of 7.9 GB, disk 6.2 of 50 GB. CTI state is 11 MB and the lists 4.5 MB. Host available RAM was about 0.9 GB with desktop applications open.
