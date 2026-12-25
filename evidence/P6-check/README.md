# Post-P5 technical consistency check (2026-12-25)

Historical P5 evidence (`evidence/P5/`) is unchanged. This folder holds the targeted validation of two observations made during the review of the INC-2026-0003 report.

## A. Negative detection delays (−9 ms, INC-2026-0003)

- Definition used by `infra/exercise/validate-exercise.py`: delay = alert `timestamp` (set by the Wazuh manager when analysisd emits the alert, SOC clock, ms) − `MARK` epoch printed by the scenario on WEB-LNX01 (`date +%s%3N`, WEB clock, ms) **after** the step command returns. The alert is looked up in the index afterwards; Filebeat shipping, index availability and dashboard display are **not** part of the measured delay.
- The −9 ms (R5 100106, mass creation) and −3 ms (R5 100104, mass modification) values come from multi-event steps: the mark is printed after the **12th** file write, while R5 fires on the **10th** event. Evidence for INC-2026-0003: `doc-10.txt` modified at 00:09:43.368 (WEB, `forensics-web/10-files.txt`), alert 100104 at 00:09:43.381 (SOC), mark S7-mass-modify at 00:09:43.384 (WEB) → −3 ms, i.e. 13 ms after the triggering write. The creation case is the same code path (12 creations, rule on the 10th).
- Clock: WEB-LNX01 is synchronized to SOC-WAZUH (systemd-timesyncd client, chrony server on the SOC, `time_sync=yes` at preflight). The offset **during** the exercises was not measured, so it is a plausible source of uncertainty, not an established cause, and differences of a few milliseconds are not interpreted. A read-only snapshot taken afterwards (`clock-sync-web-lnx01-20261225.txt`, 25/12 11:26 UTC) reports an offset of −340 µs and a jitter of 1.253 ms at the last synchronisation; it does not describe the exercise period.
- Effect on statistics: raw values are kept. `analysis/latency_sensitivity.py` (output `../metrics/latency_sensitivity.json`) bounds the delay measured from the triggering (10th) write using the script marks (creation: writes start after the S7-payload-hash mark; modification: writes start after `sleep 6`), and uses the `doc-10.txt` mtime when the forensic listing exists. Medians are unchanged over the whole interval for the P4 pooled population (631 ms), INC-2026-0002 (311 ms), INC-2026-0003 (907 ms) and INC-2026-0004 (991 ms); for INC-2026-0005 the median lies between 1 122.5 and 1 131.5 ms (the R5 creation value is the 6th order statistic). Means rise by at most 17 to 28 ms depending on the population. All 9 negative P4 values and every negative P5/P6 value are R5 steps. The trigger-based modification delay is 13 ms in INC-2026-0003 and INC-2026-0005 (doc-10 mtime). Cross-host clock offset is not corrected.
- Same pattern in the post-review run INC-2026-0005: −5 ms (R5 modifications).

## B. Timing dependency before S5 (release 412 ms before the C2 request in INC-2026-0003)

- Previous orchestration: fixed wait of 135 s after the negative control, then S5. The first block, triggered by the replayed SSH lines (100210) 14 s after the negative control, was released by its 120 s timeout at 00:09:29.694 (manager alert timestamp), and S5 ran at 00:09:30.106. The order was correct only because of the timing.
- Change (`infra/exercise/incident-activity.sh`): before S5, bounded wait (240 s) until **both** no `SENTINELOPS-CONTAIN` rule exists in INPUT **and** the last block/release decision for the lab IP in the containment log is a release; the former lower bound (negative control + 122 s) is kept as a safeguard. The scenario reports `s5_precondition=released|timeout`, the wait and the rule count; `scripts/demo.ps1 -Step Containment` shows it. Other safeguards (mode flag, designated IP, protected addresses, duplicates, timeout) are unchanged.
- Observation: in INC-2026-0003 the skipped negative-control action did not create an execd entry (the S1 block 14 s later was accepted, not reported as duplicate), so the earlier P4 statement that every skipped add schedules a reversal is not reproduced here; the lower bound is kept anyway.

## Validation runs (`scripts/demo.ps1 -Step Full -EvidenceSet P6-check`)

| Run | Result | Notes |
|-----|--------|-------|
| `INC-2026-0004/` | **19/21, FAIL** (307 s) | S5 precondition verified (`released`, 101 s, 0 rules). **New defect found:** realtime FIM hashed `payload.txt` while `install` was still writing it (`size_after=0`, empty-file SHA256 `e3b0c442…`), so the lab hash rule 100213 and the sha256 enrichment did not fire. Earlier runs passed by timing. |
| `INC-2026-0005/` | **21/21, PASS** (307 s) | After staging the payload in `/var/tmp` (same ext4 filesystem) and renaming it into the monitored directory. S5 precondition `released` after 100 s with 0 rules; the release alert 100231 carries a manager timestamp 81 ms before the S5 mark (the decision written by the endpoint script is earlier; the manager timestamp includes log shipping). |

Detection delay INC-2026-0005 (mark → manager alert emission, n = 10, excluding the 100230 containment alert): median 1 122.5 ms, min −5 ms, max 1 381 ms. These values are reported separately from the P5 populations.

Configuration of each run: INC-2026-0002/0003 (`evidence/P5/`) used the scenario of commit `2e9f874` (fixed 135 s wait, direct `install` of the payload). INC-2026-0004 used the state-based S5 wait with the direct `install`. INC-2026-0005 used both corrections (state-based S5 wait, payload staged in `/var/tmp` then renamed). Rules, decoders and the measurement method are identical for these four runs; the external CTI list contents differ (scheduled 12 h refresh, lab indicators unchanged).

`clock-sync-web-lnx01-20261225.txt`: clock synchronisation snapshot of WEB-LNX01 (read-only, after the runs).

Integrity: every file listed in `INC-*/SHA256SUMS.txt` matches its hash except `demo-console.log`, which keeps receiving console lines after the checksums are written (same behaviour in `evidence/P5/`).
