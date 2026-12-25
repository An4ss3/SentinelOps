#!/usr/bin/env python3
"""Sensitivity of the detection-delay statistics to the R5 reference-mark convention.

The delay of a step is L = t_alert - t_mark, where t_alert is the alert timestamp set by the Wazuh manager
(analysisd, SOC clock) and t_mark the mark printed on the target right after the step command returns.
R5 steps write 12 files, but the rule fires on the 10th FIM event, so for R5 the mark lies after the trigger
and L under-estimates the delay measured from the triggering write (t10): L_trig = L + (t_mark - t10).

t10 is bounded from the marks of the scenario script (infra/exercise/incident-activity.sh):
  - creation step: the 12 files are written after the previous mark (S7-payload-hash), so t10 > m_payload;
  - modification step: the loop starts after `sleep 6` following S7-mass-create, so t10 > m_create + 6000 ms;
  - when the forensic file listing (10-files.txt) was collected after the modification step, the mtime of
    doc-10.txt gives t10 for the modification step directly (target clock, same clock as the mark).
Hence L <= L_trig < L + (t_mark - lower_bound(t10)). Every statistic is recomputed with each R5 value set
to its upper bound; order statistics are monotone, so a median that is equal at both ends of the interval is
unchanged for any value inside it. Cross-host clock offset is not corrected (it was not measured): it affects
the raw values and the corrected values in the same way.

Inputs (read-only): evidence/P4, evidence/P5, evidence/P6-check. Output: evidence/metrics/latency_sensitivity.json.
Usage: python analysis/latency_sensitivity.py   (from the repository root). Standard library only.
"""
from __future__ import annotations

import json
import pathlib
import re
import statistics
import sys
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
EV = ROOT / "evidence"
OUT = EV / "metrics" / "latency_sensitivity.json"
SLEEP_BEFORE_MODIFY_MS = 6000  # `sleep 6` between the creation and modification loops (unchanged since P4)
R5 = {"S7 mass file creation": "create", "S7 mass file modification": "modify"}


def jl(path: pathlib.Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip().startswith("{")]


def marks(path: pathlib.Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        p = line.split()
        if len(p) == 3 and p[0] == "MARK":
            out[p[2]] = int(p[1])
    return out


def doc10_mtime_ms(path: pathlib.Path) -> float | None:
    if not path.exists():
        return None
    m = re.search(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)\.(\d+) \+0000 doc-10\.txt", path.read_text(encoding="utf-8"))
    if not m:
        return None
    base = datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return base.timestamp() * 1000 + float("0." + m.group(3)) * 1000


def p95(v: list[float]) -> float:
    s = sorted(v)
    k = (len(s) - 1) * 0.95  # same definition as numpy "linear" (used by analysis/evaluate.py)
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def describe(v: list[float]) -> dict:
    d = {"n": len(v), "min": min(v), "median": statistics.median(v), "mean": round(statistics.fmean(v), 1), "max": max(v)}
    if len(v) >= 20:
        d["p95"] = round(p95(v), 1)
    return d


def is_detection(check: str) -> bool:
    return not check.startswith("S5 containment")


def run_rows(validate: pathlib.Path, activity: pathlib.Path, files: pathlib.Path | None, run: str) -> list[dict]:
    mk = marks(activity)
    t10 = doc10_mtime_ms(files) if files else None
    rows = []
    for r in jl(validate):
        if r.get("latency_ms") is None or not is_detection(r.get("check", "")):
            continue
        row = {"run": run, "check": r["check"], "L_ms": float(r["latency_ms"])}
        kind = next((k for c, k in R5.items() if r["check"].startswith(c)), None)
        if kind == "create":
            row.update(kind=kind, upper_ms=row["L_ms"] + mk["S7-mass-create"] - mk["S7-payload-hash"])
        elif kind == "modify":
            row.update(kind=kind, upper_ms=row["L_ms"] + mk["S7-mass-modify"] - mk["S7-mass-create"] - SLEEP_BEFORE_MODIFY_MS)
            if t10 is not None:
                row["trigger_based_ms"] = round(row["L_ms"] + mk["S7-mass-modify"] - t10, 1)
        rows.append(row)
    return rows


def analyse(name: str, rows: list[dict], expected_n: int | None = None) -> dict:
    if expected_n is not None and len(rows) != expected_n:
        raise SystemExit(f"{name}: expected {expected_n} detection delays, found {len(rows)}")
    raw = [r["L_ms"] for r in rows]
    upper = [r.get("upper_ms", r["L_ms"]) for r in rows]
    exact = [r.get("trigger_based_ms", r["L_ms"]) for r in rows]
    non_r5 = [r["L_ms"] for r in rows if "kind" not in r]
    res = {
        "raw": describe(raw),
        "r5_at_upper_bound": describe(upper),
        "r5_excluded": describe(non_r5),
        "negative_values": sum(1 for x in raw if x < 0),
        "negative_values_all_r5": all("kind" in r for r in rows if r["L_ms"] < 0),
        "median_unchanged_over_r5_interval": statistics.median(raw) == statistics.median(upper),
        "r5": [{k: v for k, v in r.items() if k != "check"} | {"step": r["kind"]} for r in rows if "kind" in r],
    }
    if any("trigger_based_ms" in r for r in rows):
        res["modify_step_trigger_based_from_mtime"] = describe(exact)
    return res


def main() -> int:
    p4 = []
    for i in (1, 2, 3, 4, 5, 7):
        pre = "exercise-" if i == 7 else f"run{i}-exercise-"
        p4 += run_rows(EV / "P4" / f"{pre}validate.jsonl", EV / "P4" / f"{pre}activity.txt", None, f"run{i}")
    out = {"method": __doc__.split("Inputs")[0].strip(),
           "P4_reference_runs_pooled": analyse("P4", p4, expected_n=57)}
    # INC-2026-0004 failed 19/21: no 100213 alert (payload hashed while empty), hence 9 delays instead of 10
    for base, inc, n in (("P5", "INC-2026-0002", 10), ("P5", "INC-2026-0003", 10), ("P6-check", "INC-2026-0004", 9),
                         ("P6-check", "INC-2026-0005", 10)):
        d = EV / base / inc
        out[inc] = analyse(inc, run_rows(d / "validate.jsonl", d / "activity.txt", d / "forensics-web" / "10-files.txt", inc), expected_n=n)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for k, v in out.items():
        if k == "method":
            continue
        print(f"{k}: raw median {v['raw']['median']} -> R5 at upper bound {v['r5_at_upper_bound']['median']} "
              f"(unchanged: {v['median_unchanged_over_r5_interval']}); mean {v['raw']['mean']} -> {v['r5_at_upper_bound']['mean']}; "
              f"negatives {v['negative_values']} (all R5: {v['negative_values_all_r5']})")
    print(f"written {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
