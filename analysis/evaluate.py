#!/usr/bin/env python3
"""SentinelOps P4.5 evaluation: recompute every metric from the raw evidence files and draw the report figures.

Inputs : evidence/P3, evidence/P4, evidence/P4.5 (raw JSONL / text written during the lab runs; nothing is typed in).
Outputs: evidence/metrics/*.json|csv (sanitized metrics), docs/figures/fig*.png|svg.
Run    : python analysis/evaluate.py        (Python 3.9+, numpy, matplotlib; see analysis/requirements.txt)

Statistics rules (docs/EVALUATION.md): n, min, max, mean, median always; sample standard deviation only if n >= 2;
P95 only if n >= 20 (numpy 'linear' method). No accuracy/precision/recall: there is no labeled event population.
"""
from __future__ import annotations

import csv
import json
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "evidence"
OUT = EV / "metrics"
FIG = ROOT / "docs" / "figures"

# palette shared with the dashboards (severity) + neutral series
C = {"blue": "#1F5A96", "teal": "#2A9D8F", "amber": "#F2C037", "orange": "#E8772E", "red": "#C0392B",
     "grey": "#7F8C8D", "green": "#2E7D32", "purple": "#7B1FA2", "light": "#D5DBDB"}
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.titlesize": 11, "axes.titleweight": "bold",
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.alpha": 0.3,
                     "figure.dpi": 110, "savefig.dpi": 200, "savefig.bbox": "tight"})


def jl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows


def describe(values: Iterable[float]) -> Dict[str, Any]:
    v = sorted(float(x) for x in values)
    n = len(v)
    if n == 0:
        return {"n": 0}
    d: Dict[str, Any] = {"n": n, "min": v[0], "max": v[-1], "mean": statistics.fmean(v), "median": statistics.median(v)}
    if n >= 2:
        d["sd"] = statistics.stdev(v)
    if n >= 20:
        d["p95"] = float(np.percentile(v, 95, method="linear"))
    return {k: (round(x, 3) if isinstance(x, float) else x) for k, x in d.items()}


def save(name: str, obj: Any) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def save_csv(name: str, rows: List[Dict[str, Any]]) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    keys: List[str] = []
    for r in rows:
        keys += [k for k in r if k not in keys]
    with open(OUT / name, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def savefig(fig: plt.Figure, name: str) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "svg"):
        fig.savefig(FIG / f"{name}.{ext}")
    plt.close(fig)


def marks_of(path: Path) -> Dict[str, int]:
    m = {}
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        p = line.split()
        if len(p) == 3 and p[0] == "MARK":
            m[p[2]] = int(p[1])
    return m


def infos_of(path: Path) -> Dict[str, str]:
    d = {}
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        if line.startswith("INFO "):
            for kv in line.split()[1:]:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    d[k] = v
    return d


# ======================================================================= 1. correlation tests (synthetic replay)
def correlation_tests() -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    suites = {"P3 final": EV / "P3" / "logtest-20261223T200221Z.jsonl",
              "P4.5 regression": EV / "P4.5" / "logtest-p45.jsonl"}
    rows = []
    for suite, path in suites.items():
        if not path.exists():
            continue
        cases = [r for r in jl(path) if "result" in r]
        agg = Counter((r["rule"], r["kind"], r["result"]) for r in cases)
        out[suite] = {"cases": len(cases), "pass": sum(r["result"] == "PASS" for r in cases),
                      "by_kind": dict(Counter(r["kind"] for r in cases)),
                      "by_rule": {rule: dict(Counter(r["kind"] for r in cases if r["rule"] == rule))
                                  for rule in sorted({r["rule"] for r in cases})}}
        for (rule, kind, res), n in sorted(agg.items()):
            rows.append({"suite": suite, "rule": rule, "kind": kind, "result": res, "cases": n})
    save("correlation_tests.json", out)
    save_csv("correlation_tests.csv", rows)
    # figure 2: latest suite, cases per rule and kind
    latest = [k for k in suites if k in out][-1]
    cases = [r for r in jl(suites[latest]) if "result" in r]
    label = {"100100": "R1\n100100", "100101": "R2\n100101", "100102": "R3\n100102", "100103": "R4\n100103",
             "100107": "R1b\n100107", "100108": "R1b\n100108", "100200": "CTI IP\n100200", "100211": "CTI IP lab\n100211",
             "100212": "CTI dom. lab\n100212", "100202": "CTI dom.\n100202"}
    rules = sorted({r["rule"] for r in cases}, key=lambda x: list(label).index(x) if x in label else 99)
    kinds = [("positive", C["green"], "positif"), ("negative", C["blue"], "négatif"), ("boundary", C["amber"], "limite")]
    fig, ax = plt.subplots(figsize=(9.5, 4.2))
    bottom = np.zeros(len(rules))
    for kind, color, fr in kinds:
        vals = np.array([sum(1 for r in cases if r["rule"] == ru and r["kind"] == kind) for ru in rules])
        ax.bar(range(len(rules)), vals, bottom=bottom, color=color, label=f"cas {fr}", edgecolor="white")
        bottom += vals
    fails = [sum(1 for r in cases if r["rule"] == ru and r["result"] != "PASS") for ru in rules]
    for i, (b, f) in enumerate(zip(bottom, fails)):
        ax.text(i, b + 0.08, "0 échec" if f == 0 else f"{f} échec(s)", ha="center", fontsize=8,
                color=C["grey"] if f == 0 else C["red"])
    ax.set_xticks(range(len(rules)), [label.get(r, r) for r in rules], fontsize=8)
    ax.set_ylabel("Nombre de cas de test")
    ax.set_title(f"Tests rejoués wazuh-logtest par règle — {latest} ({len(cases)} cas)")
    ax.legend(frameon=False, loc="upper right")
    ax.set_ylim(0, max(bottom) + 1.2)
    savefig(fig, "fig2_correlation_tests")
    return out


# ======================================================================= 2. latencies (end-to-end)
STEP_NAME = {"S1": "S1 R1b (rejeu SSH)", "S2": "S2 R2 compte créé", "S3": "S3 R3 groupe privilégié", "S4": "S4 R4 sudo",
             "S5 CTI": "S5 CTI IP (lab)", "S5 containment": "S5 blocage", "S6": "S6 CTI domaine (lab)",
             "S7 payload": "S7 CTI hash (lab)", "S7 mass file creation": "S7 R5 créations",
             "S7 mass file modification": "S7 R5 modifications", "Negative control: CTI": "NC CTI IP (lab)"}


def step_key(check: str) -> Optional[str]:
    for k in sorted(STEP_NAME, key=len, reverse=True):
        if check.startswith(k):
            return k
    return None


def latencies() -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    rows: List[Dict[str, Any]] = []
    # P3 end-to-end, final run (15 checks, 12 positive with latency)
    p3 = [r for r in jl(EV / "P3" / "e2e-validate-20261223T200221Z.jsonl") if r.get("latency_ms") is not None]
    for r in p3:
        rows.append({"population": "P3 e2e final", "run": "P3", "check": r["check"], "latency_ms": r["latency_ms"]})
    out["P3_e2e_final_positive_checks"] = describe(r["latency_ms"] for r in p3)
    # P4 exercise runs (run1..run5 rehearsals with validation output, run 7 = final 'exercise-validate.jsonl')
    runs = {f"run{i}": EV / "P4" / f"run{i}-exercise-validate.jsonl" for i in range(1, 6)}
    runs["run7"] = EV / "P4" / "exercise-validate.jsonl"
    per_step: Dict[str, List[float]] = defaultdict(list)
    failed: Counter = Counter()
    for run, path in runs.items():
        if not path.exists():
            continue
        for r in jl(path):
            k = step_key(r.get("check", ""))
            if not k:
                continue
            if r.get("result") == "FAIL":
                failed[(run, k)] += 1
            elif r.get("latency_ms") is not None:
                per_step[k].append(float(r["latency_ms"]))
                rows.append({"population": "P4 exercise", "run": run, "check": STEP_NAME[k], "latency_ms": r["latency_ms"]})
    final = [r for r in jl(runs["run7"]) if r.get("latency_ms") is not None and step_key(r.get("check", ""))]
    detection = [r for r in final if step_key(r["check"]) not in ("S5 containment",)]
    out["P4_final_run7_detection_checks"] = describe(r["latency_ms"] for r in detection)
    out["P4_runs_pooled_detection_checks"] = describe(v for k, vs in per_step.items() if k != "S5 containment" for v in vs)
    out["P4_runs_per_step"] = {STEP_NAME[k]: describe(v) for k, v in sorted(per_step.items())}
    out["P4_failed_checks_per_run"] = {f"{r}:{STEP_NAME[k]}": n for (r, k), n in sorted(failed.items())}
    out["note"] = ("latency = alert timestamp on SOC-WAZUH minus MARK written on WEB-LNX01 after the action command "
                   "returned (clocks NTP-synchronised to the SOC, offset in the order of milliseconds). Negative values "
                   "mean the alert preceded the end of a multi-file action (burst).")
    save("latency.json", out)
    save_csv("latency_samples.csv", rows)
    # figure 1: per-step horizontal strip plot across runs, final run highlighted
    keys = [k for k in STEP_NAME if k in per_step and k != "S5 containment"]
    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    for i, k in enumerate(keys):
        vals = np.array(per_step[k]) / 1000
        jitter = (np.arange(len(vals)) - (len(vals) - 1) / 2) * 0.07
        ax.scatter(vals, np.full(len(vals), i) + jitter, s=24, color=C["blue"], alpha=0.55, zorder=3,
                   label="répétitions P4 (runs 1–5 et 7)" if i == 0 else None)
        ax.vlines(np.median(vals), i - 0.3, i + 0.3, color=C["blue"], lw=2.2, zorder=4, label="médiane" if i == 0 else None)
        fin = [r["latency_ms"] / 1000 for r in final if step_key(r["check"]) == k]
        if fin:
            ax.scatter(fin[:1], [i], marker="D", s=42, color=C["orange"], zorder=5, label="run final 7" if i == 0 else None)
        ax.text(2.55, i, f"n={len(vals)}", va="center", fontsize=8, color=C["grey"])
    ax.set_yticks(range(len(keys)), [STEP_NAME[k] for k in keys], fontsize=9)
    ax.invert_yaxis()
    ax.set_xlim(-0.15, 2.75)
    ax.axvline(0, color=C["grey"], lw=0.8)
    ax.set_xlabel("Délai marque de l'action → émission de l'alerte par le manager (s)")
    ax.set_title("Délai de détection côté manager par scénario — exercice INC-2026-0001 (P4)")
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    savefig(fig, "fig1_detection_latency")
    return out


# ======================================================================= 3. containment / recovery
def containment() -> Dict[str, Any]:
    rows = []
    for i in list(range(1, 6)) + [7]:
        pre = "exercise-" if i == 7 else f"run{i}-exercise-"
        act = EV / "P4" / f"{pre}activity.txt"
        log = EV / "P4" / f"{pre}containment-log.jsonl"
        if not act.exists():
            continue
        info, marks = infos_of(act), marks_of(act)
        rec: Dict[str, Any] = {"run": f"run{i}", "rule_installed": info.get("rule_installed"),
                               "http_during_block": info.get("http_during_block"),
                               "http_after_release": info.get("http_after_release"),
                               "block_poll_latency_s": float(info["block_latency_s"]) if "block_latency_s" in info else None,
                               "release_wait_after_S7_s": float(info["release_wait_s"]) if "release_wait_s" in info else None}
        if log.exists() and "S5-lab-ip-request" in marks:
            t5 = marks["S5-lab-ip-request"] / 1000
            ev = [(datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp(),
                   r["sentinelops_ar"]) for r in jl(log) if "sentinelops_ar" in r]
            blk = [t for t, a in ev if a["action"] == "block" and t >= int(t5)]
            rel = [t for t, a in ev if a["action"] == "release" and a.get("removed") and "automatic" in a["reason"]
                   and blk and t > blk[0]]
            if blk:
                rec["block_decision_after_request_s"] = round(blk[0] - t5, 1)  # log ts has 1 s resolution
            if blk and rel:
                rec["block_duration_s"] = rel[0] - blk[0]
        rec["admin_ssh_fresh_connection_ms"] = info.get("connect_ms")
        rows.append(rec)
    out = {"runs": rows,
           "block_duration_s": describe(r["block_duration_s"] for r in rows if r.get("block_duration_s") is not None),
           "block_decision_after_request_s": describe(r["block_decision_after_request_s"] for r in rows
                                                      if r.get("block_decision_after_request_s") is not None),
           "note": "configured timeout 120 s; containment log timestamps have 1 s resolution"}
    save("containment.json", out)
    save_csv("containment_runs.csv", rows)
    return out


# ======================================================================= 4. CTI ingestion
def cti() -> Dict[str, Any]:
    runs, sources, applies = [], [], []
    for path in [EV / "P3" / "cti-run-log.jsonl", EV / "P4.5" / "cti-log-runs.jsonl"]:
        if not path.exists():
            continue
        for r in jl(path):
            if r.get("event") == "run_done":
                runs.append({"ts": r["ts"], "duration_s": r["duration_s"], "rc": r["rc"], "overall": r["overall"],
                             "statuses": "+".join(f"{k}:{v}" for k, v in sorted(r["sources"].items())),
                             **{f"total_{k}": v for k, v in r["totals"].items()}})
            if r.get("event") == "source_done":
                sources.append({k: r.get(k) for k in ("ts", "source", "status", "retrieved", "accepted", "rejected",
                                                      "duplicates", "below_threshold", "duration_s")})
            if r.get("event") in ("lists_applied", "lists_unchanged", "lists_written"):
                applies.append((r["ts"], r["event"], r.get("reload_s")))
    uniq = {(r["ts"]): r for r in runs}  # the two logs overlap: de-duplicate on timestamp
    runs = sorted(uniq.values(), key=lambda r: r["ts"])
    uniq_s = {(r["ts"], r["source"]): r for r in sources}
    sources = sorted(uniq_s.values(), key=lambda r: (r["ts"], r["source"]))
    applies = sorted(set(applies))

    def ts(s: str) -> float:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").timestamp()

    by_status = defaultdict(list)
    for r in runs:
        ap = [a for a in applies if 0 <= ts(r["ts"]) - ts(a[0]) <= 60]
        r["apply"] = ap[-1][1] if ap else "none"
        r["reload_s"] = ap[-1][2] if ap else None
        st = r["statuses"]
        if ":failed" in st:
            mode = "échec sans cache"
        elif ":cache" in st:
            mode = "repli cache"
        elif r["apply"] == "lists_applied":
            mode = "frais + rechargement"
        elif r["apply"] == "lists_unchanged":
            mode = "frais, inchangé"
        else:
            mode = "frais, sans application"
        r["mode"] = mode
        by_status[mode].append(r["duration_s"])
    last = {}
    for r in sources:
        last[r["source"]] = r
    out = {"runs_n": len(runs), "duration_by_mode_s": {k: describe(v) for k, v in by_status.items()},
           "last_run_per_source": last, "runs": runs}
    save("cti_ingestion.json", out)
    save_csv("cti_runs.csv", runs)
    save_csv("cti_source_runs.csv", sources)
    # figure 3: last run per source (retrieved / filtered / rejected / accepted) on log scale + durations
    names = [n for n in ("ipsum", "feodo", "phishingarmy", "malhash") if n in last]
    if names:
        fig, (ax, ax2) = plt.subplots(1, 2, figsize=(12, 4.6), gridspec_kw={"width_ratios": [1.8, 1]})
        w = 0.2
        series = [("retrieved", "récupérés", C["grey"]), ("below_threshold", "filtrés (seuil/rang)", C["amber"]),
                  ("rejected", "rejetés (invalides)", C["red"]), ("accepted", "acceptés", C["green"])]
        for j, (k, fr, col) in enumerate(series):
            vals = [max(last[n].get(k) or 0, 0) for n in names]
            ax.bar(np.arange(len(names)) + (j - 1.5) * w, [v if v > 0 else np.nan for v in vals], w, color=col, label=fr)
            for x, v in zip(np.arange(len(names)) + (j - 1.5) * w, vals):
                ax.text(x, max(v, 1) * 1.15, f"{v:,}".replace(",", " "), ha="center", fontsize=6.5, rotation=90)
        ax.set_yscale("log")
        ax.set_ylim(1, 2e6)
        ax.set_xticks(range(len(names)), [{"ipsum": "IPsum\n(IP)", "feodo": "Feodo\n(IP)", "phishingarmy": "Phishing Army\n(domaines)",
                                           "malhash": "malicious-hash\n(SHA256)"}[n] for n in names])
        ax.set_ylabel("Indicateurs (échelle log)")
        ax.set_title("Dernière ingestion par source")
        ax.legend(frameon=False, fontsize=8, ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.2))
        modes = list(by_status)
        order = ["frais, inchangé", "frais, sans application", "frais + rechargement", "repli cache", "échec sans cache"]
        modes = [m for m in order if m in by_status]
        cols = {"frais, inchangé": C["teal"], "frais, sans application": C["grey"], "frais + rechargement": C["blue"],
                "repli cache": C["orange"], "échec sans cache": C["red"]}
        for i, m in enumerate(modes):
            v = by_status[m]
            ax2.scatter(v, np.full(len(v), i), s=30, color=cols[m], zorder=3)
            ax2.vlines(statistics.median(v), i - 0.3, i + 0.3, color="black", lw=1.5, zorder=4)
        ax2.set_yticks(range(len(modes)), [f"{m} (n={len(by_status[m])})" for m in modes], fontsize=8)
        ax2.invert_yaxis()
        ax2.set_xlabel("Durée d'une exécution (s) — trait : médiane")
        ax2.set_title("Durée des exécutions par mode")
        savefig(fig, "fig3_cti_ingestion")
    return out


# ======================================================================= 5. incident timeline (final run)
def timeline() -> Dict[str, Any]:
    act = EV / "P4" / "exercise-activity.txt"
    marks = marks_of(act)
    t0 = marks["BASELINE-END"]
    val = jl(EV / "P4" / "exercise-validate.jsonl")
    tl = [r for r in val if r.get("check") == "timeline"]
    day = "2026-12-23"

    def rel(hms: str) -> float:
        t = datetime.strptime(f"{day} {hms}", "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp() * 1000
        return (t - t0) / 1000

    lanes = [("Actions (WEB-LNX01)", None), ("Corrélation R1b–R5", {"100107", "100101", "100102", "100103", "100104", "100106"}),
             ("CTI (correspondances)", {"100210", "100211", "100212", "100213"}), ("Enrichissement CTI", {"100220"}),
             ("Endiguement", {"100230", "100231", "100232", "100233"})]
    color = {"100107": C["purple"], "100101": C["blue"], "100102": C["blue"], "100103": C["blue"], "100104": C["red"],
             "100106": C["red"], "100220": C["teal"], "100230": C["orange"], "100231": C["green"], "100232": C["grey"],
             "100233": C["grey"]}
    fig, ax = plt.subplots(figsize=(12, 4.6))
    for y, (lane, rules) in enumerate(lanes[::-1]):
        if rules is None:
            for name, t in marks.items():
                x = (t - t0) / 1000
                ax.scatter(x, y, marker="|", s=250, color="black")
            for name in ("S1-bruteforce-success", "S2-account-created", "S3-sudo", "S4-sudo-after-failures",
                         "S5-lab-ip-request", "S6-lab-domain", "S7-mass-modify", "S8-release-observed", "S9-recovery"):
                if name in marks:
                    ax.annotate(name.split("-")[0], ((marks[name] - t0) / 1000, y), xytext=(0, 9),
                                textcoords="offset points", ha="center", fontsize=7)
            continue
        pts = [(rel(r["t"]), r["rule"]) for r in tl if r["rule"] in rules and rel(r["t"]) >= -2]
        for x, rid in pts:
            ax.scatter(x, y, s=28, color=color.get(rid, C["amber"]), edgecolor="white", linewidth=0.4, zorder=3)
    # shaded containment intervals: block (100230) -> release (100231 automatic)
    blocks = sorted(rel(r["t"]) for r in tl if r["rule"] == "100230")
    releases = sorted(rel(r["t"]) for r in tl if r["rule"] == "100231" and "automatic" in r["description"])
    for b in blocks:
        nxt = [r for r in releases if r > b]
        if nxt:
            ax.axvspan(b, nxt[0], color=C["orange"], alpha=0.08)
    ax.set_yticks(range(len(lanes)), [l for l, _ in lanes[::-1]])
    ax.set_xlabel("Temps depuis la fin de la référence (s)")
    ax.set_title("Chronologie de l'exercice INC-2026-0001 (run final) — zones orangées : blocage actif")
    handles = [plt.Line2D([], [], marker="o", ls="", color=c, label=l) for c, l in
               [(C["purple"], "R1b"), (C["blue"], "R2–R4"), (C["red"], "R5"), (C["amber"], "CTI"),
                (C["teal"], "enrichissement"), (C["orange"], "blocage"), (C["green"], "levée")]]
    ax.legend(handles=handles, frameon=False, fontsize=8, ncol=7, loc="upper center", bbox_to_anchor=(0.5, -0.18))
    ax.grid(axis="y", alpha=0)
    savefig(fig, "fig4_incident_timeline")
    out = {"t0_utc": datetime.fromtimestamp(t0 / 1000, timezone.utc).isoformat(),
           "marks_s": {k: round((v - t0) / 1000, 3) for k, v in marks.items()},
           "alerts_in_timeline": dict(Counter(r["rule"] for r in tl))}
    save("incident_timeline.json", out)
    return out


# ======================================================================= 6. resources and severity
def free_used(text: str) -> Optional[tuple]:
    m = re.search(r"Mem:\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s+(\d+)", text)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def resources() -> Dict[str, Any]:
    pts = []
    for label, path, vm in [("P2 (22/12 19:04)", EV / "P2" / "validate-20261222T190424Z.txt", "SOC-WAZUH"),
                            ("P4 (23/12 21:40)", EV / "P4" / "regression-soc.txt", "SOC-WAZUH"),
                            ("P4 (23/12 21:40)", EV / "P4" / "regression-web.txt", "WEB-LNX01"),
                            ("P4.5 (24/12)", EV / "P4.5" / "resources-soc.txt", "SOC-WAZUH"),
                            ("P4.5 (24/12)", EV / "P4.5" / "resources-web.txt", "WEB-LNX01"),
                            ("P4.5 après correctif heap", EV / "P4.5" / "indexer-heap-fix.txt", "SOC-WAZUH")]:
        if path.exists():
            f = free_used(path.read_text(encoding="utf-8-sig", errors="replace"))
            if f:
                pts.append({"checkpoint": label, "vm": vm, "total_mb": f[0], "used_mb": f[1], "available_mb": f[2]})
    host = []
    for label, path in [("P4", EV / "P4" / "resources-host.txt"), ("P4.5", EV / "P4.5" / "resources-host.txt")]:
        if path.exists():
            t = path.read_text(encoding="utf-8-sig", errors="replace")
            m = re.search(r"available MB:\s*(\d+)", t)
            host.append({"checkpoint": label, "host_available_mb": int(m.group(1)) if m else None})
    out = {"vm_memory": pts, "host": host}
    save("resources.json", out)
    if pts:
        fig, ax = plt.subplots(figsize=(8.5, 3.8))
        labels = [f"{p['vm']}\n{p['checkpoint']}" for p in pts]
        used = [p["used_mb"] / 1024 for p in pts]
        total = [p["total_mb"] / 1024 for p in pts]
        ax.barh(labels, total, color=C["light"], label="mémoire allouée (vue invité)")
        ax.barh(labels, used, color=[C["blue"] if p["vm"] == "SOC-WAZUH" else C["teal"] for p in pts], label="utilisée")
        for y, (u, t) in enumerate(zip(used, total)):
            ax.text(t + 0.1, y, f"{u:.1f} / {t:.1f} Go", va="center", fontsize=8)
        ax.set_xlabel("Mémoire (Go)")
        ax.set_xlim(0, 9.5)
        ax.set_title("Consommation mémoire des VM aux points de mesure")
        ax.legend(frameon=False, fontsize=8, loc="lower right")
        ax.invert_yaxis()
        savefig(fig, "fig5_resources")
    return out


def severity() -> Dict[str, Any]:
    path = EV / "P4" / "exercise-after-counts.json"
    d = json.loads(path.read_text(encoding="utf-8-sig").strip())
    s = d["severity"]
    out = {"population": f"security alerts (level >= 5, enrichment excluded) indexed {d['from']} -> {d['to']}",
           "medium_5_7": s["medium"], "high_8_11": s["high"], "critical_12_plus": s["critical"],
           "telemetry_level_lt5": d["telemetry_events"], "cti_matches": d["cti_matches"],
           "cti_enrichment_events": d["cti_enrichment_events"], "correlation_alerts": d["correlation_alerts"]}
    save("severity.json", out)
    fig, ax = plt.subplots(figsize=(7.5, 3.4))
    cats = [("Moyenne (5–7)", s["medium"], C["amber"]), ("Haute (8–11)", s["high"], C["orange"]),
            ("Critique (12+)", s["critical"], C["red"])]
    tot = sum(v for _, v, _ in cats)
    ax.barh([c for c, _, _ in cats], [v for _, v, _ in cats], color=[c for _, _, c in cats])
    for y, (_, v, _) in enumerate(cats):
        ax.text(v + tot * 0.01, y, f"{v} ({100 * v / tot:.1f} %)", va="center", fontsize=9)
    ax.set_xlabel("Alertes de sécurité")
    ax.set_xlim(0, max(v for _, v, _ in cats) * 1.25)
    ax.invert_yaxis()
    ax.set_title("Répartition des alertes par sévérité (laboratoire, 22–23/12/2026)")
    savefig(fig, "fig6_severity")
    return out


def dashboard_consistency() -> Dict[str, Any]:
    direct = json.loads((EV / "P4" / "dashboard-direct-counts-recheck.json").read_text(encoding="utf-8-sig").strip())
    panels = json.loads((EV / "P4" / "screens" / "dashboard-a.json").read_text(encoding="utf-8-sig"))["panels"]
    rendered = {}
    for p in panels[:6]:
        m = re.search(r"([\d,]+) (events|alerts|IoC|correlated|agents)", p["text"])
        if m:
            rendered[p["title"].splitlines()[-1].replace("Dashboard panel: ", "")] = int(m.group(1).replace(",", ""))
    mapping = {"Telemetry events": "telemetry_events", "Security alerts": "security_alerts",
               "High + critical alerts": "high_critical_alerts", "CTI matches": "cti_matches",
               "Correlation alerts R1-R5": "correlation_alerts", "Endpoints active": "endpoints_active"}
    rows = [{"kpi": k, "rendered": rendered.get(k), "direct_query": direct[v], "equal": rendered.get(k) == direct[v]}
            for k, v in mapping.items()]
    out = {"window": [direct["from"], direct["to"]], "kpis": rows, "all_equal": all(r["equal"] for r in rows)}
    save("dashboard_consistency.json", out)
    return out


def main() -> None:
    summary = {"correlation_tests": correlation_tests(), "latency": latencies(), "containment": containment(),
               "cti": {k: v for k, v in cti().items() if k != "runs"}, "timeline": timeline(),
               "resources": resources(), "severity": severity(), "dashboard_consistency": dashboard_consistency()}
    save("summary.json", summary)
    print(json.dumps({"figures": sorted(p.name for p in FIG.glob("fig*.png")),
                      "metrics": sorted(p.name for p in OUT.glob("*"))}, indent=1))


if __name__ == "__main__":
    main()
