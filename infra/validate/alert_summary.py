#!/usr/bin/env python3
"""Summarize or extract Wazuh alerts from alerts.json (runs on SOC-WAZUH as root, standard library only).

Usage:
  alert_summary.py --agent 002 [--since 2026-12-24T20:00] [--rule 100043] [--group registry] [--show N] [--fields a,b]
Without --show: counts per rule id/level/description. With --show N: prints the last N matching alerts as JSON
(optionally reduced to dotted --fields).
"""
from __future__ import annotations

import argparse
import collections
import json
import sys

ALERTS = "/var/ossec/logs/alerts/alerts.json"


def get(d: dict, path: str):
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent")
    ap.add_argument("--since", default="")
    ap.add_argument("--rule", action="append", default=[])
    ap.add_argument("--group")
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--fields", default="")
    ap.add_argument("--file", default=ALERTS)
    a = ap.parse_args()
    hits = []
    with open(a.file, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                al = json.loads(line)
            except ValueError:
                continue
            if a.agent and get(al, "agent.id") != a.agent:
                continue
            if a.since and al.get("timestamp", "") < a.since:
                continue
            if a.rule and get(al, "rule.id") not in a.rule:
                continue
            if a.group and a.group not in (get(al, "rule.groups") or []):
                continue
            hits.append(al)
    if a.show:
        for al in hits[-a.show:]:
            if a.fields:
                al = {f: get(al, f) for f in a.fields.split(",")}
            print(json.dumps(al, ensure_ascii=False))
        return 0
    cnt = collections.Counter((get(al, "rule.id"), get(al, "rule.level"), (get(al, "rule.description") or "")[:80])
                              for al in hits)
    for (rid, lvl, desc), n in cnt.most_common(40):
        print(f"{n:6d}  {rid:>6}  L{lvl:<2}  {desc}")
    print(f"total {len(hits)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
