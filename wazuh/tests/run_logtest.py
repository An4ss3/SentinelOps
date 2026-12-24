#!/usr/bin/env python3
"""Replay sanitized event sequences through wazuh-logtest (one session per case) and check the final rule.

Usage (root, on SOC-WAZUH): python3 run_logtest.py cases.json [--only PREFIX]
Each case: {"id", "rule", "kind": positive|negative|boundary, "events": ["prog[pid]: message", ...],
            "expect": "<rule id>" | "expect_not": "<rule id>"}
Placeholders: {FEED_IP} / {FEED_DOMAIN} -> first entry of etc/lists/sentinelops/ioc-ip / ioc-domain (live external
feed values, matched in replay only: the indicator is never contacted).
Correlation uses logtest session state; event timestamps are the replay time (temporal windows are tested
end-to-end instead, see docs/DETECTIONS.md).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from typing import List, Optional

LOGTEST = "/var/ossec/bin/wazuh-logtest"
PREFIX = "Dec 23 10:00:00 web-lnx01 "


def feed_value(kind: str) -> str:
    with open(f"/var/ossec/etc/lists/sentinelops/ioc-{kind}", encoding="utf-8") as fh:
        return fh.readline().split(":", 1)[0].strip('"')


def replay(events: List[str]) -> List[Optional[str]]:
    data = "".join(PREFIX + e + "\n" for e in events)
    res = subprocess.run([LOGTEST], input=data, capture_output=True, text=True, timeout=120)
    out = res.stdout + res.stderr  # wazuh-logtest writes results to stderr
    blocks = out.split("**Phase 1: Completed pre-decoding.")[1:]
    ids = []
    for b in blocks:
        phase3 = b.split("**Phase 3: Completed filtering (rules).")
        m = re.search(r"^\s*id: '(\d+)'", phase3[1], re.M) if len(phase3) > 1 else None
        ids.append(m.group(1) if m else None)
    return ids


def main() -> int:
    cases = json.load(open(sys.argv[1], encoding="utf-8"))
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""
    subst = {}
    failed = 0
    results = []
    for c in cases:
        if not c["id"].startswith(only):
            continue
        events = c["events"]
        for ph, kind in (("FEED_IP", "ip"), ("FEED_DOMAIN", "domain")):
            if any("{" + ph + "}" in e for e in events):
                subst.setdefault(ph, feed_value(kind))
                events = [e.replace("{" + ph + "}", subst[ph]) for e in events]
        ids = replay(events)
        last = ids[-1] if len(ids) == len(events) else None
        ok = (last == c["expect"]) if "expect" in c else (last is not None and last != c["expect_not"])
        failed += 0 if ok else 1
        results.append({"id": c["id"], "rule": c["rule"], "kind": c["kind"], "result": "PASS" if ok else "FAIL",
                        "expected": c.get("expect", "not " + c.get("expect_not", "")), "got": last,
                        "sequence": ids})
        print(json.dumps(results[-1]))
    print(json.dumps({"summary": {"total": len(results), "passed": len(results) - failed, "failed": failed}}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
