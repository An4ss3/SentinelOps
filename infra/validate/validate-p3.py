#!/usr/bin/env python3
"""P3 end-to-end checks on SOC-WAZUH: read MARK lines (from p3-e2e-activity.sh) on stdin, query wazuh-alerts-*
and report, per expectation, PASS/FAIL with event-to-alert latency. Read-only; never prints secrets.
Run: sudo python3 validate-p3.py < marks.txt
"""
from __future__ import annotations

import base64
import json
import ssl
import sys
import urllib.request
from datetime import datetime

ES = "https://127.0.0.1:9200/wazuh-alerts-*/_search"
# (mark, rule ids, positive?, extra query_string, description)
EXPECT = [
    ("R1-replay-success", ["100100"], True, "", "R1 brute force then success (synthetic replay via journald)"),
    ("R2-auth", ["100101"], True, "", "R2 new account authenticated"),
    ("R3-sudo", ["100102"], True, "", "R3 privileged group change then sudo"),
    ("R4-success", ["100103"], True, "", "R4 sudo failures then success"),
    ("R5-neg", ["100104", "100106"], False, "", "R5 negative: 5 new files, no burst alert"),
    ("R5-boundary", ["100106"], False, "", "R5 temporal boundary: 10 files over 63 s, no burst alert"),
    ("R5-modify-burst", ["100104"], True, "", "R5 modification burst"),
    ("R5-create-burst", ["100106"], True, "", "R5 creation burst"),
    ("CTI-lab-ip", ["100211"], True, "", "CTI lab IP in nginx access log"),
    ("CTI-unknown-ip", ["100200", "100201", "100210", "100211"], False, "data.srcip:10.10.10.20",
     "CTI unknown IP (10.10.10.20) not matched"),
    ("CTI-lab-domain", ["100212"], True, "", "CTI lab domain in DNS query"),
    ("CTI-unknown-domain", ["100202", "100212"], False, "data.dns.query:example.org", "CTI unknown domain not matched"),
    ("CTI-lab-hash", ["100213"], True, "", "CTI lab SHA256 in FIM event"),
    ("CTI-feed-ip-replay", ["100200"], True, "", "CTI external feed IP (synthetic sshd replay)"),
]
NEG_WINDOW_END = {"R5-neg": "R5-boundary", "R5-boundary": "R5-modify-burst",
                  "CTI-unknown-ip": "CTI-lab-domain", "CTI-unknown-domain": "CTI-lab-hash"}


def search(body: dict) -> list:
    pw = next(l.split("=", 1)[1].strip() for l in open("/etc/sentinelops/wazuh-passwords.txt") if l.startswith("admin="))
    req = urllib.request.Request(ES, data=json.dumps(body).encode(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()})
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        return json.load(r)["hits"]["hits"]


def ts_ms(s: str) -> int:
    return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp() * 1000)


def main() -> int:
    marks = {}
    for line in sys.stdin:
        p = line.split()
        if len(p) == 3 and p[0] == "MARK":
            marks[p[2]] = int(p[1])
    t0 = min(marks.values()) - 5000
    hits = search({"size": 500, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": [
        {"range": {"timestamp": {"gte": t0, "format": "epoch_millis"}}},
        {"query_string": {"query": "rule.id:(1001* OR 1002*)"}}]}}})
    alerts = [h["_source"] for h in hits]
    results, failed = [], 0
    for mark, rules, positive, extra, desc in EXPECT:
        if mark not in marks:
            results.append({"check": desc, "result": "NOT RUN"}); failed += 1; continue
        start = marks[mark] - (90000 if mark.startswith("R5-boundary") else 15000)
        if mark == "R5-neg":
            start = marks[mark] - 5000
        end = marks[NEG_WINDOW_END[mark]] if mark in NEG_WINDOW_END else start + 180000
        cand = [a for a in alerts if a["rule"]["id"] in rules and start <= ts_ms(a["timestamp"]) <= end]
        if extra:
            k, v = extra.split(":", 1)
            def get(a, path=k):
                for part in path.split("."):
                    a = a.get(part, {}) if isinstance(a, dict) else {}
                return a
            cand = [a for a in cand if get(a) == v]
        if positive:
            ok = bool(cand)
            lat = (ts_ms(cand[0]["timestamp"]) - marks[mark]) if ok else None
            r = {"check": desc, "rule": rules[0], "result": "PASS" if ok else "FAIL", "alerts": len(cand),
                 "latency_ms": lat, "description": cand[0]["rule"]["description"][:140] if ok else ""}
        else:
            ok = not cand
            r = {"check": desc, "rules_absent": rules, "result": "PASS" if ok else "FAIL", "alerts": len(cand)}
        failed += 0 if ok else 1
        results.append(r)
    enr = [a for a in alerts if a["rule"]["id"] in ("100220", "100221")]
    for a in enr[:6]:
        c = a.get("data", {}).get("cti", {})
        results.append({"check": "CTI enrichment alert", "rule": a["rule"]["id"], "result": "INFO",
                        "type": c.get("type"), "value": c.get("value"), "sources": c.get("sources"),
                        "context": str(c.get("context", ""))[:160], "for_rule": c.get("rule_id")})
    ok_enr = any(a["rule"]["id"] == "100220" and a["data"]["cti"].get("rule_id") == "100200" for a in enr) and \
        any(a["rule"]["id"] == "100220" and a["data"]["cti"].get("lab") in (True, "true") for a in enr)
    results.append({"check": "Enrichment for external and lab matches (100220 found=true)",
                    "result": "PASS" if ok_enr else "FAIL"})
    failed += 0 if ok_enr else 1
    for r in results:
        print(json.dumps(r))
    print(json.dumps({"summary": {"checks": sum(1 for r in results if r["result"] != "INFO"), "failed": failed}}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
