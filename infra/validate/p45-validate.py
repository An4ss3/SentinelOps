#!/usr/bin/env python3
"""Check the alerts produced by p45-targeted.sh (run on SOC-WAZUH as root; MARK lines on stdin). Prints JSON lines."""
from __future__ import annotations

import base64
import json
import ssl
import sys
import urllib.request
from datetime import datetime


def search(q: dict) -> list:
    pw = next(l.split("=", 1)[1].strip() for l in open("/etc/sentinelops/wazuh-passwords.txt") if l.startswith("admin="))
    req = urllib.request.Request("https://127.0.0.1:9200/wazuh-alerts-*/_search", data=json.dumps(q).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()})
    ctx = ssl.create_default_context(); ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
        return [h["_source"] for h in json.load(r)["hits"]["hits"]]


def ms(ts: str) -> int:
    return int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp() * 1000)


marks = {p[2]: int(p[1]) for p in (l.split() for l in sys.stdin) if len(p) == 3 and p[0] == "MARK"}
t0 = min(marks.values()) - 2000
alerts = search({"size": 500, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": [
    {"range": {"timestamp": {"gte": t0, "format": "epoch_millis"}}},
    {"query_string": {"query": "rule.id:(100202 OR 100211 OR 100212 OR 100213 OR 100106 OR 100220 OR 100232 OR 100230)"}}]}}})
failed = 0


def first(rid: str, mark: str, pred=lambda a: True):
    lo = marks[mark] - 2000
    return next((a for a in alerts if a["rule"]["id"] == rid and ms(a["timestamp"]) >= lo and pred(a)), None)


def enr(alert):
    return next((a for a in alerts if a["rule"]["id"] == "100220" and a["data"]["cti"].get("alert_id") == alert["id"]), None) if alert else None


def check(name, ok, **kv):
    global failed
    failed += 0 if ok else 1
    print(json.dumps({"check": name, "result": "PASS" if ok else "FAIL", **kv}))


a = first("100202", "T1-external-domain")
e = enr(a)
check("T1 live external-feed domain match (100202, amiprotected.it)", bool(a) and a["data"]["dns"]["query"] == "amiprotected.it",
      latency_ms=(ms(a["timestamp"]) - marks["T1-external-domain"]) if a else None)
check("T1 enrichment: source phishingarmy, lab=false", bool(e) and e["data"]["cti"].get("sources") == "phishingarmy"
      and str(e["data"]["cti"].get("lab")).lower() == "false", sources=e["data"]["cti"].get("sources") if e else None,
      expires=e["data"]["cti"].get("expires") if e else None)
for rid, mark, typ in (("100211", "T2-lab-ip", "ip"), ("100212", "T3-lab-domain", "domain"), ("100213", "T4-lab-hash", "sha256")):
    a = first(rid, mark)
    e = enr(a)
    check(f"{mark}: match {rid} + per-type enrichment ({typ})", bool(a) and bool(e) and e["data"]["cti"].get("type") == typ
          and str(e["data"]["cti"].get("found")).lower() == "true" and e["data"]["cti"].get("sources") == "lab",
          latency_ms=(ms(a["timestamp"]) - marks[mark]) if a else None)
a = first("100232", "T2-lab-ip")
check("T2 containment stays inactive (demonstration mode off -> skipped)", bool(a) and not any(
    x["rule"]["id"] == "100230" and ms(x["timestamp"]) >= marks["T2-lab-ip"] - 2000 for x in alerts))
a = first("100106", "T5-r5b-burst")
check("T5 R5b fires with corrected description and MITRE (T1486 only)", bool(a) and " on ," not in a["rule"]["description"]
      and a["rule"].get("mitre", {}).get("id") == ["T1486"], description=a["rule"]["description"][:100] if a else None,
      mitre=a["rule"].get("mitre", {}).get("id") if a else None)
print(json.dumps({"summary": {"checks": 7, "failed": failed}}))
sys.exit(1 if failed else 0)
