#!/usr/bin/env python3
"""Validate exercise INC-2026-0001 against the indexed alerts (run on SOC-WAZUH as root).
stdin: MARK/INFO lines produced by incident-activity.sh. stdout: one JSON line per check + summary (no secrets).
Distinguishes: expected alerts (per phase), enrichment per CTI match, containment records, external-feed matches (must be 0).
"""
from __future__ import annotations

import base64
import json
import ssl
import sys
import urllib.request
from datetime import datetime

ES = "https://127.0.0.1:9200/wazuh-alerts-*/_search"


def search(body: dict) -> list:
    pw = next(l.split("=", 1)[1].strip() for l in open("/etc/sentinelops/wazuh-passwords.txt") if l.startswith("admin="))
    req = urllib.request.Request(ES, data=json.dumps(body).encode(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()})
    ctx = ssl.create_default_context(); ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
        return [h["_source"] for h in json.load(r)["hits"]["hits"]]


def ms(ts: str) -> int:
    return int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp() * 1000)


def ar_ms(a: dict) -> int:
    """Containment alerts are indexed when the agent ships the log; use the decision time written by the script."""
    ts = a.get("data", {}).get("ts")
    return int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").timestamp() * 1000) if ts else ms(a["timestamp"])


def main() -> int:
    marks, info = {}, {}
    for line in sys.stdin:
        p = line.split()
        if len(p) == 3 and p[0] == "MARK":
            marks[p[2]] = int(p[1])
        elif p and p[0] == "INFO":
            for kv in p[1:]:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    info[k] = v
    t0, t1 = marks["BASELINE-END"], marks["S9-recovery"] + 60000
    alerts = search({"size": 1000, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": [
        {"range": {"timestamp": {"gte": t0 - 2000, "lte": t1, "format": "epoch_millis"}}},
        {"query_string": {"query": "rule.id:(1001* OR 1002*)"}}]}}})
    by = lambda rid, lo=0, hi=10**14: [a for a in alerts if a["rule"]["id"] == rid and lo <= ms(a["timestamp"]) <= hi]
    out, failed = [], 0

    def check(name: str, ok: bool, **kv) -> None:
        nonlocal failed
        failed += 0 if ok else 1
        out.append({"check": name, "result": "PASS" if ok else "FAIL", **kv})

    def fired(name: str, rid: str, mark: str, cls: str, window=(-2000, 25000)) -> list:
        lo, hi = marks[mark] + window[0], marks[mark] + window[1]
        a = by(rid, lo, hi)
        check(name, bool(a), rule=rid, evidence_class=cls, alerts=len(a),
              latency_ms=(ms(a[0]["timestamp"]) - marks[mark]) if a else None, description=(a[0]["rule"]["description"][:120] if a else ""))
        return a

    # negative control: demonstration mode OFF
    neg = [a for a in by("100232") if "demonstration mode is off" in a.get("data", {}).get("sentinelops_ar", {}).get("reason", "")
           and marks["NEGCTRL-trigger"] - 1500 <= ar_ms(a) <= marks["NEGCTRL-trigger"] + 40000]
    check("Negative control: CTI alert fired, containment skipped (demo mode off)", bool(neg) and info.get("negctrl_rules_after") == "0",
          rule="100232", evidence_class="LAB", alerts=len(neg), http_status=info.get("negctrl_http"))
    fired("Negative control: CTI match 100211 on the trigger request", "100211", "NEGCTRL-trigger", "LAB")
    # incident phases
    fired("S1 credential access: SSH login after repeated attempts from IoC source (R1b)", "100107", "S1-bruteforce-success", "REPLAY+LAB")
    n = by("100210", marks["S1-bruteforce-success"] - 15000, marks["S1-bruteforce-success"] + 15000)
    check("S1 CTI matches on the 5 earlier attempts (100210)", len(n) >= 5, rule="100210", evidence_class="REPLAY+LAB", alerts=len(n))
    fired("S2 new account first used (R2)", "100101", "S2-account-used", "GENUINE")
    fired("S3 privileged group change then sudo (R3)", "100102", "S3-sudo", "GENUINE")
    fired("S4 sudo failures then success (R4)", "100103", "S4-sudo-after-failures", "GENUINE")
    c5 = fired("S5 CTI match: request from IoC address (100211)", "100211", "S5-lab-ip-request", "LAB")
    blk = [a for a in by("100230") if marks["S5-lab-ip-request"] - 1500 <= ar_ms(a) <= marks["S5-lab-ip-request"] + 60000]
    check("S5 containment: inbound traffic from lab indicator blocked", bool(blk), rule="100230", evidence_class="LAB", alerts=len(blk),
          latency_ms=(ms(blk[0]["timestamp"]) - marks["S5-lab-ip-request"]) if blk else None, description=(blk[0]["rule"]["description"][:120] if blk else ""))
    check("S5 block verified: rule installed, request from lab IP blocked", info.get("rule_installed") == "1" and info.get("http_during_block") in ("000", ""),
          http_status_during_block=info.get("http_during_block"), block_latency_s=info.get("block_latency_s"))
    check("S5 admin connectivity preserved (new SSH connection from admin host during the block)",
          info.get("admin_ssh_fresh_connection_during_block") == "yes", connect_ms=info.get("connect_ms"))
    check("S5 duplicate action does not add a second rule", info.get("rules_after_duplicate_attempt") == "1", rules=info.get("rules_after_duplicate_attempt"))
    fired("S6 DNS query for lab C2 domain (100212)", "100212", "S6-lab-domain", "LAB")
    fired("S7 payload with lab IoC hash (100213)", "100213", "S7-payload-hash", "LAB")
    fired("S7 mass file creation (R5)", "100106", "S7-mass-create", "GENUINE", (-3000, 30000))
    fired("S7 mass file modification (R5)", "100104", "S7-mass-modify", "GENUINE", (-3000, 30000))
    blk_ms = ar_ms(blk[0]) if blk else marks["S5-lab-ip-request"]
    rel = [a for a in by("100231") if "automatic reversal" in a.get("data", {}).get("sentinelops_ar", {}).get("reason", "")
           and "nothing" not in a["data"]["sentinelops_ar"]["reason"] and ar_ms(a) > blk_ms]
    check("S8 automatic reversal logged and block removed", bool(rel) and info.get("released") == "1" and info.get("http_after_release") == "200",
          rule="100231", release_wait_s=info.get("release_wait_s"), http_after_release=info.get("http_after_release"),
          block_to_release_s=round((ar_ms(rel[0]) - blk_ms) / 1000, 1) if rel and blk else None)
    check("S9 recovery: no rule, account, files or alias left", info.get("rules") == "0" and info.get("account_present") == "no"
          and info.get("dir_present") == "no" and info.get("alias_present") == "0")
    # enrichment: every CTI match of the incident has at least one enrichment event carrying type, value, source
    m = [a for a in alerts if a["rule"]["id"] in ("100210", "100211", "100212", "100213")]
    e = [a for a in alerts if a["rule"]["id"] == "100220"]
    enriched_ids = {a["data"]["cti"]["alert_id"] for a in e}
    matched = [a for a in m if a["id"] in enriched_ids]
    check("CTI enrichment present for every match type", {a["data"]["cti"]["type"] for a in e} >= {"ip", "domain", "sha256"},
          matches=len(m), matches_enriched=len(matched), enrichment_events=len(e), types=sorted({a["data"]["cti"]["type"] for a in e}))
    check("No double counting: enrichment events are not matches (group cti_enrichment vs cti_match)",
          all("cti_match" not in a["rule"]["groups"] for a in e) and all("cti_enrichment" in a["rule"]["groups"] for a in e))
    ext = [a for a in alerts if a["rule"]["id"] in ("100200", "100201", "100202", "100203", "100108")]
    check("Live external intelligence: 0 matches during the incident (all indicators are lab indicators)", not ext, matches=len(ext))
    for a in e[:8]:
        c = a["data"]["cti"]
        out.append({"check": "enrichment detail", "result": "INFO", "type": c.get("type"), "value": c.get("value"),
                    "sources": c.get("sources"), "lab": c.get("lab"), "for_rule": c.get("rule_id")})
    tl = [a for a in alerts if (a["rule"]["level"] >= 5 or a["rule"]["id"] in ("100220", "100221"))
          and (ar_ms(a) if a["rule"]["id"].startswith("10023") else ms(a["timestamp"])) >= marks["NEGCTRL-trigger"] - 1500]
    for a in tl:
        d = a.get("data", {})
        out.append({"check": "timeline", "result": "INFO", "t": a["timestamp"][11:23], "rule": a["rule"]["id"], "level": a["rule"]["level"],
                    "description": a["rule"]["description"][:110], "srcip": d.get("srcip", ""), "user": d.get("dstuser", d.get("srcuser", ""))})
    for r in out:
        print(json.dumps(r))
    print(json.dumps({"summary": {"checks": sum(1 for r in out if r["result"] != "INFO"), "failed": failed}}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
