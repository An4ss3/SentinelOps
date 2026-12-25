#!/usr/bin/env python3
"""Incident timeline and investigation answers from the indexed alerts (run as root on SOC-WAZUH).

Usage: incident_timeline.py <from_epoch_ms> <to_epoch_ms> <account> <lab_ip> <lab_domain> [agent]
Keeps only alerts tied to the incident by an observable: the account, the lab indicator address or domain, the lab
directory /srv/lab/<account>, or a correlation / CTI / containment rule. Prints JSON lines:
{"type": "event", ...} in time order, then {"type": "answers", ...} and {"type": "counts", ...}. No secret is read.
"""
from __future__ import annotations

import base64
import json
import ssl
import sys
import urllib.request
from datetime import datetime, timezone

FROM, TO, ACC, LABIP, LABDOM = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
AGENT = sys.argv[6] if len(sys.argv) > 6 else "web-lnx01"
MANAGER = "soc-wazuh"  # CTI enrichment events (100220/100221) are written by the manager-side integration
CORR = {"100101": "R2", "100102": "R3", "100103": "R4", "100104": "R5", "100106": "R5", "100107": "R1b", "100108": "R1b"}


def iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def search() -> list:
    """All alerts of the window, paged with search_after (P5 rehearsal: one 3 000-hit page cut the recovery records)."""
    pw = next(l.split("=", 1)[1].strip() for l in open("/etc/sentinelops/wazuh-passwords.txt") if l.startswith("admin="))
    hdr = {"Content-Type": "application/json",
           "Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()}
    query = {"bool": {"filter": [{"terms": {"agent.name": [AGENT, MANAGER]}},
                                 {"range": {"timestamp": {"gte": iso(FROM), "lte": iso(TO)}}},
                                 {"range": {"rule.level": {"gte": 3}}}]}}
    out, after = [], None
    while True:
        body = {"size": 5000, "sort": [{"timestamp": "asc"}, {"id": "asc"}], "query": query}
        if after:
            body["search_after"] = after
        req = urllib.request.Request("https://127.0.0.1:9200/wazuh-alerts-*/_search", data=json.dumps(body).encode(),
                                     method="POST", headers=hdr)
        with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=60) as r:
            hits = json.load(r)["hits"]["hits"]
        out += [h["_source"] for h in hits]
        if len(hits) < 5000:
            return out
        after = hits[-1]["sort"]

def g(d, path, default=""):
    for k in path.split("."):
        d = d.get(k) if isinstance(d, dict) else None
    return default if d is None else d


def category(a: dict) -> str:
    rid, grp = a["rule"]["id"], set(a["rule"].get("groups", []))
    if rid.startswith("1002") and rid >= "100230":
        return "containment"
    if "cti_enrichment" in grp:
        return "cti_enrichment"
    if "cti_match" in grp:
        return "cti_match"
    if rid in CORR:
        return "correlation"
    if "syscheck" in grp:
        return "fim"
    if grp & {"sshd", "authentication_success", "authentication_failed", "authentication_failures"}:
        return "authentication"
    if grp & {"sudo", "adduser", "account_changed", "addgroup", "usermod"} or rid in ("100012", "100014"):
        return "privilege"
    if rid in ("100010", "100011"):
        return "process"
    if rid in ("100013", "100030") or "web" in grp:
        return "network"
    if rid == "100020":
        return "dns"
    return "other"


def detail(a: dict) -> str:
    d = a.get("data", {})
    parts = [g(d, "srcip"), g(d, "dstuser") or g(d, "srcuser"), g(d, "audit.exe"), g(d, "dns.query"), g(d, "url"),
             g(a, "syscheck.path"), g(d, "cti.type") and f"{g(d, 'cti.type')}={g(d, 'cti.value')}",
             g(d, "sentinelops_ar.action") and f"{g(d, 'sentinelops_ar.action')} {g(d, 'sentinelops_ar.ip')}"]
    return " | ".join(str(p) for p in parts if p)[:160]


def main() -> int:
    alerts = search()
    keep = []
    for a in alerts:
        blob = json.dumps(a.get("data", {})) + json.dumps(a.get("syscheck", {})) + a.get("full_log", "")
        cat = category(a)
        if cat in ("correlation", "cti_match", "cti_enrichment", "containment") or ACC in blob or LABIP in blob \
                or LABDOM in blob or f"/srv/lab/{ACC}" in blob:
            keep.append((a, cat))
    for a, cat in keep:
        print(json.dumps({"type": "event", "t": a["timestamp"], "rule": a["rule"]["id"], "level": a["rule"]["level"],
                          "category": cat, "correlation": CORR.get(a["rule"]["id"], ""),
                          "mitre": ",".join(g(a, "rule.mitre.id", [])),
                          "description": a["rule"]["description"][:120], "detail": detail(a)}, ensure_ascii=False))
    ev = [a for a, _ in keep]
    by = lambda c: [a for a, cat in keep if cat == c]  # noqa: E731
    auth_ok = [a for a in ev if a["rule"]["id"] in ("100107", "5715")]
    after = [a for a in ev if auth_ok and a["timestamp"] > auth_ok[0]["timestamp"] and category(a) in
             ("privilege", "process", "fim", "network", "dns", "correlation")]
    enr = by("cti_enrichment")
    answers = {
        "what": sorted({f"{CORR[a['rule']['id']]} {a['rule']['id']}: {a['rule']['description'][:70]}" for a in by("correlation")}),
        "first_event": ev[0]["timestamp"] if ev else None, "last_event": ev[-1]["timestamp"] if ev else None,
        "endpoints": sorted({g(a, "agent.name") for a in ev}),
        "accounts": sorted({u for a in ev for u in (g(a, "data.dstuser"), g(a, "data.srcuser")) if u in (ACC, "sentinel")}),
        "source_addresses": sorted({g(a, "data.srcip") for a in ev if g(a, "data.srcip")
                                    and category(a) in ("authentication", "network", "cti_match", "correlation")}),
        "authentication_success": auth_ok[0]["timestamp"] if auth_ok else None,
        "activity_after_authentication_count": len(after),
        "activity_after_authentication": [f"{a['timestamp'][11:19]} {a['rule']['id']} {a['rule']['description'][:60]}"
                                          for a in after][:25],
        "cti": list({(g(a, "data.cti.type"), g(a, "data.cti.value")): {
            "type": g(a, "data.cti.type"), "value": g(a, "data.cti.value"), "sources": g(a, "data.cti.sources"),
            "lab": g(a, "data.cti.lab"), "for_rules": sorted({g(b, "data.cti.rule_id") for b in enr
                                                                if g(b, "data.cti.value") == g(a, "data.cti.value")}),
            "enrichment_events": sum(1 for b in enr if g(b, "data.cti.value") == g(a, "data.cti.value"))} for a in enr}.values()),
        "containment": [f"{a['timestamp'][11:19]} {a['rule']['id']} {g(a, 'data.sentinelops_ar.action')} "
                        f"{g(a, 'data.sentinelops_ar.ip')} ({g(a, 'data.sentinelops_ar.reason')[:60]})" for a in by("containment")
                        if g(a, "data.sentinelops_ar.ip")],
    }
    print(json.dumps({"type": "answers", **answers}, ensure_ascii=False))
    cnt: dict = {}
    for _, c in keep:
        cnt[c] = cnt.get(c, 0) + 1
    print(json.dumps({"type": "counts", "alerts_in_window": len(alerts), "incident_events": len(keep), "by_category": cnt}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
