#!/usr/bin/env python3
"""Direct OpenSearch counts equivalent to the Executive dashboard KPIs (run on SOC-WAZUH as root).
Usage: collect-counts.py <from> <to>   (OpenSearch date math or ISO, e.g. now-7d now). Prints one JSON object.
Used to verify that dashboard aggregations match direct index queries (docs/DASHBOARDS.md).
"""
from __future__ import annotations

import base64
import json
import ssl
import sys
import urllib.request

FROM, TO = (sys.argv + ["now-7d", "now"])[1:3]
KPIS = {  # same KQL-equivalent semantics as infra/dashboards/build_dashboards.py
    "telemetry_events": "rule.level:<5",
    "security_alerts": "rule.level:>=5 AND NOT rule.groups:cti_enrichment",
    "high_critical_alerts": "rule.level:>=8 AND NOT rule.groups:cti_enrichment",
    "critical_alerts": "rule.level:>=12 AND NOT rule.groups:cti_enrichment",
    "cti_matches": "rule.groups:cti_match",
    "cti_enrichment_events": "rule.groups:cti_enrichment",
    "correlation_alerts": "rule.groups:sentinelops_correlation",
    "containment_blocks": "rule.id:100230",
}


def call(index: str, body: dict) -> dict:
    pw = next(l.split("=", 1)[1].strip() for l in open("/etc/sentinelops/wazuh-passwords.txt") if l.startswith("admin="))
    req = urllib.request.Request(f"https://127.0.0.1:9200/{index}/_search", data=json.dumps(body).encode(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()})
    ctx = ssl.create_default_context(); ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
        return json.load(r)


def window(q: str) -> dict:
    return {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
        {"range": {"timestamp": {"gte": FROM, "lte": TO}}}, {"query_string": {"query": q}}]}}}


out = {"from": FROM, "to": TO}
for name, q in KPIS.items():
    out[name] = call("wazuh-alerts-*", window(q))["hits"]["total"]["value"]
agg = window("status:active"); agg["aggs"] = {"u": {"cardinality": {"field": "id"}}}
out["endpoints_active"] = call("wazuh-monitoring-*", agg)["aggregations"]["u"]["value"]
sev = window("rule.level:>=5 AND NOT rule.groups:cti_enrichment")
sev["aggs"] = {"s": {"filters": {"filters": {"medium": {"range": {"rule.level": {"gte": 5, "lte": 7}}},
                                             "high": {"range": {"rule.level": {"gte": 8, "lte": 11}}},
                                             "critical": {"range": {"rule.level": {"gte": 12}}}}}}}
out["severity"] = {k: v["doc_count"] for k, v in call("wazuh-alerts-*", sev)["aggregations"]["s"]["buckets"].items()}
print(json.dumps(out))
