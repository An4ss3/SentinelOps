#!/usr/bin/env python3
"""P4.6 Windows validation (runs as root on SOC-WAZUH): checks that each harmless registry step on WIN-SRV01 was
collected, decoded and indexed, and is searchable through normalized fields in wazuh-alerts-*.

Usage: p46-validate.py <fromISO> <toISO> [agent_name] [test_key]
test_key defaults to P46Test (Test-Registry.ps1, includes the failed-logon step); P46Demo is the demonstration
sequence (scripts/demo.ps1 -Step WindowsEvidence), which has no failed-logon step.
Prints one JSON line per check and a summary; exit 1 if a check fails.
"""
from __future__ import annotations

import base64
import json
import ssl
import sys
import urllib.request

AGENT = sys.argv[3] if len(sys.argv) > 3 else "win-srv01"
KEY = sys.argv[4] if len(sys.argv) > 4 else "P46Test"
FROM, TO = sys.argv[1], sys.argv[2]


def search(must: list, size: int = 50) -> list:
    pw = next(l.split("=", 1)[1].strip() for l in open("/etc/sentinelops/wazuh-passwords.txt") if l.startswith("admin="))
    body = {"size": size, "sort": [{"timestamp": "asc"}], "query": {"bool": {"filter": [
        {"term": {"agent.name": AGENT}}, {"range": {"timestamp": {"gte": FROM, "lte": TO}}}] + must}}}
    req = urllib.request.Request("https://127.0.0.1:9200/wazuh-alerts-*/_search", data=json.dumps(body).encode(),
                                 method="POST", headers={"Content-Type": "application/json", "Authorization": "Basic "
                                 + base64.b64encode(f"admin:{pw}".encode()).decode()})
    ctx = ssl._create_unverified_context()  # lab indexer, self-signed certificate on loopback
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        return [h["_source"] for h in json.load(r)["hits"]["hits"]]


def g(d: dict, path: str):
    for k in path.split("."):
        d = d.get(k) if isinstance(d, dict) else None
    return d


results = []


def check(name: str, must: list, expect: bool = True, fields: tuple = (), drop=None) -> None:
    hits = [h for h in search(must) if not (drop and drop(h))]
    ok = bool(hits) == expect
    ev = [{"timestamp": h["timestamp"], "rule.id": g(h, "rule.id"), "level": g(h, "rule.level"),
           "decoder": g(h, "decoder.name"), **{f: g(h, f) for f in fields}} for h in hits[:3]]
    results.append({"check": name, "result": "PASS" if ok else "FAIL", "expected": "present" if expect else "absent",
                    "hits": len(hits), "query": must, "evidence": ev})
    print(json.dumps(results[-1], ensure_ascii=False))


T = "data.win.eventdata.targetObject"
SYS = ("data.win.eventdata.eventType", T, "data.win.eventdata.details", "data.win.eventdata.image")
FIM = ("syscheck.path", "syscheck.value_name", "syscheck.event", "syscheck.arch")
key = {"wildcard": {T: f"*SentinelOpsLab*{KEY}"}}
val = {"wildcard": {T: f"*SentinelOpsLab*{KEY}*P46Value"}}
fkey = {"wildcard": {"syscheck.path": f"*SentinelOpsLab*{KEY}"}}

check("sysmon12-create-key", [{"term": {"rule.id": "100042"}}, {"term": {"data.win.eventdata.eventType": "CreateKey"}},
                              key], fields=SYS)
check("sysmon13-create-value", [{"term": {"rule.id": "100043"}}, val,
                                {"wildcard": {"data.win.eventdata.details": "*benign-1*"}}], fields=SYS)
check("sysmon13-modify-value", [{"term": {"rule.id": "100043"}}, val,
                                {"wildcard": {"data.win.eventdata.details": "*benign-2*"}}], fields=SYS)
check("sysmon12-delete-value", [{"term": {"rule.id": "100042"}}, {"term": {"data.win.eventdata.eventType": "DeleteValue"}},
                                val], fields=SYS)
check("sysmon12-delete-key", [{"term": {"rule.id": "100042"}}, {"term": {"data.win.eventdata.eventType": "DeleteKey"}},
                              key], fields=SYS)
check("fim-key-added-598", [{"term": {"rule.id": "598"}}, fkey], fields=FIM)
check("fim-value-added-752", [{"term": {"rule.id": "752"}}, fkey, {"term": {"syscheck.value_name": "P46Value"}}], fields=FIM)
check("fim-value-modified-750", [{"term": {"rule.id": "750"}}, fkey, {"term": {"syscheck.value_name": "P46Value"}}],
      fields=FIM + ("syscheck.diff",))
check("fim-value-deleted-751", [{"term": {"rule.id": "751"}}, fkey, {"term": {"syscheck.value_name": "P46Value"}}], fields=FIM)
check("fim-key-deleted-597", [{"term": {"rule.id": "597"}}, fkey], fields=FIM)
check("normalized-search-registry-group", [{"term": {"rule.groups": "registry_lab"}}], fields=(T,))
check("negative-control-hkcu-absent", [{"query_string": {"query": "*SentinelOpsNegative*", "fields": [
    T, "syscheck.path", "full_log"]}}], expect=False)
if KEY == "P46Test":
    check("failed-logon-4625", [{"term": {"data.win.system.eventID": "4625"}},
                                {"term": {"data.win.eventdata.targetUserName": "p46-nouser"}}],
          fields=("data.win.eventdata.logonType", "data.win.eventdata.targetUserName", "rule.description"))
# replayed Run-key cases (EventRecordID >= 9946000) are labelled and excluded: only live writes count here
check("autostart-run-key-not-written", [{"term": {"rule.id": "100045"}}], expect=False,
      drop=lambda h: str(g(h, "data.win.system.eventRecordID") or "").startswith("99460"))

failed = sum(r["result"] == "FAIL" for r in results)
print(json.dumps({"summary": {"window": [FROM, TO], "agent": AGENT, "total": len(results),
                              "passed": len(results) - failed, "failed": failed}}))
sys.exit(1 if failed else 0)
