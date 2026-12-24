#!/usr/bin/env python3
"""Wazuh integratord script: enrich SentinelOps CTI match alerts with indicator metadata.

Called by integratord as: custom-sentinelops-cti <alert_file> [api_key] [hook_url].
Reads ioc-meta-<type>.json written by sentinelops_cti.py (local lookup only; never contacts the indicator) and sends a
JSON event "integration=sentinelops-cti" back to the manager queue (rules 100220/100221).
"""
from __future__ import annotations

import json
import socket
import sys
from typing import Any, Dict, Optional, Tuple

META = "/var/ossec/etc/lists/sentinelops/ioc-meta-{}.json"  # one file per indicator type
QUEUE = "/var/ossec/queue/sockets/queue"


def indicator(alert: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    groups = alert.get("rule", {}).get("groups", [])
    data = alert.get("data", {})
    if "cti_ip" in groups:
        return "ip", data.get("srcip")
    if "cti_domain" in groups:
        return "domain", (data.get("dns", {}) or {}).get("query")
    if "cti_sha256" in groups:
        return "sha256", alert.get("syscheck", {}).get("sha256_after")
    return None, None


def context_text(ctx: Dict[str, Dict[str, Any]]) -> str:
    parts = []
    for src, values in ctx.items():
        kv = ", ".join(f"{k}={v}" for k, v in values.items())
        parts.append(f"{src}: {kv}" if kv else src)
    return " | ".join(parts)[:400]


def build(alert: Dict[str, Any], meta: Dict[str, Any]) -> Dict[str, Any]:
    ioc_type, value = indicator(alert)
    entry = meta.get(f"{ioc_type}|{(value or '').lower()}") if ioc_type else None
    cti: Dict[str, Any] = {"found": bool(entry), "type": ioc_type or "unknown", "value": value or "",
                           "alert_id": alert.get("id", ""), "rule_id": alert.get("rule", {}).get("id", ""),
                           "agent": alert.get("agent", {}).get("name", "")}
    if entry:
        cti.update({"sources": entry["sources"], "lab": bool(entry.get("lab", False)),
                    "context": context_text(entry.get("context", {})),
                    "collected": entry["collected"], "expires": entry["expires"]})
    return {"integration": "sentinelops-cti", "cti": cti}


def main(argv: list) -> int:
    with open(argv[1], encoding="utf-8") as fh:
        alert = json.load(fh)
    ioc_type, _ = indicator(alert)
    try:
        with open(META.format(ioc_type), encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        meta = {}
    msg = "1:sentinelops-cti:" + json.dumps(build(alert, meta), sort_keys=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(QUEUE)
        sock.send(msg.encode("utf-8"))
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
