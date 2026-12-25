#!/usr/bin/env python3
"""Replay Windows eventchannel samples (windows-cases.json) through the live analysisd pipeline and check the rule.

Usage (root, on SOC-WAZUH): python3 replay_eventchannel.py windows-cases.json [--agent "[002] (win-srv01) any"]
wazuh-logtest cannot decode eventchannel events, so each sample is sent to the analysisd queue socket exactly as the
agent would deliver it (queue "f", location "<agent>->EventChannel"). Every replay is labelled: the message starts
with "[SentinelOps replay]" and EventRecordID is set to 9946000+n, so replayed alerts are identifiable
(data.win.system.eventRecordID) and never mistaken for live endpoint activity. A case without an alert after the
wait (level-0 match) has got = null.
"""
from __future__ import annotations

import json
import re
import socket
import sys
import time
from typing import Optional

QUEUE = "/var/ossec/queue/sockets/queue"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
MARK = 9946000


def wait_alert(offset: int, record: str, timeout: float = 10.0) -> Optional[str]:
    end = time.time() + timeout
    while time.time() < end:
        with open(ALERTS, encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            for line in fh:
                if f'"eventRecordID":"{record}"' in line and line.endswith("\n"):  # skip a line still being written
                    return json.loads(line)["rule"]["id"]
        time.sleep(0.5)
    return None


def main() -> int:
    cases = json.load(open(sys.argv[1], encoding="utf-8"))
    agent = sys.argv[sys.argv.index("--agent") + 1] if "--agent" in sys.argv else "[002] (win-srv01) any"
    failed = 0
    for n, c in enumerate(cases):
        ev = json.loads(c["events"][-1])
        record = str(MARK + n)
        ev["Event"] = re.sub(r"<EventRecordID>\d+</EventRecordID>", f"<EventRecordID>{record}</EventRecordID>", ev["Event"])
        ev["Message"] = "[SentinelOps replay] " + ev["Message"]
        with open(ALERTS, "rb") as fh:
            offset = fh.seek(0, 2)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(QUEUE)
            s.send(f"f:{agent}->EventChannel:{json.dumps(ev)}".encode())
        got = wait_alert(offset, record)
        ok = (got == c["expect"]) if "expect" in c else (got != c["expect_not"])
        failed += 0 if ok else 1
        print(json.dumps({"id": c["id"], "rule": c["rule"], "kind": c["kind"], "result": "PASS" if ok else "FAIL",
                          "expected": c.get("expect", "not " + c.get("expect_not", "")), "got": got,
                          "eventRecordID": record}))
    print(json.dumps({"summary": {"total": len(cases), "passed": len(cases) - failed, "failed": failed}}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
