#!/usr/bin/env python3
"""Build wazuh/tests/windows-cases.json from real WIN-SRV01 events exported in the agent eventchannel format
({"Message": ..., "Event": "<Event ...>"}) by infra/win-srv01/export-eventchannel.ps1.

Usage: python make_windows_cases.py samples.json
samples.json keys: reg12 (Sysmon 12), reg13 (Sysmon 13, lab value), net3 (Sysmon 3), proc1 / proc1ps (Sysmon 1),
auth4625 (Security 4625). Derived cases only substitute the strings listed in the case; the Run-key case is a replay
(the lab never writes to an autostart key) and the rename case is derived because PowerShell renames registry keys
by copy + delete (Sysmon logs 12, not 14).
Cases are replayed with replay_eventchannel.py (wazuh-logtest cannot decode eventchannel events).
"""
from __future__ import annotations

import json
import pathlib
import sys
from typing import Dict, List, Tuple

CASES = pathlib.Path(__file__).with_name("windows-cases.json")


def derive(ev: Dict[str, str], subs: List[Tuple[str, str]]) -> Dict[str, str]:
    out = dict(ev)
    for old, new in subs:
        if old not in out["Event"]:
            raise SystemExit(f"substitution source not found: {old}")
        out["Event"] = out["Event"].replace(old, new)
        out["Message"] = out["Message"].replace(old.split(">")[-1] if ">" in old else old,
                                                new.split(">")[-1] if ">" in new else new)
    return out


def main() -> int:
    s = json.load(open(sys.argv[1], encoding="utf-8-sig"))
    lab = "HKLM\\SOFTWARE\\SentinelOpsLab\\P46Test\\P46Value"
    w = [
        ("W-100042-pos-real-deletekey", "100042", "positive", {"expect": "100042"}, s["reg12"]),
        ("W-100043-pos-real-setvalue", "100043", "positive", {"expect": "100043"}, s["reg13"]),
        ("W-100043-neg-other-key", "100043", "negative", {"expect_not": "100043"},
         derive(s["reg13"], [(lab, "HKLM\\SOFTWARE\\Microsoft\\P46Other\\P46Value")])),
        ("W-100044-pos-rename-derived", "100044", "positive", {"expect": "100044"},
         derive(s["reg13"], [("<EventID>13</EventID>", "<EventID>14</EventID>"), ("<Task>13</Task>", "<Task>14</Task>"),
                             ("'EventType'>SetValue", "'EventType'>RenameKey"),
                             (lab, "HKLM\\SOFTWARE\\SentinelOpsLab\\P46Test"),
                             ("<Data Name='Details'>benign-2</Data>",
                              "<Data Name='NewName'>HKLM\\SOFTWARE\\SentinelOpsLab\\P46Renamed</Data>")])),
        ("W-100045-pos-run-key-replay", "100045", "positive", {"expect": "100045"},
         derive(s["reg13"], [(lab, "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\SentinelOpsP46Replay"),
                             ("'Details'>benign-2", "'Details'>replay-no-write")])),
        ("W-100045-neg-lab-key", "100045", "negative", {"expect": "100043"}, s["reg13"]),
        ("W-100041-pos-real-powershell-443", "100041", "positive", {"expect": "100041"}, s["net3"]),
        ("W-100040-pos-real-wmiadap", "100040", "positive", {"expect": "100040"}, s["proc1"]),
        ("W-100040-pos-real-powershell-script", "100040", "positive", {"expect": "100040"}, s["proc1ps"]),
        ("W-60122-pos-real-4625", "60122", "positive", {"expect": "60122"}, s["auth4625"]),
    ]
    cases = [{"id": i, "rule": r, "kind": k, **e, "events": [json.dumps(ev, ensure_ascii=False)]}
             for i, r, k, e, ev in w]
    CASES.write_text("[\n" + ",\n".join("  " + json.dumps(c, ensure_ascii=False) for c in cases) + "\n]\n",
                     encoding="utf-8", newline="\n")
    print(f"{CASES.name}: {len(cases)} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
