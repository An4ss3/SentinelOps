#!/usr/bin/env python3
"""Generate the SentinelOps OpenSearch Dashboards saved objects (NDJSON) from this single definition.

Output: dashboards/sentinelops-dashboards.ndjson (import: infra/host/Import-Dashboards.ps1, docs/DASHBOARDS.md).
Only native visualizations are used (metric, area, histogram, pie, table, input controls, markdown, saved search).
All queries run on the real wazuh-alerts-* / wazuh-monitoring-* indices; nothing is synthetic.
Standard library only. Run: python infra/dashboards/build_dashboards.py
"""
from __future__ import annotations

import json
import pathlib
from typing import Any, Dict, List, Optional

ALERTS = "sentinelops-alerts-pattern"
MONITORING = "sentinelops-monitoring-pattern"
OSD_VERSION = "2.19.7"
OUT = pathlib.Path(__file__).resolve().parents[2] / "dashboards" / "sentinelops-dashboards.ndjson"

# Semantics shown on the dashboards (see docs/DASHBOARDS.md):
#  telemetry = rule.level < 5; security alert = rule.level >= 5 and not an enrichment event;
#  CTI match = group cti_match (enrichment events, group cti_enrichment, are never counted as matches or alerts).
Q_ALERT = "rule.level >= 5 and not rule.groups:cti_enrichment"
Q_TELEMETRY = "rule.level < 5"
Q_HIGH = "rule.level >= 8 and not rule.groups:cti_enrichment"
Q_CTI = "rule.groups:cti_match"
Q_CORR = "rule.groups:sentinelops_correlation"
# SSH events claimed by CTI rules (100200/100210) or R1b no longer carry the stock "sshd" group
SSH_CTI = "rule.id:(100200 or 100210 or 100107 or 100108)"

SEV = [("Medium (5-7)", "rule.level >= 5 and rule.level <= 7", "#F2C037"),
       ("High (8-11)", "rule.level >= 8 and rule.level <= 11", "#E8772E"),
       ("Critical (12+)", "rule.level >= 12", "#C0392B")]
SEV_COLORS = {label: color for label, _, color in SEV}

# Platform split (P4.6): WIN-SRV01 is the only Windows endpoint; every other alert source (web-lnx01, the manager) is
# Linux. The two buckets are complementary, so Linux + Windows always equals the unsplit count (no double counting).
Q_WIN = "agent.name:win-srv01"
PLATFORM = [("Linux", "not " + Q_WIN, "#3F6FB5"), ("Windows", Q_WIN, "#00A4EF")]
PLATFORM_COLORS = {label: color for label, _, color in PLATFORM}

objects: List[Dict[str, Any]] = []


def j(x: Any) -> str:
    return json.dumps(x, separators=(",", ":"), ensure_ascii=False)


def add(obj_type: str, obj_id: str, attributes: Dict[str, Any], references: List[Dict[str, str]],
        migration: Optional[Dict[str, str]] = None) -> None:
    obj = {"id": obj_id, "type": obj_type, "attributes": attributes, "references": references,
           "updated_at": "2026-12-24T00:00:00.000Z", "version": "WzEsMV0="}
    if migration:
        obj["migrationVersion"] = migration
    objects.append(obj)


# ------------------------------------------------------------------ aggregations
def a_count(i: str = "1", label: str = "") -> dict:
    return {"id": i, "enabled": True, "type": "count", "params": ({"customLabel": label} if label else {}), "schema": "metric"}


def a_uniq(i: str, field: str, label: str = "") -> dict:
    return {"id": i, "enabled": True, "type": "cardinality", "params": {"field": field, **({"customLabel": label} if label else {})},
            "schema": "metric"}


def a_top(i: str, field: str, label: str = "") -> dict:
    """Latest value of a field in the bucket (one column, never multiplies rows)."""
    return {"id": i, "enabled": True, "type": "top_hits", "schema": "metric",
            "params": {"field": field, "aggregate": "concat", "size": 1, "sortField": "timestamp", "sortOrder": "desc",
                       **({"customLabel": label} if label else {})}}


def a_max(i: str, field: str, label: str = "") -> dict:
    return {"id": i, "enabled": True, "type": "max", "params": {"field": field, **({"customLabel": label} if label else {})},
            "schema": "metric"}


def a_terms(i: str, field: str, schema: str, size: int = 10, other: bool = False) -> dict:
    return {"id": i, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "orderBy": "1", "order": "desc", "size": size, "otherBucket": other,
                       "otherBucketLabel": "Other", "missingBucket": False, "missingBucketLabel": "Missing"}}


def a_hist(i: str, schema: str = "segment", interval: str = "auto") -> dict:
    return {"id": i, "enabled": True, "type": "date_histogram", "schema": schema,
            "params": {"field": "timestamp", "useNormalizedOpenSearchInterval": True, "scaleMetricValues": False,
                       "interval": interval, "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}


def a_filters(i: str, schema: str, buckets: List[tuple]) -> dict:
    return {"id": i, "enabled": True, "type": "filters", "schema": schema,
            "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": label}
                                   for label, q, *_ in buckets]}}


# ------------------------------------------------------------------ visualizations
def vis(vid: str, title: str, vtype: str, aggs: List[dict], params: dict, query: str = "",
        ui: Optional[dict] = None, desc: str = "", index: Optional[str] = ALERTS) -> str:
    ss: Dict[str, Any] = {"query": {"query": query, "language": "kuery"}, "filter": []}
    refs = []
    if index:
        ss["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
        refs.append({"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": index})
    add("visualization", vid, {
        "title": title, "visState": j({"title": title, "type": vtype, "aggs": aggs, "params": params}),
        "uiStateJSON": j(ui or {}), "description": desc, "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": j(ss)}}, refs, {"visualization": "7.10.0"})
    return vid


def kpi(vid: str, title: str, query: str, agg: dict, index: str = ALERTS, color: Optional[str] = None,
        desc: str = "") -> str:
    metric = {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "None",
              "colorsRange": [{"from": 0, "to": 10000000}], "labels": {"show": True}, "invertColors": False,
              "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 44}}
    if color == "alert":  # background turns red as soon as one critical alert exists
        metric.update({"useRanges": True, "metricColorMode": "Background",
                       "colorsRange": [{"from": 0, "to": 1}, {"from": 1, "to": 10000000}]})
    return vis(vid, title, "metric", [agg], {"addTooltip": True, "addLegend": False, "type": "metric", "metric": metric},
               query, desc=desc, index=index)


def axes(kind: str, horizontal: bool = False, mode: str = "stacked", vtitle: str = "Alerts") -> dict:
    cat_pos, val_pos = ("left", "bottom") if horizontal else ("bottom", "left")
    return {"type": kind, "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": cat_pos, "show": True, "style": {},
                              "scale": {"type": "linear"},
                              "labels": {"show": True, "filter": not horizontal, "truncate": 100 if horizontal else 24},
                              "title": {"text": " "} if horizontal else {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": val_pos, "show": True,
                           "style": {}, "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                           "title": {"text": vtitle}}],
            "seriesParams": [{"show": True, "type": "area" if kind == "area" else "histogram", "mode": mode,
                              "data": {"label": "Count", "id": "1"}, "drawLinesBetweenPoints": True,
                              "showCircles": False, "interpolate": "linear", "valueAxis": "ValueAxis-1"}],
            "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [], "addTimeMarker": False,
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}, "labels": {}}


def chart(vid: str, title: str, kind: str, aggs: List[dict], query: str, horizontal: bool = False,
          ui: Optional[dict] = None, legend: bool = True, vtitle: str = "Alerts", mode: str = "stacked") -> str:
    p = axes("area" if kind == "area" else "histogram", horizontal, mode, vtitle)
    p["addLegend"] = legend
    vt = "area" if kind == "area" else ("horizontal_bar" if horizontal else "histogram")
    return vis(vid, title, vt, aggs, p, query, ui)


def pie(vid: str, title: str, aggs: List[dict], query: str, ui: Optional[dict] = None) -> str:
    return vis(vid, title, "pie", aggs, {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
                                         "isDonut": True, "labels": {"show": False, "values": True, "last_level": True,
                                                                     "truncate": 100}}, query, ui)


def table(vid: str, title: str, aggs: List[dict], query: str, per_page: int = 8, index: str = ALERTS) -> str:
    return vis(vid, title, "table", aggs, {"perPage": per_page, "showPartialRows": False, "showMetricsAtAllLevels": False,
                                           "sort": {"columnIndex": sum(1 for a in aggs if a["schema"] == "bucket"), "direction": "desc"}, "showTotal": False,
                                           "totalFunc": "sum", "percentageCol": ""}, query, index=index)


def markdown(vid: str, title: str, text: str) -> str:
    return vis(vid, title, "markdown", [], {"fontSize": 12, "openLinksInNewTab": False, "markdown": text}, index=None)


def controls(vid: str, title: str, specs: List[tuple]) -> str:
    ctrl, refs = [], []
    for n, (label, field, kind) in enumerate(specs):
        name = f"control_{n}_index_pattern"
        c = {"id": str(n + 1), "indexPatternRefName": name, "fieldName": field, "parent": "", "label": label}
        if kind == "range":
            c.update({"type": "range", "options": {"decimalPlaces": 0, "step": 1}})
        else:
            c.update({"type": "list", "options": {"type": "terms", "multiselect": True, "dynamicOptions": True,
                                                  "size": 20, "order": "desc"}})
        ctrl.append(c)
        refs.append({"name": name, "type": "index-pattern", "id": ALERTS})
    ss = {"query": {"query": "", "language": "kuery"}, "filter": []}
    add("visualization", vid, {
        "title": title, "visState": j({"title": title, "type": "input_control_vis", "aggs": [], "params": {
            "controls": ctrl, "updateFiltersOnChange": True, "useTimeFilter": True, "pinFilters": False}}),
        "uiStateJSON": "{}", "description": "", "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": j(ss)}}, refs, {"visualization": "7.10.0"})
    return vid


def search(sid: str, title: str, query: str, columns: List[str], sort: str = "desc") -> str:
    ss = {"highlightAll": True, "version": True, "query": {"query": query, "language": "kuery"}, "filter": [],
          "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    add("search", sid, {"title": title, "description": "", "hits": 0, "columns": columns,
                        "sort": [["timestamp", sort]], "version": 1,
                        "kibanaSavedObjectMeta": {"searchSourceJSON": j(ss)}},
        [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": ALERTS}],
        {"search": "7.9.3"})
    return sid


def dashboard(did: str, title: str, desc: str, panels: List[tuple], time_from: str, refresh_ms: int) -> None:
    """panels: (object_type, object_id, x, y, w, h)"""
    pj, refs = [], []
    for n, (otype, oid, x, y, w, h) in enumerate(panels):
        pj.append({"version": OSD_VERSION, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n + 1)},
                   "panelIndex": str(n + 1), "embeddableConfig": {}, "panelRefName": f"panel_{n}"})
        refs.append({"name": f"panel_{n}", "type": otype, "id": oid})
    add("dashboard", did, {
        "title": title, "description": desc, "hits": 0, "panelsJSON": j(pj),
        "optionsJSON": j({"hidePanelTitles": False, "useMargins": True}), "version": 1, "timeRestore": True,
        "timeTo": "now", "timeFrom": time_from, "refreshInterval": {"pause": False, "value": refresh_ms},
        "kibanaSavedObjectMeta": {"searchSourceJSON": j({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        refs, {"dashboard": "7.9.3"})


# ------------------------------------------------------------------ index patterns
add("index-pattern", ALERTS, {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"}, [],
    {"index-pattern": "7.6.0"})
add("index-pattern", MONITORING, {"title": "wazuh-monitoring-*", "timeFieldName": "timestamp"}, [],
    {"index-pattern": "7.6.0"})

# ------------------------------------------------------------------ Dashboard A: executive overview
A = "SentinelOps | Executive Security Overview"
k1 = kpi("so-a-kpi-telemetry", "Telemetry events", Q_TELEMETRY, a_count("1", "events, level < 5"),
         desc="Level < 5: collected context (process execution, DNS queries, session events). Not analyst alerts.")
k2 = kpi("so-a-kpi-alerts", "Security alerts", Q_ALERT, a_count("1", "alerts, level >= 5"),
         desc="Level >= 5, excluding CTI enrichment events (counted once, never twice).")
k3 = kpi("so-a-kpi-high", "High + critical alerts", Q_HIGH, a_count("1", "alerts, level >= 8"), color="alert",
         desc="Level >= 8, excluding CTI enrichment events.")
k4 = kpi("so-a-kpi-cti", "CTI matches", Q_CTI, a_count("1", "IoC list hits"),
         desc="Alerts matching an IoC list (group cti_match). Enrichment events are excluded.")
k5 = kpi("so-a-kpi-corr", "Correlation alerts R1-R5", Q_CORR, a_count("1", "correlated alerts"),
         desc="SentinelOps correlation rules 100100-100106.")
k6 = kpi("so-a-kpi-agents", "Endpoints active", "status:active", a_uniq("1", "id", "agents active in range"), index=MONITORING,
         desc="Unique agents reported active in the selected time range (wazuh-monitoring-*).")

volume = chart("so-a-volume", "Alert volume over time by severity", "bar",
               [a_count(), a_hist("2"), a_filters("3", "group", SEV)], Q_ALERT,
               ui={"vis": {"colors": SEV_COLORS}})
severity = pie("so-a-severity", "Severity distribution", [a_count(), a_filters("2", "segment", SEV)], Q_ALERT,
               ui={"vis": {"colors": SEV_COLORS}})
mitre = chart("so-a-mitre", "Observed MITRE ATT&CK techniques (alerts)", "bar",
              [a_count(), a_terms("2", "rule.mitre.technique", "segment", 12)], Q_ALERT + " and rule.mitre.id:*",
              horizontal=True, legend=False, vtitle="Alerts")
# rule.description as a top-hit metric: rules with variable descriptions (e.g. SCA 19007, one per CIS check) keep
# their full count on one row instead of showing the count of a single description
toprules = table("so-a-toprules", "Top detection rules",
                 [a_count(), a_terms("2", "rule.id", "bucket", 10), a_top("3", "rule.description", "Description (latest)")],
                 Q_ALERT, per_page=10)
guide = markdown("so-a-guide", "How to read this dashboard", """**Telemetry** (level < 5): collected context, searchable but not an alert.

**Security alert** (level >= 5): rule fired. Medium 5-7, High 8-11, Critical 12+.

**CTI match**: alert caused by an IoC list hit. The enrichment event that follows it is not counted again.

**Incident**: declared by an analyst in an incident report (`docs/IR_REPORT_TEMPLATE.md`). Never counted automatically.

Lab indicators are labeled `[LAB indicator]`; replayed traces are documented in `evidence/`.""")
latest = search("so-a-latest", "Latest high and critical alerts", Q_HIGH,
                ["rule.level", "rule.id", "agent.name", "rule.description", "data.srcip", "data.dstuser"])
platform = chart("so-a-platform", "Security alerts by platform (Linux vs Windows)", "bar",
                 [a_count(), a_hist("2"), a_filters("3", "group", PLATFORM)], Q_ALERT,
                 ui={"vis": {"colors": PLATFORM_COLORS}})
# os.platform is a text field in wazuh-monitoring-* (not aggregatable): the platform is read from the agent name
endpoints = table("so-a-endpoints", "Endpoint monitoring status (last report per agent and status)",
                  [a_max("1", "timestamp", "Last report"), a_terms("2", "name", "bucket", 10),
                   a_terms("3", "status", "bucket", 4)],
                  "", per_page=6, index=MONITORING)
dashboard("sentinelops-executive-overview", A,
          "Executive view: alert volume, severity, CTI matches, MITRE ATT&CK coverage and monitoring status. "
          "Telemetry, alerts, CTI matches and incidents are counted separately.",
          [("visualization", k1, 0, 0, 8, 7), ("visualization", k2, 8, 0, 8, 7), ("visualization", k3, 16, 0, 8, 7),
           ("visualization", k4, 24, 0, 8, 7), ("visualization", k5, 32, 0, 8, 7), ("visualization", k6, 40, 0, 8, 7),
           ("visualization", volume, 0, 7, 32, 14), ("visualization", severity, 32, 7, 16, 14),
           ("visualization", mitre, 0, 21, 22, 15), ("visualization", toprules, 22, 21, 26, 15),
           ("visualization", guide, 0, 36, 14, 13), ("search", latest, 14, 36, 34, 13),
           ("visualization", platform, 0, 49, 28, 13), ("visualization", endpoints, 28, 49, 20, 13)],
          "now-48h", 60000)

# ------------------------------------------------------------------ Dashboard B: investigation console
B = "SentinelOps | SOC Investigation Console"
ctl = controls("so-b-controls", "Filters", [
    ("Agent", "agent.name", "list"), ("Severity (rule.level)", "rule.level", "range"), ("Rule ID", "rule.id", "list"),
    ("Source IP", "data.srcip", "list"), ("User (target)", "data.dstuser", "list"), ("User (source)", "data.srcuser", "list"),
    ("MITRE technique", "rule.mitre.id", "list"), ("IOC type (enriched)", "data.cti.type", "list")])
corr_tbl = table("so-b-corr-table", "Correlation alerts R1-R5 (incl. R1b)",
                 [a_count(), a_terms("2", "rule.id", "bucket", 10), a_terms("3", "rule.description", "bucket", 1)],
                 Q_CORR, per_page=10)
corr_time = chart("so-b-corr-time", "Correlation alerts over time", "bar",
                  [a_count(), a_hist("2"), a_terms("3", "rule.id", "group", 6)], Q_CORR)
ssh = chart("so-b-ssh", "SSH authentication activity", "bar",
            [a_count(), a_hist("2"),
             a_filters("3", "group", [("Success", "rule.groups:sshd and rule.groups:authentication_success", "#2E7D32"),
                                      ("Failure", "rule.groups:sshd and rule.groups:authentication_failed", "#C0392B"),
                                      ("IoC source", SSH_CTI, "#7B1FA2")])],
            "rule.groups:sshd or " + SSH_CTI,
            ui={"vis": {"colors": {"Success": "#2E7D32", "Failure": "#C0392B", "IoC source": "#7B1FA2"}}})
priv = table("so-b-priv", "Privileged administrative activity",
             [a_count(), a_terms("2", "rule.description", "bucket", 8), a_terms("3", "data.srcuser", "bucket", 5)],
             "rule.groups:(sudo or account_changed or adduser or privilege_escalation or config_changed)", per_page=8)
fim = table("so-b-fim", "File integrity monitoring",
            [a_count(), a_terms("2", "syscheck.event", "bucket", 4), a_terms("3", "syscheck.path", "bucket", 6)],
            "rule.groups:syscheck", per_page=8)
dns = table("so-b-dns", "DNS queries (dnsmasq)",
            [a_count(), a_terms("2", "data.dns.query", "bucket", 12)], "rule.id:100020", per_page=8)
net = chart("so-b-net", "Outbound connections by binary (auditd)", "bar",
            [a_count(), a_terms("2", "data.audit.exe", "segment", 8)], "rule.id:100013", horizontal=True, legend=False,
            vtitle="Connections")
cti_tbl = table("so-b-cti", "CTI matches (IoC list hits)",
                [a_count(), a_terms("2", "rule.id", "bucket", 8), a_terms("3", "rule.description", "bucket", 1),
                 a_terms("4", "data.srcip", "bucket", 3)], Q_CTI, per_page=8)
enriched = search("so-b-enriched", "Enriched indicator details", "rule.groups:cti_enrichment",
                  ["data.cti.type", "data.cti.value", "data.cti.sources", "data.cti.lab", "data.cti.rule_id",
                   "data.cti.context", "data.cti.alert_id"])
containment = search("so-b-containment", "Containment actions (active response, reversible)", "rule.groups:sentinelops_containment",
                     ["rule.id", "agent.name", "data.sentinelops_ar.action", "data.sentinelops_ar.ip", "data.sentinelops_ar.reason",
                      "data.sentinelops_ar.rule_id"])
timeline = search("so-b-timeline", "Investigation timeline (oldest first)", Q_ALERT,
                  ["rule.level", "rule.id", "agent.name", "rule.description", "data.srcip", "data.dstuser",
                   "data.srcuser"], sort="asc")
alert_tbl = search("so-b-alerts", "Searchable alert table", "not rule.groups:cti_enrichment and rule.level >= 3",
                   ["rule.level", "rule.id", "agent.name", "rule.description", "data.srcip", "data.dstuser",
                    "rule.mitre.id", "location"])
# Windows (P4.6). Eventchannel strings keep doubled backslashes as stored by Wazuh (C:\\Windows\\...).
win_reg = search("so-b-win-registry", "Windows registry events (Sysmon 12/13/14 and registry FIM)",
                 "rule.groups:registry or rule.groups:syscheck_registry",
                 ["rule.id", "rule.level", "data.win.eventdata.eventType", "data.win.eventdata.targetObject",
                  "data.win.eventdata.details", "syscheck.path", "syscheck.value_name", "syscheck.event"])
win_auth = chart("so-b-win-auth", "Windows authentication (Security 4624 success / 4625 failure)", "bar",
                 [a_count(), a_hist("2"),
                  a_filters("3", "group", [("Success", "data.win.system.eventID:4624", "#2E7D32"),
                                           ("Failure", "data.win.system.eventID:4625", "#C0392B")])],
                 Q_WIN + " and data.win.system.eventID:(4624 or 4625)",
                 ui={"vis": {"colors": {"Success": "#2E7D32", "Failure": "#C0392B"}}}, vtitle="Events")
win_proc = table("so-b-win-proc", "Windows process creation (Sysmon 1)",
                 [a_count(), a_terms("2", "data.win.eventdata.image", "bucket", 10),
                  a_terms("3", "data.win.eventdata.parentImage", "bucket", 1)],
                 "rule.id:100040 or rule.groups:sysmon_eid1_detections", per_page=8)
dashboard("sentinelops-investigation-console", B,
          "Investigation view: R1-R5 correlation alerts, SSH, privileged activity, FIM, DNS/network, CTI matches with "
          "enrichment, timeline, a searchable alert table and the Windows section (platform split, authentication, "
          "process creation, registry). Use the filter bar for time range, agent, severity, "
          "rule ID, IPs, users, MITRE technique and IOC type.",
          [("visualization", ctl, 0, 0, 48, 8),
           ("visualization", corr_tbl, 0, 8, 24, 16), ("visualization", corr_time, 24, 8, 24, 16),
           ("visualization", ssh, 0, 24, 16, 13), ("visualization", priv, 16, 24, 16, 13), ("visualization", fim, 32, 24, 16, 13),
           ("visualization", dns, 0, 37, 14, 13), ("visualization", net, 14, 37, 14, 13), ("visualization", cti_tbl, 28, 37, 20, 13),
           ("search", enriched, 0, 50, 48, 9), ("search", containment, 0, 59, 48, 8),
           ("search", timeline, 0, 67, 48, 14), ("search", alert_tbl, 0, 81, 48, 16),
           ("visualization", platform, 0, 97, 16, 13), ("visualization", win_auth, 16, 97, 16, 13),
           ("visualization", win_proc, 32, 97, 16, 13), ("search", win_reg, 0, 110, 48, 14)],
          "now-24h", 30000)

if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(j(o) for o in objects) + "\n", encoding="utf-8", newline="\n")
    kinds: Dict[str, int] = {}
    for o in objects:
        kinds[o["type"]] = kinds.get(o["type"], 0) + 1
    print(f"wrote {OUT} ({len(objects)} objects: {kinds})")
