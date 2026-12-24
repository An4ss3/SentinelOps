#!/usr/bin/env python3
"""SentinelOps CTI ingestion: threat feeds -> validated, deduplicated, expiring Wazuh CDB lists.

Standard library only (Python >= 3.9). Run by systemd timer on SOC-WAZUH; see docs/CTI.md.
Exit codes: 0 ok/degraded, 1 config error, 2 validation failed (rolled back), 3 health check failed (rolled back).
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

TYPES = ("ip", "domain", "sha256")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
OTX_TYPES = {"IPv4": "ip", "domain": "domain", "hostname": "domain", "FileHash-SHA256": "sha256"}
MAX_BYTES = 64 * 1024 * 1024
USER_AGENT = "SentinelOps-CTI/1.0 (+academic SOC lab)"

Record = Tuple[str, str, Dict[str, Any]]  # (type, value, context)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class Logger:
    """JSON lines to stdout (journald) and to an optional file."""

    def __init__(self, path: Optional[str]) -> None:
        self.fh = None
        if path:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            self.fh = open(path, "a", encoding="utf-8")

    def __call__(self, event: str, **fields: Any) -> None:
        line = json.dumps({"ts": iso(utcnow()), "component": "sentinelops-cti", "event": event, **fields},
                          sort_keys=True, default=str)
        print(line, flush=True)
        if self.fh:
            self.fh.write(line + "\n")
            self.fh.flush()


# ---------------------------------------------------------------- validation

def validate(ioc_type: str, raw: str, lab_cidrs: Optional[List[str]] = None) -> Tuple[Optional[str], str]:
    """Return (normalized_value, "") or (None, rejection_reason)."""
    v = (raw or "").strip().lower()
    if not v:
        return None, "empty"
    if ioc_type == "ip":
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            return None, "ip_syntax"
        if ip.version != 4:
            return None, "ip_not_v4"
        if lab_cidrs is not None:
            if not any(ip in ipaddress.ip_network(c) for c in lab_cidrs):
                return None, "lab_ip_outside_lab_cidr"
            return str(ip), ""
        if not ip.is_global:
            return None, "ip_not_global"
        return str(ip), ""
    if ioc_type == "domain":
        v = v.rstrip(".")
        if DOMAIN_RE.match(v) is None:
            return None, "domain_syntax"
        try:
            ipaddress.ip_address(v)
            return None, "domain_is_ip"
        except ValueError:
            return v, ""
    if ioc_type == "sha256":
        return (v, "") if SHA256_RE.match(v) else (None, "sha256_syntax")
    return None, "unknown_type"


# ---------------------------------------------------------------- parsers

def parse_ipsum(body: bytes, src: Dict[str, Any]) -> Iterable[Record]:
    min_score = int(src.get("min_score", 3))
    for line in body.decode("utf-8", "replace").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split()
        score = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        if score >= min_score:
            yield "ip", parts[0], {"score": score}
        else:
            yield "ip", parts[0], {"_below_threshold": True}


def parse_feodo_json(body: bytes, src: Dict[str, Any]) -> Iterable[Record]:
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("feodo: expected a JSON list")
    for item in data:
        if not isinstance(item, dict):
            yield "ip", "", {}
            continue
        ctx = {k: item.get(k) for k in ("malware", "status", "port", "first_seen", "last_online") if item.get(k)}
        yield "ip", str(item.get("ip_address", "")), ctx


def parse_otx(body: bytes, src: Dict[str, Any]) -> Iterable[Record]:
    pages = json.loads(body.decode("utf-8"))
    for page in pages:
        for pulse in page.get("results", []):
            name = str(pulse.get("name", ""))[:80]
            for ind in pulse.get("indicators", []):
                t = OTX_TYPES.get(ind.get("type", ""))
                if t is None:
                    continue
                yield t, str(ind.get("indicator", "")), {"pulse": name, "created": ind.get("created", "")}


def parse_plain(body: bytes, src: Dict[str, Any]) -> Iterable[Record]:
    """One indicator per line ('#' comments). ioc_type from config; max_records keeps the first N entries
    (feeds ranked by the publisher, e.g. number of reporting sources); the rest is counted as filtered."""
    ioc_type = src["ioc_type"]
    limit = int(src.get("max_records", 0))
    n = 0
    for line in body.decode("utf-8", "replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        n += 1
        yield (ioc_type, s, {"_below_threshold": True}) if limit and n > limit else (ioc_type, s, {})


PARSERS: Dict[str, Callable[[bytes, Dict[str, Any]], Iterable[Record]]] = {
    "ipsum": parse_ipsum, "feodo_json": parse_feodo_json, "otx": parse_otx, "plain": parse_plain}


# ---------------------------------------------------------------- fetch with retries and cache

def http_get(url: str, timeout: float, headers: Optional[Dict[str, str]] = None) -> bytes:
    scheme = urllib.parse.urlparse(url).scheme
    if scheme not in ("https", "file"):
        raise ValueError(f"refused URL scheme {scheme!r}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec: fixed feed URLs from config
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("response larger than limit")
    return data


def fetch_source(src: Dict[str, Any], cfg: Dict[str, Any], env: Dict[str, str]) -> bytes:
    timeout = float(cfg.get("timeout_s", 20))
    if src["format"] != "otx":
        return http_get(src["url"], timeout)
    key = env.get(src.get("api_key_env", "OTX_API_KEY"), "")
    if not key:
        raise PermissionError("missing API key")
    since = iso(utcnow() - timedelta(days=int(src.get("days", 30))))
    url: Optional[str] = src["url"] + "?" + urllib.parse.urlencode({"limit": 50, "modified_since": since})
    host = urllib.parse.urlparse(src["url"]).netloc
    pages = []
    for _ in range(int(src.get("max_pages", 20))):
        if not url:
            break
        if urllib.parse.urlparse(url).netloc != host:
            raise ValueError("pagination left the configured host")
        page = json.loads(http_get(url, timeout, {"X-OTX-API-KEY": key}).decode("utf-8"))
        pages.append({"results": page.get("results", [])})
        url = page.get("next")
    return json.dumps(pages).encode("utf-8")


def get_with_retries(src: Dict[str, Any], cfg: Dict[str, Any], env: Dict[str, str], log: Logger) -> bytes:
    retries = max(1, int(cfg.get("retries", 3)))
    backoff = float(cfg.get("backoff_s", 5))
    last: Exception = RuntimeError("no attempt")
    for attempt in range(1, retries + 1):
        try:
            return fetch_source(src, cfg, env)
        except PermissionError:
            raise
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last = exc
            log("fetch_retry", source=src["name"], attempt=attempt, error=type(exc).__name__, detail=str(exc)[:200])
            if attempt < retries:
                time.sleep(backoff * attempt)
    raise last


def load_source(src: Dict[str, Any], cfg: Dict[str, Any], env: Dict[str, str], log: Logger,
                offline: bool) -> Tuple[Optional[bytes], Optional[datetime], str]:
    """Return (body, collected_at, status) with status in fresh|cache|failed|skipped."""
    cache_dir = os.path.join(cfg["state_dir"], "cache")
    os.makedirs(cache_dir, exist_ok=True)
    body_path = os.path.join(cache_dir, src["name"] + ".body")
    meta_path = os.path.join(cache_dir, src["name"] + ".meta.json")
    if not offline:
        try:
            body = get_with_retries(src, cfg, env, log)
            list(PARSERS[src["format"]](body, src))  # format check before replacing the last-known-good cache
            collected = utcnow()
            atomic_write(body_path, body)
            atomic_write(meta_path, json.dumps({"fetched_at": iso(collected), "bytes": len(body),
                                                "sha256": hashlib.sha256(body).hexdigest()}).encode())
            return body, collected, "fresh"
        except PermissionError as exc:
            log("source_skipped", source=src["name"], reason=str(exc))
            return None, None, "skipped"
        except Exception as exc:  # noqa: BLE001 - any failure falls back to cache
            log("fetch_failed", source=src["name"], error=type(exc).__name__, detail=str(exc)[:200])
    if os.path.exists(body_path) and os.path.exists(meta_path):
        with open(meta_path, encoding="utf-8") as fh:
            fetched = parse_iso(json.load(fh)["fetched_at"])
        age_h = (utcnow() - fetched).total_seconds() / 3600
        if age_h <= float(cfg.get("max_cache_age_h", 168)):
            with open(body_path, "rb") as fh:
                log("cache_used", source=src["name"], cache_age_h=round(age_h, 2))
                return fh.read(), fetched, "cache"
        log("cache_too_old", source=src["name"], cache_age_h=round(age_h, 2))
    return None, None, "failed"


# ---------------------------------------------------------------- core

def atomic_write(path: str, data: bytes, mode: int = 0o640, group: Optional[str] = None) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    if group and hasattr(os, "chown"):
        import grp  # Unix only; lists must be readable by the wazuh group (analysisd)
        os.chown(tmp, 0, grp.getgrnam(group).gr_gid)
    os.replace(tmp, path)


def read_env(path: Optional[str]) -> Dict[str, str]:
    env: Dict[str, str] = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def cdb_line(key: str, value: str) -> str:
    return (f'"{key}"' if ":" in key else key) + ":" + value


def ingest(cfg: Dict[str, Any], log: Logger, offline: bool = False) -> Dict[str, Any]:
    """Fetch/parse/validate/merge all sources into the persistent state. Returns run statistics."""
    now = utcnow()
    env = {**os.environ, **read_env(cfg.get("env_file"))}
    state_path = os.path.join(cfg["state_dir"], "indicators.json")
    state: Dict[str, Dict[str, Any]] = {}
    if os.path.exists(state_path):
        with open(state_path, encoding="utf-8") as fh:
            state = json.load(fh)
    stats: Dict[str, Any] = {"sources": {}, "started": iso(now)}
    for src in cfg["sources"]:
        name = src["name"]
        st = {"status": "disabled", "retrieved": 0, "accepted": 0, "rejected": 0, "duplicates": 0,
              "below_threshold": 0, "reject_reasons": {}}
        stats["sources"][name] = st
        if not src.get("enabled", True):
            continue
        t0 = time.monotonic()
        body, collected, st["status"] = load_source(src, cfg, env, log, offline)
        if body is None or collected is None:
            continue
        expires = iso(collected + timedelta(hours=float(src.get("ttl_h", 48))))
        seen = set()
        for ioc_type, raw, ctx in PARSERS[src["format"]](body, src):
            st["retrieved"] += 1
            if ctx.pop("_below_threshold", False):
                st["below_threshold"] += 1
                continue
            value, reason = validate(ioc_type, raw)
            if value is None:
                st["rejected"] += 1
                st["reject_reasons"][reason] = st["reject_reasons"].get(reason, 0) + 1
                continue
            key = f"{ioc_type}|{value}"
            if key in seen:
                st["duplicates"] += 1
                continue
            seen.add(key)
            st["accepted"] += 1
            entry = state.setdefault(key, {"type": ioc_type, "value": value, "sources": {}})
            prev = entry["sources"].get(name, {})
            entry["sources"][name] = {"collected": iso(collected), "expires": expires,
                                      "first_ingested": prev.get("first_ingested", iso(now)),
                                      "context": {k: v for k, v in ctx.items() if v not in (None, "")}}
        st["duration_s"] = round(time.monotonic() - t0, 3)
        log("source_done", source=name, **{k: v for k, v in st.items()})
    # expiry
    expired = 0
    for key in list(state):
        srcs = state[key]["sources"]
        for s in list(srcs):
            if parse_iso(srcs[s]["expires"]) < now:
                del srcs[s]
                expired += 1
        if not srcs:
            del state[key]
    stats["expired_source_entries"] = expired
    stats["cross_source_overlap"] = sum(1 for e in state.values() if len(e["sources"]) > 1)
    stats["total"] = {t: sum(1 for e in state.values() if e["type"] == t) for t in TYPES}
    atomic_write(state_path, json.dumps(state, sort_keys=True).encode("utf-8"), 0o600)
    stats["state"] = state
    return stats


def load_lab(cfg: Dict[str, Any], log: Logger) -> Dict[str, Dict[str, Any]]:
    path = cfg.get("lab_file")
    if not path or not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    lab: Dict[str, Dict[str, Any]] = {}
    for item in data.get("indicators", []):
        t = item.get("type")
        v, reason = validate(t, item.get("value", ""), lab_cidrs=cfg.get("lab_cidrs", ["10.10.10.0/24"])
                             if t == "ip" else None)
        if v is None:
            log("lab_indicator_rejected", type=t, reason=reason)
            continue
        lab[f"{t}|{v}"] = {"type": t, "value": v, "note": str(item.get("note", ""))[:120]}
    return lab


def render(state: Dict[str, Dict[str, Any]], lab: Dict[str, Dict[str, Any]], max_per_type: int,
           log: Logger) -> Dict[str, bytes]:
    files: Dict[str, List[str]] = {f"ioc-{t}": [] for t in TYPES}
    files.update({f"lab-{t}": [] for t in TYPES})
    meta: Dict[str, Dict[str, Any]] = {t: {} for t in TYPES}  # one metadata file per type (enrichment loads one)
    # truncation (if any) keeps indicators reported by more sources first
    for key in sorted(state, key=lambda k: (-len(state[k]["sources"]), k)):
        e = state[key]
        name = f"ioc-{e['type']}"
        if len(files[name]) >= max_per_type:
            continue
        sources = "+".join(sorted(e["sources"]))
        files[name].append(cdb_line(e["value"], sources))
        ctx = {s: d["context"] for s, d in sorted(e["sources"].items()) if d["context"]}
        m = {"sources": sources, "collected": max(d["collected"] for d in e["sources"].values()),
             "expires": max(d["expires"] for d in e["sources"].values())}
        if ctx:
            m["context"] = ctx
        meta[e["type"]][key] = m
    for t in TYPES:
        if len(files[f"ioc-{t}"]) >= max_per_type:
            log("type_truncated", type=t, limit=max_per_type)
    for key in sorted(lab):
        e = lab[key]
        files[f"lab-{e['type']}"].append(cdb_line(e["value"], "lab"))
        meta[e["type"]][key] = {"lab": True, "sources": "lab", "context": {"lab": {"note": e["note"]}},
                                "collected": "", "expires": "never"}
    out = {n: ("\n".join(sorted(lines)) + "\n").encode("utf-8") if lines else b"" for n, lines in files.items()}
    for t in TYPES:
        out[f"ioc-meta-{t}.json"] = json.dumps(meta[t], sort_keys=True, separators=(",", ":")).encode("utf-8")
    return out


def run_cmd(cmd: List[str], log: Logger, what: str, fail_patterns: Optional[List[str]] = None) -> bool:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(what + "_error", error=str(exc)[:200])
        return False
    out = res.stdout + res.stderr
    bad = [p for p in (fail_patterns or []) if re.search(p, out)]
    if res.returncode != 0 or bad:
        log(what + "_failed", rc=res.returncode, matched=bad, output=out[-400:])
        return False
    return True


def active_agents() -> int:
    try:
        out = subprocess.run(["/var/ossec/bin/agent_control", "-l"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return -1
    return sum(1 for ln in out.splitlines() if ln.strip().endswith(", Active"))


def health_ok(apply_cfg: Dict[str, Any], agents_before: int, log: Logger) -> bool:
    deadline = time.monotonic() + float(apply_cfg.get("health_timeout_s", 180))
    while time.monotonic() < deadline:
        if run_cmd(apply_cfg["health_cmd"], log, "health_probe") and (
                apply_cfg.get("mode") != "wazuh" or active_agents() >= agents_before):
            return True
        time.sleep(5)
    return False


def apply_lists(cfg: Dict[str, Any], files: Dict[str, bytes], log: Logger) -> int:
    lists_dir = cfg["lists_dir"]
    files = dict(files)  # do not mutate the caller's mapping
    # metadata files are read live by the enrichment integration: written directly, never trigger a manager reload
    for n in [n for n in files if n.startswith("ioc-meta")]:
        atomic_write(os.path.join(lists_dir, n), files.pop(n), 0o660, cfg.get("lists_group"))
    legacy = os.path.join(lists_dir, "ioc-meta.json")  # single-file format used before P4.5
    if os.path.exists(legacy):
        os.remove(legacy)
    digest = hashlib.sha256(b"".join(n.encode() + b"\0" + files[n] for n in sorted(files))).hexdigest()
    applied_path = os.path.join(cfg["state_dir"], "applied.json")
    previous = None
    if os.path.exists(applied_path):
        with open(applied_path, encoding="utf-8") as fh:
            previous = json.load(fh).get("digest")
    if previous == digest and all(os.path.exists(os.path.join(lists_dir, n)) for n in files):
        log("lists_unchanged", digest=digest[:16])
        return 0
    backup = os.path.join(cfg["state_dir"], "backup")
    shutil.rmtree(backup, ignore_errors=True)
    os.makedirs(backup)
    for n in files:
        p = os.path.join(lists_dir, n)
        if os.path.exists(p):
            shutil.copy2(p, os.path.join(backup, n))
    for n, data in files.items():
        atomic_write(os.path.join(lists_dir, n), data, 0o660, cfg.get("lists_group"))
    apply_cfg = cfg.get("apply", {"mode": "none"})
    if apply_cfg.get("mode") == "none":
        atomic_write(applied_path, json.dumps({"digest": digest, "at": iso(utcnow())}).encode())
        log("lists_written", digest=digest[:16], reload="skipped (apply.mode=none)")
        return 0

    def rollback(reason: str) -> None:
        for n in files:
            p, b = os.path.join(lists_dir, n), os.path.join(backup, n)
            if os.path.exists(b):
                shutil.copy2(b, p)
            elif os.path.exists(p):
                os.remove(p)
        log("rollback", reason=reason)

    if not run_cmd(apply_cfg["validate_cmd"], log, "validate", apply_cfg.get("validate_fail_patterns")):
        rollback("validation")
        return 2
    agents_before = active_agents() if apply_cfg.get("mode") == "wazuh" else 0
    t0 = time.monotonic()
    if not run_cmd(apply_cfg["reload_cmd"], log, "reload") or not health_ok(apply_cfg, agents_before, log):
        rollback("health")
        run_cmd(apply_cfg["reload_cmd"], log, "reload_after_rollback")
        return 3
    atomic_write(applied_path, json.dumps({"digest": digest, "at": iso(utcnow())}).encode())
    log("lists_applied", digest=digest[:16], reload_s=round(time.monotonic() - t0, 1), agents_active=agents_before)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", required=True)
    ap.add_argument("--offline", action="store_true", help="use cached feeds only (demo without Internet)")
    ap.add_argument("--dry-run", action="store_true", help="fetch and validate, do not write lists")
    args = ap.parse_args(argv)
    try:
        with open(args.config, encoding="utf-8") as fh:
            cfg = json.load(fh)
        for k in ("lists_dir", "state_dir", "sources"):
            if k not in cfg:
                raise KeyError(k)
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"event": "config_error", "error": str(exc)}), file=sys.stderr)
        return 1
    log = Logger(cfg.get("log_file"))
    t0 = time.monotonic()
    stats = ingest(cfg, log, offline=args.offline)
    state = stats.pop("state")
    files = render(state, load_lab(cfg, log), int(cfg.get("max_indicators_per_type", 50000)), log)
    rc = 0 if args.dry_run else apply_lists(cfg, files, log)
    statuses = [s["status"] for s in stats["sources"].values() if s["status"] != "disabled"]
    log("run_done", rc=rc, duration_s=round(time.monotonic() - t0, 2), totals=stats["total"],
        expired=stats["expired_source_entries"], cross_source_overlap=stats["cross_source_overlap"],
        overall="ok" if all(s == "fresh" for s in statuses) else "degraded", dry_run=args.dry_run,
        sources={n: s["status"] for n, s in stats["sources"].items()})
    return rc


if __name__ == "__main__":
    sys.exit(main())
