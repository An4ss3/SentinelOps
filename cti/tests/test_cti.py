"""Unit tests for the SentinelOps CTI pipeline (offline, sanitized fixtures). Run: python -m unittest -v cti.tests.test_cti"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import sentinelops_cti as cti  # noqa: E402

FIX = pathlib.Path(__file__).resolve().parent / "fixtures"
LAB = pathlib.Path(__file__).resolve().parents[1] / "lab" / "lab-indicators.json"


class Quiet(cti.Logger):
    def __init__(self) -> None:
        super().__init__(None)
        self.events: list = []

    def __call__(self, event: str, **fields) -> None:  # type: ignore[override]
        self.events.append((event, fields))


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.cfg = {
            "lists_dir": str(self.tmp / "lists"), "state_dir": str(self.tmp / "state"),
            "lab_file": str(LAB), "lab_cidrs": ["10.10.10.0/24"], "retries": 2, "backoff_s": 0, "timeout_s": 5,
            "max_cache_age_h": 168, "apply": {"mode": "none"},
            "sources": [
                {"name": "ipsum", "format": "ipsum", "url": (FIX / "ipsum.txt").as_uri(), "min_score": 3, "ttl_h": 48},
                {"name": "feodo", "format": "feodo_json", "url": (FIX / "feodo.json").as_uri(), "ttl_h": 168},
                {"name": "otx", "format": "otx", "url": "https://otx.alienvault.com/api/v1/pulses/subscribed",
                 "api_key_env": "SO_TEST_NO_SUCH_KEY", "ttl_h": 720}]}
        self.log = Quiet()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_once(self, offline: bool = False):
        stats = cti.ingest(self.cfg, self.log, offline=offline)
        state = stats.pop("state")
        files = cti.render(state, cti.load_lab(self.cfg, self.log), 50000, self.log)
        rc = cti.apply_lists(self.cfg, files, self.log)
        return stats, files, rc


class TestValidation(Base):
    def test_valid_and_invalid_values(self):
        self.assertEqual(cti.validate("ip", " 1.1.1.1 "), ("1.1.1.1", ""))
        self.assertEqual(cti.validate("ip", "10.0.0.1")[1], "ip_not_global")
        self.assertEqual(cti.validate("ip", "203.0.113.9")[1], "ip_not_global")
        self.assertEqual(cti.validate("ip", "1.2.3")[1], "ip_syntax")
        self.assertEqual(cti.validate("ip", "::1")[1], "ip_not_v4")
        self.assertEqual(cti.validate("domain", "Evil.Example.COM.")[0], "evil.example.com")
        self.assertEqual(cti.validate("domain", "-x-.com")[1], "domain_syntax")
        self.assertEqual(cti.validate("domain", "localhost")[1], "domain_syntax")
        self.assertEqual(cti.validate("sha256", "A" * 64)[0], "a" * 64)
        self.assertEqual(cti.validate("sha256", "abc")[1], "sha256_syntax")
        self.assertEqual(cti.validate("ip", "10.10.10.66", lab_cidrs=["10.10.10.0/24"])[0], "10.10.10.66")
        self.assertEqual(cti.validate("ip", "8.8.8.8", lab_cidrs=["10.10.10.0/24"])[1], "lab_ip_outside_lab_cidr")
        self.assertEqual(cti.validate("domain", "xn--80ak6aa92e.xn--p1ai")[0], "xn--80ak6aa92e.xn--p1ai")  # punycode TLD
        self.assertEqual(cti.validate("domain", "bad_label.example.com")[1], "domain_syntax")


class TestIngestion(Base):
    def test_counts_dedup_rejects_and_attribution(self):
        stats, files, rc = self.run_once()
        self.assertEqual(rc, 0)
        ip = stats["sources"]["ipsum"]
        self.assertEqual((ip["retrieved"], ip["accepted"], ip["duplicates"], ip["rejected"], ip["below_threshold"]),
                         (9, 2, 1, 5, 1))
        self.assertEqual(ip["reject_reasons"], {"ip_not_global": 2, "ip_syntax": 2, "ip_not_v4": 1})
        fe = stats["sources"]["feodo"]
        self.assertEqual((fe["retrieved"], fe["accepted"], fe["rejected"]), (4, 2, 2))
        self.assertEqual(stats["cross_source_overlap"], 1)
        self.assertEqual(stats["sources"]["otx"]["status"], "skipped")
        lines = files["ioc-ip"].decode().splitlines()
        self.assertEqual(lines, ["1.1.1.1:ipsum", "149.112.112.112:feodo", "9.9.9.9:feodo+ipsum"])
        meta = json.loads(files["ioc-meta-ip.json"])
        self.assertEqual(meta["ip|9.9.9.9"]["context"]["feodo"]["malware"], "Emotet")
        self.assertEqual(meta["ip|9.9.9.9"]["context"]["ipsum"]["score"], 7)
        self.assertTrue(meta["ip|9.9.9.9"]["expires"] > meta["ip|9.9.9.9"]["collected"])

    def test_lab_indicators_are_separate_and_labeled(self):
        _, files, _ = self.run_once()
        self.assertEqual(files["lab-ip"].decode(), "10.10.10.66:lab\n")
        self.assertIn(b"c2-test.sentinelops.invalid:lab", files["lab-domain"])
        self.assertNotIn(b"10.10.10.66", files["ioc-ip"])
        meta = json.loads(files["ioc-meta-ip.json"])
        self.assertTrue(meta["ip|10.10.10.66"]["lab"])
        self.assertIn("domain|c2-test.sentinelops.invalid", json.loads(files["ioc-meta-domain.json"]))

    def test_otx_parser(self):
        recs = list(cti.parse_otx((FIX / "otx.json").read_bytes(), {}))
        valid = [(t, cti.validate(t, v)[0]) for t, v, _ in recs]
        self.assertIn(("domain", "example-bad.test"), valid)
        self.assertIn(("domain", "evil.example.com"), valid)
        self.assertIn(("ip", "8.26.56.26"), valid)
        self.assertIn(("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), valid)
        self.assertEqual(sum(1 for _, v in valid if v is None), 2)      # 'zz' hash and '-bad-.com'
        self.assertEqual(len(recs), 6)                                 # URL type ignored

    def test_plain_list_sources_rank_limit_and_metadata(self):
        self.cfg["sources"] += [
            {"name": "plaindom", "format": "plain", "ioc_type": "domain", "url": (FIX / "domains.txt").as_uri(), "ttl_h": 24},
            {"name": "plainhash", "format": "plain", "ioc_type": "sha256", "url": (FIX / "sha256.txt").as_uri(),
             "max_records": 2, "ttl_h": 48}]
        stats, files, rc = self.run_once()
        d, h = stats["sources"]["plaindom"], stats["sources"]["plainhash"]
        self.assertEqual((d["retrieved"], d["accepted"], d["rejected"], d["duplicates"]), (5, 3, 1, 1))
        self.assertEqual((h["retrieved"], h["accepted"], h["below_threshold"]), (3, 2, 1))   # rank limit 2
        self.assertIn(b"phish.example.net:plaindom", files["ioc-domain"])
        self.assertNotIn(b"c" * 64, files["ioc-sha256"])                                       # 3rd ranked entry dropped
        meta = json.loads(files["ioc-meta-sha256.json"])
        self.assertEqual(meta["sha256|" + "a" * 64]["sources"], "plainhash")
        self.assertNotIn("context", meta["sha256|" + "a" * 64])                               # empty context omitted
        self.assertNotIn("ioc-meta.json", files)

    def test_idempotent_second_run(self):
        self.run_once()
        before = {p.name: p.read_bytes() for p in (self.tmp / "lists").iterdir() if not p.name.startswith("ioc-meta")}
        real_now = cti.utcnow
        cti.utcnow = lambda: real_now() + timedelta(hours=1)   # later run: new collection timestamps
        try:
            _, _, rc = self.run_once()
        finally:
            cti.utcnow = real_now
        after = {p.name: p.read_bytes() for p in (self.tmp / "lists").iterdir() if not p.name.startswith("ioc-meta")}
        self.assertEqual(rc, 0)
        self.assertEqual(before, after)
        self.assertIn("lists_unchanged", [e for e, _ in self.log.events])

    def test_unavailable_source_uses_cache(self):
        self.run_once()
        self.cfg["sources"][0]["url"] = (self.tmp / "missing.txt").as_uri()
        stats, files, _ = self.run_once()
        self.assertEqual(stats["sources"]["ipsum"]["status"], "cache")
        self.assertIn(b"1.1.1.1:ipsum", files["ioc-ip"])
        self.assertIn("fetch_failed", [e for e, _ in self.log.events])

    def test_unavailable_source_without_cache(self):
        self.cfg["sources"][0]["url"] = (self.tmp / "missing.txt").as_uri()
        stats, files, rc = self.run_once()
        self.assertEqual((stats["sources"]["ipsum"]["status"], rc), ("failed", 0))
        self.assertEqual(files["ioc-ip"].decode(), "149.112.112.112:feodo\n9.9.9.9:feodo\n")

    def test_offline_mode_and_stale_cache(self):
        self.run_once()
        stats, _, _ = self.run_once(offline=True)
        self.assertEqual(stats["sources"]["ipsum"]["status"], "cache")
        self.cfg["max_cache_age_h"] = -1
        stats, _, _ = self.run_once(offline=True)
        self.assertEqual(stats["sources"]["ipsum"]["status"], "failed")

    def test_invalid_feed_format_keeps_last_known_good_cache(self):
        self.run_once()
        bad = self.tmp / "bad.json"
        bad.write_text("{not json")
        self.cfg["sources"][1]["url"] = bad.as_uri()
        stats, files, _ = self.run_once()
        self.assertEqual(stats["sources"]["feodo"]["status"], "cache")
        self.assertIn(b"149.112.112.112:feodo", files["ioc-ip"])

    def test_expiration(self):
        self.run_once()
        state_path = self.tmp / "state" / "indicators.json"
        state = json.loads(state_path.read_text())
        old = cti.iso(cti.utcnow() - timedelta(hours=1))
        state["ip|1.1.1.1"]["sources"]["ipsum"]["expires"] = old
        state_path.write_text(json.dumps(state))
        self.cfg["sources"][0]["enabled"] = False
        stats, files, _ = self.run_once()
        self.assertNotIn(b"1.1.1.1", files["ioc-ip"])
        self.assertEqual(stats["expired_source_entries"], 1)

    def test_validation_failure_rolls_back(self):
        self.run_once()
        good = (self.tmp / "lists" / "ioc-ip").read_bytes()
        self.cfg["sources"][1]["enabled"] = False
        self.cfg["apply"] = {"mode": "command", "validate_cmd": [sys.executable, "-c", "import sys; sys.exit(1)"],
                             "reload_cmd": [sys.executable, "-c", "pass"], "health_cmd": [sys.executable, "-c", "pass"]}
        state_path = self.tmp / "state" / "indicators.json"
        state = json.loads(state_path.read_text())
        state["ip|149.112.112.112"]["sources"]["feodo"]["expires"] = cti.iso(cti.utcnow() - timedelta(hours=1))
        state_path.write_text(json.dumps(state))
        _, _, rc = self.run_once()
        self.assertEqual(rc, 2)
        self.assertEqual((self.tmp / "lists" / "ioc-ip").read_bytes(), good)
        self.assertIn("rollback", [e for e, _ in self.log.events])

    def test_cdb_key_quoting(self):
        self.assertEqual(cti.cdb_line("a:b", "x"), '"a:b":x')
        self.assertEqual(cti.cdb_line("1.2.3.4", "ipsum"), "1.2.3.4:ipsum")


class TestEnrichment(unittest.TestCase):
    def test_build_message(self):
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "integration"))
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "enrich", pathlib.Path(__file__).resolve().parents[1] / "integration" / "custom-sentinelops-cti.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        meta = {"ip|9.9.9.9": {"lab": False, "sources": "feodo+ipsum", "collected": "c", "expires": "e",
                               "context": {"feodo": {"malware": "Emotet"}, "ipsum": {"score": 7}}}}
        alert = {"id": "1.2", "rule": {"id": "100201", "groups": ["sentinelops", "cti_match", "cti_ip"]},
                 "agent": {"name": "web-lnx01"}, "data": {"srcip": "9.9.9.9"}}
        msg = mod.build(alert, meta)
        self.assertTrue(msg["cti"]["found"])
        self.assertEqual(msg["cti"]["context"], "feodo: malware=Emotet | ipsum: score=7")
        alert["data"]["srcip"] = "1.2.3.4"
        self.assertFalse(mod.build(alert, meta)["cti"]["found"])


if __name__ == "__main__":
    unittest.main()
