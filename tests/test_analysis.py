"""Offline fixtures only. No capture device, network access or user database needed."""
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from scapy.all import Ether, IP, IPv6, UDP, TCP, Raw, wrpcap

import app as web
from core import traffic
from core.baseline import Memory, HOUR, WARMUP


def packet(t, udp=False, src="192.0.2.18"):
    pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
           IP(src=src, dst="192.0.2.19") / (UDP() if udp else TCP()) / Raw(b"sample"))
    pkt.time = t
    return pkt


class AnalysisTests(unittest.TestCase):
    def test_same_total_different_minute_distributions(self):
        for counts, expected in (([49,43,54,60,52,47,146,46,58,45], 1),
                                 ([57,52,63,71,61,54,62,55,69,56], 0)):
            packets = (packet(m*60 + j%60) for m,n in enumerate(counts) for j in range(n))
            report, _, _, _ = traffic.analyze(packets, {})
            self.assertEqual(report["packets"], 600)
            self.assertEqual(report["rule_count"], expected)
            self.assertEqual(sum(item["count"] for item in report["series"]), 600)
            if expected:
                self.assertEqual(report["alerts"][0]["observed"], 146)

    def test_boundary_out_of_order_and_source(self):
        group = [packet(60), packet(59.9), packet(59.5), packet(59.8, src="192.0.2.3")]
        report, _, rows, _ = traffic.analyze(group, {"conn_per_sec":2,"conn_per_min":3},
                                             include_rows=True)
        self.assertEqual([r["suspicious"] for r in rows], [False, True, True, False])
        self.assertEqual(report["rule_count"], 1)
        self.assertEqual(report["alerts"][0]["source"], "192.0.2.18")
        self.assertEqual(rows[0]["proto"], "TCP")

    def test_missing_time_and_size(self):
        p = packet(None)
        rep, _, _, _ = traffic.analyze([p], {"large_packet_bytes":len(p), "conn_per_sec":1})
        self.assertEqual((rep["rule_count"], rep["untimed"]), (1,1))
        self.assertEqual(rep["series"], [])

    def test_ipv6(self):
        p = IPv6(src="2001:db8::1",dst="2001:db8::2") / UDP() / Raw(b"x")
        self.assertEqual(traffic.fields(p)["src"], "2001:db8::1")

    def test_filter_after_5000_and_paging(self):
        tcp, udp = packet(21), packet(52, True)
        packets = [tcp] * 5001 + [udp] * 101
        rep, _, rows, total = traffic.analyze(packets, {}, "UDP", 2, True)
        self.assertEqual((total, len(rows), rows[0]["idx"]), (101, 1, 5102))
        self.assertEqual(rep["rule_count"], 3)
        self.assertEqual(rep["packets"], 5102)

    def test_all_alerts_count_even_when_details_limited(self):
        rep, _, _, _ = traffic.analyze([packet(i) for i in range(40)], {"conn_per_sec":1})
        self.assertEqual(rep["rule_count"], 40)
        self.assertEqual(len(rep["alerts"]), traffic.MAX_DETAILS)


class MemoryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "memory.sqlite3"
        self.memory = Memory(self.db)
        self.memory.enable(True)

    def record(self, name, n=30, hits=0, iface="wifi"):
        self.memory.capture(name, iface, 30,
                            dict(packets=n, bytes=n*500, untimed=0, rule_count=hits))
        return self.memory.for_capture(name)

    def test_hour_restart_and_counter_reset(self):
        start = {"lan":[1,2,3,4]}
        self.memory.tick(lambda: start, 100)
        other = Memory(self.db)
        other.tick(lambda: self.fail("too early"), 100 + HOUR - 1)
        other.tick(lambda: {"lan":[11,22,103,204]}, 100 + HOUR)
        self.memory.tick(lambda: self.fail("duplicate"), 101 + HOUR)
        other.tick(lambda: start, 100 + 2*HOUR)
        other.tick(lambda: {"lan":[50,70,800,1200]}, 100 + 4*HOUR)
        self.assertEqual(self.memory.status()["total"], 1)
        row = self.memory.events()[0][0]
        self.assertAlmostEqual(row["values"][0], 30 / HOUR)
        self.assertEqual(row["stream"], "Hourly")

    def test_parallel_ticks(self):
        self.memory.tick(lambda: {"lan":[1,2,3,4]}, 0)
        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(lambda _: self.memory.tick(lambda: {"lan":[10,22,103,204]}, HOUR),
                          range(3)))
        self.assertEqual(self.memory.status()["total"], 1)

    def test_hourly_learning(self):
        now = 0
        total = 0
        def read():
            return {"lan":[total,0,total*100,0]}
        self.memory.tick(read, now)
        for n in [3600]*WARMUP + [360000]:
            total += n
            now += HOUR
            self.memory.tick(read, now)
        self.assertEqual(self.memory.events()[0][0]["verdict"], "Unusual")
        self.assertEqual(self.memory.status()["pending"], 1)

    def test_match_exclusion_and_label_correction(self):
        for i in range(WARMUP):
            self.record(str(i))
        odd = self.record("odd", 3000)
        self.assertEqual(odd["verdict"], "Unusual")
        self.assertEqual(self.record("repeat",3000)["verdict"], "Repeat pattern")
        self.assertFalse(self.record("repeat",3000)["accepted"])
        self.assertEqual(self.memory.status()["total"], WARMUP + 2)
        self.memory.review(odd["id"], "suspicious")
        self.assertEqual(self.record("again",3000)["verdict"], "Reviewed match")
        self.memory.review(odd["id"], "normal")
        self.assertEqual(self.record("normal",3000)["verdict"], "Expected match")
        self.assertEqual(self.record("rule",3000,1)["verdict"], "Rule alert")
        self.assertEqual(self.record("other",3000,iface="lan")["verdict"], "Learning")
        self.assertEqual(self.record("typical")["verdict"], "Typical")

    def test_pause_empty_and_flagged(self):
        self.assertIsNone(self.record("empty",0))
        self.assertFalse(self.record("flagged",30,1)["accepted"])
        self.memory.enable(False)
        self.memory.tick(lambda: self.fail("disabled"), 0)
        self.assertIsNone(self.record("off"))
        self.assertEqual(self.memory.status()["total"], 1)

    def test_retention_is_separate_per_stream(self):
        self.record("other", iface="lan")
        with self.memory.db() as db:
            db.executemany("""INSERT INTO observations
                 (stream, interface, features, accepted) VALUES ('Capture','wifi',?,1)""",
                 [("[1, 0.488, 500]",)] * 720)
        last = self.record("new")
        self.assertEqual(self.memory.status()["total"], 721)
        self.assertEqual(self.memory.page_for(last["id"]), 1)
        self.assertEqual(self.memory.page_for(1), 37)
        self.assertIsNotNone(self.memory.for_capture("other"))


class WebTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        changes = patch.multiple(web, CAP_DIR=temp.name, CONFIG_PATH=str(self.root/"cfg.json"),
                                 STATS_PATH=str(self.root/"stats.json"),
                                 memory=Memory(self.root/"memory.sqlite3"))
        changes.start()
        self.addCleanup(changes.stop)
        self.client = web.app.test_client()
        web.app.config["TESTING"] = True
        with self.client.session_transaction() as session:
            session.update(user_id=1, role="admin", username="tester")

    def test_report_persists_original_limits_and_never_retrains_on_view(self):
        self.client.post("/learning/settings",data={"action":"enable"})
        name = "test.pcap"
        wrpcap(str(self.root/name), [packet(0), packet(0.125)])
        web.save_report(name, "20261216-120000", "lan", 30, {"conn_per_sec":2})
        web.set_thresholds({"conn_per_sec":999})
        self.assertIn(b"Traffic overview", self.client.get("/").data)
        body = self.client.get("/results?file=test.pcap&proto=UDP").get_data(as_text=True)
        self.assertIn("Rule alerts · 1", body)
        self.assertIn("0 matching", body)
        self.assertIn("Saved limits", body)
        self.assertIn("Rule alert", self.client.get("/learning").get_data(as_text=True))
        self.assertEqual(web.memory.status()["total"], 1)
        self.assertEqual(web.load_stats()["latest_report"]["summary"]["rule_count"], 1)
        self.assertEqual(self.client.post("/learning/1/review", data={"label":"normal"}).status_code,302)
        self.assertEqual(web.memory.status()["pending"], 0)
        self.assertEqual(self.client.post("/learning/1/review", data={"label":"undo"}).status_code,302)
        self.assertEqual(web.memory.status()["pending"], 1)
        self.assertEqual(self.client.post("/learning/1/review", data={"label":"bad"}).status_code,400)
        web.export_to_json(str(self.root/name), str(self.root/"test.json"))
        self.assertEqual(json.loads((self.root/"test.json").read_text())[1]["time"], 0.125)

    def test_old_config_empty_dashboard_and_permissions(self):
        web.save_config({"max_connections": 200})
        self.assertEqual(web.get_thresholds(), traffic.DEFAULTS)
        self.assertIn(b"Ready for your first", self.client.get("/").data)
        self.assertEqual(self.client.post("/api/thresholds",json={"conn_per_min":0}).status_code,400)
        with self.client.session_transaction() as session:
            session["role"] = "user"
        self.client.post("/learning/settings",data={"action":"enable"})
        self.assertFalse(web.memory.status()["enabled"])
        self.assertNotIn(b"Enable learning",self.client.get("/learning").data)

    def test_legacy_capture_and_empty_capture(self):
        wrpcap(str(self.root/"legacy.pcap"), [packet(5)])
        self.assertIn(b"legacy.pcap",self.client.get("/").data)
        self.assertIn(b"Current limits",self.client.get("/results").data)
        wrpcap(str(self.root/"empty.pcap"), [], linktype=1)
        self.assertIn(b"No matching packets", self.client.get("/results?file=empty.pcap").data)

    def add_pending_observations(self, count):
        web.memory.enable(True)
        report = dict(packets=30, bytes=15000, untimed=0, rule_count=1)
        for i in range(count):
            web.memory.capture(f"sample-{i}.pcap", "lan", 30, report)

    def test_learning_page_stays_on_pending_reviews_until_page_is_empty(self):
        self.add_pending_observations(22)
        body = self.client.get("/learning?view=pending&page=2").data
        self.assertIn(b'name="page" value="2"', body)
        form = {"view": "pending", "page": "2", "label": "normal"}
        page = self.client.post("/learning/2/review", data=form, follow_redirects=True)
        self.assertIn(b"Page 2", page.data)
        self.assertIn(b'id="sample-1"', page.data)
        self.assertNotIn(b'id="sample-2"', page.data)
        page = self.client.post("/learning/1/review", data=form, follow_redirects=True)
        self.assertEqual(page.request.args["page"], "1")
        self.assertEqual(page.request.args["view"], "pending")
        self.assertIn(b'id="sample-22"', page.data)
        self.assertNotIn(b"No observations awaiting review", page.data)
        self.assertEqual(web.memory.status()["pending"], 20)

    def test_learning_page_recovers_stale_links_for_each_view(self):
        self.add_pending_observations(21)
        web.memory.review(1, "suspicious")
        pending = self.client.get("/learning?view=pending&page=2", follow_redirects=True)
        self.assertIn(b'id="sample-21"', pending.data)
        self.assertNotIn(b'id="sample-1"', pending.data)
        self.assertNotIn(b"No observations awaiting review", pending.data)
        history = self.client.get("/learning?page=3", follow_redirects=True)
        self.assertIn(b"Page 2", history.data)
        self.assertIn(b'id="sample-1"', history.data)
        self.assertIn(b"Reviewed as suspicious", history.data)
        undo = self.client.post("/learning/1/review", data={"label": "undo"}, follow_redirects=True)
        self.assertIn(b"Page 2", undo.data)
        self.assertIn(b'id="sample-1"', undo.data)
        self.assertNotIn(b"Reviewed as suspicious", undo.data)
        self.assertEqual(web.memory.status()["pending"], 21)

    def test_learning_page_reports_empty_only_when_queue_is_clear(self):
        self.add_pending_observations(1)
        form = {"view": "pending", "label": "suspicious"}
        result = self.client.post("/learning/1/review", data=form, follow_redirects=True)
        self.assertIn(b"No observations awaiting review", result.data)
        self.assertNotIn(b'id="sample-1"', result.data)
        self.assertEqual(web.memory.status()["total"], 1)
        self.assertEqual(web.memory.status()["pending"], 0)

    def test_completed_and_cancelled_jobs(self):
        # Exercise the actual completion path using an in-memory fixture.
        class FakeSource:
            def __init__(self, **kw):
                self.emit = kw["prn"]

            def start(self):
                self.emit(packet(3))

            def stop(self):
                pass

        web.memory.enable(True)
        with patch.dict(web.JOB, id="demo", status="running"), \
                patch.object(web, "AsyncSniffer", FakeSource), patch.object(web, "socketio", None):
            cancelled = threading.Event()
            cancelled.set()
            web.start_scan_thread("lan", 5, "demo", cancelled)
            self.assertEqual(web.memory.status()["total"], 0)
            with patch.object(web.time, "monotonic", side_effect=[0, 6]):
                web.start_scan_thread("lan", 5, "demo", threading.Event())
            self.assertEqual(web.JOB["status"], "done")
            self.assertEqual(web.memory.status()["total"], 1)
            self.assertEqual(web.load_stats()["scan_runs"], 1)
            with patch.object(web, "get_if_list", return_value=["lan"]):
                self.assertEqual(self.client.get("/scan").status_code, 200)
