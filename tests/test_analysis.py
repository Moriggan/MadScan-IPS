"""Offline fixtures only. No capture device, network access or user database needed."""
import csv
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from scapy.all import Ether, IP, IPv6, UDP, TCP, Raw, PcapWriter, wrpcap
from scapy.utils import EDecimal

import app as web
from core import traffic
from core.baseline import Memory, HOUR, WARMUP


def packet(t, udp=False, src="192.0.2.18"):
    pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
           IP(src=src, dst="192.0.2.19") / (UDP() if udp else TCP()) / Raw(b"sample"))
    pkt.time = t
    return pkt


def ipv6_packet(t):
    frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    pkt = frame / IPv6(src="2001:db8::1", dst="2001:db8::2", nh=59)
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

    def test_nanosecond_pcap_keeps_adjacent_minutes_separate(self):
        boundary = 1_800_000_060
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "boundary.pcap")
            p = packet(0)
            with PcapWriter(path, linktype=1, nano=True) as writer:
                writer.write_header(p)
                # Write the two parts explicitly to avoid rounding in the fixture.
                writer.write_packet(p, sec=boundary - 1, usec=999_999_999)
                writer.write_packet(p, sec=boundary, usec=0)
            report, _, rows, _ = web.analyze_file(
                path, {"conn_per_sec": 2, "conn_per_min": 2}, include_rows=True)
            self.assertEqual(report["rule_count"], 0)
            self.assertEqual([b["count"] for b in report["series"]], [1, 1])
            self.assertEqual([r["suspicious"] for r in rows], [False, False])
            self.assertEqual([r["clock"] for r in rows],
                             [traffic.stamp(boundary - 1), traffic.stamp(boundary)])
            output = Path(folder) / "export.json"
            web.export_to_json(path, output)
            exported = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual([int(r["time"]) for r in exported], [boundary - 1, boundary])

    def test_nanosecond_burst_counts_in_the_original_second(self):
        group = [packet(EDecimal("1800000059.999999999")), packet(1800000059.5)]
        report, _, rows, _ = traffic.analyze(group, {"conn_per_sec": 2}, include_rows=True)
        self.assertEqual(report["rule_count"], 1)
        self.assertEqual(report["alerts"][0]["time"], traffic.stamp(1800000059))
        self.assertTrue(all(r["suspicious"] for r in rows))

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

    def test_newest_review_wins_even_when_reviewing_older_observations(self):
        first = self.record("first")
        second = self.record("second")
        self.memory.review(second["id"], "normal")
        self.memory.review(first["id"], "suspicious")

        self.memory = Memory(self.db)
        matched = self.record("after restart")
        self.assertEqual(matched["verdict"], "Reviewed match")
        self.assertFalse(matched["accepted"])
        self.assertIn(f"#{first['id']} marked suspicious", matched["reason"])

        self.memory.review(first["id"], None)
        self.assertEqual(self.record("after undo")["verdict"], "Expected match")
        self.assertIsNone(self.memory.for_capture("first")["label"])

    def test_later_normal_review_cannot_suppress_rule_alerts(self):
        first = self.record("first")
        second = self.record("second")
        self.memory.review(second["id"], "suspicious")
        self.memory.review(first["id"], "normal")
        self.assertEqual(self.record("expected")["verdict"], "Expected match")
        alert = self.record("rule", hits=1)
        self.assertEqual(alert["verdict"], "Rule alert")
        self.assertFalse(alert["accepted"])

    def test_legacy_labels_survive_and_new_feedback_takes_precedence(self):
        import sqlite3

        self.db = self.db.with_name("legacy.sqlite3")
        db = sqlite3.connect(self.db)
        try:
            db.executescript("""
                CREATE TABLE observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT, interface TEXT,
                    reference TEXT UNIQUE, created REAL, features TEXT,
                    verdict TEXT, reason TEXT, accepted INTEGER, label TEXT);
                INSERT INTO observations VALUES
                    (1, 'Capture', 'wifi', 'first', 1, '[1, 0.488, 500]', 'Learning', '', 1, 'suspicious'),
                    (2, 'Capture', 'wifi', 'second', 2, '[1, 0.488, 500]', 'Learning', '', 1, 'normal');
            """)
        finally:
            db.close()
        self.memory = Memory(self.db)
        self.memory.enable(True)
        self.assertEqual(self.record("before review")["verdict"], "Expected match")
        self.assertEqual(self.memory.for_capture("first")["label"], "suspicious")
        self.memory.review(1, None)
        self.memory.review(1, "suspicious")
        self.assertEqual(self.record("after review")["verdict"], "Reviewed match")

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
        changes = patch.multiple(web, CAP_DIR=temp.name, EXPORT_DIR=temp.name,
                                 CONFIG_PATH=str(self.root/"cfg.json"),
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

    def test_ipv6_protocol_link_matches_the_overview(self):
        name = "mixed.pcap"
        wrpcap(str(self.root / name), [packet(1), ipv6_packet(1)])
        web.save_report(name, "20261223-050000", "lan", 30, {"conn_per_sec": 1})

        overview = self.client.get("/").get_data(as_text=True)
        self.assertIn("file=mixed.pcap&amp;proto=IPv6", overview)
        results = self.client.get("/results?file=mixed.pcap&proto=IPv6").get_data(as_text=True)
        self.assertIn("Packets · 1 matching", results)
        self.assertIn("<option selected>IPv6</option>", results)
        self.assertIn("<td>2001:db8::2</td>", results)
        self.assertNotIn("<td>192.0.2.19</td>", results)
        self.assertIn("Rule alerts · 2", results)

    def test_ipv6_protocol_filter_keeps_its_name_across_pages(self):
        wrpcap(str(self.root / "pages.pcap"), [packet(1), ipv6_packet(1), ipv6_packet(2)])
        with patch.object(traffic, "PAGE_SIZE", 1):
            first = self.client.get("/results?file=pages.pcap&proto=ipv6").get_data(as_text=True)
            self.assertIn("file=pages.pcap&amp;proto=IPv6&amp;page=2", first)
            second = self.client.get("/results?file=pages.pcap&proto=IPv6&page=2")
            self.assertIn(b"Page 2", second.data)
            self.assertIn(b"<td>3</td>", second.data)
            self.assertIn(b"<option selected>IPv6</option>", second.data)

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

    def test_newer_tray_capture_supersedes_cached_web_scan_on_overview(self):
        web_scan = self.root / "web.pcap"
        tray = self.root / "20261217_080000_agent.pcap"
        wrpcap(str(web_scan), [packet(0), packet(1)])
        web.save_report(web_scan.name, "20261217-070000", "lan", 30, {})
        wrpcap(str(tray), [packet(10, udp=True)])
        os.utime(web_scan, (100, 100))
        os.utime(tray, (200, 200))
        web.memory.enable(True)

        self.assertIn(tray.name, self.client.get("/results").get_data(as_text=True))
        overview = self.client.get("/").get_data(as_text=True)
        self.assertIn(f'href="/results?file={tray.name}"', overview)
        self.assertIn("proto=UDP", overview)
        self.assertNotIn("proto=TCP", overview)
        self.assertIn('href="/results?file=web.pcap"', overview)
        self.assertEqual(web.load_stats()["scan_runs"], 1)
        self.assertEqual(web.memory.status()["total"], 0)

    def test_capture_order_ignores_directories_and_breaks_timestamp_ties(self):
        (self.root / "folder.pcap").mkdir()
        for name in ("a.pcap", "b.PCAP"):
            wrpcap(str(self.root / name), [packet(1)])
            os.utime(self.root / name, (100, 100))
        self.assertEqual(web.list_pcap_files(), ["b.PCAP", "a.pcap"])
        self.assertEqual(web.latest_pcap_path(), str(self.root / "b.PCAP"))

    def test_results_and_exports_use_the_same_file_when_names_differ_by_a_space(self):
        selected = self.root / "Monday Office.pcap"
        other = self.root / "Monday_Office.pcap"
        wrpcap(str(selected), [packet(11, udp=True)])
        wrpcap(str(other), [packet(22)])
        os.utime(selected, (200, 200))
        os.utime(other, (100, 100))

        for query in ({}, {"file": selected.name}):
            with self.subTest(query=query):
                page = self.client.get("/results", query_string=query)
                self.assertIn(selected.name, page.get_data(as_text=True))
                with self.client.get("/export/pcap", query_string=query, buffered=True) as r:
                    self.assertEqual(r.data, selected.read_bytes())
                with self.client.get("/export/json", query_string=query, buffered=True) as r:
                    self.assertEqual(r.get_json()[0]["time"], 11)
                with self.client.get("/export/csv", query_string=query, buffered=True) as r:
                    row = next(csv.DictReader(r.get_data(as_text=True).splitlines()))
                    self.assertEqual(float(row["time"]), 11)

    def test_unicode_capture_can_be_selected_without_changing_default(self):
        chosen = self.root / "თბილისი 01.pcap"
        wrpcap(str(chosen), [packet(33)])
        wrpcap(str(self.root / "new.pcap"), [packet(44)])
        os.utime(chosen, (100, 100))
        query = {"file": chosen.name}
        self.assertIn(chosen.name, self.client.get("/results", query_string=query).get_data(as_text=True))
        with self.client.get("/export/pcap", query_string=query, buffered=True) as r:
            self.assertEqual(r.data, chosen.read_bytes())
        self.assertIn(b"new.pcap", self.client.get("/results").data)

    def test_missing_capture_never_falls_back_to_similarly_named_file(self):
        wrpcap(str(self.root / "Monday_Office.pcap"), [packet(22)])
        query = {"file": "Monday Office.pcap"}
        self.assertEqual(self.client.get("/results", query_string=query).status_code, 302)
        for kind in ("pcap", "json", "csv"):
            with self.client.get(f"/export/{kind}", query_string=query, buffered=True) as r:
                self.assertEqual(r.status_code, 404)

    def test_latest_file_uses_its_own_saved_thresholds(self):
        for name, limit in (("first.pcap", 2), ("second.pcap", 10)):
            wrpcap(str(self.root / name), [packet(0), packet(0.5)])
            web.save_report(name, "20261217-070000", "lan", 30, {"conn_per_sec": limit})
        os.utime(self.root / "first.pcap", (200, 200))
        os.utime(self.root / "second.pcap", (100, 100))

        results = self.client.get("/results").get_data(as_text=True)
        self.assertIn("Rule alerts · 1", results)
        overview = self.client.get("/").get_data(as_text=True)
        self.assertIn("file=first.pcap&amp;proto=TCP", overview)
        self.assertIn("<span>Rule alerts</span><b>1</b>", overview)

    def test_overview_cache_detects_appended_packets_with_same_mtime(self):
        web.memory.enable(True)
        path = self.root / "extended.pcap"
        wrpcap(str(path), [packet(1)])
        os.utime(path, (100, 100))
        web.save_report(path.name, "20261221-070000", "lan", 30, {"conn_per_sec": 2})
        web.set_thresholds({"conn_per_sec": 999})
        original = web.load_stats()
        observation = dict(web.memory.for_capture(path.name))
        wrpcap(str(path), [packet(1.125, udp=True)], append=True)
        os.utime(path, (100, 100))

        results = self.client.get("/results").get_data(as_text=True)
        self.assertIn("Rule alerts · 1", results)
        overview = self.client.get("/").get_data(as_text=True)
        self.assertIn("<span>Rule alerts</span><b>1</b>", overview)
        self.assertIn("<span>Packets</span><b>2</b>", overview)
        self.assertIn("proto=UDP", overview)
        for page in (overview, results):
            self.assertIn("At scan time · " + observation["verdict"], page)
        self.assertEqual(web.load_stats(), original)
        self.assertEqual(web.memory.status()["total"], 1)
        self.assertEqual(dict(web.memory.for_capture(path.name)), observation)

    def test_overview_cache_reused_until_same_size_rewrite(self):
        path = self.root / "rewritten.pcap"
        wrpcap(str(path), [packet(1), packet(1.5)])
        os.utime(path, (100, 100))
        size = path.stat().st_size
        web.save_report(path.name, "20261221-070000", "lan", 30, {"conn_per_sec": 2})
        with patch.object(web, "analyze_file") as read:
            self.assertIn(b"<span>Rule alerts</span><b>1</b>", self.client.get("/").data)
            read.assert_not_called()

        wrpcap(str(path), [packet(1), packet(2)])
        os.utime(path, (200, 200))
        self.assertEqual(path.stat().st_size, size)
        self.assertIn("Rule alerts · 0", self.client.get("/results").get_data(as_text=True))
        self.assertIn(b"<span>Rule alerts</span><b>0</b>", self.client.get("/").data)

    def test_overview_cache_detects_replacement_with_same_size_and_mtime(self):
        path = self.root / "original.pcap"
        other = self.root / "replacement.tmp"
        wrpcap(str(path), [packet(1), packet(2)])
        wrpcap(str(other), [packet(1), packet(1.5)])
        for item in (path, other):
            os.utime(item, (100, 100))
        if path.stat().st_ino == other.stat().st_ino:
            self.skipTest("Filesystem does not expose distinct file IDs")
        web.save_report(path.name, "20261221-070000", "lan", 30, {"conn_per_sec": 2})
        os.replace(other, path)
        self.assertIn(b"<span>Rule alerts</span><b>1</b>", self.client.get("/").data)

    def test_unverified_legacy_cache_is_recomputed_with_saved_limits(self):
        path = self.root / "legacy.pcap"
        wrpcap(str(path), [packet(1), packet(1.5)])
        web.save_report(path.name, "20261221-070000", "lan", 30, {"conn_per_sec": 2})
        stats = web.load_stats()
        summary = stats["latest_report"]["summary"]
        summary["rule_count"] = 0
        stats["latest_report"] = {"file": path.name, "summary": summary}
        web.save_stats(stats)
        self.assertIn(b"<span>Rule alerts</span><b>1</b>", self.client.get("/").data)
        self.assertEqual(web.load_stats(), stats)

    def save_purge_fixture(self, name):
        wrpcap(str(self.root / name), [packet(1), packet(1.5)])
        web.save_report(name, "20261226-070000", "lan", 30, {"conn_per_sec": 2})
        web.set_thresholds({"conn_per_sec": 999})

    def remove_unlocked_fixture(self, path):
        if Path(path) != self.root / "unlocked.pcap":
            raise PermissionError
        Path(path).unlink()

    def test_history_outage_does_not_replace_existing_totals_after_a_read_error(self):
        self.save_purge_fixture("first.pcap")
        original = Path(web.STATS_PATH).read_bytes()
        wrpcap(str(self.root / "second.pcap"), [packet(2)])
        web.memory.enable(True)

        def deny_history_read(path, mode="r", **kwargs):
            if path == web.STATS_PATH and mode == "r":
                raise PermissionError("temporary read failure")
            return open(path, mode, **kwargs)

        with patch.object(web, "open", deny_history_read, create=True):
            with self.assertRaisesRegex(RuntimeError, "Scan history unavailable"):
                web.save_report("second.pcap", "20261230-050000", "lan", 5, {})
        self.assertEqual(Path(web.STATS_PATH).read_bytes(), original)
        self.assertEqual(web.memory.status()["total"], 0)
        web.save_report("second.pcap", "20261230-050000", "lan", 5, {})
        self.assertEqual(web.load_stats()["total_packets"], 3)
        self.assertEqual(web.memory.status()["total"], 1)

    def test_history_outage_stops_cleanup_before_removing_any_capture(self):
        self.save_purge_fixture("keep.pcap")
        for data in (b'{"history":', b'{"history":null}', b'[]'):
            with self.subTest(data=data):
                Path(web.STATS_PATH).write_bytes(data)
                with patch.object(web.os, "remove") as remove:
                    response = self.client.post("/admin/purge_pcaps")
                remove.assert_not_called()
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.get_json()["removed"], 0)
                self.assertEqual(Path(web.STATS_PATH).read_bytes(), data)

    def test_history_outage_reports_use_current_limits_without_fake_totals(self):
        self.save_purge_fixture("saved.pcap")
        history = Path(web.STATS_PATH)
        original = history.read_bytes()
        history.write_bytes(b'{"history":')
        for url in ("/", "/results"):
            with self.subTest(url=url):
                page = self.client.get(url)
                self.assertEqual(page.status_code, 200)
                self.assertIn(b"Scan history unavailable", page.data)
                self.assertIn(b"<span>Rule alerts</span><b>0</b>", page.data)
                self.assertNotIn(b"0 lifetime packets", page.data)
        with patch.object(web, "db_conn") as connect:
            connect.return_value.cursor.return_value.fetchall.return_value = []
            admin = self.client.get("/admin")
        self.assertEqual(admin.status_code, 200)
        self.assertIn(b"Scan history unavailable", admin.data)
        self.assertNotIn(b"No connections captured yet", admin.data)
        self.assertEqual(history.read_bytes(), b'{"history":')
        history.write_bytes(original)
        self.assertIn(b"<span>Rule alerts</span><b>1</b>", self.client.get("/").data)
        self.assertIn(b"Saved limits", self.client.get("/results").data)

    def test_history_outage_does_not_start_a_scan(self):
        Path(web.STATS_PATH).write_bytes(b'{"history":')
        with patch.dict(web.JOB, status="idle"), patch.object(web.threading, "Thread") as worker:
            response = self.client.post("/api/scan/start", json={"duration": 5})
            worker.assert_not_called()
            self.assertEqual(web.JOB["status"], "idle")
        self.assertEqual(response.status_code, 503)
        self.assertIn("Scan history unavailable", response.get_json()["error"])

    def test_missing_history_and_older_stats_are_still_supported(self):
        self.assertFalse(Path(web.STATS_PATH).exists())
        self.assertNotIn(b"Scan history unavailable", self.client.get("/").data)
        web.save_stats({"total_packets": 17, "scan_runs": 3, "custom": "kept"})
        self.save_purge_fixture("first.pcap")
        stats = web.load_stats()
        self.assertEqual((stats["total_packets"], stats["scan_runs"]), (19, 4))
        self.assertEqual(stats["custom"], "kept")

    def test_failed_purge_keeps_saved_alerts_and_source_counts(self):
        self.save_purge_fixture("locked.pcap")
        before = web.load_stats()
        with patch.object(web.os, "remove", side_effect=PermissionError):
            result = self.client.post("/admin/purge_pcaps").get_json()
        self.assertEqual(web.load_stats(), before)
        self.assertFalse(result["ok"])
        self.assertEqual((result["removed"], result["failed"]), (0, 1))
        self.assertIn("Rule alerts · 1", self.client.get("/results").get_data(as_text=True))

    def test_partial_purge_keeps_latest_report_when_only_tray_file_removed(self):
        self.save_purge_fixture("locked.pcap")
        before = web.load_stats()
        wrpcap(str(self.root / "unlocked.pcap"), [packet(2)])
        with patch.object(web.os, "remove", side_effect=self.remove_unlocked_fixture):
            result = self.client.post("/admin/purge_pcaps").get_json()
        self.assertEqual(web.load_stats(), before)
        self.assertEqual((result["removed"], result["failed"]), (1, 1))

    def test_partial_purge_preserves_older_scan_limits_and_learning(self):
        web.memory.enable(True)
        self.save_purge_fixture("keep.pcap")
        self.save_purge_fixture("unlocked.pcap")
        with patch.object(web.os, "remove", side_effect=self.remove_unlocked_fixture):
            result = self.client.post("/admin/purge_pcaps").get_json()
        overview = self.client.get("/").get_data(as_text=True)
        self.assertIn("<span>Rule alerts</span><b>1</b>", overview)
        self.assertFalse(result["ok"])
        self.assertEqual((result["removed"], result["failed"]), (1, 1))
        stats = web.load_stats()
        self.assertEqual([h["file"] for h in stats["history"]], ["keep.pcap"])
        self.assertNotIn("latest_report", stats)
        self.assertEqual(stats["connections"], [])
        self.assertIn(b"Saved limits", self.client.get("/results").data)

        retry = self.client.post("/admin/purge_pcaps").get_json()
        self.assertTrue(retry["ok"])
        self.assertEqual((retry["removed"], retry["failed"]), (1, 0))
        self.assertEqual(web.load_stats()["history"], [])
        self.assertEqual(web.load_stats()["total_packets"], 4)
        self.assertEqual(web.memory.status()["total"], 2)

    def test_purge_does_not_clear_history_when_listing_fails(self):
        self.save_purge_fixture("saved.pcap")
        before = web.load_stats()
        with patch.object(web.os, "scandir", side_effect=PermissionError):
            result = self.client.post("/admin/purge_pcaps").get_json()
        self.assertEqual(web.load_stats(), before)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_purge_refuses_to_interrupt_analysis(self):
        self.save_purge_fixture("analyzing.pcap")
        with patch.dict(web.JOB, status="analyzing"), patch.object(web.os, "remove") as remove:
            response = self.client.post("/admin/purge_pcaps")
        remove.assert_not_called()
        self.assertEqual(response.status_code, 409)
        self.assertFalse(response.get_json()["ok"])
        self.assertEqual(len(web.load_stats()["history"]), 1)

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
