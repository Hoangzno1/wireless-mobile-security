from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from io import BytesIO
import struct
import os

import pandas as pd
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Deauth, Dot11Beacon, Dot11Elt
from streamlit.testing.v1 import AppTest

from core.live_capture import LiveWindows, publish, MonitorStreamParser
from core.live_monitor import read_snapshot, analyze_snapshot, read_native_snapshot


class LiveMonitorTests(unittest.TestCase):
    def test_native_follows_only_new_capture_and_keeps_partial_records(self):
        from scapy.utils import PcapWriter
        buffer = BytesIO()
        writer = PcapWriter(buffer, sync=True)
        writer.write(self.packet(100.125, True))
        writer.flush()
        raw = buffer.getvalue()
        writer.close()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "new.pcap"
            path.write_bytes(raw[:30])
            os.utime(path, (100, 100))
            state = {}
            first = read_native_snapshot(state, 90, Path(tmp), now=101)
            self.assertEqual(first["total_packets"], 0)
            with path.open("ab") as stream:
                stream.write(raw[30:])
            os.utime(path, (102, 102))
            second = read_native_snapshot(state, 90, Path(tmp), now=103)
            self.assertEqual(second["total_packets"], 1)
            self.assertEqual(read_native_snapshot(state, 90, Path(tmp), now=103)["total_packets"], 1)
            self.assertTrue(read_native_snapshot(state, 90, Path(tmp), now=120)["stale"])
            with self.assertRaises(FileNotFoundError):
                read_native_snapshot({}, 105, Path(tmp), now=120)
    def test_incremental_pipe_accepts_first_packet_without_waiting_for_eof(self):
        from scapy.utils import PcapWriter
        buffer = BytesIO()
        writer = PcapWriter(buffer, sync=True)
        writer.write(self.packet(100.125, True))
        writer.flush()
        raw = buffer.getvalue()
        writer.close()
        parser = MonitorStreamParser()
        received = []
        for byte in raw:
            received.extend(parser.feed(bytes([byte])))
        self.assertEqual(len(received), 1)
        self.assertTrue(received[0].haslayer(Dot11Deauth))
        self.assertAlmostEqual(float(received[0].time), 100.125, places=5)
        self.assertEqual(parser.records_received, 1)
        self.assertEqual(parser.bytes_received, len(raw))
        self.assertEqual(parser.decode_failures, 0)

    def test_reject_ethernet_and_count_unparseable_records(self):
        header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 512, 1)
        with self.assertRaises(ValueError):
            MonitorStreamParser().feed(header)
        header = header[:-4] + struct.pack("<I", 127)
        parser = MonitorStreamParser()
        self.assertEqual(parser.feed(header + struct.pack("<IIII", 100, 0, 1, 1) + b"x"), [])
        self.assertEqual(parser.records_received, 1)
        self.assertEqual(parser.decode_failures, 1)

    def packet(self, timestamp, deauth=False):
        pkt = RadioTap() / Dot11(type=0, subtype=12 if deauth else 8,
            addr1="ff:ff:ff:ff:ff:ff", addr2="02:00:00:00:00:01", addr3="02:00:00:00:00:01")
        pkt /= Dot11Deauth() if deauth else Dot11Beacon() / Dot11Elt(ID="SSID", info=b"Lab")
        pkt.time = timestamp
        return pkt

    def test_complete_windows_only_and_late_packets(self):
        collector = LiveWindows("live-test")
        collector.add(self.packet(100.1, True))
        self.assertEqual(len(collector.windows), 0)
        collector.add(self.packet(101.1))
        self.assertEqual(len(collector.windows), 1)
        self.assertEqual(collector.windows[0]["deauth_ratio"], 1)
        self.assertEqual(collector.windows[0]["packet_rate"], 1)
        collector.add(self.packet(100.5))
        self.assertEqual(collector.late_packets, 1)
        collector.flush_before(102)
        self.assertEqual(len(collector.windows), 2)
        self.assertEqual(collector.access_points(102)[0]["ssid"], "Lab")

    def test_atomic_snapshot_stale_and_capture_mode(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "snapshot.json"
            payload = dict(schema_version=1, capture_mode="802.11_monitor", status="running",
                           updated_at=now.isoformat())
            publish(path, payload)
            self.assertFalse(read_snapshot(path, now)["stale"])
            self.assertTrue(read_snapshot(path, now + timedelta(seconds=11))["stale"])
            payload["capture_mode"] = "ethernet_managed"
            publish(path, payload)
            with self.assertRaises(ValueError):
                read_snapshot(path, now)
            self.assertEqual(list(Path(tmp).glob(".live-*")), [])

    def test_predict_only_new_windows_and_no_synthetic_fallback(self):
        collector = LiveWindows("live-test")
        collector.add(self.packet(100.1, True))
        collector.flush_before(101)
        payload = dict(session_id="live-test", interface="en0", updated_at="now",
                       windows=list(collector.windows))
        result_frame = pd.DataFrame([dict(prediction="Anomalous", anomalous_probability=.9,
                                         predicted_attack_type="Deauth_Disassoc")])
        with patch("core.live_monitor.predict_windows", return_value=result_frame) as predict:
            predict.MODEL_VERSION = "fixture"
            result = analyze_snapshot(payload)
            self.assertEqual(len(result["windows"]), 1)
            self.assertFalse(predict.call_args.kwargs["include_shap"])
            self.assertEqual(analyze_snapshot(payload, result), result)
            predict.assert_called_once()
            self.assertEqual(analyze_snapshot(dict(payload, stale=True), result), result)
            predict.assert_called_once()
        with patch("core.live_monitor.predict_windows", side_effect=RuntimeError("missing model")):
            with self.assertRaises(RuntimeError):
                analyze_snapshot(payload)

    def test_ui_waits_for_real_source(self):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=30).run()
        with tempfile.TemporaryDirectory() as tmp, patch("ui.live_monitor.LIVE_DIRECTORY", Path(tmp)):
            app.toggle(key="live_monitor_enabled").set_value(True).run()
        self.assertFalse(app.exception)
        self.assertNotIn("live_traffic_result", app.session_state)
        self.assertTrue(any("Đang chờ bộ thu thập" in x.value for x in app.info))
