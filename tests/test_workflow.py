"""Offline regression tests for UI transitions, reports and optional storage."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from core.scan_history import recent, record
from ui.tab_model_evaluation import evaluate_sessions
from ui.tab_security_advisor import _build_report
from ui.tab_traffic_analyzer import read_traffic
from ui.report_pdf import render_pdf

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = (ROOT / "data/samples/sample_valid_traffic.csv").read_bytes()


def app():
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=25).run()


class WorkflowTests(unittest.TestCase):
    @patch("ui.tab_live_scanner._live_platform", return_value="macos")
    def test_macos_mode_displays_live_results(self, _platform):
        from core.wifi_scanner import WiFiNetwork

        network = WiFiNetwork(
            ssid="Office", bssid="aa:bb:cc:dd:ee:01", authentication="WPA2-Personal",
            encryption="Unknown", signal_percent=78, rssi_dbm=-61,
            band="5 GHz", channel=44, source="live_corewlan",
        )
        a = app()
        self.assertEqual(a.radio[0].options, ["Mô phỏng (Demo)", "Quét thực tế"])
        a.radio[0].set_value("Quét thực tế").run()
        with patch("ui.tab_live_scanner.scan_wifi_macos_with_status", return_value=([network], None, None)):
            a.button[0].click().run()
        scan = a.session_state["wifi_scan_result"]
        self.assertEqual(scan["scan_mode"], "live_corewlan")
        self.assertEqual(scan["summary"]["total_aps"], 1)
        self.assertEqual(scan["scored_networks"][0]["evidence"]["encryption"], "unknown")
        self.assertFalse(a.exception)

    def test_modes_and_report(self):
        a = app()
        a.button[0].click().run()
        scan = a.session_state["wifi_scan_result"]
        report = _build_report(scan, None, anonymous=True)
        for item in scan["scored_networks"]:
            self.assertNotIn(item["ssid"], report)
            self.assertNotIn(item["bssid"], report)
        a.selectbox(key="live_scanner_scenario").set_value("missing_data").run()
        self.assertNotIn("wifi_scan_result", a.session_state)
        a.button[0].click().run()
        report = _build_report(a.session_state["wifi_scan_result"], None)
        self.assertNotIn("None/100", report)
        self.assertIn("Chưa đủ dữ liệu", report)
        self.assertTrue(render_pdf(report).startswith(b"%PDF"))
        a.radio[0].set_value(a.radio[0].options[1]).run()
        self.assertNotIn("wifi_scan_result", a.session_state)
        self.assertFalse(a.exception)

    @patch("ui.tab_live_scanner._live_platform", return_value="windows")
    def test_auto_waits_after_completion_and_replaces_warning(self, _platform):
        a = app()
        a.radio[0].set_value(a.radio[0].options[1]).run()
        clock = [100.0]

        def scan():
            clock[0] += 7
            warning = "Hết thời gian chờ" if clock[0] == 167 else None
            return [], None, warning

        with patch("ui.tab_live_scanner.monotonic", side_effect=lambda: clock[0]), \
                patch("ui.tab_live_scanner.scan_wifi_windows_with_status", side_effect=scan) as scanner:
            a.checkbox(key="wifi_auto_scan").check().run()
            self.assertEqual(a.session_state["wifi_next_refresh"], 160)
            clock[0] = 159.99
            a.run()
            scanner.assert_not_called()
            clock[0] = 160
            a.run()
            self.assertEqual(a.session_state["wifi_next_refresh"], 227)
            self.assertTrue(any("Hết thời gian" in w.value for w in a.warning))
            clock[0] = 226.99
            a.run()
            self.assertEqual(scanner.call_count, 1)
            clock[0] = 227
            a.run()
            self.assertEqual(scanner.call_count, 2)
            self.assertFalse(a.warning)
            self.assertTrue(any("Windows đã xác nhận" in m.value for m in a.success))
            self.assertIsNone(a.session_state["wifi_scan_result"]["refresh_warning"])
            self.assertFalse(a.exception)

    @patch("ui.tab_live_scanner._live_platform", return_value="windows")
    def test_manual_resets_timer_and_disable_cancels(self, _platform):
        a = app()
        a.radio[0].set_value(a.radio[0].options[1]).run()
        with patch("ui.tab_live_scanner.monotonic", return_value=10) as clock, \
                patch("ui.tab_live_scanner.scan_wifi_windows_with_status",
                      return_value=([], "Lỗi thử nghiệm", None)) as scanner:
            a.checkbox(key="wifi_auto_scan").check().run()
            clock.return_value = 63
            a.button[0].click().run()
            self.assertEqual(a.session_state["wifi_next_refresh"], 123)
            clock.return_value = 70
            a.run()
            scanner.assert_called_once()
            a.checkbox(key="wifi_auto_scan").uncheck().run()
            self.assertNotIn("wifi_next_refresh", a.session_state)
            clock.return_value = 200
            a.run()
            scanner.assert_called_once()
            a.checkbox(key="wifi_auto_scan").check().run()
            self.assertEqual(a.session_state["wifi_next_refresh"], 260)
            self.assertFalse(a.exception)

    @patch("ui.tab_live_scanner._live_platform", return_value="windows")
    def test_failed_refresh(self, _platform):
        a = app()
        a.radio[0].set_value(a.radio[0].options[1]).run()
        with patch("ui.tab_live_scanner.scan_wifi_windows_with_status",
                   side_effect=[([], None, None), ([], "Lỗi thử nghiệm", None)]):
            a.button[0].click().run()
            self.assertIn("wifi_scan_result", a.session_state)
            a.button[0].click().run()
            self.assertNotIn("wifi_scan_result", a.session_state)
            self.assertTrue(a.error)
            self.assertFalse(a.exception)

    def test_replace_csv(self):
        a = app()
        a.file_uploader[0].upload("sample.csv", SAMPLE).run()
        a.button(key="traffic_predict_button").click().run()
        self.assertEqual(len(a.session_state["traffic_result"]["windows"]), 12)
        a.file_uploader[0].clear().upload("new.csv", SAMPLE).run()
        self.assertNotIn("traffic_result", a.session_state)
        a.button(key="traffic_predict_button").click().run()
        self.assertEqual(a.session_state["traffic_result"]["source"], "new.csv")
        a.file_uploader[0].clear().upload("bad.csv", b"foo,bar\n1,2").run()
        self.assertTrue(a.error)
        self.assertNotIn("traffic_result", a.session_state)
        self.assertFalse(a.exception)

    def test_external_candidate_is_explicit_and_clears_old_result(self):
        a = app()
        a.file_uploader[0].upload("sample.csv", SAMPLE).run()
        a.button(key="traffic_predict_button").click().run()
        self.assertEqual(a.session_state["traffic_result"]["model_version"],
                         "random_forest-awid3full-win1s-v2.0")
        a.checkbox(key="traffic_external_candidate").check().run()
        self.assertNotIn("traffic_result", a.session_state)
        a.button(key="traffic_predict_button").click().run()
        self.assertEqual(a.session_state["traffic_result"]["model_version"],
                         "random_forest-external-candidate-v1")
        self.assertFalse(a.exception)

    def test_invalid_ratio(self):
        frame, _ = read_traffic("sample.csv", SAMPLE)
        frame.loc[0, "deauth_ratio"] = 2.0
        with self.assertRaises(ValueError):
            read_traffic("bad.csv", frame.to_csv(index=False).encode())

    def test_capture_upload(self):
        from scapy.layers.l2 import Ether, ARP
        from scapy.utils import wrpcap, wrpcapng
        with tempfile.TemporaryDirectory() as tmp:
            for ext, writer in [("pcap", wrpcap), ("pcapng", wrpcapng)]:
                path = Path(tmp) / ("fixture." + ext)
                writer(str(path), [Ether(dst="ff:ff:ff:ff:ff:ff", src="02:00:00:00:00:01") / ARP()])
                frame, mode = read_traffic(path.name, path.read_bytes())
                self.assertEqual(len(frame), 1)
                self.assertEqual(mode, "ethernet_managed")
                a = app()
                a.file_uploader[0].upload(path.name, path.read_bytes()).run()
                a.button(key="traffic_predict_button").click().run()
                payload = a.session_state["traffic_result"]
                self.assertIn("chỉ để tham khảo", _build_report(None, payload))
                self.assertEqual(payload["capture_mode"], mode)
                self.assertFalse(a.exception)

    def test_history_isolation(self):
        a = app()
        a.button[0].click().run()
        scan = a.session_state["wifi_scan_result"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.db"
            self.assertFalse(record(scan, path))
            ap = scan["scored_networks"][0]
            ap["encryption"] = "changed"
            self.assertEqual(len(record(scan, path)), 1)
            self.assertEqual(len(recent(scan["scan_mode"], path)), 2)
            self.assertNotIn(ap["bssid"].encode(), path.read_bytes())
            self.assertNotIn(ap["ssid"].encode(), path.read_bytes())
            self.assertFalse(record(dict(scan, scan_mode="other"), path))

    def test_history_and_evaluation_ui(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "local.db"
            with patch("core.scan_history.record", side_effect=lambda scan, **kw: record(scan, path, **kw)), \
                    patch("core.scan_history.recent", side_effect=lambda source: recent(source, path)):
                a = app()
                a.button[0].click().run()
                self.assertFalse(path.exists())
                next(c for c in a.checkbox if c.label.startswith("Lưu lịch sử")).check().run()
                a.button[0].click().run()
                self.assertEqual(len(recent("simulation:mixed_campus", path)), 1)
                next(c for c in a.checkbox if c.label.startswith("Đối chiếu")).check().run()
                self.assertFalse(a.exception)
                self.assertTrue(any("Bỏ sót" in table.value.columns for table in a.dataframe))
                for message in a.error:
                    self.assertIn("Evil Twin", message.value)
                self.assertEqual(len(recent("simulation:mixed_campus", path)), 1)

    def test_session_metrics(self):
        counts, comparison = evaluate_sessions()
        self.assertEqual(counts.to_numpy().sum(), 1232)
        self.assertEqual(counts["Bỏ sót"].sum(), comparison.iloc[0]["Bỏ sót"])
