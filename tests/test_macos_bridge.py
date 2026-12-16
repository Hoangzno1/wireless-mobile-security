import json
import unittest
from pathlib import Path
from unittest.mock import patch
import tempfile
from core.wifi_scanner import parse_macos_airport_json, networks_from_pcap_aps
from core.security_scorer import evaluate_networks
from ai_engine.traffic_summary import summarize_traffic
from ai_engine.behavior import update_history
from core import scan_history


class MacBridgeTests(unittest.TestCase):
    @patch("ui.tab_live_scanner._scan_platform", return_value="Darwin")
    def test_macos_ui(self, _platform):
        from streamlit.testing.v1 import AppTest
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=25).run()
        app.radio(key="live_scanner_mode").set_value("Chạy thực tế").run()
        with patch("ui.tab_live_scanner.scan_wifi_macos_with_status",
                   return_value=([], None, "macOS che định danh")) as scan:
            app.button[0].click().run()
            scan.assert_called_once()
            self.assertEqual(app.session_state["wifi_scan_result"]["scan_mode"], "live_macos")
            self.assertEqual(app.session_state["wifi_scan_result"]["scan_status"], "confirmed")
            self.assertIsNone(app.session_state["wifi_scan_result"]["refresh_warning"])
            self.assertTrue(any("che định danh" in w.value for w in app.warning))
            self.assertFalse(app.exception)

    def test_reordered_private_aps_are_not_tracked(self):
        from ai_engine.advisor_report import identity
        def snapshot(auths, stamp):
            aps = networks_from_pcap_aps([
                dict(ssid="<redacted>", bssid=f"02:ca:fe:00:00:{i:02x}",
                     authentication=auth, encryption="CCMP/AES")
                for i, auth in enumerate(auths)], source="live_macos")
            result = evaluate_networks(aps)
            return dict(scan_mode="live_macos", scanned_at=stamp, summary=result["summary"],
                        scored_networks=[x.to_dict() for x in result["scored_networks"]],
                        scan_status="confirmed", privacy_warning="Che định danh")
        a = snapshot(["WPA2-Personal", "Open"], "2026-01-01 00:00:00")
        b = snapshot(["Open", "WPA2-Personal"], "2026-01-01 00:01:00")
        state = {}
        update_history(a, state)
        result = update_history(b, state)
        self.assertTrue(all(not x["changes"] and not x["has_current_pair"] for x in result["results"]))
        self.assertTrue(all(identity(ap) is None for ap in b["scored_networks"]))
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.sqlite3"
            scan_history.record(a, db)
            self.assertEqual(scan_history.record(b, db), [])
            _, keys = scan_history.prior_observations(b, db)
            self.assertEqual(keys, [None, None])

    def test_privacy_warning_does_not_invalidate_real_bssid(self):
        networks = networks_from_pcap_aps([dict(ssid="Lab", bssid="02:00:00:00:00:01",
            authentication="WPA2-Personal", encryption="CCMP/AES")], source="live_macos")
        aps = [x.to_dict() for x in evaluate_networks(networks)["scored_networks"]]
        scan = dict(scan_mode="live_macos", scored_networks=aps, scan_status="confirmed",
                    privacy_warning="Một SSID bị che", scanned_at="2026-01-01 00:00:00")
        state = {}
        update_history(scan, state)
        scan["scanned_at"] = "2026-01-01 00:01:00"
        self.assertTrue(update_history(scan, state)["results"][0]["has_current_pair"])

    def test_pcap_survives_rerun_but_not_mode_switch(self):
        from streamlit.testing.v1 import AppTest
        from datetime import datetime
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=25).run()
        result = evaluate_networks([])
        app.session_state["wifi_scan_result"] = dict(
            scan_mode="pcap_beacon", capture_source="fixture.pcap", scored_networks=[],
            evil_twin_alerts=[], summary=result["summary"], scanned_at=datetime.now().isoformat())
        app.run()
        self.assertIn("wifi_scan_result", app.session_state)
        mode = app.radio(key="live_scanner_mode")
        mode.set_value(next(value for value in mode.options if value != mode.value)).run()
        self.assertNotIn("wifi_scan_result", app.session_state)
        self.assertFalse(app.exception)

    def test_redacted_networks(self):
        entry = {"_name": "<redacted>", "spairport_security_mode": "spairport_security_mode_wpa2_personal",
                 "spairport_network_channel": "36 (5GHz)", "spairport_signal_noise": "-60 dBm / -90 dBm"}
        raw = json.dumps({"SPAirPortDataType": [{"spairport_airport_interfaces": [{
            "spairport_airport_other_local_wireless_networks": [entry, entry]}]}]})
        networks, redacted = parse_macos_airport_json(raw)
        self.assertTrue(redacted)
        self.assertEqual(networks[0].signal_percent, 80)
        self.assertEqual(networks[0].band, "5 GHz")
        self.assertFalse(evaluate_networks(networks)["evil_twin_alerts"])

    def test_pcap_bridge(self):
        networks = networks_from_pcap_aps([dict(ssid="Lab", bssid="02:00:00:00:00:01",
            authentication="WPA2-Personal", encryption="CCMP/AES", pmf_status="Required",
            wps_status="Disabled", channel=6, rssi_dbm=-65)])
        scored = evaluate_networks(networks)["scored_networks"][0]
        self.assertEqual(scored.pmf_status, "Required")
        self.assertEqual(scored.evidence["pmf_status"], "observed")

    def test_burst_boundaries(self):
        windows = [dict(session_id=s, window_start=f"2026-01-01T00:00:{t:02d}Z", prediction=p)
                   for s, t, p in [("a", 0, "Anomalous"), ("a", 2, "Normal"),
                                   ("a", 5, "Anomalous"), ("a", 11, "Anomalous"),
                                   ("b", 5, "Anomalous")]]
        sessions, bursts = summarize_traffic(windows)
        self.assertEqual([x["alert_windows"] for x in bursts], [2, 1, 1])
        self.assertEqual(bursts[0]["duration_seconds"], 6)
        self.assertEqual(sessions[0]["windows"], 4)
        self.assertEqual(windows[1]["prediction"], "Normal")
        self.assertEqual(summarize_traffic([]), ([], []))
