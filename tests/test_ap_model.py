import json
from pathlib import Path
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from ai_engine.ap_model import UNKNOWN, classify, load_model
from core.wifi_scanner import WiFiNetwork
from ml_pipeline.train_ap import train
from ui.tab_security_advisor import _build_report

ROOT = Path(__file__).resolve().parents[1]


class APTests(unittest.TestCase):
    def setUp(self):
        patcher = patch("ui.tab_live_scanner._scan_platform", return_value="Windows")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_artifact_and_training(self):
        self.assertEqual(json.loads(json.dumps(train())), load_model())

    def test_features_and_missing_evidence(self):
        ap = dict(authentication="WPA3-Personal", encryption="CCMP/AES",
                  pmf_status="Required", wps_status="Disabled")
        model = load_model()
        first = classify(ap, model)
        self.assertEqual(first["risk"], "Thấp")
        self.assertEqual(first, classify(dict(ap, grade="F", score=0, ssid="ignored"), model))
        self.assertEqual(classify(dict(ap, authentication="Open", encryption="None"), model)["risk"], "Cao")
        self.assertEqual(classify(dict(ap, encryption="Unknown"), model)["risk"], UNKNOWN)
        inferred = classify(dict(ap, evidence={"pmf_status": "inferred"}), model)
        self.assertEqual(inferred["coverage"], 3)
        self.assertIn("Chưa xác minh PMF", inferred["reason"])

    def test_automatic_analysis_and_file_independence(self):
        app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
        self.assertNotIn("wifi_scan_result", app.session_state)
        app.radio(key="live_scanner_mode").set_value("Chạy demo").run()
        app.button[0].click().run()
        scan = app.session_state["wifi_scan_result"]
        self.assertEqual(len(scan["ap_analysis"]["results"]), len(scan["scored_networks"]))
        self.assertTrue(any("Rủi ro AI" in table.value.columns for table in app.dataframe))
        self.assertNotIn("traffic_result", app.session_state)
        sample = (ROOT / "data/samples/sample_valid_traffic.csv").read_bytes()
        app.file_uploader(key="traffic_csv_upload").upload("demo.csv", sample).run()
        app.button(key="traffic_predict_button").click().run()
        traffic = app.session_state["traffic_result"]
        report = _build_report(app.session_state["wifi_scan_result"], traffic, anonymous=True)
        self.assertIn("Rủi ro AI", report)
        self.assertIn(traffic["model_version"], report)
        for ap in scan["scored_networks"]:
            self.assertNotIn(ap["bssid"], report)
            self.assertNotIn(ap["ssid"], report)
        app.selectbox(key="live_scanner_scenario").set_value("missing_data").run()
        self.assertFalse(any("Rủi ro AI" in t.value.columns for t in app.dataframe))
        app.button[0].click().run()
        predictions = app.session_state["wifi_scan_result"]["ap_analysis"]["results"]
        self.assertEqual([p["risk"] for p in predictions], [UNKNOWN])
        self.assertEqual(app.session_state["traffic_result"], traffic)
        self.assertFalse(app.exception)

    def test_live_duplicates_refresh_and_failure(self):
        app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
        app.radio[0].set_value(app.radio[0].options[1]).run()
        aps = [WiFiNetwork("Lab", "02:00:00:00:00:01", "Open", "None", 80, -60),
               WiFiNetwork("Lab", "02:00:00:00:00:02", "WPA2", "AES", 70, -65)]
        with patch("ui.tab_live_scanner.scan_wifi_windows_with_status",
                   side_effect=[(aps, None, "timeout"), (aps[1:], None, None), ([], "error", None)]):
            app.button[0].click().run()
            table = next(t.value for t in app.dataframe if "Rủi ro cấu hình" in t.value.columns)
            self.assertEqual(table["BSSID"].nunique(), 2)
            self.assertEqual(table["Tên WiFi (SSID)"].nunique(), 1)
            self.assertTrue(app.warning)
            app.button[0].click().run()
            self.assertEqual(len(app.session_state["wifi_scan_result"]["ap_analysis"]["results"]), 1)
            app.button[0].click().run()
            self.assertNotIn("wifi_scan_result", app.session_state)
            self.assertFalse(any("Rủi ro cấu hình" in t.value.columns for t in app.dataframe))
            self.assertFalse(app.exception)
