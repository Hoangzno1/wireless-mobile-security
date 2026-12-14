"""Kiểm thử ngoại tuyến, không sử dụng card mạng."""
import unittest
from dataclasses import replace

from config.security_rules import get_grade_info
from core.security_scorer import evaluate_networks, score_network
from core.wifi_scanner import WiFiNetwork, load_simulated_networks, parse_netsh_output


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.ap = WiFiNetwork("Lab", "02:00:00:00:00:01", "WPA3", "CCMP", 60, -70)
        self.other = replace(self.ap, bssid="02:00:00:00:00:02", signal_percent=90)

    def test_empty(self):
        result = evaluate_networks(parse_netsh_output(""))
        self.assertEqual(result["scored_networks"], [])
        self.assertIsNone(result["summary"]["average_score"])

    def test_parser_and_inference(self):
        raw = "SSID 1 : Lab\nAuthentication : WPA3-Personal\nEncryption : CCMP\nBSSID 1 : " + self.ap.bssid
        ap, = parse_netsh_output(raw)
        item = score_network(ap)
        self.assertEqual(item.pmf_status, "Required")
        self.assertEqual(item.evidence, dict(authentication="observed", encryption="observed",
                                             pmf_status="inferred", wps_status="unknown"))
        explicit = score_network(replace(ap, pmf_status="Disabled"))
        self.assertEqual(explicit.evidence["pmf_status"], "observed")
        self.assertEqual(explicit.pmf_score, 0)

    def test_missing_fields(self):
        for auth, enc in [("Unknown", "Unknown"), ("WPA3", ""), ("", "AES")]:
            with self.subTest(auth=auth, enc=enc):
                unknown = replace(self.other, authentication=auth, encryption=enc)
                item = score_network(unknown)
                self.assertEqual(item.risk_label, "Chưa đủ dữ liệu")
                self.assertIsNone(item.score)
                self.assertEqual(item.grade, "N/A")
                self.assertNotIn("Cấu hình bảo mật tốt", str(item.findings))
                summary = evaluate_networks([self.ap, unknown])["summary"]
                self.assertEqual(summary["average_score"], score_network(self.ap).score)
                self.assertEqual(summary["safe_count"], 1)
                self.assertEqual(summary["unrated_count"], 1)
                self.assertEqual(sum(summary["grade_distribution"].values()), 1)
                self.assertEqual(summary["evil_twin_count"], 0)

    def test_same_ssid(self):
        self.assertFalse(evaluate_networks([self.ap, self.other])["evil_twin_alerts"])

    def test_alert(self):
        weak = replace(self.other, authentication="WPA2")
        result = evaluate_networks([self.ap, weak])
        alert, = result["evil_twin_alerts"]
        self.assertIn("WPA2", alert.reason)
        self.assertIn("xác minh", alert.recommendation)
        self.assertTrue(alert.signal_anomaly)
        suspect = result["scored_networks"][0]
        self.assertEqual((suspect.penalty, suspect.score), (40, 25))

    def test_grade_limits(self):
        for points, expected in [(0,"F"), (29,"F"), (30,"D"), (49,"D"), (50,"C"),
                                 (69,"C"), (70,"B"), (84,"B"), (85,"A"), (100,"A")]:
            self.assertEqual(get_grade_info(points)["grade"], expected)

    def test_scenarios(self):
        for key, count, mean, alerts in [
            ("mixed_campus", 6, 45.5, 1), ("evil_twin_attack", 4, 45.5, 2),
            ("secure_enterprise", 3, 95.7, 0), ("missing_data", 1, None, 0),
        ]:
            with self.subTest(key=key):
                result = evaluate_networks(load_simulated_networks(key))
                summary = result["summary"]
                self.assertEqual(summary["total_aps"], count)
                self.assertEqual(summary["average_score"], mean)
                self.assertEqual(summary["evil_twin_count"], alerts)
                for item in result["scored_networks"]:
                    self.assertEqual(item.source, "simulation")
                    self.assertNotIn("observed", item.evidence.values())
