import tempfile
import unittest
from pathlib import Path

from ai_engine.ap_model import classify, load_model
from ai_engine.ap_advice import risk_notes, describe
from ai_engine.behavior import analyze, update_history
from core.scan_history import record, prior_observations


def ap(signal=64, address="02:00:00:00:00:01", **kwargs):
    row = dict(ssid="Test", bssid=address, authentication="WPA2-Personal", encryption="CCMP/AES",
               pmf_status="Unknown", wps_status="Unknown", signal_percent=signal, channel=6, band="2.4 GHz")
    row.update(kwargs)
    return row


def scan(*aps):
    return {"scan_mode": "live_netsh", "scored_networks": list(aps),
            "summary": {"total_aps": len(aps), "high_risk_count": 0}, "scanned_at": "2026-12-15"}


class BehaviorTests(unittest.TestCase):
    def test_missing_and_known_risks(self):
        model = load_model()
        self.assertEqual(classify(ap(), model)["risk"], "Chưa đủ dữ liệu")
        self.assertEqual(classify(ap(authentication="Open", encryption="None"), model)["risk"], "Cao")
        self.assertEqual(classify(ap(pmf_status="Required", wps_status="Disabled"), model)["risk"], "Thấp")
        self.assertTrue(all(n["basis"] == "Cần xác minh" for n in risk_notes(ap())))
        notes = risk_notes(ap(pmf_status="Required", wps_status="Disabled"))
        self.assertFalse(any("WPS" in n["name"] or "ngắt kết nối" in n["name"] for n in notes))

    def test_session_keys_and_stale_scan(self):
        state = {}
        update_history(scan(ap(50), ap(90, "02:00:00:00:00:02")), state)
        stale = dict(scan(ap(99)), refresh_warning="timeout")
        self.assertEqual(update_history(stale, state)["results"][0]["status"], "Chưa xác nhận quét")
        row = update_history(scan(ap(55)), state)["results"][0]
        self.assertEqual((row["seen"], row["valid"], row["delta"]), (1, 1, 5))
        other = dict(scan(ap()), scan_mode="simulation:demo")
        self.assertEqual(update_history(other, state)["results"][0]["valid"], 0)

    def test_history_dataset_without_identifiers(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.sqlite3"
            record(scan(ap(45)), path)
            current = scan(ap(70, channel=11, encryption="TKIP"))
            record(current, path)
            prior, keys = prior_observations(current, path)
            self.assertEqual(len(prior), 1)
            self.assertNotIn("ssid", prior[0][keys[0]])
            self.assertNotIn("bssid", prior[0][keys[0]])
            row = analyze(prior, keys, current["scored_networks"])["results"][0]
            self.assertEqual(row["delta"], 25)
            self.assertEqual(row["channel"], "6 → 11")
            self.assertEqual(len(row["changes"]), 1)
            self.assertNotIn("Test", describe(ap(), classify(ap(), load_model()), row))

    def test_old_snapshot_and_no_training_on_current(self):
        past = [{"x": ap(50 + i % 4)} for i in range(21)]
        old = ap()
        old.pop("signal_percent")
        data = analyze([{"x": old}] + past, ["x"], [ap(95)])
        self.assertEqual(data["training_pairs"], 20)
        detail = data["results"][0]
        self.assertEqual(detail["seen"], 22)
        self.assertEqual(detail["pairs"], 20)
        self.assertIn(detail["status"], ("Cần đối chiếu", "Chưa thấy bất thường"))
        self.assertEqual(analyze(past[:-1], ["x"], [ap()])["results"][0]["status"], "Chưa đủ lịch sử")
