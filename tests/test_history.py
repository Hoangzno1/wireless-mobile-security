import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from core import scan_history as history
from ui.history import comparison_table, history_table


def sample(stamp, ids, auth="WPA3", source="live_netsh"):
    aps = [{"bssid": f"02:00:00:00:00:{i:02x}", "authentication": auth,
            "encryption": "AES", "pmf_status": "Unknown", "wps_status": "Unknown"}
           for i in ids]
    return {"scan_mode": source, "scanned_at": f"2026-12-15 13:00:{stamp:02d}",
            "summary": {"total_aps": len(aps), "high_risk_count": 0}, "scored_networks": aps}


class HistoryTests(unittest.TestCase):
    def setUp(self):
        patcher = patch("ui.tab_live_scanner._scan_platform", return_value="Windows")
        patcher.start()
        self.addCleanup(patcher.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "history.sqlite3"
        history.record(sample(1, range(25)), self.path)
        history.record(sample(2, range(7, 31)), self.path)
        history.record(sample(3, range(12, 39)), self.path)
        history.record(sample(4, [1], source="simulation:mixed_campus"), self.path)

    def test_totals_and_comparison(self):
        rows = history.recent("live_netsh", self.path)
        table = history_table(rows)
        self.assertEqual(list(table["AP mới"]), ["8", "6", "—"])
        self.assertEqual(list(table["Không còn thấy"]), ["5", "7", "—"])
        self.assertEqual(list(table["Đổi cấu hình"]), ["0", "0", "—"])
        self.assertEqual(list(table["Chênh lệch"]), ["+3", "-1", "—"])
        self.assertEqual(len(history.compare(rows[2], rows[0]).added), 14)

    def test_same_total_and_weaker(self):
        history.record(sample(4, range(13, 40), "WPA2"), self.path)
        history.record(sample(5, range(13, 40), "Unknown"), self.path)
        last, middle, earlier = history.recent("live_netsh", self.path)[:3]
        diff = history.compare(earlier, middle)
        self.assertEqual((len(diff.added), len(diff.missing), len(diff.weaker)), (1, 1, 26))
        self.assertFalse(history.compare(middle, last).weaker)

    def test_names_and_details(self):
        first = sample(5, [1, 2, 3])
        second = sample(6, [2, 3, 4, 5])
        for scan in (first, second):
            for ap in scan["scored_networks"]:
                ap["ssid"] = "WiFi lớp học"
        second["scored_networks"][0]["authentication"] = "WPA2"
        second["scored_networks"][2].update(authentication="Open", encryption="None")
        second["scored_networks"][3]["ssid"] = "<Hidden SSID>"
        for scan in (first, second):
            history.record(scan, self.path, store_ssid=True)
        rows = history.recent("live_netsh", self.path)
        end, start = rows[:2]
        table = comparison_table(rows, start, end, history.compare(start, end))
        self.assertEqual(list(table), ["Tên WiFi (SSID)", "Trạng thái", "Chi tiết", "Hạ cấp"])
        self.assertEqual(list(table["Tên WiFi (SSID)"]).count("WiFi lớp học"), 3)
        self.assertIn("SSID ẩn", table["Tên WiFi (SSID)"].values)
        self.assertIn("Open · Không mã hóa", table["Chi tiết"].values)
        self.assertIn("Trước đó: WPA3 · AES", table["Chi tiết"].values)
        self.assertEqual(list(table["Hạ cấp"]), ["Không", "Không", "Không", "Có"])
        self.assertNotIn(first["scored_networks"][0]["bssid"].encode(), self.path.read_bytes())

    def test_old_rows_use_only_unambiguous_names(self):
        rows = history.recent("live_netsh", self.path)
        end, start = rows[:2]
        diff = history.compare(start, end)
        table = comparison_table(rows, start, end, diff)
        self.assertTrue(table["Tên WiFi (SSID)"].eq("Chưa lưu SSID").all())
        for name in ("Lab", "Lab 2"):
            scan = sample(5, [38])
            scan["scored_networks"][0]["ssid"] = name
            history.record(scan, self.path, store_ssid=True)
            rows = history.recent("live_netsh", self.path)
            table = comparison_table(rows, start, end, diff)
            self.assertEqual("Lab (tên từ lần khác)" in table["Tên WiFi (SSID)"].values, name == "Lab")

    def test_view_compare_and_clear_only_selected_source(self):
        read, clear = history.recent, history.clear
        with patch.object(history, "recent", side_effect=lambda source: read(source, self.path)), \
                patch.object(history, "clear", side_effect=lambda source, i: clear(source, i, self.path)):
            app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"),
                                    default_timeout=25).run()
            app.radio[0].set_value(app.radio[0].options[1]).run()
            self.assertFalse(app.exception)
            self.assertTrue(app.button(key="delete_live_netsh").disabled)
            app.selectbox(key="start_live_netsh_3").set_value(1).run()
            self.assertTrue(any("14 AP mới" in m.value for m in app.markdown))
            app.checkbox(key="clear_live_netsh_3").check().run()
            app.button(key="delete_live_netsh").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(len(read("live_netsh", self.path)), 0)
            self.assertEqual(len(read("simulation:mixed_campus", self.path)), 1)
