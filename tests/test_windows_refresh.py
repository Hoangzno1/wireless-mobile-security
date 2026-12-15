"""Offline checks for the Windows refresh and the multi-BSSID case."""
import ctypes as ct
import unittest
from unittest.mock import patch

from core.windows_refresh import ACM, SCAN_COMPLETE, SCAN_FAIL, _Notification, _request_scans
from core.wifi_scanner import parse_netsh_output, scan_wifi_windows, scan_wifi_windows_with_status


class RefreshTests(unittest.TestCase):
    adapter = bytes(range(16))
    other = bytes(reversed(range(16)))

    @staticmethod
    def send(notify, key, code, source=ACM):
        data = _Notification()
        data.guid[:] = key
        data.source = source
        data.code = code
        notify(ct.pointer(data), None)

    def test_complete(self):
        def request(key, notify):
            self.send(notify, key, SCAN_COMPLETE)
            return 0

        self.assertIsNone(_request_scans([self.adapter, self.other], request, timeout=0))

    def test_unrelated_notification_does_not_confirm(self):
        def request(key, notify):
            self.send(notify, self.other, SCAN_COMPLETE)
            self.send(notify, key, SCAN_COMPLETE, source=0)
            return 0

        self.assertIn("Hết thời gian", _request_scans([self.adapter], request, timeout=0))

    def test_delayed_windows_confirmation(self):
        def request(key, notify):
            def delayed_wait(remaining):
                if remaining < 6.28:
                    return False
                self.send(notify, key, SCAN_COMPLETE)
                return True
            event.wait.side_effect = delayed_wait
            return 0

        with patch("core.windows_refresh.Event") as factory:
            event = factory.return_value
            self.assertIn("Hết thời gian", _request_scans([self.adapter], request, timeout=4))
            self.assertIsNone(_request_scans([self.adapter], request))

    def test_partial_failure(self):
        def request(key, notify):
            self.send(notify, key, SCAN_COMPLETE if key == self.adapter else SCAN_FAIL)
            return 0

        self.assertIn("thất bại", _request_scans([self.adapter, self.other], request, timeout=0))

    def test_access_denied_and_missing_adapter(self):
        self.assertIn("quyền", _request_scans([self.adapter], lambda *_: 5, timeout=0))
        self.assertIn("không tìm thấy", _request_scans([], lambda *_: 0))

    def test_multiple_bssids_preserved(self):
        raw = "SSID 4 : Phong 40\nAuthentication : WPA2-Personal\nEncryption : CCMP\n"
        for i, (signal, channel) in enumerate([(70, 120), (68, 120), (100, 3), (82, 3)], 1):
            raw += (f"    BSSID {i} : 02:00:00:00:00:{i:02x}\n"
                    f"         Signal : {signal}%\n         Channel : {channel}\n")
        raw += "SSID 5 : Lab\nBSSID 1 : 02:00:00:00:01:01\n"
        aps = [ap for ap in parse_netsh_output(raw) if ap.ssid == "Phong 40"]
        self.assertEqual(len({ap.bssid for ap in aps}), 4)
        self.assertEqual([ap.signal_percent for ap in aps], [70, 68, 100, 82])
        self.assertEqual([ap.channel for ap in aps], [120, 120, 3, 3])

    def test_refresh_before_read_and_fallback(self):
        calls = []

        def refresh():
            calls.append("refresh")
            return "timeout"

        def read(timeout):
            calls.append("read")
            return [], None

        with patch("core.windows_refresh.refresh_wifi_windows", refresh), \
                patch("core.wifi_scanner._read_windows_networks", read):
            self.assertEqual(scan_wifi_windows_with_status(), ([], None, "timeout"))
            with self.assertWarns(RuntimeWarning):
                self.assertEqual(scan_wifi_windows(), ([], None))
        self.assertEqual(calls, ["refresh", "read"] * 2)
