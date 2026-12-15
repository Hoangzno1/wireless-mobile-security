import struct
import unittest
from unittest.mock import patch

from core.windows_bss import Security, parse_list, parse_security
from core.wifi_scanner import parse_netsh_output, scan_wifi_windows_with_status
from core.security_scorer import score_network


def rsn(bits):
    # Two pairwise cipher suites, one AKM.
    body = bytes.fromhex("0100 000fac04 0200 000fac04 000fac02 0100 000fac02")
    return bytes([48, len(body) + 2]) + body + bytes([bits, 0])


class WindowsBSSTests(unittest.TestCase):
    def test_capabilities(self):
        for bits, status in [(0, "Disabled"), (64, "Unknown"), (128, "Capable"), (192, "Required")]:
            self.assertEqual(parse_security(rsn(bits)).pmf, status)
        self.assertEqual(parse_security(rsn(192)[:-1]), Security())

    def test_advertisement_and_registrar(self):
        advert = bytes.fromhex("dd09 0050f204 104a000110")
        self.assertEqual(parse_security(advert), Security(advertised=True))
        registrar = bytes.fromhex("dd09 0050f204 10410001")
        self.assertEqual(parse_security(advert + registrar + bytes([1])).wps, "Enabled")
        self.assertEqual(parse_security(advert + registrar + bytes([0])).wps, "Unknown")
        self.assertEqual(parse_security(bytes.fromhex("dd09 0050f204 1041000201")), Security())

    def test_relative_offsets_and_bounds(self):
        blob = bytearray(728) + rsn(192)
        struct.pack_into("<II", blob, 0, len(blob), 2)
        struct.pack_into("<II", blob, 360, 720, 99999)
        struct.pack_into("<II", blob, 720, 360, len(rsn(192)))
        blob[408:414] = bytes.fromhex("020000000002")
        self.assertEqual(list(parse_list(blob)), [("02:00:00:00:00:02", Security("Required"))])
        self.assertEqual(list(parse_list(blob[:-1])), [])

    @patch("core.windows_refresh.refresh_wifi_windows", return_value=None)
    @patch("core.wifi_scanner._read_windows_networks")
    @patch("core.windows_bss.read_security")
    def test_same_ssid(self, read, netsh, refresh):
        aps = parse_netsh_output("SSID 1 : Lab\nBSSID 1 : 02:00:00:00:00:01\nBSSID 2 : 02:00:00:00:00:02")
        netsh.return_value = aps, None
        read.return_value = {aps[1].bssid: Security("Capable", "Unknown", True)}, "partial"
        (first, second), error, warning = scan_wifi_windows_with_status()
        self.assertIsNone(error)
        self.assertEqual(warning, "partial")
        self.assertEqual(first.pmf_status, "Unknown")
        scored = score_network(second)
        self.assertTrue(scored.wps_advertised)
        self.assertEqual(scored.evidence["pmf_status"], "observed")
        self.assertEqual(scored.evidence["wps_status"], "unknown")
