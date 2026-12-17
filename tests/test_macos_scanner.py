"""CoreWLAN adapter tests without depending on a location permission or radio."""

import sys
import types
import unittest
from unittest.mock import patch

import core.pcap_extractor  # Load Scapy before mocking sys.platform.
from core.macos_scanner import _scan_native_with_status, scan_wifi_macos_with_status


class Channel:
    def channelBand(self):
        return 2

    def channelNumber(self):
        return 44


class Network:
    def __init__(self, bssid, signal=-62, ies=None):
        self._bssid = bssid
        self._signal = signal
        self._ies = ies

    def bssid(self):
        return self._bssid

    def ssid(self):
        return "Office" if self._bssid else None

    def rssiValue(self):
        return self._signal

    def wlanChannel(self):
        return Channel()

    def supportsSecurity_(self, value):
        return value == 4

    def informationElementData(self):
        return self._ies


class Interface:
    def __init__(self, networks):
        self.networks = networks

    def powerOn(self):
        return True

    def scanForNetworksWithName_error_(self, name, error):
        return self.networks, None


def corewlan(networks):
    client = types.SimpleNamespace(interfaces=lambda: [Interface(networks)])
    return types.SimpleNamespace(
        CWWiFiClient=types.SimpleNamespace(sharedWiFiClient=lambda: client),
        kCWChannelBand2GHz=1, kCWChannelBand5GHz=2, kCWChannelBand6GHz=3,
        kCWSecurityWPA2Personal=4,
    )


class MacOSScannerTests(unittest.TestCase):
    def test_native_helper_result_is_normalized(self):
        result = {"networks": [
            {"ssid": "Office", "bssid": "aa:bb:cc:dd:ee:01", "rssi": -55,
             "band": 2, "channel": 44, "security": [4], "ies": ""},
            {"ssid": "Office", "bssid": "aa:bb:cc:dd:ee:01", "rssi": -65,
             "band": 2, "channel": 44, "security": [4], "ies": ""},
        ]}
        with patch("core.macos_scanner._scan_app_bundle", return_value=(result, None)):
            aps, error, warning = _scan_native_with_status()
        self.assertIsNone(error)
        self.assertIsNone(warning)
        self.assertEqual(len(aps), 1)
        self.assertEqual(aps[0].rssi_dbm, -55)
        self.assertEqual(aps[0].authentication, "WPA2-Personal")
        self.assertEqual(aps[0].encryption, "Unknown")

    def test_permission_redaction_is_error(self):
        with patch("core.macos_scanner._scan_native_with_status", return_value=(None, None, None)), \
             patch("core.macos_scanner.sys.platform", "darwin"), \
             patch.dict(sys.modules, {"CoreWLAN": corewlan([Network(None)])}):
            aps, error, warning = scan_wifi_macos_with_status()
        self.assertEqual(aps, [])
        self.assertIn("Location Services", error)
        self.assertIsNone(warning)

    def test_multiple_bssids_and_unknown_cipher(self):
        networks = [Network("aa:bb:cc:dd:ee:01", -70), Network("aa:bb:cc:dd:ee:01", -55),
                    Network("aa:bb:cc:dd:ee:02", -65)]
        with patch("core.macos_scanner._scan_native_with_status", return_value=(None, None, None)), \
             patch("core.macos_scanner.sys.platform", "darwin"), \
             patch.dict(sys.modules, {"CoreWLAN": corewlan(networks)}):
            aps, error, warning = scan_wifi_macos_with_status()
        self.assertIsNone(error)
        self.assertIsNone(warning)
        self.assertEqual(len(aps), 2)
        self.assertEqual(aps[0].rssi_dbm, -55)
        self.assertEqual(aps[0].authentication, "WPA2-Personal")
        self.assertEqual(aps[0].encryption, "Unknown")
        self.assertEqual(aps[0].band, "5 GHz")
        self.assertEqual(aps[0].source, "live_corewlan")

    def test_rsn_information_elements_supply_cipher_and_pmf(self):
        body = bytes.fromhex("0100 000fac04 0100 000fac04 0100 000fac02 c000")
        ies = bytes([48, len(body)]) + body
        with patch("core.macos_scanner._scan_native_with_status", return_value=(None, None, None)), \
             patch("core.macos_scanner.sys.platform", "darwin"), \
             patch.dict(sys.modules, {"CoreWLAN": corewlan([Network("aa:bb:cc:dd:ee:03", ies=ies)])}):
            aps, error, warning = scan_wifi_macos_with_status()
        self.assertIsNone(error)
        self.assertIsNone(warning)
        self.assertEqual(aps[0].encryption, "CCMP/AES")
        self.assertEqual(aps[0].pmf_status, "Required")


if __name__ == "__main__":
    unittest.main()
