"""Malformed or unsupported RSN data must not look like verified WPA2/AES."""

import unittest

from core.pcap_extractor import _parse_rsn_ie_with_warning, parse_rsn_ie


VALID_SAE = bytes.fromhex("0100000fac040100000fac040100000fac08c000")


class RSNValidationTests(unittest.TestCase):
    def test_valid_sae_remains_wpa3(self):
        self.assertEqual(parse_rsn_ie(VALID_SAE),
                         ("WPA3-Personal", "CCMP/AES", "Required"))

    def test_truncated_fields_are_unknown_with_reason(self):
        for data in (b"", VALID_SAE[:8], VALID_SAE[:13], VALID_SAE[:16], VALID_SAE[:-1]):
            with self.subTest(data=data.hex()):
                values, warning = _parse_rsn_ie_with_warning(data)
                self.assertEqual(values, ("Unknown", "Unknown", "Unknown"))
                self.assertTrue(warning)

    def test_unrecognized_suites_are_not_guessed(self):
        unknown_cipher = VALID_SAE.replace(bytes.fromhex("000fac04"),
                                           bytes.fromhex("000facfe"), 1)
        values, warning = _parse_rsn_ie_with_warning(unknown_cipher)
        self.assertEqual(values[1], "Unknown")
        self.assertIn("cipher", warning)

        unknown_akm = VALID_SAE.replace(bytes.fromhex("000fac08"),
                                        bytes.fromhex("000facfe"))
        values, warning = _parse_rsn_ie_with_warning(unknown_akm)
        self.assertEqual(values[0], "Unknown")
        self.assertIn("AKM", warning)

    def test_owe_is_not_identified_as_wpa3_personal(self):
        owe = VALID_SAE.replace(bytes.fromhex("000fac08"),
                                bytes.fromhex("000fac12"))
        values, warning = _parse_rsn_ie_with_warning(owe)
        self.assertEqual(values[0], "Unknown")
        self.assertIn("AKM", warning)

    def test_capture_displays_unknown_and_reason(self):
        from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, RadioTap
        from scapy.utils import wrpcap
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from core.pcap_extractor import inspect_pcap_access_points

        bssid = "02:11:22:33:44:55"
        packet = (RadioTap() / Dot11(type=0, subtype=8,
                  addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
                  / Dot11Beacon(cap="ESS+privacy")
                  / Dot11Elt(ID=0, info=b"test")
                  / Dot11Elt(ID=48, info=VALID_SAE[:13]))
        with TemporaryDirectory() as folder:
            capture = Path(folder) / "invalid.pcap"
            wrpcap(str(capture), [packet])
            aps = inspect_pcap_access_points(capture)
        self.assertEqual(len(aps), 1)
        self.assertEqual(aps[0]["authentication"], "Unknown")
        self.assertEqual(aps[0]["encryption"], "Unknown")
        self.assertEqual(aps[0]["wps_status"], "Unknown")
        self.assertTrue(aps[0]["rsn_warning"])


if __name__ == "__main__":
    unittest.main()
