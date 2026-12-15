import unittest

from ai_engine.public_profiles import SOURCES, frequencies, profiles


class PublicDataTests(unittest.TestCase):
    def test_aggregate_only(self):
        rows = profiles()
        self.assertEqual(len(rows), 22)
        self.assertEqual([sum(r[c] for r in rows) for c in SOURCES], [13818, 17197, 373])
        self.assertEqual(sum(r["wigle_observations"] for r in rows), 810)
        self.assertEqual(set(rows[0]), {"authentication", "encryption", "pmf_status",
                                       "wps_status", "wigle_observations", *SOURCES})
        self.assertTrue(all(r["pmf_status"] == "Unknown" and
                            r["wps_status"] in ("Unknown", "Enabled") for r in rows))

    def test_frequency_not_risk(self):
        ap = dict(authentication="WPA2-Personal", encryption="CCMP/AES")
        rows = frequencies(ap)
        self.assertEqual([r["Cùng xác thực và mã hóa"] for r in rows], [2766, 2864, 192])
        self.assertEqual(frequencies(dict(ap, authentication="WPA3-Personal")), [])
        self.assertEqual(frequencies(dict(ap, wps_status="Unknown")), rows)
