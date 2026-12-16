import json
import unittest
from io import BytesIO
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from ai_engine.feature_schema import FEATURE_COLUMNS
from ai_engine.temporal import FEATURES, MODEL_PATH, predict_temporal, temporal_features
from ml_pipeline.temporal_review import REPORT
from ml_pipeline.train_model import DEFAULT_HELDOUT_SAMPLE_PATH
from ml_pipeline.wpa3_eval import sha
from ui.tab_traffic_analyzer import read_traffic


def sample():
    frame = pd.DataFrame(0.0, columns=FEATURE_COLUMNS, index=range(7))
    frame["session_id"] = "example"
    frame["window_start"] = pd.date_range("2026-01-01", periods=7, freq="s", tz="UTC")
    frame["packet_rate"] = 100
    frame.loc[0, "deauth_ratio"] = 0.03
    frame.loc[[1, 3, 5], "eapol_ratio"] = 0.02
    return frame


class TemporalTests(unittest.TestCase):
    def test_rolling_features_and_expiry(self):
        x, history = temporal_features(sample())
        self.assertEqual(list(x), FEATURES)
        self.assertEqual(history.tolist(), [1, 2, 3, 4, 5, 5, 5])
        self.assertEqual(x.eapol_active_s.tolist(), [0, 1, 1, 2, 2, 3, 2])
        self.assertEqual(x.eapol_after_deauth.tolist(), [0, 1, 0, 1, 0, 0, 0])
        self.assertEqual(x.deauth_count_mean_5s.iloc[4], 0.6)
        self.assertEqual(x.deauth_count_mean_5s.iloc[5], 0)

    def test_no_future_labels_or_absolute_time_in_features(self):
        frame = sample()
        before, _ = temporal_features(frame)
        frame["session_id"] = "renamed"
        frame["window_start"] += pd.Timedelta(days=14)
        frame["label"] = "Normal"
        frame["eapol_count"] = 999
        frame.loc[6, "packet_rate"] = 8000
        after, _ = temporal_features(frame)
        pd.testing.assert_frame_equal(before.iloc[:6], after.iloc[:6])
        self.assertNotEqual(before.packet_rate.iloc[6], after.packet_rate.iloc[6])

    def test_gaps_sessions_and_unsorted_rows(self):
        frame = sample().iloc[[3, 1, 0, 4, 5, 6]].copy()
        frame.loc[5:, "session_id"] = "other"
        x, history = temporal_features(frame)
        self.assertEqual(history.tolist(), [1, 2, 1, 2, 1, 2])
        self.assertEqual(x.deauth_active_s.tolist(), [0, 1, 1, 0, 0, 0])
        self.assertEqual(x.eapol_active_s.tolist(), [1, 1, 0, 1, 1, 1])

    def test_reject_ambiguous_input(self):
        for value in ("bad", "2026-01-01T07:00:00+07:00", "2026-01-01T00:00:00.5Z"):
            frame = sample()
            frame["window_start"] = frame.window_start.astype(str)
            frame.loc[1, "window_start"] = value
            with self.assertRaises(ValueError):
                temporal_features(frame)
        frame = sample()
        frame.attrs["capture_mode"] = "ethernet_managed"
        with self.assertRaises(ValueError):
            predict_temporal(frame)

    def test_frozen_model_and_metrics(self):
        audit = json.loads((REPORT / "audit.json").read_text(encoding="utf-8"))
        self.assertEqual(sha(MODEL_PATH), audit["models"][MODEL_PATH.name])
        self.assertLessEqual(audit["cv"]["far"], audit["max_far"])
        result = predict_temporal(sample())
        np.testing.assert_array_equal(result.prediction.eq("Anomalous"), result.score >= audit["threshold"])
        for split, path in [("internal", DEFAULT_HELDOUT_SAMPLE_PATH),
                            ("wpa3", REPORT / "wpa3_windows.csv")]:
            frame, _ = read_traffic("input.csv", path.read_bytes())
            saved = pd.read_csv(REPORT / "scores.csv")
            saved = saved[(saved.split == split) & (saved.group == "All")].set_index("model")
            pred = predict_temporal(frame)
            actual = frame.label.eq("Anomalous")
            flag = pred.prediction.eq("Anomalous")
            self.assertEqual(int((actual & ~flag).sum()), saved.loc["RF5s", "fn"])
            self.assertEqual(int((~actual & flag).sum()), saved.loc["RF5s", "fp"])

    def test_monitor_coverage_stays_outside_model(self):
        from scapy.layers.dot11 import Dot11, Dot11Auth, RadioTap
        from scapy.utils import PcapWriter

        buf = BytesIO()
        writer = PcapWriter(buf, linktype=127, sync=True)
        writer.write(RadioTap() / Dot11(type=0, subtype=11) / Dot11Auth(status=1))
        writer.write(RadioTap() / Dot11(type=0, subtype=11) / Dot11Auth(status=0))
        raw = buf.getvalue()
        writer.close()
        frame, mode = read_traffic("sample.pcap", raw)
        self.assertEqual(mode, "802.11_monitor")
        fields = frame.attrs["capture_coverage"]
        self.assertEqual((fields["frames"], fields["auth_frames"], fields["auth_nonzero"]), (2, 2, 1))
        self.assertTrue(set(fields).isdisjoint(FEATURES))

    def test_streamlit_comparison_does_not_change_primary(self):
        app = Path(__file__).resolve().parents[1] / "app.py"
        page = AppTest.from_file(str(app), default_timeout=60).run()
        page.checkbox(key="traffic_demo").check().run()
        page.button(key="traffic_predict_button").click().run()
        original = page.session_state["traffic_result"]["windows"].copy()
        page.checkbox(key="compare_temporal").check().run()
        self.assertFalse(page.exception)
        self.assertTrue(page.checkbox(key="temporal_diff").value)
        self.assertEqual(original, page.session_state["traffic_result"]["windows"])
        page.selectbox(key="temporal_split").set_value("wpa3").run()
        self.assertTrue(any("Bốn phiên mới" in w.value for w in page.warning))
        self.assertFalse(page.exception)

    def test_compare_labeled_upload(self):
        page = AppTest.from_string(
            "from ui.tab_model_evaluation import _external_check\n_external_check()", default_timeout=60
        ).run()
        raw = (REPORT / "wpa3_windows.csv").read_bytes()
        page.file_uploader(key="external_check").upload("wpa.csv", raw).run()
        self.assertFalse(page.error)
        page.checkbox(key="compare_external_models").check().run()
        self.assertFalse(page.exception)
        compared = page.dataframe[-1].value.set_index("Mô hình")
        self.assertEqual(compared.loc["RF5s", "Bỏ sót"], 1541)
        self.assertEqual(compared.loc["RF5s", "Báo nhầm"], 798)
