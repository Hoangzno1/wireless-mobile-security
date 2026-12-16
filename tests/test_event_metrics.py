import unittest
from ai_engine.traffic_summary import evaluate_labeled_traffic


class EventMetricTests(unittest.TestCase):
    def test_evaluation_ui_displays_session_metrics(self):
        from pathlib import Path
        from streamlit.testing.v1 import AppTest
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=60).run()
        checkbox = next(c for c in app.checkbox if c.label == "Đối chiếu mô hình hiện tại với từng phiên kiểm thử")
        checkbox.check().run()
        self.assertFalse(app.exception)
        self.assertTrue(any(m.label == "Recall phiên" for m in app.metric))

    def test_session_events_latency_and_false_bursts(self):
        # Attack at 1..2, first actual alert at 2; another isolated false burst at 10.
        windows = [
            dict(session_id=s, window_start=f"2026-01-01T00:00:{t:02d}Z", label=a, prediction=p)
            for s, t, a, p in [
                ("a", 0, "Normal", "Normal"), ("a", 1, "Anomalous", "Normal"),
                ("a", 2, "Anomalous", "Anomalous"), ("a", 10, "Normal", "Anomalous"),
                ("b", 0, "Normal", "Normal"), ("c", 0, "Anomalous", "Normal")]]
        m = evaluate_labeled_traffic(windows)
        self.assertEqual(m["session_confusion"], dict(TP=1, FP=0, FN=1, TN=1))
        self.assertEqual(m["session_recall"], .5)
        self.assertEqual(m["event_recall"], .5)
        self.assertEqual(m["burst_precision"], .5)
        self.assertEqual(m["false_bursts"], 1)
        self.assertEqual(m["median_detection_seconds"], 1)
        self.assertEqual(m["false_bursts_per_normal_hour"], 1200)

    def test_bridged_interval_does_not_fake_detection(self):
        windows = [dict(session_id="a", window_start=f"2026-01-01T00:00:{t:02d}Z",
                        label="Anomalous" if t == 2 else "Normal",
                        prediction="Anomalous" if t in (0, 4) else "Normal")
                   for t in range(5)]
        m = evaluate_labeled_traffic(windows)
        self.assertEqual(m["burst_precision"], 0)
        self.assertEqual(m["false_bursts"], 1)
        self.assertEqual(m["event_recall"], 0)
        self.assertIsNone(m["median_detection_seconds"])

    def test_missing_denominators_and_duplicates(self):
        rows = [dict(session_id="a", window_start="2026-01-01T00:00:00Z",
                     label="Anomalous", prediction="Normal")]
        metrics = evaluate_labeled_traffic(rows)
        self.assertIsNone(metrics["session_far"])
        self.assertIsNone(metrics["false_bursts_per_normal_hour"])
        with self.assertRaises(ValueError):
            evaluate_labeled_traffic(rows + rows)
