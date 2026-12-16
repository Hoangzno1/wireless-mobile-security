import json
from types import SimpleNamespace
import unittest

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix
from streamlit.testing.v1 import AppTest

from ai_engine.insights import explain_window, history_trend, scenario_model, scenario_predictions
from ai_engine.predictor import load_model_bundle, predict_windows
from ai_engine.feature_schema import FEATURE_COLUMNS
from ml_pipeline.extend import extend_dataset
from ml_pipeline.quality import external_frame, labeled_frame, overlap_mask
from ml_pipeline.scenarios import targets
from ml_pipeline.train_model import (DEFAULT_DATASET_PATH, DEFAULT_EVALUATION_JSON_PATH,
                                     PROJECT_ROOT, split_by_session)
from ui.tab_security_advisor import _build_report


class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = labeled_frame(pd.read_csv(DEFAULT_DATASET_PATH))
        cls.demo = pd.read_csv(PROJECT_ROOT / "data/samples/sample_valid_traffic.csv")
        cls.demo["source_id"] = "test-only"
        cls.demo["label_reference"] = "synthetic fixture"

    def test_reject_duplicate_and_unverified_input(self):
        with self.assertRaises(ValueError):
            labeled_frame(pd.concat([self.demo, self.demo], ignore_index=True))
        with self.assertRaises(ValueError):
            external_frame(self.demo.drop(columns="label_reference"), self.base)
        with self.assertRaises(ValueError):
            external_frame(self.demo.assign(session_id=self.base.session_id.iloc[0]), self.base)
        with self.assertRaises(ValueError):
            external_frame(self.base.assign(session_id="copy", source_id="a", label_reference="b"), self.base)

    def test_extension_preserves_test_set(self):
        extra = self.demo.copy()
        extra["packet_rate"] += 10000
        combined = extend_dataset(self.base, extra)
        self.assertEqual(len(combined), len(self.base) + len(extra))
        _, test = split_by_session(self.base)
        pd.testing.assert_frame_equal(split_by_session(combined)[1], test)
        extra.loc[0, FEATURE_COLUMNS] = test.loc[0, FEATURE_COLUMNS].to_numpy()
        with self.assertRaises(ValueError):
            extend_dataset(self.base, extra)

    def test_explanation_is_exact(self):
        bundle = load_model_bundle()
        pred = predict_windows(self.demo[FEATURE_COLUMNS])
        for i in range(len(self.demo)):
            info = explain_window(self.demo.iloc[[i]], bundle["model_version"])
            self.assertAlmostEqual(info["base"] + sum(v["effect"] for v in info["features"]), info["score"])
            self.assertEqual(info["output_scale"], "probability")
            self.assertAlmostEqual(info["score"], info["probability"])
            from ai_engine.predictor import compute_shap_matrix
            actual_shap = compute_shap_matrix(self.demo.iloc[[i]][FEATURE_COLUMNS])[0]
            effects = {v["key"]: v["effect"] for v in info["features"]}
            np.testing.assert_allclose([effects[k] for k in FEATURE_COLUMNS], actual_shap)
            self.assertAlmostEqual(info["probability"], pred.iloc[i].anomalous_probability, delta=0.000051)

    def test_audit_and_experimental_predictions(self):
        train, test = split_by_session(self.base)
        audit = json.loads(DEFAULT_EVALUATION_JSON_PATH.read_text(encoding="utf8"))["data_audit"]
        self.assertEqual(overlap_mask(train, test).sum(), audit["overlap_windows"])
        model = scenario_model()
        names = model["labels"]
        predicted = scenario_predictions(test, model)
        actual = np.array(names)[targets(test)]
        self.assertEqual(confusion_matrix(actual, predicted, labels=names).tolist(), model["matrix"])

    def test_trend_excludes_current(self):
        baseline = [SimpleNamespace(total=20)] * 5
        self.assertIsNone(history_trend(baseline))
        self.assertTrue(history_trend([SimpleNamespace(total=30)] + baseline)["flag"])
        self.assertFalse(history_trend([SimpleNamespace(total=21)] + baseline)["flag"])

    def test_explanation_and_report_ui(self):
        a = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=25).run()
        raw = self.demo.to_csv(index=False).encode()
        a.file_uploader(key="traffic_csv_upload").upload("private.csv", raw).run()
        a.button(key="traffic_predict_button").click().run()
        a.checkbox(key="scenario_preview").check().run()
        self.assertTrue(any("Nhóm gần nhất" in m.value for m in a.markdown))
        result = a.session_state["traffic_result"]
        report = _build_report(None, result, anonymous=True)
        self.assertIn(result["advice"], report)
        self.assertNotIn("private.csv", report)
        a.file_uploader(key="external_check").upload("check.csv", raw).run()
        self.assertFalse(a.exception)
        self.assertFalse(a.error)
        self.assertTrue(any("Tệp này không được dùng" in c.value for c in a.caption))
