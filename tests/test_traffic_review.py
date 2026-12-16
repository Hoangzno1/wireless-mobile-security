"""Regression tests for threshold selection, attribution, and the deployed predictor."""
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from ai_engine.feature_schema import FEATURE_COLUMNS
from ai_engine.predictor import load_model_bundle, predict_windows
from ml_pipeline.traffic_review import attack_breakdown, choose_threshold, rates
from ml_pipeline.train_model import DEFAULT_HELDOUT_SAMPLE_PATH


class TrafficReviewTests(unittest.TestCase):
    def test_threshold_budget_and_ties(self):
        labels = [0, 0, 1, 1]
        scores = [0.10, 0.40, 0.41, 0.65]
        self.assertEqual(choose_threshold(labels, scores, 0.50, 0.025), 0.41)
        self.assertEqual(choose_threshold(labels, scores, 0.5, 0.5), 0.41)
        with self.assertRaises(ValueError):
            choose_threshold(labels, [0, np.nan, 1, 1], 0.5, 0.05)
        with self.assertRaises(ValueError):
            choose_threshold(labels, [1, 1, 1, 1], 0.5, 0.05)

    def test_reference_counts(self):
        y = np.repeat([0, 1], [590, 642])
        result = rates(y, np.repeat([0, 1, 0, 1], [584, 6, 157, 485]))
        self.assertEqual((result["fn"], result["fp"]), (157, 6))
        self.assertAlmostEqual(result["macro_f1"], 0.8668, places=4)
        self.assertAlmostEqual(result["recall"], 485 / 642)
        with self.assertRaises(ValueError):
            rates([1, 1], [0, 1])

    def test_missed_windows_count_against_attribution(self):
        frame = pd.DataFrame({"attack_type": ["A", "A"], "label": ["Anomalous"] * 2})
        rows = attack_breakdown(frame, np.array([False, False]), None)
        self.assertEqual(rows[0]["Bỏ sót"], 2)
        self.assertEqual(rows[0]["Đúng nhóm"], 0)

    def test_threshold_is_local_and_missing_shap_is_explicit(self):
        frame = pd.read_csv(DEFAULT_HELDOUT_SAMPLE_PATH, nrows=12)[FEATURE_COLUMNS]
        bundle = load_model_bundle()
        original = bundle["decision_threshold"]
        scores = bundle["pipeline"].predict_proba(frame)[:, 1]
        with patch("ai_engine.predictor.compute_shap_matrix", side_effect=RuntimeError("unavailable")):
            for t in (0.41, None):
                output = predict_windows(frame, decision_threshold=t)
                np.testing.assert_array_equal(output.prediction.eq("Anomalous"), scores >= (t or original))
                self.assertTrue(output.top_shap_factors.eq("SHAP chưa khả dụng").all())
        self.assertEqual(bundle["decision_threshold"], original)
        with self.assertRaises(ValueError):
            predict_windows(frame, decision_threshold=-0.1)
