"""Bộ kiểm thử tự động cho phân hệ Học máy & Dữ liệu 802.11 (Thành viên 2)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from ai_engine.feature_schema import (
    CLASS_LABELS,
    FEATURE_COLUMNS,
    METADATA_COLUMNS,
    validate_feature_dataframe,
    validate_traffic_csv_dataframe,
)
from ai_engine.predictor import load_model_bundle, predict_windows
from ml_pipeline.train_model import (
    DEFAULT_DATASET_PATH,
    DEFAULT_EVALUATION_JSON_PATH,
    DEFAULT_MODEL_ARTIFACT_PATH,
    split_by_session,
)
from ui.tab_model_evaluation import _load_metrics
from ui.tab_security_advisor import _build_report
from ui.tab_traffic_analyzer import (
    FEATURE_COLUMNS as UI_FEATURE_COLUMNS,
    METADATA_COLUMNS as UI_METADATA_COLUMNS,
    _predict as ui_predict,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"


class TestMember2MLSubsystem(unittest.TestCase):
    """Kiểm thử toàn diện schema, chống rò rỉ phiên, predictor và tích hợp 4 Tab."""

    def test_schema_matches_ui_contract(self) -> None:
        self.assertEqual(FEATURE_COLUMNS, UI_FEATURE_COLUMNS)
        self.assertEqual(METADATA_COLUMNS, UI_METADATA_COLUMNS)

    def test_valid_and_missing_sample_csvs(self) -> None:
        valid_df = pd.read_csv(SAMPLES_DIR / "sample_valid_traffic.csv")
        cleaned = validate_traffic_csv_dataframe(valid_df, require_label=True)
        self.assertEqual(len(cleaned), len(valid_df))

        missing_df = pd.read_csv(SAMPLES_DIR / "sample_missing_columns.csv")
        with self.assertRaises(ValueError) as ctx:
            validate_traffic_csv_dataframe(missing_df)
        self.assertIn("deauth_ratio", str(ctx.exception))
        self.assertIn("rssi_std_dbm", str(ctx.exception))

    def test_feature_validation_rejects_nan_inf_and_invalid_bounds(self) -> None:
        valid_df = pd.read_csv(SAMPLES_DIR / "sample_valid_traffic.csv")[FEATURE_COLUMNS]

        bad_nan = valid_df.copy()
        bad_nan.loc[0, "packet_rate"] = np.nan
        with self.assertRaises(ValueError):
            validate_feature_dataframe(bad_nan)

        bad_inf = valid_df.copy()
        bad_inf.loc[0, "rssi_std_dbm"] = np.inf
        with self.assertRaises(ValueError):
            validate_feature_dataframe(bad_inf)

        bad_ratio = valid_df.copy()
        bad_ratio.loc[0, "deauth_ratio"] = 1.25
        with self.assertRaises(ValueError):
            validate_feature_dataframe(bad_ratio)

        bad_negative = valid_df.copy()
        bad_negative.loc[0, "packet_rate"] = -5.0
        with self.assertRaises(ValueError):
            validate_feature_dataframe(bad_negative)

    def test_session_split_has_zero_leakage_and_scaler_fits_train_only(self) -> None:
        df = pd.read_csv(DEFAULT_DATASET_PATH)
        validated = validate_traffic_csv_dataframe(df, require_label=True)
        self.assertEqual(validated["session_id"].nunique(), 18)
        self.assertEqual(len(validated), 820)

        train_df, test_df = split_by_session(validated)
        train_sessions = set(train_df["session_id"].unique())
        test_sessions = set(test_df["session_id"].unique())
        self.assertEqual(len(train_sessions & test_sessions), 0)
        self.assertEqual(len(train_df) + len(test_df), len(validated))

        bundle = load_model_bundle(DEFAULT_MODEL_ARTIFACT_PATH)
        scaler = bundle["pipeline"].named_steps["scaler"]
        self.assertEqual(int(scaler.n_samples_seen_), len(train_df))

    def test_predictor_output_and_missing_model_error(self) -> None:
        heldout_df = pd.read_csv(SAMPLES_DIR / "test_heldout_sessions.csv")
        preds = predict_windows(heldout_df[FEATURE_COLUMNS])

        self.assertEqual(len(preds), len(heldout_df))
        self.assertIn("prediction", preds.columns)
        self.assertIn("anomalous_probability", preds.columns)
        self.assertTrue(set(preds["prediction"].unique()).issubset(set(CLASS_LABELS)))
        self.assertTrue(((preds["anomalous_probability"] >= 0.0) & (preds["anomalous_probability"] <= 1.0)).all())
        self.assertNotEqual(getattr(predict_windows, "MODEL_VERSION", "unknown"), "unknown")

        with tempfile.TemporaryDirectory() as tmpdir:
            missing_model = Path(tmpdir) / "nonexistent_model.joblib"
            with self.assertRaises(FileNotFoundError):
                predict_windows(heldout_df[FEATURE_COLUMNS], model_path=missing_model)

    def test_ui_tabs_integration_and_evaluation_json(self) -> None:
        heldout_df = pd.read_csv(SAMPLES_DIR / "test_heldout_sessions.csv")
        payload, err = ui_predict(heldout_df)
        self.assertIsNone(err)
        assert payload is not None
        self.assertEqual(len(payload["windows"]), len(heldout_df))

        report_md = _build_report(scan=None, traffic=payload)
        self.assertIn("## Phân tích lưu lượng CSV", report_md)
        self.assertIn(payload["model_version"], report_md)

        eval_data = json.loads(DEFAULT_EVALUATION_JSON_PATH.read_text(encoding="utf-8"))
        loaded_ui_metrics = _load_metrics()
        self.assertIsNotNone(loaded_ui_metrics)
        for key in (
            "model_name",
            "model_version",
            "evaluation_split",
            "precision_anomalous",
            "recall_anomalous",
            "macro_f1",
            "false_alarm_rate",
            "confusion_matrix",
            "models",
        ):
            self.assertIn(key, eval_data)
        self.assertEqual(len(eval_data["models"]), 3)

    def test_streamlit_4_tabs_render_without_exception(self) -> None:
        from streamlit.testing.v1 import AppTest

        at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=20)
        at.run()
        self.assertEqual(len(at.exception), 0, f"App raised exception: {at.exception}")
        self.assertEqual(len(at.tabs), 4)


if __name__ == "__main__":
    unittest.main()
