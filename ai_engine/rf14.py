"""Experimental binary detector for fixed one-second 802.11 windows."""
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ai_engine.feature_schema import FEATURE_COLUMNS, validate_feature_dataframe

MODEL_PATH = Path(__file__).resolve().parent / "artifacts" / "traffic_rf14.joblib"
COUNT_TYPES = ("deauth", "beacon", "eapol", "arp", "retry")
COLUMNS = [*FEATURE_COLUMNS, *(f"{name}_count" for name in COUNT_TYPES)]


def enrich(frame):
    """Estimate counts using total frames/s. The schema fixes the duration at 1 s."""
    x = frame[FEATURE_COLUMNS].copy()
    for name in COUNT_TYPES:
        x[name + "_count"] = (x.packet_rate * x[name + "_ratio"]).round()
    return x


@lru_cache(maxsize=1)
def _load(mtime_ns):
    # Only use our own locally trained artifact, never an uploaded file.
    model = joblib.load(MODEL_PATH)
    if list(model.feature_names_in_) != COLUMNS or list(model.classes_) != [0, 1]:
        raise ValueError("Mô hình RF14 không khớp với cấu trúc đầu vào hoặc nhãn.")
    # Inference on uploaded windows should not require a Windows worker pool.
    return model.set_params(n_jobs=1)


def predict_rf14(frame, threshold=0.5):
    if threshold not in (0.5, 0.41):
        raise ValueError("Chỉ hỗ trợ hai ngưỡng đã đánh giá.")
    x = validate_feature_dataframe(frame[FEATURE_COLUMNS].copy())
    model = _load(MODEL_PATH.stat().st_mtime_ns)
    scores = model.predict_proba(enrich(x))[:, 1]
    return pd.DataFrame({"rf14_score": scores,
                         "rf14_prediction": np.where(scores >= threshold, "Anomalous", "Normal")})
