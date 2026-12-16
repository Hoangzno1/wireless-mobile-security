"""Causal context for one-second traffic windows. No labels or absolute time in X."""
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ai_engine.feature_schema import METADATA_COLUMNS, validate_feature_dataframe
from ai_engine.rf14 import COLUMNS, COUNT_TYPES, enrich

MODEL_PATH = Path(__file__).resolve().parent / "artifacts" / "traffic_rf5s.joblib"
HISTORY = 5
MEANS = ["packet_rate", *(f"{name}_count" for name in COUNT_TYPES)]
FEATURES = [*COLUMNS, *(f"{col}_mean_5s" for col in MEANS),
            "eapol_active_s", "deauth_active_s", "eapol_after_deauth"]


def temporal_features(frame):
    """Sort within sessions, restart after gaps, and return results in input order."""
    if frame.attrs.get("capture_mode") == "ethernet_managed":
        raise ValueError("RF 5 giây chỉ dùng cho lưu lượng 802.11.")
    if not set(METADATA_COLUMNS).issubset(frame):
        raise ValueError("Cần session_id và window_start để xác định chuỗi thời gian.")
    frame = frame.reset_index(drop=True)
    x = enrich(validate_feature_dataframe(frame))
    sessions = frame.session_id.astype("string").str.strip()
    if sessions.isna().any() or sessions.eq("").any():
        raise ValueError("Mã phiên không được để trống.")
    times = pd.to_datetime(frame.window_start.astype(str), format="ISO8601", utc=True, errors="coerce")
    if times.isna().any():
        raise ValueError("window_start phải là thời gian ISO 8601, ví dụ 2026-01-01T00:00:00Z.")
    order = pd.DataFrame({"session": sessions, "time": times}).sort_values(["session", "time"])
    same = order.session.eq(order.session.shift()).fillna(False)
    delta = order.time.diff()
    if (same & delta.lt(pd.Timedelta(seconds=1))).any():
        raise ValueError("Các cửa sổ trong cùng phiên trùng hoặc chồng lấn thời gian.")
    # Stop at the first gap. Missing seconds are not zero-traffic observations.
    segment = (~same | delta.ne(pd.Timedelta(seconds=1))).astype(int).cumsum()
    x = x.loc[order.index]
    history = segment.groupby(segment, sort=False).cumcount().add(1).clip(upper=HISTORY)
    values = x[MEANS].copy()
    values["eapol_active_s"] = x.eapol_count.gt(0).astype(int)
    values["deauth_active_s"] = x.deauth_count.gt(0).astype(int)
    rolling = values.groupby(segment, sort=False).rolling(HISTORY, min_periods=1).sum()
    rolling = rolling.droplevel(0)
    means = rolling[MEANS].div(history, axis=0).add_suffix("_mean_5s")
    prior_deauth = rolling.deauth_active_s - values.deauth_active_s
    active = rolling[["eapol_active_s", "deauth_active_s"]].copy()
    active["eapol_after_deauth"] = (x.eapol_count.gt(0) & prior_deauth.gt(0)).astype(int)
    result = pd.concat([x, means, active], axis=1).sort_index()
    return result[FEATURES], history.sort_index()


@lru_cache(maxsize=1)
def _load(mtime_ns):
    bundle = joblib.load(MODEL_PATH)
    model = bundle["model"]
    if (list(model.feature_names_in_) != FEATURES or list(model.classes_) != [0, 1]
            or bundle["history"] != HISTORY
            or not 0 < bundle["threshold"] < 1):
        raise ValueError("Mô hình RF 5 giây không tương thích.")
    return bundle


def predict_temporal(frame):
    x, history = temporal_features(frame)
    bundle = _load(MODEL_PATH.stat().st_mtime_ns)
    scores = bundle["model"].predict_proba(x)[:, 1]
    threshold = bundle["threshold"]
    result = pd.DataFrame({
        "context_s": history,
        "eapol_active_s": x.eapol_active_s.astype(int),
        "deauth_active_s": x.deauth_active_s.astype(int),
        "score": scores,
        "prediction": np.where(scores >= threshold, "Anomalous", "Normal"),
    })
    result.attrs["threshold"] = threshold
    return result
