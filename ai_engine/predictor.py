"""Adapter dự đoán cửa sổ lưu lượng IEEE 802.11 cho giao diện Tab 2.

Cung cấp hàm `predict_windows(features_df)` theo đúng hợp đồng tích hợp trong
`ui/tab_traffic_analyzer.py`:
- Đầu vào: `pd.DataFrame` chỉ gồm 9 cột đặc trưng (`FEATURE_COLUMNS`).
- Đầu ra: `pd.DataFrame` có cùng số dòng, chứa cột bắt buộc `prediction`
  (`"Normal"` hoặc `"Anomalous"`) và cột xác suất `anomalous_probability`.
- Thuộc tính `predict_windows.MODEL_VERSION` phản ánh phiên bản mô hình đang nạp.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd

from ai_engine.feature_schema import (
    CLASS_LABELS,
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    validate_feature_dataframe,
)

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent / "artifacts" / "traffic_model.joblib"
DEFAULT_EVAL_PATH = Path(__file__).resolve().parent / "evaluation.json"


def _resolve_initial_model_version() -> str:
    """Đọc nhanh phiên bản mô hình từ `evaluation.json` khi nạp module mà không ép tải joblib sớm."""
    if DEFAULT_EVAL_PATH.exists():
        try:
            data = json.loads(DEFAULT_EVAL_PATH.read_text(encoding="utf-8"))
            version = data.get("model_version")
            if isinstance(version, str) and version.strip():
                return version.strip()
        except (OSError, json.JSONDecodeError):
            pass
    return "unknown"


@lru_cache(maxsize=4)
def _load_cached_bundle(resolved_path: str, mtime_ns: int) -> Dict[str, Any]:
    """Tải và kiểm tra tính tương thích của gói mô hình đã lưu (tự làm mới cache nếu file đổi mtime)."""
    del mtime_ns  # chỉ dùng làm khóa vô hiệu hóa cache khi huấn luyện lại mô hình
    bundle = joblib.load(resolved_path)
    if not isinstance(bundle, dict) or "pipeline" not in bundle:
        raise ValueError("Tệp mô hình không đúng định dạng gói artifact hợp lệ.")

    schema_ver = bundle.get("feature_schema_version")
    if schema_ver != FEATURE_SCHEMA_VERSION:
        raise ValueError(
            f"Phiên bản đặc trưng của mô hình ({schema_ver}) không khớp với hệ thống ({FEATURE_SCHEMA_VERSION})."
        )

    bundle_cols = bundle.get("feature_columns")
    if list(bundle_cols or []) != FEATURE_COLUMNS:
        raise ValueError("Danh sách cột đặc trưng của mô hình không khớp với FEATURE_COLUMNS hiện tại.")

    return bundle


def load_model_bundle(model_path: str | Path | None = None) -> Dict[str, Any]:
    """Tải gói mô hình từ đĩa, báo lỗi rõ ràng nếu chưa huấn luyện hoặc thiếu tệp."""
    path = Path(model_path) if model_path is not None else DEFAULT_MODEL_PATH
    if not path.exists():
        raise FileNotFoundError(
            f"Không tìm thấy tệp mô hình tại '{path}'. "
            "Hãy chạy `python ml_pipeline/train_model.py` trước khi dự đoán."
        )
    stat = path.stat()
    return _load_cached_bundle(str(path.resolve()), stat.st_mtime_ns)


def predict_windows(
    features_df: pd.DataFrame,
    model_path: str | Path | None = None,
) -> pd.DataFrame:
    """Dự đoán nhãn `Normal` / `Anomalous` cho từng cửa sổ 1 giây trong `features_df`.

    Tham số:
    - `features_df`: DataFrame chứa 9 cột đặc trưng trong `FEATURE_COLUMNS`
      (không bao gồm `session_id`, `window_start`, `label`).
    - `model_path`: Đường dẫn tùy chọn tới tệp `.joblib` (mặc định dùng artifact chuẩn).

    Trả về:
    - `pd.DataFrame` gồm 2 cột: `prediction` (`Normal` / `Anomalous`) và `anomalous_probability` (`[0, 1]`).
    """
    clean_features = validate_feature_dataframe(features_df)
    bundle = load_model_bundle(model_path=model_path)

    pipeline = bundle["pipeline"]
    labels = bundle.get("class_labels") or CLASS_LABELS
    model_version = str(bundle.get("model_version", "unknown"))
    setattr(predict_windows, "MODEL_VERSION", model_version)

    pred_indices = np.asarray(pipeline.predict(clean_features), dtype=int)
    predictions = [str(labels[idx]) for idx in pred_indices]

    if hasattr(pipeline, "predict_proba"):
        probs = np.asarray(pipeline.predict_proba(clean_features)[:, 1], dtype=float)
        prob_col = np.round(probs, 4)
    else:
        prob_col = pred_indices.astype(float)

    return pd.DataFrame(
        {
            "prediction": predictions,
            "anomalous_probability": prob_col,
        }
    )


setattr(predict_windows, "MODEL_VERSION", _resolve_initial_model_version())
