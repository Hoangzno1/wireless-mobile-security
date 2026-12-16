"""Adapter dự đoán cửa sổ lưu lượng IEEE 802.11 tích hợp phân loại kiểu tấn công & giải thích SHAP.

Tương thích ngược 100% với hợp đồng tích hợp của Tab 2 (`ui/tab_traffic_analyzer.py`) và Tab 3:
- Cột `prediction` luôn trả về `"Normal"` hoặc `"Anomalous"` (áp dụng ngưỡng tối ưu `decision_threshold`).
- Trả kèm `anomalous_probability`, `predicted_attack_type` (4 nhóm tấn công cụ thể khi `Anomalous`)
  và `top_shap_factors` (giải thích đóng góp đặc trưng bằng `shap.TreeExplainer`).
- Cung cấp thêm `compute_shap_importance(features_df)` để trực quan hóa mức độ ảnh hưởng `mean(|SHAP|)` trên giao diện.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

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
EXTERNAL_CANDIDATE_PATH = Path(__file__).resolve().parent / "artifacts" / "traffic_external_candidate.joblib"
DEFAULT_EVAL_PATH = Path(__file__).resolve().parent / "evaluation.json"


def _resolve_initial_model_version() -> str:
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
    del mtime_ns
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
    path = Path(model_path) if model_path is not None else DEFAULT_MODEL_PATH
    if not path.exists():
        raise FileNotFoundError(
            f"Không tìm thấy tệp mô hình tại '{path}'. "
            "Hãy chạy `python ml_pipeline/train_model.py` trước khi dự đoán."
        )
    stat = path.stat()
    return _load_cached_bundle(str(path.resolve()), stat.st_mtime_ns)


@lru_cache(maxsize=4)
def _get_tree_explainer(resolved_path: str, mtime_ns: int) -> Any:
    """Khởi tạo và lưu cache `shap.TreeExplainer` cho mô hình cây đã huấn luyện."""
    bundle = _load_cached_bundle(resolved_path, mtime_ns)
    clf = bundle["pipeline"].named_steps["clf"]
    if not hasattr(clf, "estimators_") and not hasattr(clf, "tree_"):
        return None
    try:
        import shap  # type: ignore[import-untyped]

        return shap.TreeExplainer(clf)
    except Exception:
        return None


def compute_shap_matrix(
    features_df: pd.DataFrame,
    model_path: str | Path | None = None,
) -> np.ndarray:
    """Tính ma trận giá trị SHAP (N, 9) biểu diễn mức đóng góp vào xác suất lớp `Anomalous`."""
    clean_features = validate_feature_dataframe(features_df)
    path = Path(model_path) if model_path is not None else DEFAULT_MODEL_PATH
    bundle = load_model_bundle(path)
    pipeline = bundle["pipeline"]
    scaler = pipeline.named_steps["scaler"]
    clf = pipeline.named_steps["clf"]
    X_scaled = scaler.transform(clean_features)

    explainer = _get_tree_explainer(str(path.resolve()), path.stat().st_mtime_ns)
    if explainer is not None:
        raw_sv = explainer.shap_values(X_scaled, check_additivity=False)
        if isinstance(raw_sv, list):
            return np.asarray(raw_sv[1], dtype=float)
        arr = np.asarray(raw_sv, dtype=float)
        if arr.ndim == 3:
            return arr[:, :, 1]
        return arr

    # Fallback tuyến tính cho Logistic Regression nếu không phải mô hình cây
    if hasattr(clf, "coef_"):
        coefs = np.asarray(clf.coef_, dtype=float).ravel()
        return X_scaled * coefs[np.newaxis, :]
    raise RuntimeError("Chưa tính được SHAP. Hãy kiểm tra cài đặt shap trong môi trường chạy ứng dụng.")


def compute_shap_importance(
    features_df: pd.DataFrame,
    model_path: str | Path | None = None,
) -> pd.DataFrame:
    """Tổng hợp độ ảnh hưởng trung bình `mean(|SHAP|)` của 9 đặc trưng trên tập cửa sổ đang phân tích."""
    shap_mat = compute_shap_matrix(features_df, model_path=model_path)
    mean_abs = np.mean(np.abs(shap_mat), axis=0)
    mean_signed = np.mean(shap_mat, axis=0)
    summary = pd.DataFrame(
        {
            "feature": FEATURE_COLUMNS,
            "mean_abs_shap": np.round(mean_abs, 4),
            "mean_signed_shap": np.round(mean_signed, 4),
        }
    )
    return summary.sort_values("mean_abs_shap", ascending=False).reset_index(drop=True)


def _format_row_shap_factors(shap_row: np.ndarray, is_anomalous: bool, top_k: int = 3) -> str:
    """Định dạng ngắn gọn các đặc trưng đóng góp mạnh nhất theo SHAP cho từng cửa sổ 1 giây."""
    if is_anomalous:
        # Ưu tiên các đặc trưng kéo xác suất Anomalous tăng lên (SHAP > 0)
        order = np.argsort(-shap_row)
        picked = [idx for idx in order if shap_row[idx] > 0.005][:top_k]
        if not picked:
            picked = list(order[:2])
    else:
        # Với cửa sổ Normal, hiển thị các đặc trưng giữ xác suất ở mức an toàn (SHAP < 0)
        order = np.argsort(shap_row)
        picked = [idx for idx in order if shap_row[idx] < -0.005][:2]
        if not picked:
            picked = list(order[:2])

    parts: List[str] = []
    for idx in picked:
        parts.append(f"{FEATURE_COLUMNS[int(idx)]} ({shap_row[int(idx)]:+.3f})")
    return ", ".join(parts)


def predict_windows(
    features_df: pd.DataFrame,
    model_path: str | Path | None = None,
    *,
    decision_threshold: float | None = None,
) -> pd.DataFrame:
    """Dự đoán `Normal` / `Anomalous`, nhóm tấn công chi tiết và giải thích SHAP cho từng cửa sổ 1s."""
    clean_features = validate_feature_dataframe(features_df)
    bundle = load_model_bundle(model_path=model_path)

    pipeline = bundle["pipeline"]
    threshold = float(bundle.get("decision_threshold", 0.50))
    if decision_threshold is not None:
        if not 0 < decision_threshold < 1:
            raise ValueError("Ngưỡng dự đoán phải nằm trong khoảng (0, 1).")
        threshold = float(decision_threshold)
    labels = bundle.get("class_labels") or CLASS_LABELS
    model_version = str(bundle.get("model_version", "unknown"))
    setattr(predict_windows, "MODEL_VERSION", model_version)

    if hasattr(pipeline, "predict_proba"):
        probs = np.asarray(pipeline.predict_proba(clean_features)[:, 1], dtype=float)
    else:
        probs = np.asarray(pipeline.predict(clean_features), dtype=float)

    pred_indices = (probs >= threshold).astype(int)
    predictions = [str(labels[idx]) for idx in pred_indices]

    # Phân loại nhóm tấn công cụ thể đối với các cửa sổ Anomalous
    atk_pipeline = bundle.get("attack_type_pipeline")
    attack_types: List[str] = ["Normal"] * len(clean_features)
    anom_mask = pred_indices == 1
    if atk_pipeline is not None and np.any(anom_mask):
        anom_sub = clean_features.loc[anom_mask]
        sub_preds = atk_pipeline.predict(anom_sub)
        anom_positions = np.where(anom_mask)[0]
        for pos, atk_lbl in zip(anom_positions, sub_preds):
            attack_types[int(pos)] = str(atk_lbl)
    elif np.any(anom_mask):
        for pos in np.where(anom_mask)[0]:
            attack_types[int(pos)] = "Anomalous_Traffic"

    # Giải thích SHAP cho từng cửa sổ (với tập rất lớn > 2.500 dòng, tính SHAP chuẩn xác theo batch)
    try:
        shap_mat = compute_shap_matrix(clean_features, model_path=model_path)
        shap_reasons = [
            _format_row_shap_factors(shap_mat[i], bool(pred_indices[i] == 1))
            for i in range(len(clean_features))
        ]
    except (ImportError, RuntimeError, ValueError, ArithmeticError):
        shap_reasons = ["SHAP chưa khả dụng"] * len(clean_features)

    return pd.DataFrame(
        {
            "prediction": predictions,
            "predicted_attack_type": attack_types,
            "anomalous_probability": np.round(probs, 4),
            "top_shap_factors": shap_reasons,
        }
    )


setattr(predict_windows, "MODEL_VERSION", _resolve_initial_model_version())
