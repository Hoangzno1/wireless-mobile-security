"""Adapter dự đoán và giải thích SHAP cho cửa sổ lưu lượng IEEE 802.11 (Tab 2).

Cung cấp hàm `predict_windows(features_df)` tương thích hoàn toàn với hợp đồng tích hợp
trong `ui/tab_traffic_analyzer.py`:
- Đầu vào: `pd.DataFrame` chỉ gồm 9 cột đặc trưng (`FEATURE_COLUMNS`).
- Đầu ra: `pd.DataFrame` có cùng số dòng gồm:
  - `prediction`: `"Normal"` hoặc `"Anomalous"` (áp dụng `decision_threshold` đã hiệu chỉnh OOF).
  - `anomalous_probability`: xác suất bất thường `[0.0, 1.0]`.
  - `attack_type`: `"Normal"` hoặc nhóm mối đe dọa chi tiết
    (`Deauth_Disassoc`, `Evil_Twin_RogueAP`, `KRACK_EAPOL`, `ARP_Injection_MITM`).
  - `top_reasons`: tóm tắt 3 đặc trưng tác động mạnh nhất theo **SHAP**.
- Hàm bổ trợ `explain_windows_shap(features_df)` trả về ma trận đóng góp SHAP đầy đủ (9 cột).
- Thuộc tính `predict_windows.MODEL_VERSION` phản ánh phiên bản mô hình đang nạp.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Tuple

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

ATTACK_TYPE_LABELS_VI: Dict[str, str] = {
    "Normal": "Bình thường",
    "Deauth_Disassoc": "Tấn công ngắt kết nối (Deauth / Disassoc / Kr00k)",
    "Evil_Twin_RogueAP": "Điểm phát giả mạo / Ép liên kết (Evil Twin / Rogue AP)",
    "KRACK_EAPOL": "Tấn công phát lại khóa / Bắt tay (KRACK / EAPOL)",
    "ARP_Injection_MITM": "Đầu độc ARP / Bơm gói nội mạng (ARP Spoofing MITM)",
}


def _resolve_initial_model_version() -> str:
    """Đọc nhanh phiên bản mô hình từ `evaluation.json` khi nạp module."""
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
    """Tải và kiểm tra tính tương thích của gói mô hình đã lưu."""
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
    """Tải gói mô hình từ đĩa, báo lỗi rõ ràng nếu chưa huấn luyện hoặc thiếu tệp."""
    path = Path(model_path) if model_path is not None else DEFAULT_MODEL_PATH
    if not path.exists():
        raise FileNotFoundError(
            f"Không tìm thấy tệp mô hình tại '{path}'. "
            "Hãy chạy `python ml_pipeline/train_model.py` trước khi dự đoán."
        )
    stat = path.stat()
    return _load_cached_bundle(str(path.resolve()), stat.st_mtime_ns)


def _transform_for_classifier(pipeline: Any, clean_features: pd.DataFrame) -> np.ndarray:
    """Áp dụng các bước tiền xử lý trong Pipeline (nếu có) trước bước `clf` cuối cùng."""
    if hasattr(pipeline, "steps") and len(pipeline.steps) > 1:
        return np.asarray(pipeline[:-1].transform(clean_features), dtype=float)
    return np.asarray(clean_features, dtype=float)


def _compute_shap_matrix(pipeline: Any, clean_features: pd.DataFrame) -> np.ndarray:
    """Tính ma trận giá trị SHAP cho lớp `Anomalous` (kích thước N x 9)."""
    clf = pipeline.named_steps["clf"] if hasattr(pipeline, "named_steps") else pipeline
    X_clf = _transform_for_classifier(pipeline, clean_features)

    try:
        import shap  # type: ignore[import-untyped]

        if hasattr(clf, "estimators_") or hasattr(clf, "tree_"):
            explainer = shap.TreeExplainer(clf)
            raw_sv = explainer.shap_values(X_clf)
        elif hasattr(clf, "coef_"):
            explainer = shap.LinearExplainer(clf, np.zeros((1, X_clf.shape[1])))
            raw_sv = explainer.shap_values(X_clf)
        else:
            raw_sv = None

        if raw_sv is not None:
            if isinstance(raw_sv, list):
                arr = np.asarray(raw_sv[1] if len(raw_sv) > 1 else raw_sv[0], dtype=float)
            else:
                arr = np.asarray(raw_sv, dtype=float)
                if arr.ndim == 3:
                    arr = arr[:, :, 1]
            if arr.shape == X_clf.shape:
                return arr
    except Exception:
        pass

    # Fallback an toàn bằng trọng số nhân với độ lệch chuẩn hóa nếu thiếu thư viện shap
    if hasattr(clf, "feature_importances_"):
        weights = np.asarray(clf.feature_importances_, dtype=float)
        return X_clf * weights
    if hasattr(clf, "coef_"):
        weights = np.asarray(clf.coef_, dtype=float).ravel()
        return X_clf * weights
    return np.zeros_like(X_clf, dtype=float)


def _format_top_reasons(shap_row: np.ndarray, is_anomalous: bool, top_k: int = 3) -> str:
    """Định dạng top-K đặc trưng ảnh hưởng mạnh nhất theo SHAP thành chuỗi dễ đọc."""
    order = np.argsort(-np.abs(shap_row))
    parts: List[str] = []
    for idx in order:
        val = float(shap_row[idx])
        if is_anomalous and val <= 0.0:
            continue
        if abs(val) < 0.005:
            continue
        sign = "+" if val >= 0 else ""
        parts.append(f"{FEATURE_COLUMNS[int(idx)]} ({sign}{val:.3f})")
        if len(parts) >= top_k:
            break

    if not parts:
        # Nếu là cửa sổ Normal không có yếu tố kéo bất thường nổi trội, lấy top đặc trưng âm (kéo về Normal)
        for idx in order[:top_k]:
            val = float(shap_row[int(idx)])
            sign = "+" if val >= 0 else ""
            parts.append(f"{FEATURE_COLUMNS[int(idx)]} ({sign}{val:.3f})")
    return ", ".join(parts)


def explain_windows_shap(
    features_df: pd.DataFrame,
    model_path: str | Path | None = None,
) -> pd.DataFrame:
    """Trả về DataFrame đóng góp SHAP (N x 9) đối với xác suất `Anomalous` của từng cửa sổ."""
    clean_features = validate_feature_dataframe(features_df)
    bundle = load_model_bundle(model_path=model_path)
    shap_matrix = _compute_shap_matrix(bundle["pipeline"], clean_features)
    return pd.DataFrame(np.round(shap_matrix, 4), columns=FEATURE_COLUMNS)


def _predict_attack_types(
    bundle: Dict[str, Any],
    clean_features: pd.DataFrame,
    is_anom_mask: np.ndarray,
) -> List[str]:
    """Dự đoán nhóm mối đe dọa chi tiết cho các cửa sổ bị gắn cờ `Anomalous`."""
    n = len(clean_features)
    atk_pipe = bundle.get("attack_type_pipeline")
    if atk_pipe is None or not is_anom_mask.any():
        return ["Anomalous" if flag else "Normal" for flag in is_anom_mask]

    classes = [str(c) for c in atk_pipe.classes_]
    probs = np.asarray(atk_pipe.predict_proba(clean_features), dtype=float)
    non_normal_indices = [i for i, c in enumerate(classes) if c != "Normal"]

    result: List[str] = []
    for row_idx, flag in enumerate(is_anom_mask):
        if not flag:
            result.append("Normal")
            continue
        if not non_normal_indices:
            result.append("Anomalous")
            continue
        best_sub_idx = max(non_normal_indices, key=lambda ci: float(probs[row_idx, ci]))
        result.append(classes[best_sub_idx])
    return result


def predict_windows(
    features_df: pd.DataFrame,
    model_path: str | Path | None = None,
) -> pd.DataFrame:
    """Dự đoán nhãn `Normal`/`Anomalous`, xác suất, loại tấn công và giải thích SHAP cho từng cửa sổ 1s."""
    clean_features = validate_feature_dataframe(features_df)
    bundle = load_model_bundle(model_path=model_path)

    pipeline = bundle["pipeline"]
    labels = bundle.get("class_labels") or CLASS_LABELS
    threshold = float(bundle.get("decision_threshold", 0.5))
    model_version = str(bundle.get("model_version", "unknown"))
    setattr(predict_windows, "MODEL_VERSION", model_version)

    if hasattr(pipeline, "predict_proba"):
        probs = np.asarray(pipeline.predict_proba(clean_features)[:, 1], dtype=float)
        is_anom = probs >= threshold
        prob_col = np.round(probs, 4)
    else:
        pred_indices = np.asarray(pipeline.predict(clean_features), dtype=int)
        is_anom = pred_indices == 1
        prob_col = pred_indices.astype(float)

    predictions = [str(labels[1] if flag else labels[0]) for flag in is_anom]
    attack_types = _predict_attack_types(bundle, clean_features, is_anom)

    shap_matrix = _compute_shap_matrix(pipeline, clean_features)
    reasons = [
        _format_top_reasons(shap_matrix[i], bool(is_anom[i]))
        for i in range(len(clean_features))
    ]

    return pd.DataFrame(
        {
            "prediction": predictions,
            "anomalous_probability": prob_col,
            "attack_type": attack_types,
            "top_reasons": reasons,
        }
    )


setattr(predict_windows, "MODEL_VERSION", _resolve_initial_model_version())
