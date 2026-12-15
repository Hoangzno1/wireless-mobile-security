"""Huấn luyện và đánh giá 3 mô hình phân loại bất thường lưu lượng IEEE 802.11.

Nguyên tắc chống rò rỉ dữ liệu (Zero Data Leakage):
1. Tách tập `Train` (12 phiên) và `Held-out Test` (6 phiên) hoàn toàn theo `session_id`
   (phân tầng đại diện đủ 3 nhóm kịch bản: lưu lượng hợp lệ, bơm gói WEP PTW và tấn công Deauth/EAPOL).
   Không có bất kỳ `session_id` nào xuất hiện đồng thời ở cả hai tập.
2. Mọi bước tiền xử lý (`StandardScaler`) được đóng gói trong `sklearn.pipeline.Pipeline`
   và chỉ khớp (`fit`) trên tập `Train`.
3. Việc chọn mô hình tốt nhất để bàn giao cho `ai_engine/predictor.py` chỉ dựa trên điểm
   `Macro F1` kiểm định chéo theo nhóm (`StratifiedGroupKFold` 4-fold) bên trong tập `Train`.
   Chỉ dùng kết quả trên tập kiểm thử để báo cáo, kể cả khi các ứng viên bằng điểm.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml_pipeline.quality import labeled_frame, overlap_mask
from ai_engine.feature_schema import (
    CLASS_LABELS,
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    TARGET_COLUMN,
)

DEFAULT_DATASET_PATH = PROJECT_ROOT / "data" / "datasets" / "wifi_80211_windows.csv"
DEFAULT_MODEL_ARTIFACT_PATH = PROJECT_ROOT / "ai_engine" / "artifacts" / "traffic_model.joblib"
DEFAULT_EVALUATION_JSON_PATH = PROJECT_ROOT / "ai_engine" / "evaluation.json"

RANDOM_SEED: int = 42
MODEL_VERSION_PREFIX: str = "80211-win1s-v1.0"

# Danh sách 6 phiên kiểm thử độc lập (Held-out Test) được khóa cố định theo phân tầng kịch bản:
# - 3/10 phiên hợp lệ (WPA data, 802.1X EAP-TLS, WDS 4-địa-chỉ)
# - 1/2 phiên bơm gói WEP PTW
# - 2/6 phiên tấn công Deauth / ép bắt tay EAPOL (gồm cả Aircrack-ng GPL và s4ntrx MIT có RSSI)
HELD_OUT_TEST_SESSIONS: Tuple[str, ...] = (
    "sess_02_ws_wpa_data",
    "sess_04_ws_eap_tls",
    "sess_07_ac_wds_bridge",
    "sess_12_ac_wep_ptw_burst",
    "sess_16_ac_wpa2_forced_hs",
    "sess_17_mit_deauth_s4ntrx",
)


def build_candidate_pipelines(seed: int = RANDOM_SEED) -> Dict[str, Pipeline]:
    """Khởi tạo 3 pipeline mô hình ứng viên với StandardScaler học riêng trên tập Train."""
    return {
        "Logistic Regression": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        class_weight="balanced",
                        C=1.0,
                        max_iter=1000,
                        random_state=seed,
                    ),
                ),
            ]
        ),
        "Decision Tree": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "clf",
                    DecisionTreeClassifier(
                        max_depth=5,
                        min_samples_leaf=3,
                        class_weight="balanced",
                        random_state=seed,
                    ),
                ),
            ]
        ),
        "Random Forest": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=200,
                        max_depth=8,
                        min_samples_leaf=2,
                        class_weight="balanced_subsample",
                        random_state=seed,
                        n_jobs=1,
                    ),
                ),
            ]
        ),
    }


def split_by_session(
    df: pd.DataFrame,
    test_sessions: Tuple[str, ...] = HELD_OUT_TEST_SESSIONS,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Chia tập Train / Test tuyệt đối theo `session_id` và kiểm tra chống rò rỉ."""
    all_sessions = set(df["session_id"].unique())
    test_set = set(test_sessions)
    missing_sessions = test_set - all_sessions
    if missing_sessions:
        raise ValueError(f"Không tìm thấy mã phiên kiểm thử trong dữ liệu: {sorted(missing_sessions)}")

    train_df = df[~df["session_id"].isin(test_set)].reset_index(drop=True)
    test_df = df[df["session_id"].isin(test_set)].reset_index(drop=True)

    overlap = set(train_df["session_id"].unique()) & set(test_df["session_id"].unique())
    if overlap:
        raise AssertionError(f"Phát hiện rò rỉ phiên giữa Train và Test: {overlap}")
    if train_df.empty or test_df.empty:
        raise ValueError("Tập Train hoặc Test bị rỗng sau khi tách phiên.")

    return train_df, test_df


def compute_binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
    """Tính đầy đủ chỉ số đánh giá cho bài toán phân loại Normal (0) vs Anomalous (1)."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])

    precision_anom = float(precision_score(y_true, y_pred, pos_label=1, zero_division=0))
    recall_anom = float(recall_score(y_true, y_pred, pos_label=1, zero_division=0))
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    false_alarm_rate = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return {
        "precision_anomalous": round(precision_anom, 4),
        "recall_anomalous": round(recall_anom, 4),
        "macro_f1": round(macro_f1, 4),
        "false_alarm_rate": round(false_alarm_rate, 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }


def evaluate_train_group_cv(
    pipeline_factory_name: str,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: pd.Series,
    seed: int = RANDOM_SEED,
) -> float:
    """Đánh giá Macro F1 kiểm định chéo theo phiên (`StratifiedGroupKFold`) chỉ trên tập Train."""
    cv = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=seed)
    oof_preds = np.zeros_like(y_train)

    for tr_idx, val_idx in cv.split(X_train, y_train, groups_train):
        model = build_candidate_pipelines(seed=seed)[pipeline_factory_name]
        model.fit(X_train.iloc[tr_idx], y_train[tr_idx])
        oof_preds[val_idx] = model.predict(X_train.iloc[val_idx])

    return round(float(f1_score(y_train, oof_preds, average="macro", zero_division=0)), 4)


def _extract_feature_weights(fitted_pipeline: Pipeline) -> Dict[str, float]:
    """Trích xuất độ quan trọng hoặc độ lớn hệ số của 9 đặc trưng để phục vụ giải thích mô hình."""
    clf = fitted_pipeline.named_steps["clf"]
    if hasattr(clf, "feature_importances_"):
        raw = np.asarray(clf.feature_importances_, dtype=float)
    elif hasattr(clf, "coef_"):
        raw = np.abs(np.asarray(clf.coef_, dtype=float)).ravel()
        total = float(raw.sum())
        if total > 0:
            raw = raw / total
    else:
        return {}
    pairs = {col: round(float(val), 4) for col, val in zip(FEATURE_COLUMNS, raw)}
    return dict(sorted(pairs.items(), key=lambda item: item[1], reverse=True))


def train_and_evaluate(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    artifact_path: Path = DEFAULT_MODEL_ARTIFACT_PATH,
    evaluation_json_path: Path = DEFAULT_EVALUATION_JSON_PATH,
    version_suffix: str = "",
) -> Dict[str, Any]:
    """Thực thi trọn vẹn quy trình tách phiên, chọn mô hình qua Train-CV và đánh giá Held-out Test."""
    raw_df = pd.read_csv(dataset_path)
    df = labeled_frame(raw_df)

    train_df, test_df = split_by_session(df)

    X_train = train_df[FEATURE_COLUMNS]
    y_train = (train_df[TARGET_COLUMN] == "Anomalous").astype(int).to_numpy()
    groups_train = train_df["session_id"]

    X_test = test_df[FEATURE_COLUMNS]
    y_test = (test_df[TARGET_COLUMN] == "Anomalous").astype(int).to_numpy()

    candidates = build_candidate_pipelines(seed=RANDOM_SEED)
    comparison_rows: List[Dict[str, Any]] = []
    fitted_models: Dict[str, Pipeline] = {}
    test_details: Dict[str, Dict[str, Any]] = {}

    for name, pipeline in candidates.items():
        cv_macro_f1 = evaluate_train_group_cv(name, X_train, y_train, groups_train, seed=RANDOM_SEED)
        # Chỉ fit trên toàn bộ tập Train (StandardScaler không bao giờ nhìn thấy X_test)
        pipeline.fit(X_train, y_train)
        fitted_models[name] = pipeline

        y_test_pred = pipeline.predict(X_test)
        metrics = compute_binary_metrics(y_test, y_test_pred)
        test_details[name] = {
            **metrics,
            "train_cv_macro_f1": cv_macro_f1,
            "y_test_pred": y_test_pred,
        }
        comparison_rows.append(
            {
                "model": name,
                "train_cv_macro_f1": cv_macro_f1,
                "precision_anomalous": metrics["precision_anomalous"],
                "recall_anomalous": metrics["recall_anomalous"],
                "macro_f1": metrics["macro_f1"],
                "false_alarm_rate": metrics["false_alarm_rate"],
            }
        )

    # Chọn mô hình bàn giao dựa trên điểm kiểm định chéo trên tập Train (tránh chọn theo Test)
    best_row = max(comparison_rows, key=lambda item: item["train_cv_macro_f1"])
    best_name = str(best_row["model"])
    best_pipeline = fitted_models[best_name]
    best_test = test_details[best_name]

    slug = best_name.lower().replace(" ", "_")
    model_version = f"{slug}-{MODEL_VERSION_PREFIX}{version_suffix}"

    # Ghi nhận các dòng dự đoán sai trên tập Held-out Test để phục vụ phân tích lỗi khi bảo vệ
    best_preds = best_test["y_test_pred"]
    best_probs = best_pipeline.predict_proba(X_test)[:, 1]
    misclassified: List[Dict[str, Any]] = []
    for idx in np.where(best_preds != y_test)[0]:
        row_obj = test_df.iloc[int(idx)]
        misclassified.append(
            {
                "session_id": str(row_obj["session_id"]),
                "window_start": str(row_obj["window_start"]),
                "true_label": CLASS_LABELS[int(y_test[idx])],
                "predicted_label": CLASS_LABELS[int(best_preds[idx])],
                "anomalous_probability": round(float(best_probs[idx]), 4),
                "features": {col: round(float(row_obj[col]), 4) for col in FEATURE_COLUMNS},
            }
        )

    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_bundle = {
        "pipeline": best_pipeline,
        "model_name": best_name,
        "model_version": model_version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_columns": list(FEATURE_COLUMNS),
        "class_labels": list(CLASS_LABELS),
        "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    joblib.dump(artifact_bundle, artifact_path)

    n_test_norm = int((y_test == 0).sum())
    n_test_anom = int((y_test == 1).sum())
    n_train_norm = int((y_train == 0).sum())
    n_train_anom = int((y_train == 1).sum())

    repeated = overlap_mask(train_df, test_df)
    unique_test = ~repeated
    audit = {
        "sha256": sha256(dataset_path.read_bytes()).hexdigest(),
        "windows": len(df),
        "sessions": int(df["session_id"].nunique()),
        "class_counts": df[TARGET_COLUMN].value_counts().to_dict(),
        "train_windows": len(train_df),
        "test_windows": len(test_df),
        "overlap_windows": int(repeated.sum()),
        "unseen_windows": int(unique_test.sum()),
        "unseen_metrics": compute_binary_metrics(y_test[unique_test], best_preds[unique_test])
                          if unique_test.any() else None,
    }
    evaluation_payload: Dict[str, Any] = {
        "data_audit": audit,
        "model_name": best_name,
        "model_version": model_version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "evaluation_split": (
            f"Group Split theo session_id — Held-out Test: {test_df['session_id'].nunique()} phiên / "
            f"{len(test_df)} cửa sổ ({n_test_norm} Normal, {n_test_anom} Anomalous); "
            f"Train: {train_df['session_id'].nunique()} phiên / {len(train_df)} cửa sổ "
            f"({n_train_norm} Normal, {n_train_anom} Anomalous)"
        ),
        "selection_criterion": "Chọn mô hình theo Macro F1 cao nhất trên StratifiedGroupKFold (4-fold) của tập Train",
        "precision_anomalous": best_test["precision_anomalous"],
        "recall_anomalous": best_test["recall_anomalous"],
        "macro_f1": best_test["macro_f1"],
        "false_alarm_rate": best_test["false_alarm_rate"],
        "class_labels": list(CLASS_LABELS),
        "confusion_matrix": best_test["confusion_matrix"],
        "models": comparison_rows,
        "feature_importances": _extract_feature_weights(best_pipeline),
        "train_sessions": sorted(train_df["session_id"].unique().tolist()),
        "test_sessions": sorted(test_df["session_id"].unique().tolist()),
        "misclassified_test_windows": misclassified,
        "reproduce_command": ("python -m ml_pipeline.extend <provenance.csv>" if version_suffix
                              else "python ml_pipeline/train_model.py"),
    }

    evaluation_json_path.parent.mkdir(parents=True, exist_ok=True)
    evaluation_json_path.write_text(
        json.dumps(evaluation_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return evaluation_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Huấn luyện và so sánh 3 mô hình phát hiện bất thường 802.11.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--artifact", type=Path, default=DEFAULT_MODEL_ARTIFACT_PATH)
    parser.add_argument("--eval-out", type=Path, default=DEFAULT_EVALUATION_JSON_PATH)
    args = parser.parse_args()

    payload = train_and_evaluate(
        dataset_path=args.dataset,
        artifact_path=args.artifact,
        evaluation_json_path=args.eval_out,
    )
    print(f"Mô hình được chọn: {payload['model_name']} ({payload['model_version']})")
    print(f"Tập đánh giá:      {payload['evaluation_split']}")
    print("\nBảng so sánh 3 mô hình:")
    print(pd.DataFrame(payload["models"]).to_string(index=False))
    print("\nMa trận nhầm lẫn trên Held-out Test [Normal, Anomalous]:")
    print(pd.DataFrame(payload["confusion_matrix"], index=payload["class_labels"], columns=payload["class_labels"]))
    print(f"\nSố cửa sổ dự đoán sai trên Held-out Test: {len(payload['misclassified_test_windows'])}")
    for item in payload["misclassified_test_windows"]:
        print(
            f" - {item['session_id']} @ {item['window_start']}: "
            f"thực tế={item['true_label']} -> dự đoán={item['predicted_label']} "
            f"(prob={item['anomalous_probability']})"
        )


if __name__ == "__main__":
    main()
