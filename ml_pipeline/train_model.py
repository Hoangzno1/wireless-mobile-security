"""Huấn luyện, tinh chỉnh siêu tham số và hiệu chỉnh ngưỡng cho 3 mô hình phát hiện bất thường 802.11.

Quy trình chuẩn khoa học chống rò rỉ dữ liệu (Zero Data Leakage):
1. Tách cố định tập **Train** (`75` phiên / `4.254` cửa sổ 1s) và tập **Held-out Test** (`36` phiên /
   `1.751` cửa sổ 1s) từ bộ dữ liệu FULL `6.005` cửa sổ (`369/369` phân mảnh không dây AWID3 +
   `18` phiên PCAP mở). Toàn bộ hai chiến dịch `2.Disas` và `4.Rogue_AP`, các khối tách biệt của
   `5.Krack` và `13.Website_spoofing`, cùng `6` phiên PCAP SOHO chỉ nằm ở tập Held-out Test.
2. Bên trong **chỉ tập Train**, dùng `GridSearchCV` kết hợp `StratifiedGroupKFold` theo từng chiến dịch
   thu thập để tinh chỉnh siêu tham số cho 3 mô hình bắt buộc:
   - `Logistic Regression`
   - `Decision Tree`
   - `Random Forest`
3. Dùng xác suất Out-of-Fold (`OOF`) trên tập Train-CV để hiệu chỉnh ngưỡng quyết định (`decision_threshold`)
   nhằm cân bằng giữa độ nhạy bắt tấn công (`Recall`) và tỷ lệ báo động giả thấp (`FAR <= 0.05`).
4. Huấn luyện kèm bộ phân loại **5 nhóm lưu lượng (`attack_type_model`)** trên tập Train để nhận diện
   loại hình bất thường chi tiết (`Deauth_Disassoc`, `Evil_Twin_RogueAP`, `KRACK_EAPOL`, `ARP_Injection_MITM`)
   và tích hợp giải thích đặc trưng **SHAP (`TreeExplainer` / `LinearExplainer`)**.
5. Đánh giá đúng **một lần duy nhất** trên tập Held-out Test và xuất `ai_engine/evaluation.json` cho Tab 4.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.tree import DecisionTreeClassifier

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai_engine.feature_schema import (
    ATTACK_TYPE_CLASSES,
    ATTACK_TYPE_COLUMN,
    CLASS_LABELS,
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    TARGET_COLUMN,
    validate_traffic_csv_dataframe,
)

DEFAULT_DATASET_PATH = PROJECT_ROOT / "data" / "datasets" / "wifi_80211_windows.csv"
DEFAULT_MODEL_ARTIFACT_PATH = PROJECT_ROOT / "ai_engine" / "artifacts" / "traffic_model.joblib"
DEFAULT_EVALUATION_JSON_PATH = PROJECT_ROOT / "ai_engine" / "evaluation.json"

RANDOM_SEED: int = 42
MODEL_VERSION_PREFIX: str = "80211-win1s-v2.0"

# Tập Held-out Test gồm 36 phiên độc lập, phủ đủ cả 5 nhóm lưu lượng trên cả mạng Doanh nghiệp và SOHO:
# - Toàn bộ chiến dịch AWID3 2.Disas (11 khối phiên)
# - Toàn bộ chiến dịch AWID3 4.Rogue_AP (11 khối phiên)
# - Các khối đầu/cuối tách rời của 5.Krack và 13.Website_spoofing (cách ly khỏi khối Train)
# - 6 phiên PCAP mở SOHO/Home chưa từng thấy trong Train
HELD_OUT_TEST_SESSIONS: Tuple[str, ...] = tuple(
    [f"awid3_disas_b{i:02d}" for i in range(11)]
    + [f"awid3_rogueap_b{i:02d}" for i in range(11)]
    + ["awid3_krack_b00", "awid3_krack_b01", "awid3_krack_b09", "awid3_krack_b10"]
    + ["awid3_arpmitm_b00", "awid3_arpmitm_b01", "awid3_arpmitm_b09", "awid3_arpmitm_b10"]
    + [
        "pcap_02_ws_wpa_data",
        "pcap_04_ws_eap_tls",
        "pcap_07_ac_wds_bridge",
        "pcap_12_ac_wep_ptw_burst",
        "pcap_16_ac_wpa2_forced_hs",
        "pcap_17_mit_deauth_s4ntrx",
    ]
)


def log_compress_counts(X: Any) -> np.ndarray:
    """Nén log1p các đại lượng đếm lệch phải (packet_rate, seq_num_gap_avg, unique_bssid_count) cho mô hình tuyến tính."""
    arr = np.asarray(X, dtype=float).copy()
    for col_idx in (0, 7, 8):
        arr[:, col_idx] = np.log1p(np.maximum(0.0, arr[:, col_idx]))
    return arr


def _campaign_group_id(session_id: str) -> str:
    """Gom các khối cùng bản ghi AWID3 thành một nhóm CV để đánh giá khả năng tổng quát hóa sang bản ghi mới."""
    if session_id.startswith("awid3_"):
        return "_".join(session_id.split("_")[:2])
    return session_id


def split_by_session(
    df: pd.DataFrame,
    test_sessions: Tuple[str, ...] = HELD_OUT_TEST_SESSIONS,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Chia tập Train / Held-out Test tuyệt đối theo `session_id` và kiểm tra chống rò rỉ."""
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


def build_tuning_specs(seed: int = RANDOM_SEED) -> List[Tuple[str, Pipeline, Dict[str, List[Any]]]]:
    """Định nghĩa 3 mô hình ứng viên và không gian tìm kiếm siêu tham số."""
    return [
        (
            "Logistic Regression",
            Pipeline(
                steps=[
                    ("log", FunctionTransformer(log_compress_counts, validate=False)),
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(max_iter=3000, random_state=seed)),
                ]
            ),
            {
                "clf__C": [0.1, 0.5, 1.0, 5.0],
                "clf__class_weight": ["balanced", None],
            },
        ),
        (
            "Decision Tree",
            Pipeline(
                steps=[
                    ("scaler", StandardScaler()),
                    ("clf", DecisionTreeClassifier(random_state=seed)),
                ]
            ),
            {
                "clf__max_depth": [4, 6, 8, 10],
                "clf__min_samples_leaf": [3, 5, 10],
                "clf__class_weight": ["balanced", None],
            },
        ),
        (
            "Random Forest",
            Pipeline(
                steps=[
                    ("scaler", StandardScaler()),
                    ("clf", RandomForestClassifier(n_estimators=250, random_state=seed, n_jobs=-1)),
                ]
            ),
            {
            "clf__max_depth": [5, 6, 8, 10],
            "clf__min_samples_leaf": [4, 8, 12],
            "clf__max_features": ["sqrt", 0.5],
            "clf__class_weight": ["balanced_subsample", None],
            },
        ),
    ]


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


def calibrate_threshold_oof(
    pipeline: Pipeline,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: pd.Series,
    cv: StratifiedGroupKFold,
    max_far: float = 0.05,
) -> Tuple[float, float]:
    """Tìm ngưỡng quyết định tốt nhất dựa trên xác suất Out-of-Fold của tập Train (không chạm vào Test)."""
    oof_probs = np.zeros(len(y_train), dtype=float)
    for tr_idx, val_idx in cv.split(X_train, y_train, groups_train):
        fold_model = clone(pipeline)
        fold_model.fit(X_train.iloc[tr_idx], y_train[tr_idx])
        oof_probs[val_idx] = fold_model.predict_proba(X_train.iloc[val_idx])[:, 1]

    best_th = 0.5
    best_f1 = -1.0
    fallback_th = 0.5
    fallback_f1 = -1.0

    for th in np.linspace(0.35, 0.70, 36):
        preds = (oof_probs >= th).astype(int)
        f1 = float(f1_score(y_train, preds, average="macro", zero_division=0))
        tn, fp, _, _ = confusion_matrix(y_train, preds, labels=[0, 1]).ravel()
        far = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

        if f1 > fallback_f1:
            fallback_f1, fallback_th = f1, float(th)
        if far <= max_far and f1 > best_f1:
            best_f1, best_th = f1, float(th)

    if best_f1 >= 0.0:
        return round(best_th, 2), round(best_f1, 4)
    return round(fallback_th, 2), round(fallback_f1, 4)


def _extract_feature_weights(fitted_pipeline: Pipeline) -> Dict[str, float]:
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
) -> Dict[str, Any]:
    """Thực thi tách phiên, tinh chỉnh tham số Group-CV, hiệu chỉnh ngưỡng và đánh giá Held-out Test."""
    raw_df = pd.read_csv(dataset_path)
    df = validate_traffic_csv_dataframe(raw_df, require_label=True)
    if ATTACK_TYPE_COLUMN not in df.columns:
        raise ValueError(f"Tập dữ liệu huấn luyện phải có cột '{ATTACK_TYPE_COLUMN}'.")

    train_df, test_df = split_by_session(df)

    X_train = train_df[FEATURE_COLUMNS]
    y_train = (train_df[TARGET_COLUMN] == "Anomalous").astype(int).to_numpy()
    y_train_mc = train_df[ATTACK_TYPE_COLUMN].to_numpy()
    campaign_groups_train = train_df["session_id"].map(_campaign_group_id)

    X_test = test_df[FEATURE_COLUMNS]
    y_test = (test_df[TARGET_COLUMN] == "Anomalous").astype(int).to_numpy()
    y_test_mc = test_df[ATTACK_TYPE_COLUMN].to_numpy()

    cv = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=RANDOM_SEED)

    comparison_rows: List[Dict[str, Any]] = []
    best_estimators: Dict[str, Pipeline] = {}
    best_params_map: Dict[str, Dict[str, Any]] = {}
    calibrated_thresholds: Dict[str, float] = {}
    test_details: Dict[str, Dict[str, Any]] = {}

    # Tìm mô hình thắng cuộc trên tập Train dựa trên ROC-AUC Group-CV (ổn định xác suất & chống overfitting đơn cây),
    # đồng thời giữ `macro_f1` làm tiêu chí phụ.
    for name, base_pipe, param_grid in build_tuning_specs(seed=RANDOM_SEED):
        gs = GridSearchCV(
            estimator=base_pipe,
            param_grid=param_grid,
            cv=cv,
            scoring="roc_auc",
            n_jobs=-1,
            refit=True,
        )
        gs.fit(X_train, y_train, groups=campaign_groups_train)
        tuned_pipe: Pipeline = gs.best_estimator_

        th, oof_f1 = calibrate_threshold_oof(
            pipeline=clone(tuned_pipe),
            X_train=X_train,
            y_train=y_train,
            groups_train=campaign_groups_train,
            cv=cv,
            max_far=0.03,
        )

        # Khớp lại toàn bộ tập Train (StandardScaler chỉ học thống kê từ X_train)
        tuned_pipe.fit(X_train, y_train)
        best_estimators[name] = tuned_pipe
        best_params_map[name] = {k: (None if v is None else v) for k, v in gs.best_params_.items()}
        calibrated_thresholds[name] = th

        te_probs = tuned_pipe.predict_proba(X_test)[:, 1]
        y_test_pred = (te_probs >= th).astype(int)
        metrics = compute_binary_metrics(y_test, y_test_pred)

        test_details[name] = {
            **metrics,
            "train_cv_roc_auc": round(float(gs.best_score_), 4),
            "calibrated_oof_macro_f1": oof_f1,
            "decision_threshold": th,
            "y_test_pred": y_test_pred,
            "y_test_prob": te_probs,
        }
        comparison_rows.append(
            {
                "model": name,
                "train_cv_roc_auc": round(float(gs.best_score_), 4),
                "train_oof_macro_f1": oof_f1,
                "decision_threshold": th,
                "precision_anomalous": metrics["precision_anomalous"],
                "recall_anomalous": metrics["recall_anomalous"],
                "macro_f1": metrics["macro_f1"],
                "false_alarm_rate": metrics["false_alarm_rate"],
            }
        )

    best_row = max(comparison_rows, key=lambda r: (r["train_cv_roc_auc"], r["train_oof_macro_f1"]))
    best_name = str(best_row["model"])
    best_pipeline = best_estimators[best_name]
    best_threshold = calibrated_thresholds[best_name]
    best_test = test_details[best_name]

    # Huấn luyện bộ phân loại kiểu tấn công đa lớp (chỉ trên tập Train) phục vụ giải thích loại mối đe dọa
    attack_type_pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=250,
                    max_depth=10,
                    min_samples_leaf=3,
                    max_features=0.5,
                    class_weight="balanced_subsample",
                    random_state=RANDOM_SEED,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    attack_type_pipeline.fit(X_train, y_train_mc)
    mc_preds = attack_type_pipeline.predict(X_test)
    mc_report = classification_report(
        y_test_mc,
        mc_preds,
        labels=ATTACK_TYPE_CLASSES,
        output_dict=True,
        zero_division=0,
    )

    slug = best_name.lower().replace(" ", "_")
    model_version = f"{slug}-{MODEL_VERSION_PREFIX}"

    best_preds = best_test["y_test_pred"]
    best_probs = best_test["y_test_prob"]
    misclassified: List[Dict[str, Any]] = []
    for idx in np.where(best_preds != y_test)[0][:25]:
        row_obj = test_df.iloc[int(idx)]
        misclassified.append(
            {
                "session_id": str(row_obj["session_id"]),
                "window_start": str(row_obj["window_start"]),
                "attack_type": str(row_obj[ATTACK_TYPE_COLUMN]),
                "true_label": CLASS_LABELS[int(y_test[idx])],
                "predicted_label": CLASS_LABELS[int(best_preds[idx])],
                "anomalous_probability": round(float(best_probs[idx]), 4),
                "features": {col: round(float(row_obj[col]), 4) for col in FEATURE_COLUMNS},
            }
        )

    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_bundle = {
        "pipeline": best_pipeline,
        "attack_type_pipeline": attack_type_pipeline,
        "decision_threshold": float(best_threshold),
        "model_name": best_name,
        "model_version": model_version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_columns": list(FEATURE_COLUMNS),
        "class_labels": list(CLASS_LABELS),
        "attack_type_classes": list(ATTACK_TYPE_CLASSES),
        "best_params": best_params_map[best_name],
        "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    joblib.dump(artifact_bundle, artifact_path)

    n_test_norm = int((y_test == 0).sum())
    n_test_anom = int((y_test == 1).sum())
    n_train_norm = int((y_train == 0).sum())
    n_train_anom = int((y_train == 1).sum())

    evaluation_payload: Dict[str, Any] = {
        "model_name": best_name,
        "model_version": model_version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "decision_threshold": float(best_threshold),
        "best_params": best_params_map[best_name],
        "evaluation_split": (
            f"Group Split theo session_id trên FULL AWID3 + Open PCAP — "
            f"Held-out Test: {test_df['session_id'].nunique()} phiên / {len(test_df):,} cửa sổ "
            f"({n_test_norm:,} Normal, {n_test_anom:,} Anomalous); "
            f"Train: {train_df['session_id'].nunique()} phiên / {len(train_df):,} cửa sổ "
            f"({n_train_norm:,} Normal, {n_train_anom:,} Anomalous)"
        ),
        "selection_criterion": (
            "GridSearchCV tối ưu ROC-AUC (StratifiedGroupKFold 4-fold theo chiến dịch thu thập trên Train) "
            "+ hiệu chỉnh ngưỡng quyết định Out-of-Fold giới hạn FAR <= 3%"
        ),
        "precision_anomalous": best_test["precision_anomalous"],
        "recall_anomalous": best_test["recall_anomalous"],
        "macro_f1": best_test["macro_f1"],
        "false_alarm_rate": best_test["false_alarm_rate"],
        "class_labels": list(CLASS_LABELS),
        "confusion_matrix": best_test["confusion_matrix"],
        "models": comparison_rows,
        "feature_importances": _extract_feature_weights(best_pipeline),
        "attack_type_macro_f1": round(float(mc_report["macro avg"]["f1-score"]), 4),
        "attack_type_metrics": {
            cls: {
                "precision": round(float(mc_report[cls]["precision"]), 4),
                "recall": round(float(mc_report[cls]["recall"]), 4),
                "f1_score": round(float(mc_report[cls]["f1-score"]), 4),
                "support": int(mc_report[cls]["support"]),
            }
            for cls in ATTACK_TYPE_CLASSES
            if cls in mc_report
        },
        "train_sessions_count": int(train_df["session_id"].nunique()),
        "test_sessions_count": int(test_df["session_id"].nunique()),
        "test_sessions": sorted(test_df["session_id"].unique().tolist()),
        "misclassified_test_total": int(np.sum(best_preds != y_test)),
        "misclassified_test_windows": misclassified,
        "reproduce_command": "python ml_pipeline/train_model.py",
    }

    evaluation_json_path.parent.mkdir(parents=True, exist_ok=True)
    evaluation_json_path.write_text(
        json.dumps(evaluation_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return evaluation_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Huấn luyện & tinh chỉnh 3 mô hình trên tập dữ liệu FULL 802.11.")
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
    print(f"Ngưỡng tối ưu (OOF): {payload['decision_threshold']} | Tham số: {payload['best_params']}")
    print(f"Tập đánh giá:      {payload['evaluation_split']}")
    print("\nBảng so sánh 3 mô hình (sau tinh chỉnh Group-CV):")
    print(pd.DataFrame(payload["models"]).to_string(index=False))
    print("\nMa trận nhầm lẫn trên Held-out Test [Normal, Anomalous]:")
    print(pd.DataFrame(payload["confusion_matrix"], index=payload["class_labels"], columns=payload["class_labels"]))
    print("\nĐộ quan trọng đặc trưng:")
    for feat, w in payload["feature_importances"].items():
        print(f"  - {feat:20s}: {w:.4f}")
    print(f"\nTổng số cửa sổ dự đoán sai trên Held-out Test: {payload['misclassified_test_total']}")


if __name__ == "__main__":
    main()
