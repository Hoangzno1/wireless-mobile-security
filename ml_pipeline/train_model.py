"""Huấn luyện, tinh chỉnh siêu tham số (Group-CV) và đánh giá 3 mô hình trên 6.005 cửa sổ 802.11 thực tế.

Thiết kế chống rò rỉ dữ liệu nghiêm ngặt (Purged Temporal & Session Group Split):
1. Tách tập `Train` và `Held-out Test` hoàn toàn theo `session_id` (31 phiên Test độc lập đại diện đủ
   cả 8 chiến dịch không dây AWID3 lẫn các phiên PCAP SOHO, phủ đủ 5 nhóm lưu lượng).
2. Áp dụng vùng đệm cách ly thời gian (**Purged Embargo = 10 giây**): mọi cửa sổ trong tập `Train`
   nằm cách ranh giới khối `Held-out Test` cùng chiến dịch dưới 10 giây đều bị loại bỏ khỏi `Train`,
   đảm bảo `min |t_train - t_test| >= 10s`, triệt tiêu hoàn toàn rò rỉ tự tương quan chuỗi thời gian.
3. Tinh chỉnh siêu tham số (`GridSearchCV`) và hiệu chỉnh ngưỡng quyết định (`decision_threshold`)
   chỉ sử dụng kiểm định chéo 5-fold theo nhóm (`StratifiedGroupKFold`) bên trong tập `Train`.
   `StandardScaler` chỉ học trên tập `Train`. Tập `Held-out Test` chỉ được chạm đúng 1 lần ở bước đo cuối.
4. Huấn luyện kèm bộ phân loại đa lớp (`attack_type_pipeline`) trên tập `Train` để nhận diện chi tiết
   5 nhóm (`Normal`, `Deauth_Disassoc`, `Evil_Twin_RogueAP`, `KRACK_EAPOL`, `ARP_Injection_MITM`)
   và lưu tập nền tham chiếu phục vụ giải thích `SHAP` ở bước suy diễn.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from hashlib import sha256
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
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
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
DEFAULT_HELDOUT_SAMPLE_PATH = PROJECT_ROOT / "data" / "samples" / "test_heldout_sessions.csv"

RANDOM_SEED: int = 42
MODEL_VERSION_PREFIX: str = "awid3full-win1s-v2.0"
EMBARGO_SECONDS: int = 10

# 31 phiên Held-out Test khóa cố định theo phân tầng thời gian & nguồn thu thập:
# - Mỗi chiến dịch trong 8 chiến dịch AWID3 giữ lại khối Normal giữa kỳ (b05) và các khối tấn công cuối kỳ (b09, b10; eviltwin giữ b13..b15).
# - 6 phiên PCAP SOHO độc lập (3 phiên Normal + 1 phiên WEP flood + 2 phiên Deauth/EAPOL).
HELD_OUT_TEST_SESSIONS: Tuple[str, ...] = (
    # AWID3 Held-out Normal & Attack blocks across all 8 wireless campaigns (25 blocks)
    "awid3_deauth_b05",
    "awid3_deauth_b09",
    "awid3_deauth_b10",
    "awid3_disas_b05",
    "awid3_disas_b09",
    "awid3_disas_b10",
    "awid3_reassoc_b05",
    "awid3_reassoc_b09",
    "awid3_reassoc_b10",
    "awid3_rogueap_b05",
    "awid3_rogueap_b09",
    "awid3_rogueap_b10",
    "awid3_krack_b05",
    "awid3_krack_b09",
    "awid3_krack_b10",
    "awid3_kr00k_b05",
    "awid3_kr00k_b09",
    "awid3_kr00k_b10",
    "awid3_eviltwin_b05",
    "awid3_eviltwin_b13",
    "awid3_eviltwin_b14",
    "awid3_eviltwin_b15",
    "awid3_arpmitm_b05",
    "awid3_arpmitm_b09",
    "awid3_arpmitm_b10",
    # Open-source SOHO PCAP Held-out sessions (6 sessions)
    "pcap_02_ws_wpa_data",
    "pcap_04_ws_eap_tls",
    "pcap_07_ac_wds_bridge",
    "pcap_12_ac_wep_ptw_burst",
    "pcap_16_ac_wpa2_forced_hs",
    "pcap_17_mit_deauth_s4ntrx",
)


def _campaign_key(session_id: str) -> str:
    """Xác định tên chiến dịch gốc của một mã phiên để kiểm tra vùng đệm thời gian (embargo)."""
    if session_id.startswith("awid3_"):
        parts = session_id.split("_")
        if len(parts) >= 3:
            return f"{parts[0]}_{parts[1]}"
    return session_id


def split_by_session(
    df: pd.DataFrame,
    test_sessions: Tuple[str, ...] = HELD_OUT_TEST_SESSIONS,
    embargo_sec: int = EMBARGO_SECONDS,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Tách tập Train / Held-out Test theo `session_id` kèm vùng cách ly Purged Embargo `embargo_sec` giây."""
    all_sessions = set(df["session_id"].unique())
    test_set = set(test_sessions)
    missing = test_set - all_sessions
    if missing:
        raise ValueError(f"Không tìm thấy mã phiên kiểm thử trong bộ dữ liệu: {sorted(missing)}")

    work = df.copy()
    work["_ts"] = pd.to_datetime(work["window_start"], utc=True)
    work["_camp"] = work["session_id"].map(_campaign_key)

    test_mask = work["session_id"].isin(test_set)
    test_df = work.loc[test_mask].copy()
    raw_train_df = work.loc[~test_mask].copy()

    # Loại bỏ (purge) các cửa sổ Train nằm cách bất kỳ cửa sổ Test nào cùng chiến dịch dưới `embargo_sec` giây
    purge_indices: List[int] = []
    if embargo_sec > 0:
        embargo_delta = pd.Timedelta(seconds=embargo_sec)
        for camp, test_grp in test_df.groupby("_camp"):
            train_camp = raw_train_df.loc[raw_train_df["_camp"] == camp]
            if train_camp.empty:
                continue
            test_times = np.sort(test_grp["_ts"].to_numpy(dtype="datetime64[ns]"))
            train_times = train_camp["_ts"].to_numpy(dtype="datetime64[ns]")
            # Tìm khoảng cách gần nhất tới tập test_times bằng binary search
            pos = np.searchsorted(test_times, train_times)
            min_dist_ns = np.full(len(train_times), np.iinfo(np.int64).max, dtype=np.int64)
            valid_right = pos < len(test_times)
            if valid_right.any():
                diff_r = np.abs((test_times[pos[valid_right]] - train_times[valid_right]).astype("timedelta64[ns]").astype(np.int64))
                min_dist_ns[valid_right] = np.minimum(min_dist_ns[valid_right], diff_r)
            valid_left = pos > 0
            if valid_left.any():
                diff_l = np.abs((train_times[valid_left] - test_times[pos[valid_left] - 1]).astype("timedelta64[ns]").astype(np.int64))
                min_dist_ns[valid_left] = np.minimum(min_dist_ns[valid_left], diff_l)

            within_embargo = min_dist_ns < int(embargo_delta.value)
            if within_embargo.any():
                purge_indices.extend(train_camp.index[within_embargo].tolist())

    purged_count = len(purge_indices)
    clean_train_df = raw_train_df.drop(index=purge_indices).drop(columns=["_ts", "_camp"]).reset_index(drop=True)
    clean_test_df = test_df.drop(columns=["_ts", "_camp"]).reset_index(drop=True)

    overlap = set(clean_train_df["session_id"].unique()) & set(clean_test_df["session_id"].unique())
    if overlap:
        raise AssertionError(f"Phát hiện rò rỉ session_id giữa Train và Test: {overlap}")

    clean_train_df.attrs["purged_count"] = purged_count
    return clean_train_df, clean_test_df


def build_candidate_pipelines(seed: int = RANDOM_SEED) -> Dict[str, Pipeline]:
    """Trả về 3 pipeline chuẩn (Logistic Regression, Decision Tree, Random Forest) đã gắn StandardScaler."""
    return {
        "Logistic Regression": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1500, class_weight="balanced", random_state=seed)),
            ]
        ),
        "Decision Tree": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                ("clf", DecisionTreeClassifier(max_depth=7, min_samples_leaf=5, class_weight="balanced", random_state=seed)),
            ]
        ),
        "Random Forest": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                ("clf", RandomForestClassifier(n_estimators=200, max_depth=16, min_samples_leaf=2, random_state=seed, n_jobs=-1)),
            ]
        ),
    }


def build_tuning_spaces(seed: int = RANDOM_SEED) -> Dict[str, Tuple[Pipeline, Dict[str, List[Any]]]]:
    """Định nghĩa không gian tinh chỉnh siêu tham số cho 3 mô hình chuẩn theo yêu cầu README."""
    return {
        "Logistic Regression": (
            Pipeline(
                steps=[
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(max_iter=1500, random_state=seed)),
                ]
            ),
            {
                "clf__C": [0.1, 0.5, 1.0, 5.0, 10.0],
                "clf__class_weight": [None, "balanced"],
            },
        ),
        "Decision Tree": (
            Pipeline(
                steps=[
                    ("scaler", StandardScaler()),
                    ("clf", DecisionTreeClassifier(random_state=seed)),
                ]
            ),
            {
                "clf__max_depth": [5, 7, 10, 14],
                "clf__min_samples_leaf": [2, 5, 10],
                "clf__class_weight": [None, "balanced"],
            },
        ),
        "Random Forest": (
            Pipeline(
                steps=[
                    ("scaler", StandardScaler()),
                    ("clf", RandomForestClassifier(random_state=seed, n_jobs=-1)),
                ]
            ),
            {
                "clf__n_estimators": [200, 300],
                "clf__max_depth": [10, 16, None],
                "clf__min_samples_leaf": [1, 2, 4],
                "clf__class_weight": [None, "balanced_subsample"],
            },
        ),
    }


def calibrate_oof_threshold(
    estimator: Pipeline,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: pd.Series,
    seed: int = RANDOM_SEED,
) -> Tuple[float, float, float]:
    """Tìm ngưỡng xác suất tối ưu trên dự đoán Out-of-Fold (5-fold Group CV) của tập Train."""
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    oof_probs = cross_val_predict(
        estimator,
        X_train,
        y_train,
        groups=groups_train,
        cv=cv,
        method="predict_proba",
        n_jobs=-1,
    )[:, 1]

    best_thr = 0.55
    best_score = -1e9
    for thr in np.linspace(0.50, 0.80, 31):
        preds = (oof_probs >= thr).astype(int)
        cm = confusion_matrix(y_train, preds, labels=[0, 1])
        tn, fp = int(cm[0, 0]), int(cm[0, 1])
        far = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        macro_f1 = float(f1_score(y_train, preds, average="macro", zero_division=0))
        # Trong WIDS thực tế, mô hình phải đạt Macro F1 cao đồng thời giữ tỷ lệ báo động giả thấp (<= 2.5%)
        score = macro_f1 - 2.5 * max(0.0, far - 0.025)
        if score > best_score:
            best_score = score
            best_thr = float(round(thr, 2))

    final_preds = (oof_probs >= best_thr).astype(int)
    cm_fin = confusion_matrix(y_train, final_preds, labels=[0, 1])
    tn_f, fp_f = int(cm_fin[0, 0]), int(cm_fin[0, 1])
    final_oof_far = float(fp_f / (fp_f + tn_f)) if (fp_f + tn_f) > 0 else 0.0
    final_oof_f1 = float(f1_score(y_train, final_preds, average="macro", zero_division=0))
    return best_thr, round(final_oof_f1, 4), round(final_oof_far, 4)


def compute_binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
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


def _extract_feature_weights(fitted_pipeline: Pipeline) -> Dict[str, float]:
    clf = fitted_pipeline.named_steps["clf"]
    if hasattr(clf, "feature_importances_"):
        raw = np.asarray(clf.feature_importances_, dtype=float)
    elif hasattr(clf, "coef_"):
        raw = np.abs(np.asarray(clf.coef_, dtype=float)).ravel()
        tot = float(raw.sum())
        if tot > 0:
            raw = raw / tot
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
    """Thực thi trọn vẹn quy trình Purged Group Split, GridSearchCV 5-fold, Threshold Calibration & Đánh giá."""
    raw_df = pd.read_csv(dataset_path)
    df = validate_traffic_csv_dataframe(raw_df, require_label=True)

    train_df, test_df = split_by_session(df)
    purged_count = int(train_df.attrs.get("purged_count", 0))

    X_train = train_df[FEATURE_COLUMNS]
    y_train = (train_df[TARGET_COLUMN] == "Anomalous").astype(int).to_numpy()
    groups_train = train_df["session_id"]

    X_test = test_df[FEATURE_COLUMNS]
    y_test = (test_df[TARGET_COLUMN] == "Anomalous").astype(int).to_numpy()

    cv_inner = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
    tuning_spaces = build_tuning_spaces(seed=RANDOM_SEED)

    comparison_rows: List[Dict[str, Any]] = []
    fitted_models: Dict[str, Pipeline] = {}
    thresholds: Dict[str, float] = {}
    best_params_by_model: Dict[str, Dict[str, Any]] = {}
    test_details: Dict[str, Dict[str, Any]] = {}

    for name, (base_pipe, param_grid) in tuning_spaces.items():
        search = GridSearchCV(
            estimator=base_pipe,
            param_grid=param_grid,
            scoring="f1_macro",
            cv=cv_inner,
            n_jobs=-1,
            refit=True,
        )
        search.fit(X_train, y_train, groups=groups_train)
        best_est: Pipeline = search.best_estimator_
        best_params_by_model[name] = search.best_params_

        opt_thr, oof_macro_f1, oof_far = calibrate_oof_threshold(
            estimator=best_est,
            X_train=X_train,
            y_train=y_train,
            groups_train=groups_train,
            seed=RANDOM_SEED,
        )
        # Fit lại trên toàn bộ X_train (StandardScaler không bao giờ nhìn thấy X_test)
        best_est.fit(X_train, y_train)
        fitted_models[name] = best_est
        thresholds[name] = opt_thr

        test_probs = best_est.predict_proba(X_test)[:, 1]
        y_test_pred = (test_probs >= opt_thr).astype(int)
        metrics = compute_binary_metrics(y_test, y_test_pred)

        test_details[name] = {
            **metrics,
            "train_cv_macro_f1": oof_macro_f1,
            "train_cv_false_alarm_rate": oof_far,
            "decision_threshold": opt_thr,
            "y_test_pred": y_test_pred,
            "y_test_prob": test_probs,
        }
        comparison_rows.append(
            {
                "model": name,
                "train_cv_macro_f1": oof_macro_f1,
                "train_cv_far": oof_far,
                "decision_threshold": opt_thr,
                "precision_anomalous": metrics["precision_anomalous"],
                "recall_anomalous": metrics["recall_anomalous"],
                "macro_f1": metrics["macro_f1"],
                "false_alarm_rate": metrics["false_alarm_rate"],
            }
        )

    # Chọn mô hình bàn giao dựa trên điểm OOF Macro F1 kết hợp ràng buộc báo động giả OOF <= 2.5% trên tập Train
    best_row = max(
        comparison_rows,
        key=lambda item: item["train_cv_macro_f1"] - 2.5 * max(0.0, item["train_cv_far"] - 0.025),
    )
    best_name = str(best_row["model"])
    best_pipeline = fitted_models[best_name]
    best_thr = thresholds[best_name]
    best_test = test_details[best_name]

    # Huấn luyện bộ phân loại đa lớp (4 nhóm tấn công cụ thể) trên các cửa sổ Anomalous của tập Train
    # để khi mô hình chính kết luận Anomalous, hệ thống chỉ rõ luôn thuộc kiểu tấn công nào!
    attack_only_classes = [c for c in ATTACK_TYPE_CLASSES if c != "Normal"]
    multiclass_pipeline: Pipeline | None = None
    multiclass_macro_f1: float | None = None
    if ATTACK_TYPE_COLUMN in train_df.columns:
        anom_train = train_df.loc[train_df[TARGET_COLUMN] == "Anomalous"].reset_index(drop=True)
        X_atk_tr = anom_train[FEATURE_COLUMNS]
        y_atk_tr = anom_train[ATTACK_TYPE_COLUMN].to_numpy()

        multiclass_pipeline = Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=250,
                        max_depth=14,
                        min_samples_leaf=2,
                        class_weight="balanced_subsample",
                        random_state=RANDOM_SEED,
                        n_jobs=1,
                    ),
                ),
            ]
        )
        multiclass_pipeline.fit(X_atk_tr, y_atk_tr)

        if ATTACK_TYPE_COLUMN in test_df.columns:
            anom_test = test_df.loc[test_df[TARGET_COLUMN] == "Anomalous"]
            if not anom_test.empty:
                atk_preds_te = multiclass_pipeline.predict(anom_test[FEATURE_COLUMNS])
                multiclass_macro_f1 = round(
                    float(f1_score(anom_test[ATTACK_TYPE_COLUMN], atk_preds_te, average="macro", zero_division=0)),
                    4,
                )

    # Trích mẫu nền (120 dòng đại diện từ tập Train đã qua StandardScaler) phục vụ SHAP Explainer nhanh & chính xác
    rng = np.random.default_rng(RANDOM_SEED)
    bg_size = min(120, len(X_train))
    bg_indices = rng.choice(len(X_train), size=bg_size, replace=False)
    shap_background_raw = X_train.iloc[bg_indices].reset_index(drop=True)

    # Đặt n_jobs=1 trước khi serialize để gọi inference trên Streamlit không tốn chi phí spawn tiến trình con
    if hasattr(best_pipeline.named_steps["clf"], "n_jobs"):
        best_pipeline.named_steps["clf"].n_jobs = 1

    slug = best_name.lower().replace(" ", "_")
    model_version = f"{slug}-{MODEL_VERSION_PREFIX}{version_suffix}"

    best_preds = best_test["y_test_pred"]
    best_probs = best_test["y_test_prob"]
    misclassified: List[Dict[str, Any]] = []
    for idx in np.where(best_preds != y_test)[0][:15]:
        row_obj = test_df.iloc[int(idx)]
        misclassified.append(
            {
                "session_id": str(row_obj["session_id"]),
                "window_start": str(row_obj["window_start"]),
                "true_label": CLASS_LABELS[int(y_test[idx])],
                "true_attack_type": str(row_obj.get(ATTACK_TYPE_COLUMN, CLASS_LABELS[int(y_test[idx])])),
                "predicted_label": CLASS_LABELS[int(best_preds[idx])],
                "anomalous_probability": round(float(best_probs[idx]), 4),
                "features": {col: round(float(row_obj[col]), 4) for col in FEATURE_COLUMNS},
            }
        )

    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_bundle = {
        "pipeline": best_pipeline,
        "decision_threshold": best_thr,
        "attack_type_pipeline": multiclass_pipeline,
        "attack_only_classes": attack_only_classes,
        "shap_background": shap_background_raw,
        "model_name": best_name,
        "model_version": model_version,
        "best_hyperparameters": best_params_by_model[best_name],
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_columns": list(FEATURE_COLUMNS),
        "class_labels": list(CLASS_LABELS),
        "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    joblib.dump(artifact_bundle, artifact_path)

    # Chỉ ghi đè tệp mẫu Held-out Test khi huấn luyện trên bộ dữ liệu chính thức
    if Path(dataset_path).resolve() == DEFAULT_DATASET_PATH.resolve():
        DEFAULT_HELDOUT_SAMPLE_PATH.parent.mkdir(parents=True, exist_ok=True)
        test_df.to_csv(DEFAULT_HELDOUT_SAMPLE_PATH, index=False)

    n_test_norm = int((y_test == 0).sum())
    n_test_anom = int((y_test == 1).sum())
    n_train_norm = int((y_train == 0).sum())
    n_train_anom = int((y_train == 1).sum())
    total_mis = int((best_preds != y_test).sum())

    known_tuples = pd.MultiIndex.from_frame(train_df[FEATURE_COLUMNS])
    overlap_arr = np.asarray(pd.MultiIndex.from_frame(test_df[FEATURE_COLUMNS]).isin(known_tuples), dtype=bool)
    overlap_windows = int(overlap_arr.sum())
    unseen_mask = ~overlap_arr
    unseen_windows = int(unseen_mask.sum())
    unseen_metrics = (
        compute_binary_metrics(y_test[unseen_mask], best_preds[unseen_mask])
        if unseen_windows > 0
        else None
    )
    data_audit: Dict[str, Any] = {
        "sha256": sha256(Path(dataset_path).read_bytes()).hexdigest(),
        "sessions": int(df["session_id"].nunique()),
        "train_windows": int(len(train_df)),
        "test_windows": int(len(test_df)),
        "purged_windows": purged_count,
        "overlap_windows": overlap_windows,
        "unseen_windows": unseen_windows,
        "unseen_metrics": unseen_metrics,
    }

    evaluation_payload: Dict[str, Any] = {
        "model_name": best_name,
        "model_version": model_version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "decision_threshold": best_thr,
        "best_hyperparameters": best_params_by_model,
        "evaluation_split": (
            f"Purged Group Split (cách ly {EMBARGO_SECONDS}s) — Held-out Test: "
            f"{test_df['session_id'].nunique()} phiên / {len(test_df):,} cửa sổ "
            f"({n_test_norm:,} Normal, {n_test_anom:,} Anomalous); "
            f"Train: {train_df['session_id'].nunique()} phiên / {len(train_df):,} cửa sổ "
            f"({n_train_norm:,} Normal, {n_train_anom:,} Anomalous; đã lọc {purged_count} cửa sổ giáp ranh)"
        ),
        "selection_criterion": (
            "GridSearchCV + Hiệu chỉnh ngưỡng trên StratifiedGroupKFold (5-fold) chỉ trong tập Train"
        ),
        "precision_anomalous": best_test["precision_anomalous"],
        "recall_anomalous": best_test["recall_anomalous"],
        "macro_f1": best_test["macro_f1"],
        "false_alarm_rate": best_test["false_alarm_rate"],
        "attack_type_macro_f1_on_anomalous": multiclass_macro_f1,
        "class_labels": list(CLASS_LABELS),
        "confusion_matrix": best_test["confusion_matrix"],
        "models": comparison_rows,
        "feature_importances": _extract_feature_weights(best_pipeline),
        "data_audit": data_audit,
        "train_session_count": int(train_df["session_id"].nunique()),
        "test_session_count": int(test_df["session_id"].nunique()),
        "purged_boundary_windows": purged_count,
        "total_misclassified_test_windows": total_mis,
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
    parser = argparse.ArgumentParser(description="Huấn luyện & tinh chỉnh 3 mô hình trên 6.005 cửa sổ AWID3 + PCAP.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--artifact", type=Path, default=DEFAULT_MODEL_ARTIFACT_PATH)
    parser.add_argument("--eval-out", type=Path, default=DEFAULT_EVALUATION_JSON_PATH)
    args = parser.parse_args()

    payload = train_and_evaluate(
        dataset_path=args.dataset,
        artifact_path=args.artifact,
        evaluation_json_path=args.eval_out,
    )
    print(f"Mô hình chiến thắng: {payload['model_name']} ({payload['model_version']})")
    print(f"Ngưỡng tối ưu OOF:   {payload['decision_threshold']}")
    print(f"Tập đánh giá:        {payload['evaluation_split']}")
    print(f"Macro F1 phân loại 4 kiểu tấn công: {payload['attack_type_macro_f1_on_anomalous']}")
    print("\nBảng so sánh 3 mô hình sau GridSearchCV (5-fold Group CV):")
    print(pd.DataFrame(payload["models"]).to_string(index=False))
    print("\nĐộ quan trọng 9 đặc trưng:")
    for k, v in payload["feature_importances"].items():
        print(f"  {k:20s}: {v:.4f}")
    print("\nMa trận nhầm lẫn trên Held-out Test [Normal, Anomalous]:")
    print(pd.DataFrame(payload["confusion_matrix"], index=payload["class_labels"], columns=payload["class_labels"]))
    print(f"\nTổng số cửa sổ dự đoán sai trên Held-out Test: {payload['total_misclassified_test_windows']}")


if __name__ == "__main__":
    main()
