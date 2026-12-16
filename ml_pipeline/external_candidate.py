"""Train an opt-in candidate using labeled external sessions and audit held-out sessions.

The three earlier WPA3 sessions are development data. The two later hsngccu
sessions are evaluation only. No threshold is tuned on either held-out set.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

import joblib
import pandas as pd
from sklearn.base import clone

from ai_engine.feature_schema import FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION
from ml_pipeline.quality import external_frame, labeled_frame, overlap_mask
from ml_pipeline.train_model import (
    DEFAULT_DATASET_PATH,
    DEFAULT_MODEL_ARTIFACT_PATH,
    PROJECT_ROOT,
    compute_binary_metrics,
    split_by_session,
)

DEVELOPMENT = PROJECT_ROOT / "docs/wpa3_external/external_validation.csv"
EVALUATION = PROJECT_ROOT / "docs/model_review/additional_windows.csv"
ARTIFACT = PROJECT_ROOT / "ai_engine/artifacts/traffic_external_candidate.joblib"
REPORT = PROJECT_ROOT / "docs/model_review/external_candidate.json"
VERSION = "random_forest-external-candidate-v1"


def _score(model, frame, threshold):
    labels = frame["label"].eq("Anomalous").astype(int)
    flags = (model.predict_proba(frame[FEATURE_COLUMNS])[:, 1] >= threshold).astype(int)
    return compute_binary_metrics(labels, flags)


def main():
    original = labeled_frame(pd.read_csv(DEFAULT_DATASET_PATH))
    original_train, original_test = split_by_session(original)
    development, repeated = external_frame(pd.read_csv(DEVELOPMENT), original)
    development = development.loc[~repeated].reset_index(drop=True)
    evaluation = labeled_frame(pd.read_csv(EVALUATION).drop(columns="attack_type"))
    if set(evaluation.session_id) & (set(original.session_id) | set(development.session_id)):
        raise ValueError("Phiên đánh giá trùng phiên huấn luyện.")
    evaluation = evaluation.loc[~overlap_mask(pd.concat([original, development]), evaluation)]

    baseline = joblib.load(DEFAULT_MODEL_ARTIFACT_PATH)
    if baseline["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        raise ValueError("Schema mô hình gốc không khớp dữ liệu.")
    threshold = float(baseline["decision_threshold"])
    candidate = clone(baseline["pipeline"])
    train = pd.concat([original_train, development], ignore_index=True)
    candidate.fit(train[FEATURE_COLUMNS], train["label"].eq("Anomalous").astype(int))
    candidate.named_steps["clf"].n_jobs = 1

    report = {
        "model_version": VERSION,
        "baseline_version": baseline["model_version"],
        "threshold": threshold,
        "development_sessions": sorted(development.session_id.unique().tolist()),
        "evaluation_sessions": sorted(evaluation.session_id.unique().tolist()),
        "train_windows": len(train),
        "development_windows": len(development),
        "evaluation_windows": len(evaluation),
        "development_sha256": sha256(DEVELOPMENT.read_bytes()).hexdigest(),
        "evaluation_sha256": sha256(EVALUATION.read_bytes()).hexdigest(),
        "metrics": {},
    }
    for name, frame in [("original_heldout", original_test), ("additional_all", evaluation)]:
        report["metrics"][name] = {
            "baseline": _score(baseline["pipeline"], frame, threshold),
            "candidate": _score(candidate, frame, threshold),
        }
    for name, frame in evaluation.groupby("session_id"):
        report["metrics"][name] = {
            "baseline": _score(baseline["pipeline"], frame, threshold),
            "candidate": _score(candidate, frame, threshold),
        }

    bundle = dict(baseline)
    bundle.update(pipeline=candidate, model_version=VERSION,
                  attack_type_pipeline=None, attack_only_classes=[],
                  shap_background=train[FEATURE_COLUMNS].sample(
                      n=min(120, len(train)), random_state=42).reset_index(drop=True),
                  trained_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  trained_on_external_sessions=report["development_sessions"],
                  experimental=True)
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, ARTIFACT)
    report["artifact_sha256"] = sha256(ARTIFACT.read_bytes()).hexdigest()
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
