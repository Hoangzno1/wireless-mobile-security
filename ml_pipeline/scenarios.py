"""Experimental three-class model with weak scenario labels, separate from production."""
import json
from hashlib import sha256
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score

from ml_pipeline.prepare_dataset import CAPTURE_CORPUS
from ml_pipeline.quality import labeled_frame
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, PROJECT_ROOT, split_by_session, build_candidate_pipelines
from ai_engine.feature_schema import FEATURE_COLUMNS

OUTPUT = PROJECT_ROOT / "ai_engine/artifacts/scenarios.json"
NAMES = ["Bình thường", "Mẫu bất thường nhóm WEP PTW", "Mẫu bất thường nhóm Deauth/EAPOL"]


def targets(frame):
    modes = {c.session_id: c.labeling_mode for c in CAPTURE_CORPUS}
    mapping = {"all_injection_attack": 1, "mixed_attack_bursts": 2}
    result = []
    for row in frame.itertuples():
        if row.label == "Normal":
            result.append(0)
        else:
            mode = modes.get(row.session_id)
            if mode not in mapping:
                raise ValueError("Thiếu căn cứ gán nhóm cho phiên bất thường.")
            result.append(mapping[mode])
    return np.array(result)


def train():
    frame = labeled_frame(pd.read_csv(DEFAULT_DATASET_PATH))
    train_df, test_df = split_by_session(frame)
    model = build_candidate_pipelines()["Logistic Regression"]
    y, truth = targets(train_df), targets(test_df)
    model.fit(train_df[FEATURE_COLUMNS], y)
    pred = model.predict(test_df[FEATURE_COLUMNS])
    scale, clf = model.named_steps["scaler"], model.named_steps["clf"]
    result = {
        "labels": NAMES, "columns": FEATURE_COLUMNS, "mean": scale.mean_.tolist(),
        "scale": scale.scale_.tolist(), "coef": clf.coef_.tolist(), "bias": clf.intercept_.tolist(),
        "sha256": sha256(DEFAULT_DATASET_PATH.read_bytes()).hexdigest(),
        "train_counts": np.bincount(y).tolist(), "test_counts": np.bincount(truth).tolist(),
        "matrix": confusion_matrix(truth, pred, labels=[0, 1, 2]).tolist(),
        "macro_f1": round(float(f1_score(truth, pred, average="macro")), 4),
    }
    OUTPUT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(result["matrix"], result["macro_f1"])


if __name__ == "__main__":
    train()
