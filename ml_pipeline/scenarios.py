"""Experimental multi-group scenario model trained on session/campaign scenario labels, separate from production."""
import json
from hashlib import sha256

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score

from ai_engine.feature_schema import ATTACK_TYPE_COLUMN, FEATURE_COLUMNS
from ml_pipeline.prepare_dataset import CAPTURE_CORPUS
from ml_pipeline.quality import labeled_frame
from ml_pipeline.train_model import (
    DEFAULT_DATASET_PATH,
    PROJECT_ROOT,
    build_candidate_pipelines,
    split_by_session,
)

OUTPUT = PROJECT_ROOT / "ai_engine/artifacts/scenarios.json"
NAMES = [
    "Bình thường",
    "Nhóm Deauth / Disassoc / Kr00k",
    "Nhóm Evil Twin / Rogue AP / ReAssoc",
    "Nhóm bắt tay KRACK / EAPOL",
    "Nhóm tiêm gói WEP / ARP MITM",
]

ATTACK_TYPE_TO_INDEX = {
    "Normal": 0,
    "Deauth_Disassoc": 1,
    "Evil_Twin_RogueAP": 2,
    "KRACK_EAPOL": 3,
    "ARP_Injection_MITM": 4,
}


def targets(frame: pd.DataFrame) -> np.ndarray:
    modes = {c.session_id: c.default_attack_type for c in CAPTURE_CORPUS}
    has_attack_col = ATTACK_TYPE_COLUMN in frame.columns
    result = []
    for row in frame.itertuples():
        if row.label == "Normal":
            result.append(0)
            continue
        atk = getattr(row, ATTACK_TYPE_COLUMN, None) if has_attack_col else None
        if isinstance(atk, str) and atk in ATTACK_TYPE_TO_INDEX and atk != "Normal":
            result.append(ATTACK_TYPE_TO_INDEX[atk])
            continue
        sid = str(row.session_id)
        if sid in modes and modes[sid] in ATTACK_TYPE_TO_INDEX and modes[sid] != "Normal":
            result.append(ATTACK_TYPE_TO_INDEX[modes[sid]])
        elif sid.startswith(("awid3_deauth_", "awid3_disas_", "awid3_kr00k_")):
            result.append(1)
        elif sid.startswith(("awid3_eviltwin_", "awid3_rogueap_", "awid3_reassoc_")):
            result.append(2)
        elif sid.startswith("awid3_krack_"):
            result.append(3)
        elif sid.startswith("awid3_arpmitm_"):
            result.append(4)
        else:
            raise ValueError(f"Thiếu căn cứ gán nhóm cho phiên bất thường: {sid}")
    return np.array(result, dtype=int)


def train() -> dict:
    frame = labeled_frame(pd.read_csv(DEFAULT_DATASET_PATH))
    train_df, test_df = split_by_session(frame)
    model = build_candidate_pipelines()["Logistic Regression"]
    y, truth = targets(train_df), targets(test_df)
    model.fit(train_df[FEATURE_COLUMNS], y)
    pred = model.predict(test_df[FEATURE_COLUMNS])
    scale, clf = model.named_steps["scaler"], model.named_steps["clf"]
    label_indices = list(range(len(NAMES)))
    result = {
        "labels": NAMES,
        "columns": FEATURE_COLUMNS,
        "mean": scale.mean_.tolist(),
        "scale": scale.scale_.tolist(),
        "coef": clf.coef_.tolist(),
        "bias": clf.intercept_.tolist(),
        "sha256": sha256(DEFAULT_DATASET_PATH.read_bytes()).hexdigest(),
        "train_counts": np.bincount(y, minlength=len(NAMES)).tolist(),
        "test_counts": np.bincount(truth, minlength=len(NAMES)).tolist(),
        "matrix": confusion_matrix(truth, pred, labels=label_indices).tolist(),
        "macro_f1": round(float(f1_score(truth, pred, average="macro")), 4),
    }
    OUTPUT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(result["matrix"], result["macro_f1"])
    return result


if __name__ == "__main__":
    train()
