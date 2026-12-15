"""Train an isolated candidate from additional reviewed sessions."""
import argparse
from hashlib import sha256
from pathlib import Path

import pandas as pd

from ml_pipeline.quality import external_frame, labeled_frame, overlap_mask
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, PROJECT_ROOT, split_by_session, train_and_evaluate


def extend_dataset(base, incoming):
    checked, _ = external_frame(incoming, base)
    _, heldout = split_by_session(base)
    if overlap_mask(heldout, checked).any():
        raise ValueError("Có cửa sổ trùng 9 đặc trưng với tập kiểm thử. Cần tách riêng để rà soát.")
    return pd.concat([base, checked], ignore_index=True)


def main():
    parser = argparse.ArgumentParser(description="Huấn luyện ứng viên từ các phiên bổ sung có nhãn.")
    parser.add_argument("csv", type=Path)
    args = parser.parse_args()
    base = labeled_frame(pd.read_csv(DEFAULT_DATASET_PATH))
    incoming = pd.read_csv(args.csv)
    combined = extend_dataset(base, incoming)
    version = sha256(args.csv.read_bytes()).hexdigest()[:16]
    folder = PROJECT_ROOT / "data" / "private_candidates" / version
    folder.mkdir(parents=True, exist_ok=True)
    incoming.to_csv(folder / "provenance.csv", index=False)
    dataset = folder / "windows.csv"
    combined.to_csv(dataset, index=False)
    metrics = train_and_evaluate(dataset, folder / "candidate.joblib", folder / "evaluation.json",
                                 version_suffix=f"-candidate-{version}")
    print(folder)
    print(metrics["evaluation_split"])
    print(metrics["model_name"], metrics["macro_f1"])


if __name__ == "__main__":
    main()
