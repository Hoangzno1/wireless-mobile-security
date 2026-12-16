"""Evaluate the frozen binary models on two further campaigns from the same ZIP."""
import argparse
import json
from pathlib import Path
from zipfile import ZipFile

import pandas as pd

from ai_engine.predictor import DEFAULT_MODEL_PATH, load_model_bundle
from ai_engine.rf14 import MODEL_PATH, predict_rf14
from ml_pipeline.generalization import DEFAULT_DATASET_PATH, EXT, F, OUT, truth
from ml_pipeline.traffic_review import rates
from ml_pipeline.wpa3_eval import load_campaign, overlap, sha, windows


def evaluate(path):
    OUT.mkdir(exist_ok=True, parents=True)
    reference = pd.concat([pd.read_csv(DEFAULT_DATASET_PATH), pd.read_csv(EXT)], ignore_index=True)
    audit = {"v2": sha(DEFAULT_MODEL_PATH), "rf14": sha(MODEL_PATH), "zip": sha(path)}
    frames = []
    with ZipFile(path) as z:
        for folder, name, label in [("7. DG", "DG", "Downgrade"), ("1. BF", "BF", "BeaconFlood")]:
            raw, n = load_campaign(z, folder)
            d, meta = windows(raw, name, label, n)
            del raw
            if meta["source_type"] != label:
                raise ValueError("Unexpected campaign label")
            duplicate = overlap(d, reference)
            meta["removed"] = int(duplicate.sum())
            audit[name] = meta
            reference = pd.concat([reference, d], ignore_index=True)
            frames.append(d.loc[~duplicate].copy())
    data = pd.concat(frames, ignore_index=True)
    data["v2"] = load_model_bundle()["pipeline"].predict_proba(data[F])[:, 1]
    data["rf14"] = predict_rf14(data).rf14_score
    rows = []
    for name, d in data.groupby("source_id"):
        y = truth(d)
        for model in ("v2", "rf14"):
            for t in (0.50, 0.41):
                row = rates(y, d[model].to_numpy() >= t)
                row.update(group=name, model=model, threshold=t, n=len(d), positives=int(y.sum()))
                rows.append(row)
    result = pd.DataFrame(rows)
    data.to_csv(OUT / "additional_windows.csv", index=False)
    result.to_csv(OUT / "additional_scores.csv", index=False)
    (OUT / "additional_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    print(evaluate(parser.parse_args().archive).to_string(index=False))
