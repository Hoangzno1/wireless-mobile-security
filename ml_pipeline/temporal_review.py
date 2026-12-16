"""Train a separate RF on causal history and compare frozen detectors."""
import argparse
import json
from zipfile import ZipFile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold

from ai_engine.feature_schema import FEATURE_COLUMNS, validate_traffic_csv_dataframe
from ai_engine.predictor import DEFAULT_MODEL_PATH, load_model_bundle
from ai_engine.rf14 import MODEL_PATH as RF14_PATH, predict_rf14
from ai_engine.temporal import HISTORY, MODEL_PATH, predict_temporal, temporal_features
from ml_pipeline.generalization import EXT, OUT, truth
from ml_pipeline.traffic_review import choose_threshold, rates
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, RANDOM_SEED, split_by_session
from ml_pipeline.wpa3_eval import load_campaign, overlap, sha, windows

REPORT = OUT / "temporal"
ADDITIONAL = OUT / "additional_windows.csv"
MAX_FAR = 0.05
CAMPAIGNS = {"3. SAE_CV": "SAECommitValue", "4. UGD": "UnspportGroup",
             "5. SAE_AF": "DragonRain", "6. TSC": "DragonTime"}


def fit_model(frame):
    model = RandomForestClassifier(n_estimators=250, n_jobs=1, random_state=RANDOM_SEED)
    return model.fit(temporal_features(frame)[0], truth(frame))


def train_model(train):
    y = truth(train)
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
    scores = np.full(len(train), np.nan)
    for _, valid in cv.split(train, y, train.session_id):
        fit, validation = split_by_session(train, tuple(train.iloc[valid].session_id.unique()))
        # Recompute after purging to prevent context from dropped windows.
        model = fit_model(fit)
        scores[valid] = model.predict_proba(temporal_features(validation)[0])[:, 1]
    threshold = choose_threshold(y, scores, 0.50, MAX_FAR)
    model = fit_model(train)
    bundle = dict(model=model, history=HISTORY, threshold=threshold,
                  dataset_sha256=sha(DEFAULT_DATASET_PATH), training_size=len(train),
                  cv=rates(y, scores >= threshold), max_far=MAX_FAR)
    tmp = MODEL_PATH.with_suffix(".tmp")
    joblib.dump(bundle, tmp, compress=3)
    x, _ = temporal_features(train)
    np.testing.assert_allclose(joblib.load(tmp)["model"].predict_proba(x), model.predict_proba(x))
    tmp.replace(MODEL_PATH)
    print("OOF", threshold, bundle["cv"], flush=True)


def compare(data, split):
    data = data.reset_index(drop=True)
    temporal = predict_temporal(data)
    scores = {
        "v2": (load_model_bundle()["pipeline"].predict_proba(data[FEATURE_COLUMNS])[:, 1], 0.41),
        "RF14": (predict_rf14(data).rf14_score.to_numpy(), 0.41),
        "RF5s": (temporal.score.to_numpy(), temporal.attrs["threshold"]),
    }
    y = truth(data)
    groups = {"All": np.ones(len(y), dtype=bool)}
    if "source_id" in data:
        groups.update({s: data.source_id.eq(s).to_numpy() for s in data.source_id.unique()})
    rows = []
    for group, mask in groups.items():
        for model, (p, t) in scores.items():
            stats = rates(y[mask], p[mask] >= t)
            rows.append(dict(split=split, group=group, model=model, threshold=t,
                             n=int(mask.sum()), positives=int(y[mask].sum()),
                             full_context=int(temporal.context_s[mask].eq(HISTORY).sum()), **stats))
    attacks = []
    if "attack_type" not in data:
        return rows, attacks
    for name in sorted(data.loc[data.label.eq("Anomalous"), "attack_type"].unique()):
        mask = data.attack_type.eq(name).to_numpy() & y.astype(bool)
        hits = {model: int((p[mask] >= t).sum()) for model, (p, t) in scores.items()}
        attacks.append(dict(split=split, attack=name, positives=int(mask.sum()), **hits))
    return rows, attacks


def new_campaigns(archive, reference):
    """Only retain aggregate windows, never packet addresses or payloads."""
    audit = {"zip_sha256": sha(archive)}
    parts = []
    with ZipFile(archive) as z:
        audit["revision"] = z.comment.decode(errors="replace")
        for folder, label in CAMPAIGNS.items():
            name = folder.split(". ")[1]
            raw, count = load_campaign(z, folder)
            frame, meta = windows(raw, name, label, count, expected_label=label)
            del raw
            shared = overlap(frame, reference)
            audit[name] = {**meta, "removed": int(shared.sum())}
            reference = pd.concat([reference, frame[FEATURE_COLUMNS]], ignore_index=True)
            parts.append(frame.loc[~shared])
    return pd.concat(parts, ignore_index=True), audit


def run(retrain=False, archive=None):
    original = validate_traffic_csv_dataframe(pd.read_csv(DEFAULT_DATASET_PATH), require_label=True)
    train, test = split_by_session(original)
    if retrain:
        train_model(train)
    bundle = joblib.load(MODEL_PATH)
    if bundle["dataset_sha256"] != sha(DEFAULT_DATASET_PATH):
        raise ValueError("Dữ liệu gốc đã thay đổi. Cần huấn luyện lại RF 5 giây.")
    audit = {k: v for k, v in bundle.items() if k != "model"}
    audit["models"] = {p.name: sha(p) for p in (DEFAULT_MODEL_PATH, RF14_PATH, MODEL_PATH)}
    external = pd.read_csv(EXT)
    extra = pd.read_csv(ADDITIONAL)
    sets = {"internal": test, "external": external.loc[~external.shared_original].reset_index(drop=True),
            "additional": extra}
    REPORT.mkdir(parents=True, exist_ok=True)
    fresh = REPORT / "wpa3_windows.csv"
    metadata = REPORT / "wpa3_audit.json"
    if archive:
        ref = pd.concat([d[FEATURE_COLUMNS] for d in (original, external, extra)], ignore_index=True)
        data, info = new_campaigns(archive, ref)
        # Keep published WPA3 labels separate from the application's four AWID classes.
        data.rename(columns={"attack_type": "reference_attack"}).to_csv(fresh, index=False)
        metadata.write_text(json.dumps(info, indent=2), encoding="utf-8")
    if fresh.exists():
        sets["wpa3"] = pd.read_csv(fresh).rename(columns={"reference_attack": "attack_type"})
        audit["wpa3_sha256"] = sha(fresh)
    results, groups = [], []
    seen = set(train.session_id)
    for name, data in sets.items():
        if seen.intersection(data.session_id) or not data.label.isin(["Normal", "Anomalous"]).all():
            raise ValueError(f"Trùng mã phiên hoặc nhãn không hợp lệ ở {name}.")
        if name != "internal" and overlap(data, original).any():
            raise ValueError(f"Đặc trưng trùng bộ gốc ở {name}.")
        seen.update(data.session_id)
        rows, attacks = compare(data, name)
        results.extend(rows)
        groups.extend(attacks)
    table = pd.DataFrame(results)
    table.to_csv(REPORT / "scores.csv", index=False)
    pd.DataFrame(groups).to_csv(REPORT / "groups.csv", index=False)
    (REPORT / "audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(table.round(4).to_string(index=False))
    print(pd.DataFrame(groups).to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", action="store_true", help="Replace only the experimental RF5s model")
    parser.add_argument("--archive", type=Path, help="Rebuild four WPA3 evaluation sessions from ZIP")
    args = parser.parse_args()
    run(args.train, args.archive)
