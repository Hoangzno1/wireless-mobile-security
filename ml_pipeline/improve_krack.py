"""Train isolated KRACK-weighted candidates; never overwrite deployed artifacts.

All selection uses purged group OOF on the original train partition. The old
holdout is regression-only because it has already been inspected.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ai_engine.feature_schema import FEATURE_COLUMNS
from ai_engine.predictor import load_model_bundle
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, DEFAULT_MODEL_ARTIFACT_PATH, split_by_session, compute_binary_metrics


def metrics(frame, probabilities, threshold):
    actual = frame.label.eq("Anomalous").to_numpy().astype(int)
    predicted = (np.asarray(probabilities) >= threshold).astype(int)
    result = compute_binary_metrics(actual, predicted)
    result["per_attack_recall"] = {
        str(attack): float(predicted[frame.attack_type.eq(attack).to_numpy()].mean())
        for attack in frame.attack_type.unique() if attack != "Normal"
    }
    return result


def select_threshold(frame, probabilities):
    eligible = []
    for step in range(20, 91):
        threshold = step / 100
        score = metrics(frame, probabilities, float(threshold))
        normal = frame.label.eq("Normal").to_numpy()
        raw_far = float((np.asarray(probabilities)[normal] >= threshold).mean())
        if raw_far <= .025 and score["precision_anomalous"] >= .90:
            objective = .5 * score["macro_f1"] + .5 * score["per_attack_recall"].get("KRACK_EAPOL", 0)
            eligible.append((objective, float(threshold), score))
    if not eligible:
        return None
    return max(eligible, key=lambda item: (item[0], item[2]["macro_f1"], item[1]))


def make_model(kind, leaf):
    if kind == "hist_gradient_boosting":
        classifier = HistGradientBoostingClassifier(max_iter=200, max_leaf_nodes=leaf,
            l2_regularization=1., early_stopping=False, random_state=42)
    else:
        cls = RandomForestClassifier if kind == "random_forest" else ExtraTreesClassifier
        classifier = cls(n_estimators=200, min_samples_leaf=leaf, random_state=42, n_jobs=-1)
    return Pipeline([("scaler", StandardScaler()), ("clf", classifier)])


def train_candidate(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    frame = pd.read_csv(DEFAULT_DATASET_PATH)
    train, test = split_by_session(frame)
    original = load_model_bundle()
    baseline_hash = sha256(DEFAULT_MODEL_ARTIFACT_PATH.read_bytes()).hexdigest()
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    folds = []
    for _, val_indices in cv.split(train[FEATURE_COLUMNS], train.label, train.session_id):
        sessions = tuple(train.iloc[val_indices].session_id.unique())
        purged, _ = split_by_session(train, test_sessions=sessions, embargo_sec=10)
        folds.append((purged, val_indices))
    candidates = []
    configurations = [(kind, weight, leaf) for kind in ("random_forest", "extra_trees", "hist_gradient_boosting")
                      for weight in (1, 4, 12) for leaf in ((15, 31) if kind == "hist_gradient_boosting" else (1, 3))]
    for kind, weight, leaf in configurations:
            pipeline = make_model(kind, leaf)
            oof = np.zeros(len(train))
            for fit, validation in folds:
                model = clone(pipeline)
                weights = np.where(fit.attack_type.eq("KRACK_EAPOL"), weight, 1.0)
                model.fit(fit[FEATURE_COLUMNS], fit.label.eq("Anomalous").astype(int), clf__sample_weight=weights)
                oof[validation] = model.predict_proba(train.iloc[validation][FEATURE_COLUMNS])[:, 1]
            selection = select_threshold(train, oof)
            row = dict(kind=kind, krack_weight=weight, min_samples_leaf=leaf, eligible=selection is not None)
            if selection:
                objective, threshold, score = selection
                row.update(objective=objective, threshold=threshold, oof=score)
            candidates.append(row)
            print(json.dumps(row), flush=True)
    eligible = [row for row in candidates if row["eligible"]]
    if not eligible:
        raise ValueError("Không ứng viên nào đạt FAR OOF <=2.5% và Precision >=90%.")
    best = max(eligible, key=lambda row: (row["objective"], row["oof"]["macro_f1"]))
    model = make_model(best["kind"], best["min_samples_leaf"])
    model.fit(train[FEATURE_COLUMNS], train.label.eq("Anomalous").astype(int),
              clf__sample_weight=np.where(train.attack_type.eq("KRACK_EAPOL"), best["krack_weight"], 1.0))
    version = best["kind"] + "-krack-candidate-v2"
    bundle = dict(original, pipeline=model, model_version=version,
                  model_name={"random_forest":"Random Forest","extra_trees":"Extra Trees",
                              "hist_gradient_boosting":"Hist Gradient Boosting"}[best["kind"]],
                  decision_threshold=best["threshold"], shap_background=train[FEATURE_COLUMNS].sample(
                      n=min(100, len(train)), random_state=42).to_numpy(),
                  trained_at_utc=datetime.now(timezone.utc).isoformat(),
                  best_hyperparameters={"krack_weight":best["krack_weight"],"min_samples_leaf":best["min_samples_leaf"]})
    joblib.dump(bundle, output / "candidate.joblib")
    report = dict(model_version=version, deployed=False, candidate_locked_before_external_evaluation=True,
        baseline_sha256=baseline_hash, dataset_sha256=sha256(DEFAULT_DATASET_PATH.read_bytes()).hexdigest(),
        selection="Purged 5-fold session-group OOF on train only; FAR<=2.5%, Precision>=90%; maximize .5 MacroF1 + .5 KRACK recall",
        caveats=["Old holdout already inspected; regression evaluation, not new independent validation.",
                 "Attack type classifier is inherited unchanged; main binary detector is retrained."],
        candidates=candidates, winner=best,
        baseline_regression=metrics(test, original["pipeline"].predict_proba(test[FEATURE_COLUMNS])[:,1],
                                    original["decision_threshold"]),
        candidate_regression=metrics(test, model.predict_proba(test[FEATURE_COLUMNS])[:,1], best["threshold"]))
    (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf8")
    print("LOCKED", json.dumps(report["candidate_regression"]), flush=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("data/private_candidates/krack_weighted_v1"))
    train_candidate(parser.parse_args().output)
