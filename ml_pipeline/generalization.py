"""Diagnostic tables and paired experiments for the traffic classifier only."""
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import average_precision_score, f1_score
from ai_engine.rf14 import MODEL_PATH, enrich, predict_rf14
from ai_engine.feature_schema import FEATURE_COLUMNS as F
from ai_engine.predictor import load_model_bundle
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, split_by_session
from ml_pipeline.traffic_review import rates

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "model_review"
EXT = ROOT / "docs" / "wpa3_external" / "predictions.csv"


def datasets():
    train, test = split_by_session(pd.read_csv(DEFAULT_DATASET_PATH))
    external = pd.read_csv(EXT)
    external = external.loc[~external.shared_original].copy().reset_index(drop=True)
    assert not set(train.session_id) & (set(test.session_id) | set(external.session_id))
    assert not pd.MultiIndex.from_frame(external[F]).isin(pd.MultiIndex.from_frame(train[F])).any()
    return train, test, external


def truth(d):
    return d.label.eq("Anomalous").astype(int).to_numpy()


def measure(model, name, x, data, source):
    p = model.predict_proba(x)[:, 1]
    y = truth(data)
    groups = {"All": np.ones(len(y), bool)}
    if source == "external":
        groups.update({s: data.source_id.eq(s).to_numpy() for s in data.source_id.unique()})
    rows = []
    for s, mask in groups.items():
        for t in (0.5, 0.41):
            flag = p[mask] >= t
            row = rates(y[mask], flag)
            row.update(model=name, data=source, group=s, threshold=t,
                       n=int(mask.sum()), positives=int(y[mask].sum()),
                       accuracy=float((y[mask] == flag).mean()), ap=float(average_precision_score(y[mask],p[mask])))
            rows.append(row)
    return rows


def analyze():
    OUT.mkdir(parents=True, exist_ok=True)
    tr, te, ext = datasets()
    baseline = load_model_bundle()["pipeline"]
    np.testing.assert_allclose(baseline.predict_proba(ext[F])[:, 1], ext.probability, atol=1e-8)
    profiles = []
    for tag, d in [("train", tr), ("test", te), *ext.groupby("source_id")]:
        a = enrich(d)
        p = baseline.predict_proba(d[F])[:, 1]
        y = truth(d).astype(bool)
        for label, mask in [("normal", ~y), ("attack", y), ("missed", y & (p < .41)),
                            ("found", y & (p >= .41)), ("false_alarm", ~y & (p >= .41))]:
            if not mask.any():
                continue
            part = a.loc[mask]
            for col in a:
                profiles.append(dict(source=tag, subset=label, feature=col, count=len(part),
                                     nonzero=int(part[col].ne(0).sum()), median=float(part[col].median()),
                                     q10=float(part[col].quantile(.1)), q90=float(part[col].quantile(.9))))
    pd.DataFrame(profiles).to_csv(OUT / "feature_profiles.csv", index=False)
    perm = []
    for tag, d in [("internal", te), ("external", ext)]:
        x = d[F].reset_index(drop=True)
        y = truth(d)
        base_p = baseline.predict_proba(x)[:, 1]
        base = f1_score(y, base_p >= .41, average="macro")
        group = d.source_id if tag == "external" else pd.Series("internal", index=d.index)
        for j, col in enumerate(F):
            rng = np.random.default_rng(42+j)
            all_x = []
            for _ in range(5):
                a = x.copy()
                for s in group.unique():
                    idx = np.flatnonzero(group.to_numpy()==s)
                    a.loc[idx, col] = rng.permutation(x.loc[idx, col].values)
                all_x.append(a)
            permuted = baseline.predict_proba(pd.concat(all_x))[:,1].reshape(5,-1)
            loss = [base-f1_score(y, p >= .41, average="macro") for p in permuted]
            perm.append(dict(data=tag, feature=col, macro_f1_drop_pp=100*np.mean(loss),
                             std_pp=100*np.std(loss), zero_fraction=float(x[col].eq(0).mean()),
                             median=float(x[col].median())))
    pd.DataFrame(perm).to_csv(OUT / "permutation.csv", index=False)
    rows = []
    for name, model, transform in [
            ("v2", baseline, lambda a: a[F]),
            ("rf9", RandomForestClassifier(n_estimators=250, n_jobs=2, random_state=42), lambda a: a[F]),
            ("rf_counts", RandomForestClassifier(n_estimators=250, n_jobs=2, random_state=42), enrich),
            ("extra_counts", ExtraTreesClassifier(n_estimators=250, n_jobs=2, random_state=42,
                                                  min_samples_leaf=2, class_weight="balanced"), enrich)]:
        if name != "v2":
            model.fit(transform(tr), truth(tr))
        for tag, d in [("internal", te), ("external", ext)]:
            rows.extend(measure(model, name, transform(d), d, tag))
        if name == "rf_counts":
            save_candidate(model, te, ext)
    pd.DataFrame(rows).to_csv(OUT / "experiments.csv", index=False)
    return rows


def save_candidate(model, test, external):
    """Check a serialization round trip and export paired, per-window predictions."""
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = MODEL_PATH.with_suffix(".tmp")
    joblib.dump(model, tmp, compress=3)
    restored = joblib.load(tmp)
    np.testing.assert_allclose(restored.predict_proba(enrich(test)), model.predict_proba(enrich(test)))
    tmp.replace(MODEL_PATH)
    for tag, d in [("internal", test), ("external", external)]:
        paired = d[["session_id", "window_start", "label"]].reset_index(drop=True)
        if tag == "external":
            paired["source_id"] = d.source_id.to_numpy()
        paired["v2_score"] = load_model_bundle()["pipeline"].predict_proba(d[F])[:, 1]
        for t in (0.50, 0.41):
            result = predict_rf14(d, t)
            expected = model.predict_proba(enrich(d))[:, 1]
            np.testing.assert_allclose(result.rf14_score, expected)
            np.testing.assert_array_equal(result.rf14_prediction == "Anomalous", expected >= t)
            paired["rf14_score"] = result.rf14_score
            paired[f"rf14_at_{t:.2f}"] = result.rf14_prediction
        paired.to_csv(OUT / f"{tag}_paired.csv", index=False)


if __name__ == "__main__":
    print(pd.DataFrame(analyze()).to_string(index=False))
