"""External evaluation for Munna, KRACK and Kr00k Attacks Datasets, v1 (CC BY 4.0).

Source: https://doi.org/10.17632/x29ggnwghy.1, Krackcus2.csv.
Use from the project root: python -m ml_pipeline.kkid_check path/to/Krackcus2.csv
No training or model updates. Keeps only derived statistics and anonymized seconds.
"""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from ai_engine.feature_schema import FEATURE_COLUMNS, validate_feature_dataframe
from ai_engine.predictor import load_model_bundle, DEFAULT_MODEL_PATH
from ml_pipeline.train_model import split_by_session, DEFAULT_DATASET_PATH
from ml_pipeline.traffic_review import rates

CHECKSUM = "d4686e9ce6a03f5362a56205ec85ea81236ffbd1773643c67d2da38332d88ba3"
OBSERVED = ["packet_rate", "deauth_ratio", "beacon_ratio", "retry_ratio", "rssi_std_dbm"]
MISSING = [name for name in FEATURE_COLUMNS if name not in OBSERVED]


def digest(path):
    with path.open("rb") as stream:
        sha = hashlib.sha256()
        for block in iter(lambda: stream.read(2**20), b""):
            sha.update(block)
        return sha.hexdigest()


def packet_windows(path):
    fields = ["frame.time_epoch", "wlan.fc.type", "wlan.fc.subtype",
              "wlan.fc.retry", "wlan_radio.signal_dbm", "Label"]
    parts = []
    labels = {}
    invalid = 0
    for piece in pd.read_csv(path, usecols=fields, chunksize=100000, dtype=str):
        raw = piece["Label"].str.strip()
        if raw.isna().any():
            raise ValueError("Missing reference labels")
        for name, count in raw.value_counts().items():
            labels[name] = labels.get(name, 0) + int(count)
        t, kind, sub, retry, dbm = [pd.to_numeric(piece[c], errors="coerce") for c in fields[:-1]]
        valid = t.between(1e9, 2e9) & kind.isin([0, 1, 2, 3]) & sub.between(0, 15)
        invalid += int((~valid).sum())
        dbm = dbm.where(dbm.between(-120, 0))
        rows = pd.DataFrame({
            "second": np.floor(t), "n": 1,
            "deauth": ((kind == 0) & sub.isin([10, 12])).astype(int),
            "beacon": ((kind == 0) & (sub == 8)).astype(int),
            "retry": (retry > 0).astype(int), "rssi_n": dbm.notna().astype(int),
            "sum_db": dbm, "sum_sq": dbm**2,
            "attack": raw.str.lower().eq("krack").astype(int)
        })
        parts.append(rows[valid].groupby("second").sum())
    if set(s.lower() for s in labels) != {"normal", "krack"}:
        raise ValueError(f"Unexpected labels {labels}")
    totals = pd.concat(parts).groupby(level=0).sum()
    if totals.empty or totals.rssi_n.sum() == 0:
        raise ValueError(f"Missing timestamps/RSSI. Invalid frames {invalid}, labels {labels}")
    n = totals.n
    cnt = totals.rssi_n.replace(0, np.nan)
    var = totals.sum_sq / cnt - (totals.sum_db / cnt)**2
    windows = pd.DataFrame({
        "packet_rate": n.astype(float),
        "deauth_ratio": (totals.deauth/n).round(6),
        "beacon_ratio": (totals.beacon/n).round(6),
        "retry_ratio": (totals.retry/n).round(6),
        "rssi_std_dbm": np.sqrt(var.clip(lower=0)).fillna(0).round(4),
        "attack_frames": totals.attack.astype(int), "actual": (totals.attack > 0).astype(int)
    })
    windows.index = (windows.index - windows.index.min()).astype(int)
    return windows, dict(raw_labels=labels, discarded_frames=invalid, used_frames=int(n.sum()),
                         valid_rssi=int(totals.rssi_n.sum()), windows=len(n),
                         seconds_span=int(windows.index.max()+1),
                         mixed_windows=int(((totals.attack>0) & (totals.attack<n)).sum()))


def matched(query, known, columns):
    return pd.MultiIndex.from_frame(query[columns]).isin(pd.MultiIndex.from_frame(known[columns]))


def assess(model, windows, original, fill, tag):
    features = windows[OBSERVED].assign(**fill)[FEATURE_COLUMNS]
    features = validate_feature_dataframe(features)
    y = windows.actual.to_numpy().astype(bool)
    p = model["pipeline"].predict_proba(features)[:, 1]
    kinds = model["attack_type_pipeline"].predict(features)
    dup = matched(features, original, FEATURE_COLUMNS)
    rows = []
    for threshold in (0.50, 0.41):
        flag = p >= threshold
        for scope, mask in (("all", np.ones_like(y)), ("no_shared_observed", ~windows.shared.to_numpy())):
            actual, pred = y[mask], flag[mask]
            if np.unique(actual).size < 2:
                continue
            result = rates(actual, pred)
            result.update(tp=int((actual & pred).sum()), tn=int((~actual & ~pred).sum()),
                          correct_krack=int((actual & pred & (kinds[mask] == "KRACK_EAPOL")).sum()),
                          accuracy=float((actual == pred).mean()))
            rows.append(dict(fill=tag, scope=scope, threshold=threshold, **result))
    windows["prob_" + tag] = p
    windows["type_if_flagged_" + tag] = kinds
    return rows, int(dup.sum())


def control_metrics(bundle, held, fills):
    """Report a matched, reduced-input control using only the two relevant groups."""
    selected = held.loc[held.attack_type.isin(["Normal", "KRACK_EAPOL"])].copy()
    actual = selected.label.eq("Anomalous").to_numpy()
    rows = []
    for variant, fill in [("full", {}), *fills]:
        x = selected[FEATURE_COLUMNS].assign(**fill)
        p = bundle["pipeline"].predict_proba(x)[:, 1]
        for threshold in (0.50, 0.41):
            pred = p >= threshold
            rows.append(dict(variant=variant, threshold=threshold, positive=int(actual.sum()),
                             negative=int((~actual).sum()), **rates(actual, pred)))
    return rows


def evaluate(path):
    if digest(path) != CHECKSUM:
        raise ValueError("SHA-256 mismatch. Need the complete original Krackcus2.csv, v1.")
    windows, audit = packet_windows(path)
    original = pd.read_csv(DEFAULT_DATASET_PATH)
    train, held = split_by_session(original)
    bundle = load_model_bundle()
    windows["shared"] = matched(windows, original, OBSERVED)
    audit.update(version=bundle["model_version"], model_sha256=digest(DEFAULT_MODEL_PATH),
                 data_sha256=CHECKSUM, source="10.17632/x29ggnwghy.1", file=path.name,
                 attack_seconds=int(windows.actual.sum()), observed=OBSERVED, missing=MISSING,
                 shared_observed=int(windows.shared.sum()), train_size=len(train))
    results = []
    fills = [("median", train[MISSING].median().to_dict()),
             ("zero", dict.fromkeys(MISSING, 0.0))]
    audit["matched_control"] = control_metrics(bundle, held, fills)
    audit["shared_without_rssi"] = int(matched(windows, original, OBSERVED[:-1]).sum())
    for tag, fill in fills:
        rows, shared = assess(bundle, windows, original, fill, tag)
        results.extend(rows)
        audit[tag] = dict(fill=fill, shared_full=shared)
    if not results:
        raise ValueError(f"Cannot compute two-class metrics. Audit {audit}")
    return audit, results, windows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    details, summary, predictions = evaluate(args.csv)
    print(json.dumps(dict(audit=details, results=summary), indent=2))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        predictions.to_csv(args.out / "kkid_predictions.csv")
        pd.DataFrame(summary).to_csv(args.out / "kkid_scores.csv", index=False)
        (args.out / "kkid_audit.json").write_text(json.dumps(details, indent=2), encoding="utf-8")
