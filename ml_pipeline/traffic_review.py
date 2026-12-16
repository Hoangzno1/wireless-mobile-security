"""Reproducible recall experiment. Never replace deployed artifacts or tune on test."""
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.model_selection import StratifiedGroupKFold

from ai_engine.feature_schema import FEATURE_COLUMNS
from ai_engine.predictor import load_model_bundle
from ml_pipeline.train_model import DEFAULT_DATASET_PATH, RANDOM_SEED, split_by_session


def rates(y, pred):
    truth, flag = np.asarray(y, bool), np.asarray(pred, bool)
    if truth.shape != flag.shape or not truth.any() or truth.all():
        raise ValueError("Cần hai lớp và một dự đoán cho mỗi dòng.")
    tp = int((truth & flag).sum())
    fn = int((truth & ~flag).sum())
    fp = int((~truth & flag).sum())
    tn = int((~truth & ~flag).sum())
    return dict(recall=tp / (tp + fn), far=fp / (tn + fp),
                precision=tp / max(tp + fp, 1), fn=fn, fp=fp,
                macro_f1=tp / (2 * tp + fp + fn) + tn / (2 * tn + fp + fn))


def choose_threshold(y, probabilities, baseline, max_far):
    """Choose on training folds only. Break recall ties in favor of fewer false alarms."""
    scores = np.asarray(probabilities, float)
    if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
        raise ValueError("Xác suất không hợp lệ.")
    choices = []
    for t in np.unique(np.r_[np.arange(1, 100) / 100, baseline]):
        result = rates(y, scores >= t)
        if result["far"] <= max_far:
            choices.append((result["recall"], -result["far"], -abs(t - baseline), float(t)))
    if not choices:
        raise ValueError("Không có ngưỡng đạt giới hạn báo nhầm trên tập huấn luyện.")
    return max(choices)[-1]


def attack_breakdown(frame, detected, attack_model):
    """Include missed windows when measuring end-to-end attack attribution."""
    truth = frame["attack_type"].to_numpy()
    predicted = np.full(len(frame), "Missed", dtype=object)
    if detected.any():
        predicted[detected] = attack_model.predict(frame.loc[detected, FEATURE_COLUMNS])
    rows = []
    for name in sorted(set(truth[frame.label.eq("Anomalous")])):
        mask = (truth == name) & frame.label.eq("Anomalous").to_numpy()
        rows.append({"Nhóm thực tế": name, "Số mẫu": int(mask.sum()),
                     "Bỏ sót": int((~detected[mask]).sum()),
                     "Đúng nhóm": int((predicted[mask] == name).sum()),
                     "Tỷ lệ đúng toàn quy trình": f"{(predicted[mask] == name).mean():.2%}"})
    return rows


def experiment(max_far):
    bundle = load_model_bundle()
    pipe = bundle["pipeline"]
    baseline = float(bundle["decision_threshold"])
    train, test = split_by_session(pd.read_csv(DEFAULT_DATASET_PATH))
    y = train.label.eq("Anomalous").to_numpy()
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
    oof = np.full(len(train), np.nan)
    for _, valid in cv.split(train, y, train.session_id):
        sessions = tuple(train.iloc[valid].session_id.unique())
        fit, _ = split_by_session(train, test_sessions=sessions)
        model = clone(pipe).set_params(clf__n_jobs=2)
        model.fit(fit[FEATURE_COLUMNS], fit.label.eq("Anomalous").astype(int))
        oof[valid] = model.predict_proba(train.iloc[valid][FEATURE_COLUMNS])[:, 1]
    threshold = choose_threshold(y, oof, baseline, max_far)
    actual = test.label.eq("Anomalous").to_numpy()
    scores = pipe.predict_proba(test[FEATURE_COLUMNS])[:, 1]
    rows = []
    for name, t in [("Hiện tại", baseline), ("Thử nghiệm", threshold)]:
        for split, labels, proba in [("Huấn luyện chéo", y, oof), ("Kiểm thử", actual, scores)]:
            rows.append({"profile": name, "split": split, "threshold": float(t),
                         **rates(labels, proba >= t)})
    breakdown = []
    for t in dict.fromkeys([baseline, threshold]):
        for row in attack_breakdown(test, scores >= t, bundle["attack_type_pipeline"]):
            breakdown.append({"Ngưỡng": float(t), **row})
    return rows, breakdown, len(train), len(test)
