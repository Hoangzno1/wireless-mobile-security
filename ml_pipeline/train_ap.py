"""Fit an AP decision tree on synthetic profiles and export its learned splits."""
import json
from pathlib import Path
from hashlib import sha256

import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.model_selection import LeaveOneOut, cross_val_predict
from sklearn.tree import DecisionTreeClassifier

from ai_engine.ap_model import ARTIFACT, CODES, FIELDS, LEVELS, inputs, _leaf

DATA = Path(__file__).resolve().parents[1] / "data/datasets/ap_reference.csv"


def train():
    profiles = pd.read_csv(DATA, keep_default_na=False).to_dict("records")
    x = [inputs(row)[1] for row in profiles]
    y = [row["risk"] for row in profiles]
    if any(None in features for features in x) or set(y) != set(LEVELS):
        raise ValueError("Unknown training value")
    if len(set(map(tuple, x))) != len(x):
        raise ValueError("Duplicate encoded profiles")
    learner = DecisionTreeClassifier(random_state=42)
    pred = cross_val_predict(learner, x, y, cv=LeaveOneOut())
    learner.fit(x, y)
    tree = learner.tree_

    def export(i):
        if tree.children_left[i] == tree.children_right[i]:
            return {"risk": str(learner.classes_[tree.value[i, 0].argmax()])}
        return {"field": int(tree.feature[i]), "threshold": float(tree.threshold[i]),
                "left": export(tree.children_left[i]), "right": export(tree.children_right[i])}

    digest = sha256(DATA.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    model = {"version": "ap-tree-demo-" + digest[:8], "fields": FIELDS, "codes": CODES,
             "profiles": len(y), "labels": list(LEVELS), "tree": export(0),
             "matrix": confusion_matrix(y, pred, labels=list(LEVELS)).tolist(),
             "macro_f1": round(float(f1_score(y, pred, average="macro")), 4)}
    assert [_leaf(v, model)[0] for v in x] == [LEVELS[v] for v in learner.predict(x)]
    return model


if __name__ == "__main__":
    model = train()
    ARTIFACT.write_text(json.dumps(model, indent=2) + "\n", encoding="utf8")
    print(model["profiles"], model["matrix"], model["macro_f1"])
