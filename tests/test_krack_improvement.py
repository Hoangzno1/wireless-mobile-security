import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from ml_pipeline.improve_krack import select_threshold, metrics, make_model
from ml_pipeline.validate_krack_external import annotate_tptk


def test_author_annotations_have_positive_windows_and_exclude_unknown_tail():
    frame = pd.DataFrame(dict(window_start=pd.date_range("2026-01-01", periods=8, freq="s", tz="UTC").astype(str)))
    epoch = pd.Timestamp("2026-01-01", tz="UTC").timestamp()
    times = [epoch] * 101
    times[98], times[100] = epoch + 5.1, epoch + 5.8
    labelled = annotate_tptk(frame, times)
    assert len(labelled) == 6
    assert labelled.label.eq("Anomalous").sum() == 1
    with pytest.raises(ValueError):
        annotate_tptk(frame.iloc[:3], times)


def test_threshold_respects_hard_far_constraint():
    frame = pd.DataFrame(dict(label=["Normal"]*100 + ["Anomalous"]*10,
                              attack_type=["Normal"]*100 + ["KRACK_EAPOL"]*10))
    probabilities = np.array([.1]*97 + [.4]*3 + [.8]*10)
    chosen = select_threshold(frame, probabilities)
    assert chosen is not None
    _, threshold, score = chosen
    assert ((probabilities[:100] >= threshold).mean()) <= .025
    assert score["per_attack_recall"]["KRACK_EAPOL"] == 1
    assert select_threshold(frame, np.full(110, .5)) is None


def test_candidate_model_is_binary_and_cloneable():
    from sklearn.base import clone
    model = clone(make_model("extra_trees", 1))
    x = pd.DataFrame(dict(x=[0, 1, 0, 1], y=[0, 1, 0, 1]))
    model.fit(x, [0, 1, 0, 1], clf__sample_weight=[1,4,1,4])
    assert model.predict_proba(x).shape == (4, 2)


def test_review_ui_explicitly_reports_external_failure():
    from streamlit.testing.v1 import AppTest
    root = Path(__file__).resolve().parents[1]
    app = AppTest.from_file(str(root / "app.py"), default_timeout=30).run()
    assert not app.exception
    assert any("vẫn bỏ sót sự kiện KRACK" in text.value for text in app.info)
