"""Check the saved RF14 against the experiment logs and measure internal attack subgroups."""
import numpy as np
import pandas as pd

from ai_engine.rf14 import COLUMNS, enrich, predict_rf14
from ai_engine.feature_schema import FEATURE_COLUMNS
from ml_pipeline.generalization import datasets, OUT, truth


def check():
    sample = pd.DataFrame([[100, .12, .34, .01, .02, .33, 8, 100, 3]], columns=FEATURE_COLUMNS)
    x = enrich(sample)
    assert list(x) == COLUMNS
    assert x.iloc[0, -5:].tolist() == [12, 34, 1, 2, 33]
    train, test, ext = datasets()
    assert len(train) == 4557 and len(test) == 1232 and len(ext) == 3268
    assert set(train.label.unique()) == {"Normal", "Anomalous"}
    details = []
    for tag, d in [("internal", test), ("external", ext)]:
        saved = pd.read_csv(OUT / f"{tag}_paired.csv")
        np.testing.assert_array_equal(saved.session_id, d.session_id)
        np.testing.assert_array_equal(saved.window_start, d.window_start)
        np.testing.assert_array_equal(saved.label, d.label)
        # Labels, metadata, any supplied derived columns and column order must be ignored.
        changed = d.assign(label="Normal", attack_type="Normal", session_id="hidden",
                           window_start="hidden", deauth_count=999)
        pred = predict_rf14(changed.iloc[:, ::-1])
        np.testing.assert_allclose(pred.rf14_score, saved.rf14_score)
        y = truth(d).astype(bool)
        groups = d.attack_type if tag == "internal" else d.source_id
        for t in (0.50, 0.41):
            a = saved.v2_score.to_numpy() >= t
            b = predict_rf14(d, t).rf14_prediction.eq("Anomalous").to_numpy()
            np.testing.assert_array_equal(b, saved[f"rf14_at_{t:.2f}"].eq("Anomalous"))
            for group in groups[y].unique():
                mask = y & groups.eq(group).to_numpy()
                details.append(dict(data=tag, group=group, threshold=t, n=mask.sum(),
                                    v2=(mask & a).sum(), rf14=(mask & b).sum(),
                                    gained=(mask & ~a & b).sum(), lost=(mask & a & ~b).sum()))
    df = pd.DataFrame(details)
    df.to_csv(OUT / "attack_groups.csv", index=False)
    return df


if __name__ == "__main__":
    print(check().to_string(index=False))
